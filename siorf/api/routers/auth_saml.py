"""SAML sign-in endpoints. See siorf/api/auth/saml.py for the validation rules."""

import json
import os
import secrets
import time
import uuid
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse, Response
from starlette.requests import Request

from siorf.api.auth import saml
from siorf.api.auth.events import client_ip, record_auth_event
from siorf.api.auth.password import hash_password
from siorf.api.auth.provisioning import account_metadata, apply_mapped_role, revoke_sessions
from siorf.api.dependencies import get_database
from siorf.api.routers.auth import _issue_session_for_user
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/auth/saml", tags=["authentication"])
logger = Logger.get_logger(__name__)
REQUEST_COOKIE = "saml_request"
_TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"


def _require_available() -> None:
    ok, reason = saml.availability()
    if not ok:
        raise HTTPException(status_code=503, detail=reason)


@router.get("/status")
async def saml_status() -> Dict[str, Any]:
    ok, reason = saml.availability()
    return {"enabled": saml.enabled(), "available": ok, "detail": reason,
            "single_logout": ok and saml.slo_enabled()}


@router.get("/metadata")
async def saml_metadata():
    _require_available()
    return Response(content=saml.metadata(), media_type="application/samlmetadata+xml")


@router.get("/login")
async def saml_login(db: Any = Depends(get_database)):
    _require_available()
    url, request_id = await saml.start_login(db)
    redirect = RedirectResponse(url=url, status_code=302)
    # The IdP answers with a cross-site POST, which carries only SameSite=None (hence Secure) cookies.
    redirect.set_cookie(REQUEST_COOKIE, request_id, httponly=True, secure=True, samesite="none",
                        max_age=saml.REQUEST_LIFETIME)
    return redirect


async def _resolve_user(db: Any, identity: "saml.SamlIdentity") -> Dict[str, Any]:
    """An account managed by this identity provider (SAML or SCIM). A local or OIDC account that
    merely shares the name is never signed in by an assertion."""
    bind = identity.name_id_format != _TRANSIENT
    existing = await db.fetchone("SELECT * FROM users WHERE username = ?", (identity.username,))
    if existing:
        user = dict(existing)
        md = account_metadata(user)
        if md.get("auth_provider") not in ("saml", "scim") or (
            bind and md.get("saml_name_id") and md["saml_name_id"] != identity.name_id
        ):
            raise saml.SamlError("An account with this user name exists and is not linked to this identity provider")
        if not user.get("active") or md.get("scim_deleted"):
            raise saml.SamlError("This account is disabled")
        if bind and not md.get("saml_name_id"):
            md["saml_name_id"] = identity.name_id
            await db.execute("UPDATE users SET metadata = ? WHERE user_id = ?",
                             (json.dumps(md), user["user_id"]))
            user["metadata"] = json.dumps(md)
        return user
    if (os.getenv("SIORF_SAML_JIT_PROVISION", "true").strip().lower()) not in ("1", "true", "yes", "on"):
        raise saml.SamlError("No account exists for this user")
    user_id, now = f"saml_{uuid.uuid4().hex[:16]}", time.time()
    md = {"auth_provider": "saml", **({"saml_name_id": identity.name_id} if bind else {})}
    await db.execute(
        "INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) "
        "VALUES (?, ?, ?, 'viewer', 1, ?, ?, ?)",
        (user_id, identity.username, hash_password(secrets.token_urlsafe(32)), json.dumps(md), now, now),
    )
    await db.add_audit(user_id, "auth.saml.user_provisioned", {"username": identity.username})
    return dict(await db.fetchone("SELECT * FROM users WHERE user_id = ?", (user_id,)))


async def _reload(db: Any, user: Dict[str, Any]) -> Dict[str, Any]:
    return dict(await db.fetchone("SELECT * FROM users WHERE user_id = ?", (user["user_id"],)))


async def _accounts_of(db: Any, name_id: str) -> List[str]:
    """User ids of identity-provider-managed accounts that signed in with this NameID."""
    found = []
    for row in await db.fetchall("SELECT user_id, metadata FROM users"):
        md = account_metadata(dict(row))
        if md.get("auth_provider") in ("saml", "scim") and name_id in (
            md.get("saml_name_id"), (md.get("saml_session") or {}).get("name_id")
        ):
            found.append(row["user_id"])
    return found


@router.get("/sls")
async def saml_sls(request: Request, db: Any = Depends(get_database)):
    """Single logout (HTTP-Redirect): a LogoutRequest from the identity provider, or its answer
    to ours. Needs no platform session; only the provider's signature authorises it."""
    _require_available()
    if not saml.slo_enabled():
        raise HTTPException(status_code=404, detail="SAML single logout is not configured")
    ip = client_ip(request)
    try:
        message = await saml.consume_logout(db, request.url.query)
    except saml.SamlError as exc:
        logger.warning("SAML logout refused: %s", exc)
        await record_auth_event(db, "anonymous", "auth.logout.refused",
                                {"method": "saml", "reason": str(exc)[:300], "ip": ip})
        raise HTTPException(status_code=400, detail="SAML logout failed") from exc

    if message.name_id:
        # Every session of the account ends: platform sessions are not tracked per SessionIndex.
        for user_id in await _accounts_of(db, message.name_id):
            await revoke_sessions(db, user_id, user_id, "single logout at the identity provider")
            await record_auth_event(db, user_id, "auth.logout", {"method": "saml", "ip": ip})
        redirect = RedirectResponse(url=message.redirect_url, status_code=302)
    else:
        redirect = RedirectResponse(url=os.getenv("SIORF_SAML_LOGOUT_REDIRECT", "/login"), status_code=303)
    redirect.delete_cookie("access_token")
    redirect.delete_cookie("refresh_token")
    return redirect


@router.post("/acs")
async def saml_acs(request: Request, SAMLResponse: str = Form(..., max_length=700_000),
                   db: Any = Depends(get_database)):
    _require_available()
    ip = client_ip(request)
    try:
        identity = await saml.consume_response(db, SAMLResponse, request.cookies.get(REQUEST_COOKIE) or "")
        from siorf.campaigns.identity import evaluate_login
        from siorf.campaigns.service import service_for

        # Same identity policy as OIDC: required MFA must be asserted, groups map to roles.
        policy_service = service_for(db)
        policy = {**await policy_service.get_policy(), "groups_claim": "groups"}
        decision = evaluate_login({"groups": identity.groups, "acr": identity.authn_context}, policy,
                                  await policy_service.list_group_maps())
        if not decision["allowed"]:
            raise saml.SamlError(decision["reason"])
        user = await _resolve_user(db, identity)
        if account_metadata(user).get("auth_provider") == "saml":   # SCIM accounts get roles from SCIM groups
            await apply_mapped_role(db, user, decision["platform_role"], user["user_id"], relogin=True)
            user = await _reload(db, user)
            # Workspace memberships granted (and withdrawn) by the same group mappings.
            await policy_service.apply_oidc_login(user, decision, {}, provider="saml")
            user = await _reload(db, user)
        # Kept for single logout: a LogoutRequest has to name this identity provider session.
        md = {**account_metadata(user), "saml_session": identity.session()}
        await db.execute("UPDATE users SET metadata = ? WHERE user_id = ?", (json.dumps(md), user["user_id"]))
    except saml.SamlError as exc:
        logger.warning("SAML sign-in refused: %s", exc)
        await record_auth_event(db, "anonymous", "auth.login.failure",
                                {"method": "saml", "reason": str(exc)[:300], "ip": ip})
        raise HTTPException(status_code=401, detail="SAML sign-in failed") from exc

    target = os.getenv("SIORF_SAML_SUCCESS_REDIRECT", "/login?sso=saml")
    redirect = RedirectResponse(url=target, status_code=303)
    await _issue_session_for_user(user, redirect, db, request)
    redirect.delete_cookie(REQUEST_COOKIE, secure=True, samesite="none")
    await record_auth_event(db, user["user_id"], "auth.login.success",
                            {"username": user["username"], "ip": ip, "method": "saml"})
    return redirect

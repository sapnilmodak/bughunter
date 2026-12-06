"""OIDC/OAuth2 login for Anaveshak platform authentication.

Enabled only when SIORF_OIDC_ISSUER + CLIENT_ID + REDIRECT_URI are set.
Otherwise callers receive an explicit unavailable response — never a fake login.

API surface used by ``siorf.api.routers.auth``:
  oidc_configured, oidc_unavailable_detail, fetch_discovery, new_oidc_state,
  build_authorization_url, exchange_code, fetch_userinfo, claims_username
"""

from __future__ import annotations

import os
import secrets
import time
from typing import Any, Dict, Optional
from urllib.parse import urlencode

import httpx

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_discovery_cache: Dict[str, Any] = {}

# Module-level mirrors for tests that monkeypatch configuration.
OIDC_ISSUER = os.getenv("SIORF_OIDC_ISSUER", "").rstrip("/")
OIDC_CLIENT_ID = os.getenv("SIORF_OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = os.getenv("SIORF_OIDC_CLIENT_SECRET", "")
OIDC_REDIRECT_URI = os.getenv("SIORF_OIDC_REDIRECT_URI", "")
OIDC_SCOPES = os.getenv("SIORF_OIDC_SCOPES", "openid profile email")


def oidc_config() -> Dict[str, Optional[str]]:
    return {
        "issuer": (OIDC_ISSUER or os.getenv("SIORF_OIDC_ISSUER", "")).rstrip("/"),
        "client_id": OIDC_CLIENT_ID or os.getenv("SIORF_OIDC_CLIENT_ID", ""),
        "client_secret": OIDC_CLIENT_SECRET or os.getenv("SIORF_OIDC_CLIENT_SECRET", ""),
        "redirect_uri": OIDC_REDIRECT_URI or os.getenv("SIORF_OIDC_REDIRECT_URI", ""),
        "scopes": OIDC_SCOPES or os.getenv("SIORF_OIDC_SCOPES", "openid profile email"),
    }


def oidc_configured() -> bool:
    cfg = oidc_config()
    return bool(
        cfg["issuer"]
        and cfg["client_id"]
        and cfg["client_secret"]
        and cfg["redirect_uri"]
    )


def oidc_enabled() -> bool:
    return oidc_configured()


def oidc_unavailable_detail() -> str:
    return (
        "OIDC is not configured. Set SIORF_OIDC_ISSUER, SIORF_OIDC_CLIENT_ID, "
        "SIORF_OIDC_CLIENT_SECRET, and SIORF_OIDC_REDIRECT_URI to enable SSO login."
    )


def new_oidc_state() -> str:
    return secrets.token_urlsafe(24)


async def fetch_discovery() -> Dict[str, Any]:
    global _discovery_cache
    cfg = oidc_config()
    if not oidc_configured():
        raise RuntimeError(oidc_unavailable_detail())
    if _discovery_cache.get("issuer") == cfg["issuer"] and _discovery_cache.get("data"):
        return _discovery_cache["data"]
    url = f"{cfg['issuer']}/.well-known/openid-configuration"
    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.get(url)
        response.raise_for_status()
        data = response.json()
    _discovery_cache = {"issuer": cfg["issuer"], "data": data, "fetched_at": time.time()}
    return data


async def discover_oidc() -> Dict[str, Any]:
    if not oidc_configured():
        return {"available": False, "reason": "oidc_not_configured"}
    data = await fetch_discovery()
    return {
        "available": True,
        "issuer": oidc_config()["issuer"],
        "authorization_endpoint": data.get("authorization_endpoint"),
        "token_endpoint": data.get("token_endpoint"),
        "userinfo_endpoint": data.get("userinfo_endpoint"),
        "jwks_uri": data.get("jwks_uri"),
    }


def build_authorization_url(state: str) -> str:
    cfg = oidc_config()
    if not oidc_configured():
        raise RuntimeError(oidc_unavailable_detail())
    disc = _discovery_cache.get("data") or {}
    authorize = disc.get("authorization_endpoint")
    if not authorize:
        authorize = f"{cfg['issuer']}/protocol/openid-connect/auth"
        if "accounts.google.com" in (cfg["issuer"] or ""):
            authorize = "https://accounts.google.com/o/oauth2/v2/auth"
    query = urlencode({
        "client_id": cfg["client_id"],
        "response_type": "code",
        "scope": cfg["scopes"],
        "redirect_uri": cfg["redirect_uri"],
        "state": state,
    })
    return f"{authorize}?{query}"


def build_authorize_url(state: Optional[str] = None) -> Dict[str, Any]:
    if not oidc_configured():
        return {"available": False, "reason": "oidc_not_configured"}
    state = state or new_oidc_state()
    return {
        "available": True,
        "state": state,
        "authorize_url": build_authorization_url(state),
        "created_at": time.time(),
    }


async def exchange_code(code: str, discovery: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if not oidc_configured():
        raise RuntimeError(oidc_unavailable_detail())
    cfg = oidc_config()
    disc = discovery or await fetch_discovery()
    token_url = disc.get("token_endpoint")
    if not token_url:
        raise RuntimeError("OIDC token_endpoint missing from discovery document")
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": cfg["redirect_uri"],
        "client_id": cfg["client_id"],
    }
    auth = None
    if cfg["client_secret"]:
        auth = (cfg["client_id"], cfg["client_secret"])
    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.post(token_url, data=data, auth=auth)
        if response.status_code >= 400:
            logger.warning("OIDC token exchange failed: %s %s", response.status_code, response.text[:300])
            raise RuntimeError(f"OIDC token exchange failed: HTTP {response.status_code}")
        return response.json()


async def fetch_userinfo(access_token: str) -> Dict[str, Any]:
    disc = await fetch_discovery()
    userinfo_url = disc.get("userinfo_endpoint")
    if not userinfo_url:
        return {}
    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.get(
            userinfo_url, headers={"Authorization": f"Bearer {access_token}"}
        )
        if response.status_code >= 400:
            return {}
        return response.json()


def claims_username(claims: Dict[str, Any]) -> str:
    for key in ("preferred_username", "email", "name", "sub"):
        value = claims.get(key)
        if value:
            return str(value).strip()[:128]
    return f"oidc_user_{secrets.token_hex(4)}"

"""MFA endpoints: self-service enrolment, the second login step and administration."""

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from starlette.requests import Request

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission, require_role
from siorf.api.auth.events import client_ip, record_auth_event
from siorf.api.auth.jwt_handler import verify_token
from siorf.api.auth.mfa import MfaService, mfa_throttle
from siorf.api.auth.password import verify_password
from siorf.api.auth.provisioning import revoke_sessions
from siorf.api.auth.rbac import Permission, Role
from siorf.api.dependencies import get_database
from siorf.api.routers.auth import _issue_session_for_user

router = APIRouter(prefix="/api/v1/auth/mfa", tags=["authentication"])


class PasswordBody(BaseModel):
    password: str = Field(..., min_length=1)


class CodeBody(BaseModel):
    code: str = Field(..., min_length=6, max_length=64)


class DisableBody(PasswordBody, CodeBody):
    pass


class TokenBody(BaseModel):
    mfa_token: str = Field(..., min_length=1)


class TokenCodeBody(TokenBody, CodeBody):
    pass


class PolicyBody(BaseModel):
    required_roles: List[str]


async def _limit(db: Any, user_id: str, ip: str) -> None:
    wait = await mfa_throttle.shared_register_attempt(db, user_id, ip)
    if wait:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many attempts. Try again later.", headers={"Retry-After": str(wait)})


async def _account(db: Any, user_id: str) -> Dict[str, Any]:
    user = await db.fetchone("SELECT * FROM users WHERE user_id = ?", (user_id,))
    if not user or not user.get("active"):
        raise HTTPException(status_code=404, detail="User not found")
    return dict(user)


async def _check_password(db: Any, user_id: str, password: str, ip: str) -> Dict[str, Any]:
    # Its own counter: a correct password must not reset the count of wrong codes.
    key = f"password:{user_id}"
    await _limit(db, key, ip)
    user = await _account(db, user_id)
    if not verify_password(password, user.get("password_hash") or ""):
        await record_auth_event(db, user_id, "auth.mfa.failure", {"ip": ip, "step": "password"})
        # 403, not 401: the web client treats 401 as an expired session.
        raise HTTPException(status_code=403, detail="Password is incorrect")
    await mfa_throttle.shared_success(db, key, ip)
    return user


async def _check_code(db: Any, user_id: str, code: str, ip: str) -> str:
    await _limit(db, user_id, ip)
    method = await MfaService(db).verify_code(user_id, code)
    if not method:
        await record_auth_event(db, user_id, "auth.mfa.failure", {"ip": ip, "step": "code"})
        raise HTTPException(status_code=403, detail="Invalid or already used code")
    await mfa_throttle.shared_success(db, user_id, ip)
    return method


# --- signed-in user -------------------------------------------------------------

@router.get("/status")
async def mfa_status(current_user: Dict = Depends(get_current_user_dependency), db: Any = Depends(get_database)):
    return await MfaService(db).status(current_user["user_id"], current_user.get("role", "viewer"))


@router.post("/setup")
async def mfa_setup(body: PasswordBody, request: Request,
                    current_user: Dict = Depends(get_current_user_dependency), db: Any = Depends(get_database)):
    user = await _check_password(db, current_user["user_id"], body.password, client_ip(request))
    try:
        return await MfaService(db).begin_enrollment(user["user_id"], user["username"])
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/enable")
async def mfa_enable(body: CodeBody, request: Request,
                     current_user: Dict = Depends(get_current_user_dependency), db: Any = Depends(get_database)):
    user_id, ip = current_user["user_id"], client_ip(request)
    await _limit(db, user_id, ip)
    codes = await MfaService(db).confirm_enrollment(user_id, body.code)
    if codes is None:
        await record_auth_event(db, user_id, "auth.mfa.failure", {"ip": ip, "step": "enrol"})
        raise HTTPException(status_code=403, detail="Invalid code, or no enrolment in progress")
    await mfa_throttle.shared_success(db, user_id, ip)
    return {"enabled": True, "recovery_codes": codes}


@router.post("/disable")
async def mfa_disable(body: DisableBody, request: Request,
                      current_user: Dict = Depends(get_current_user_dependency), db: Any = Depends(get_database)):
    ip = client_ip(request)
    user = await _check_password(db, current_user["user_id"], body.password, ip)
    service = MfaService(db)
    if user.get("role") in await service.required_roles():
        raise HTTPException(status_code=403, detail="MFA is required for your role and cannot be disabled")
    await _check_code(db, user["user_id"], body.code, ip)
    await service.remove(user["user_id"])
    await record_auth_event(db, user["user_id"], "auth.mfa.disabled", {"ip": ip})
    return {"enabled": False}


@router.post("/recovery-codes")
async def mfa_new_recovery_codes(body: CodeBody, request: Request,
                                 current_user: Dict = Depends(get_current_user_dependency),
                                 db: Any = Depends(get_database)):
    user_id = current_user["user_id"]
    await _check_code(db, user_id, body.code, client_ip(request))
    codes = await MfaService(db).new_recovery_codes(user_id)
    await record_auth_event(db, user_id, "auth.mfa.recovery_codes_regenerated", {})
    return {"recovery_codes": codes}


# --- second login step (no session yet; the mfa_token proves the password step) -----

async def _pending_login(db: Any, token: str, enroll: bool) -> Dict[str, Any]:
    from siorf.api.auth.dependencies import _is_session_revoked

    payload = verify_token(token, token_type="mfa")
    if bool(payload.get("enroll")) != enroll:
        raise HTTPException(status_code=401, detail="Invalid sign-in step")
    if await _is_session_revoked(payload["sub"], payload.get("iat")):
        raise HTTPException(status_code=401, detail="Sign in again")
    return await _account(db, payload["sub"])


async def _signed_in(db: Any, user: Dict[str, Any], response: Response, request: Request, method: str):
    session = await _issue_session_for_user(user, response, db, request)
    await record_auth_event(db, user["user_id"], "auth.login.success",
                            {"username": user["username"], "ip": client_ip(request), "method": method})
    return session


@router.post("/verify")
async def mfa_verify(body: TokenCodeBody, request: Request, response: Response, db: Any = Depends(get_database)):
    user = await _pending_login(db, body.mfa_token, enroll=False)
    method = await _check_code(db, user["user_id"], body.code, client_ip(request))
    return await _signed_in(db, user, response, request, f"password+{method}")


@router.post("/enroll/start")
async def mfa_enroll_start(body: TokenBody, db: Any = Depends(get_database)):
    user = await _pending_login(db, body.mfa_token, enroll=True)
    try:
        return await MfaService(db).begin_enrollment(user["user_id"], user["username"])
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/enroll/confirm")
async def mfa_enroll_confirm(body: TokenCodeBody, request: Request, response: Response,
                             db: Any = Depends(get_database)):
    user = await _pending_login(db, body.mfa_token, enroll=True)
    ip = client_ip(request)
    await _limit(db, user["user_id"], ip)
    codes = await MfaService(db).confirm_enrollment(user["user_id"], body.code)
    if codes is None:
        await record_auth_event(db, user["user_id"], "auth.mfa.failure", {"ip": ip, "step": "enrol"})
        raise HTTPException(status_code=403, detail="Invalid code, or no enrolment in progress")
    await mfa_throttle.shared_success(db, user["user_id"], ip)
    session = await _signed_in(db, user, response, request, "password+totp_enrolment")
    return {**session.model_dump(), "recovery_codes": codes}


# --- administration ---------------------------------------------------------------

@router.get("/policy")
async def mfa_policy(current_user: Dict = Depends(require_role(Role.ADMIN)), db: Any = Depends(get_database)):
    return {"required_roles": await MfaService(db).required_roles(), "available_roles": [r.value for r in Role]}


@router.put("/policy")
async def set_mfa_policy(body: PolicyBody, current_user: Dict = Depends(require_role(Role.ADMIN)),
                         db: Any = Depends(get_database)):
    try:
        roles = await MfaService(db).set_required_roles(body.required_roles, current_user["user_id"])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"required_roles": roles, "available_roles": [r.value for r in Role]}


@router.delete("/users/{user_id}")
async def reset_user_mfa(user_id: str, current_user: Dict = Depends(require_permission(Permission.USERS_UPDATE)),
                         db: Any = Depends(get_database)):
    """Lost authenticator: remove the user's second factor and end their sessions."""
    await _account(db, user_id)
    await MfaService(db).remove(user_id)
    await record_auth_event(db, current_user["user_id"], "auth.mfa.reset", {"user_id": user_id})
    await revoke_sessions(db, current_user["user_id"], user_id, "MFA reset by administrator")
    return {"user_id": user_id, "enabled": False}

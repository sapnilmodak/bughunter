"""
Authentication router - Login, logout, refresh token endpoints.
"""

from typing import Optional, Dict, Union, Any
import hmac
import json
import time
import uuid
import os
from fastapi import APIRouter, HTTPException, status, Depends, Response, Query
from fastapi.security import HTTPBearer
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.requests import Request
from pydantic import BaseModel, Field

from siorf.api.models import ErrorResponse
from siorf.api.dependencies import get_database
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger
from siorf.config import get_config
from siorf.api.auth.jwt_handler import create_access_token, create_mfa_token, create_refresh_token, verify_token
from siorf.api.auth.mfa import MfaService
from siorf.api.auth.provisioning import account_metadata, revoke_sessions
from siorf.api.auth.password import hash_password, verify_password
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth import oidc as oidc_client
from siorf.api.auth.events import client_ip, record_auth_event
from siorf.api.auth.login_throttle import login_throttle
from siorf.api.routers.sessions import record_session

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])
logger = Logger.get_logger(__name__)
security = HTTPBearer(auto_error=False)

# Ephemeral OIDC state store (single-process; replace with Redis for multi-instance).
_oidc_pending_states: Dict[str, float] = {}
# Binds the state to the browser that started the flow (login CSRF protection).
OIDC_STATE_COOKIE = "oidc_state"


async def _login_failed(db: Any, actor: str, username: str, ip: str) -> None:
    await record_auth_event(db, actor, "auth.login.failure", {"username": username, "ip": ip})
    if await login_throttle.shared_is_locked(db, username, ip):
        await record_auth_event(db, actor, "auth.login.lockout", {"username": username, "ip": ip})


class LoginRequest(BaseModel):
    """Login request model."""
    username: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=1)


class LoginResponse(BaseModel):
    """Login response model."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user_id: str
    username: str
    role: str


class RefreshRequest(BaseModel):
    """Refresh token request model."""
    refresh_token: Optional[str] = None


class RefreshResponse(BaseModel):
    """Refresh token response model."""
    access_token: str
    token_type: str = "bearer"



@router.post("/login", response_model=LoginResponse, status_code=status.HTTP_200_OK)
async def login(
    login_data: LoginRequest,
    response: Response,
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database),
    request: Request = None,
) -> LoginResponse:
    """
    Authenticate user and return access + refresh tokens.
    
    Args:
        login_data: Login credentials
        response: FastAPI response object (for setting cookies)
        db: Database instance (injected)
        
    Returns:
        Login response with tokens
        
    Raises:
        HTTPException: If authentication fails
    """
    ip = client_ip(request)
    retry_after = await login_throttle.shared_register_attempt(db, login_data.username, ip)
    if retry_after:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        # Get user from database
        user = await db.fetchone(
            "SELECT * FROM users WHERE username = ? AND active = 1",
            (login_data.username,)
        )
        
        if not user:
            # Prevent timing attacks by hashing anyway
            # Only use dummy password in development mode
            import os
            environment = os.getenv("ENVIRONMENT", "development")
            
            if environment != "production":
                config = get_config()
                dummy_password = config.get("api.dummy_password_hash")
                if dummy_password:
                    hash_password(dummy_password)
            else:
                # In production, just perform a minimal hash operation to prevent timing attacks
                # without using dummy password
                hash_password("dummy_timing_protection")

            await _login_failed(db, "anonymous", login_data.username, ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        # Verify password
        if not verify_password(login_data.password, user.get("password_hash", "")):
            await _login_failed(db, user["user_id"], login_data.username, ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        # Second factor: no session until the code (or first-time enrolment) succeeds.
        requirement = await MfaService(db).login_requirement(dict(user))
        if requirement:
            await login_throttle.shared_success(db, login_data.username, ip)
            await record_auth_event(db, user["user_id"], "auth.login.mfa_required",
                                    {"username": user["username"], "ip": ip, "step": requirement})
            return JSONResponse(content={
                "mfa_required": True,
                "enrollment_required": requirement == "enroll",
                "mfa_token": create_mfa_token(user["user_id"], requirement == "enroll"),
            })

        # Create tokens
        token_data = {
            "sub": user["user_id"],
            "username": user["username"],
            "role": user.get("role", "viewer")
        }

        access_token = create_access_token(data=token_data)
        refresh_token = create_refresh_token(data={"sub": user["user_id"]})
        
        # Store refresh token in database (use transaction for atomicity)
        import time
        async with db.transaction():
            await db.execute(
                """
                INSERT INTO refresh_tokens (token, user_id, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    refresh_token,
                    user["user_id"],
                    int(time.time()) + (7 * 24 * 60 * 60),  # 7 days
                    int(time.time())
                )
            )
        await record_session(db, user["user_id"], refresh_token, int(time.time()) + (7 * 24 * 60 * 60), request)

        # Check if we should enforce secure cookies (HTTPS only)
        import os
        environment = os.getenv("ENVIRONMENT", "development")
        is_secure = environment == "production"
        
        # Set httpOnly cookies (more secure than returning in body)
        response.set_cookie(
            key="access_token",
            value=access_token,
            httponly=True,
            secure=is_secure,  # HTTPS only in production
            samesite="lax",
            max_age=15 * 60  # 15 minutes
        )
        
        response.set_cookie(
            key="refresh_token",
            value=refresh_token,
            httponly=True,
            secure=is_secure,
            samesite="lax",
            max_age=7 * 24 * 60 * 60  # 7 days
        )
        
        logger.info(f"User {user['username']} logged in successfully")
        await login_throttle.shared_success(db, login_data.username, ip)
        await record_auth_event(db, user["user_id"], "auth.login.success",
                                {"username": user["username"], "ip": ip, "method": "password"})

        return LoginResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user_id=user["user_id"],
            username=user["username"],
            role=user.get("role", "viewer")
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login failed"
        )
    finally:
        # Connection is managed by connection pool, no need to close manually
        pass


from fastapi import Cookie

@router.post("/refresh", response_model=RefreshResponse, status_code=status.HTTP_200_OK)
async def refresh_token(
    response: Response,
    refresh_data: Optional[RefreshRequest] = None,
    refresh_token_cookie: Optional[str] = Cookie(None, alias="refresh_token"),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database),
    request: Request = None,
) -> RefreshResponse:
    """
    Refresh access token using refresh token.
    
    Args:
        refresh_data: Refresh token in body
        response: FastAPI response object
        refresh_token_cookie: Refresh token from cookie
        db: Database instance (injected)
        
    Returns:
        New access token
        
    Raises:
        HTTPException: If refresh token is invalid
    """
    
    try:
        actual_token = None
        if refresh_data and refresh_data.refresh_token:
            actual_token = refresh_data.refresh_token
        elif refresh_token_cookie:
            actual_token = refresh_token_cookie
            
        if not actual_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token required in body or cookie"
            )
            
        # Verify refresh token
        payload = verify_token(actual_token, token_type="refresh")
        user_id = payload.get("sub")
        
        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid refresh token"
            )
        
        # Check if refresh token exists in database
        token_record = await db.fetchone(
            "SELECT * FROM refresh_tokens WHERE token = ? AND user_id = ?",
            (actual_token, user_id)
        )
        
        if not token_record:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token not found"
            )
        
        # Check if token is expired
        import time
        if token_record.get("expires_at", 0) < time.time():
            # Delete expired token
            await db.execute(
                "DELETE FROM refresh_tokens WHERE token = ?",
                (actual_token,)
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token expired"
            )
        
        # Get user info
        user = await db.fetchone(
            "SELECT * FROM users WHERE user_id = ?",
            (user_id,)
        )
        
        if not user or not user.get("active", False):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found or inactive"
            )
        
        # Create new access token
        token_data = {
            "sub": user["user_id"],
            "username": user["username"],
            "role": user.get("role", "viewer")
        }
        
        access_token = create_access_token(data=token_data)
        await record_session(db, user_id, actual_token, token_record.get("expires_at", 0), request)

        import os
        environment = os.getenv("ENVIRONMENT", "development")
        is_secure = environment == "production"
        
        # Update cookie
        response.set_cookie(
            key="access_token",
            value=access_token,
            httponly=True,
            secure=is_secure,
            samesite="lax",
            max_age=15 * 60
        )
        
        return RefreshResponse(access_token=access_token)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Token refresh failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Token refresh failed"
        )
    finally:
        # Connection is managed by connection pool, no need to close manually
        pass


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    response: Response,
    current_user: Dict = Depends(get_current_user_dependency),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> dict:
    """
    Logout user and invalidate refresh token.
    
    Args:
        response: FastAPI response object
        current_user: Current authenticated user
        db: Database instance (injected)
        
    Returns:
        Success message
    """
    try:
        user_id = current_user.get("user_id")
        
        # Delete all refresh tokens for user
        await db.execute(
            "DELETE FROM refresh_tokens WHERE user_id = ?",
            (user_id,)
        )
        try:
            await db.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))
        except Exception as e:  # noqa: BLE001 - the tokens are already gone, which ends the sessions
            logger.warning(f"Could not clear session rows for user {user_id}: {e}")

        # Clear cookies
        response.delete_cookie(key="access_token")
        response.delete_cookie(key="refresh_token")
        
        logger.info(f"User {user_id} logged out")
        await record_auth_event(db, user_id, "auth.logout", {})

        result = {"message": "Logged out successfully"}
        saml_url = await _saml_logout_url(db, user_id)
        if saml_url:  # the browser goes there to end the identity provider session too
            result["saml_logout_url"] = saml_url
        return result

    except Exception as e:
        logger.error(f"Logout failed: {e}", exc_info=True)
        # Still clear cookies even if DB operation fails
        response.delete_cookie(key="access_token")
        response.delete_cookie(key="refresh_token")
        return {"message": "Logged out"}
    finally:
        # Connection is managed by connection pool, no need to close manually
        pass


async def _saml_logout_url(db: Union[Database, PostgreSQLDatabase], user_id: str) -> Optional[str]:
    """SAML single logout redirect for an account that signed in with SAML, else None.
    Never fails the local logout."""
    try:
        from siorf.api.auth import saml

        if not saml.slo_enabled() or not saml.availability()[0]:
            return None
        row = await db.fetchone("SELECT metadata FROM users WHERE user_id = ?", (user_id,))
        md = account_metadata(dict(row)) if row else {}
        session = md.pop("saml_session", None)
        if not session:
            return None
        url = await saml.start_logout(db, session)
        await db.execute("UPDATE users SET metadata = ? WHERE user_id = ?", (json.dumps(md), user_id))
        return url
    except Exception as e:  # noqa: BLE001 - the local session is already gone
        logger.warning(f"SAML single logout could not be started for {user_id}: {e}")
        return None


@router.get("/me", status_code=status.HTTP_200_OK)
async def get_current_user_info(
    current_user: Dict = Depends(get_current_user_dependency)
) -> dict:
    """
    Get current user information.
    
    Args:
        current_user: Current authenticated user
        
    Returns:
        User information
    """
    return {
        "user_id": current_user.get("user_id"),
        "username": current_user.get("username"),
        "role": current_user.get("role"),
        "permissions": current_user.get("permissions", [])
    }


def _purge_expired_oidc_states(now: Optional[float] = None) -> None:
    cutoff = (now or time.time()) - 600
    expired = [k for k, ts in _oidc_pending_states.items() if ts < cutoff]
    for k in expired:
        _oidc_pending_states.pop(k, None)


async def _issue_session_for_user(
    user: Dict[str, Any],
    response: Response,
    db: Union[Database, PostgreSQLDatabase],
    request: Optional[Request] = None,
) -> LoginResponse:
    """Create JWT access/refresh tokens and cookies (shared by password + OIDC)."""
    token_data = {
        "sub": user["user_id"],
        "username": user["username"],
        "role": user.get("role", "viewer"),
    }
    access_token = create_access_token(data=token_data)
    refresh_token = create_refresh_token(data={"sub": user["user_id"]})

    async with db.transaction():
        await db.execute(
            """
            INSERT INTO refresh_tokens (token, user_id, expires_at, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                refresh_token,
                user["user_id"],
                int(time.time()) + (7 * 24 * 60 * 60),
                int(time.time()),
            ),
        )
    await record_session(db, user["user_id"], refresh_token, int(time.time()) + (7 * 24 * 60 * 60), request)

    environment = os.getenv("ENVIRONMENT", "development")
    is_secure = environment == "production"
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=is_secure,
        samesite="lax",
        max_age=15 * 60,
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=is_secure,
        samesite="lax",
        max_age=7 * 24 * 60 * 60,
    )
    return LoginResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        user_id=user["user_id"],
        username=user["username"],
        role=user.get("role", "viewer"),
    )


async def _resolve_or_provision_oidc_user(
    db: Union[Database, PostgreSQLDatabase],
    claims: Dict[str, Any],
) -> Dict[str, Any]:
    """Match OIDC claims to an existing user or provision a viewer account."""
    import json as _json
    import secrets

    username = oidc_client.claims_username(claims)
    # Match on the IdP subject first; a username match is only accepted for accounts that were themselves provisioned by this IdP with the SAME subject.
    # A local password account that merely shares the name is never signed in by an IdP assertion (account-takeover guard).
    sub = claims.get("sub")
    candidates = await db.fetchall("SELECT * FROM users WHERE username = ?", (username,))
    for cand in candidates:
        md = _json.loads(cand.get("metadata") or "{}") if cand.get("metadata") else {}
        # SCIM accounts are managed by the identity provider, so they may sign in through it.
        if md.get("auth_provider") in ("oidc", "scim") and (not md.get("oidc_sub") or md.get("oidc_sub") == sub):
            if not cand.get("active"):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This account is disabled")
            return dict(cand)
    if candidates:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="A local account with this username exists and is not linked to this identity provider")

    user_id = f"oidc_{uuid.uuid4().hex[:16]}"
    now = time.time()
    metadata = _json.dumps({
        "email": claims.get("email"),
        "oidc_sub": claims.get("sub"),
        "auth_provider": "oidc",
    })
    # Unusable local password — OIDC-only account
    pw_hash = hash_password(secrets.token_urlsafe(32))
    await db.execute(
        """
        INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at)
        VALUES (?, ?, ?, ?, 1, ?, ?, ?)
        """,
        (user_id, username, pw_hash, "viewer", metadata, now, now),
    )
    user = await db.fetchone("SELECT * FROM users WHERE user_id = ?", (user_id,))
    if not user:
        raise HTTPException(status_code=500, detail="Failed to provision OIDC user")
    return dict(user)


@router.get("/oidc/login")
async def oidc_login():
    """
    Start OIDC authorization-code flow.

    Redirects to the IdP when configured; returns 503 when OIDC env is unset.
    """
    if not oidc_client.oidc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=oidc_client.oidc_unavailable_detail(),
        )
    try:
        await oidc_client.fetch_discovery()
        state = oidc_client.new_oidc_state()
        _purge_expired_oidc_states()
        _oidc_pending_states[state] = time.time()
        url = oidc_client.build_authorization_url(state=state)
        redirect = RedirectResponse(url=url, status_code=status.HTTP_302_FOUND)
        redirect.set_cookie(
            key=OIDC_STATE_COOKIE,
            value=state,
            httponly=True,
            secure=os.getenv("ENVIRONMENT", "development") == "production",
            samesite="lax",  # sent on the top-level redirect back from the IdP
            max_age=600,
        )
        return redirect
    except HTTPException:
        raise
    except Exception as e:
        logger.error("OIDC login start failed: %s", e, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to start OIDC login",
        ) from e


@router.get("/oidc/callback", response_model=LoginResponse)
async def oidc_callback(
    response: Response,
    code: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database),
    request: Request = None,
) -> LoginResponse:
    """
    OIDC callback: exchange code, provision/match user, issue JWT session.
    """
    if not oidc_client.oidc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=oidc_client.oidc_unavailable_detail(),
        )

    if error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"OIDC provider error: {error}",
        )
    if not code or not state:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing OIDC code or state",
        )

    _purge_expired_oidc_states()
    browser_state = (request.cookies.get(OIDC_STATE_COOKIE) or "") if request is not None else ""
    if state not in _oidc_pending_states or not hmac.compare_digest(browser_state.encode(), state.encode()):
        await record_auth_event(db, "anonymous", "auth.login.failure",
                                {"method": "oidc", "reason": "invalid_state", "ip": client_ip(request)})
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OIDC state",
        )
    _oidc_pending_states.pop(state, None)
    response.delete_cookie(key=OIDC_STATE_COOKIE)

    try:
        tokens = await oidc_client.exchange_code(code)
        claims: Dict[str, Any] = {}
        access = tokens.get("access_token")
        if access:
            try:
                claims = await oidc_client.fetch_userinfo(access)
            except Exception as ue:
                logger.warning("OIDC userinfo fetch failed: %s", ue)
        if not claims.get("sub") and tokens.get("id_token"):
            # Decode id_token payload without signature verify — token obtained
            # via confidential back-channel code exchange with the IdP.
            import base64
            import json as _json
            parts = str(tokens["id_token"]).split(".")
            if len(parts) >= 2:
                pad = "=" * (-len(parts[1]) % 4)
                claims = _json.loads(base64.urlsafe_b64decode(parts[1] + pad))
        if not claims:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OIDC identity claims unavailable",
            )
        # Phase 4 identity policy: MFA is performed by the IdP; we only check what it asserted (amr/acr live in the id_token, which came over the
        # confidential back-channel code exchange, so its payload is read without re-verifying the signature - same trust basis as above).
        from siorf.campaigns.service import CampaignService
        idp_claims = dict(claims)
        if tokens.get("id_token"):
            try:
                import base64 as _b64
                import json as _json2
                seg = str(tokens["id_token"]).split(".")[1]
                for k, v in _json2.loads(_b64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))).items():
                    if k in ("amr", "acr") or k not in idp_claims:
                        idp_claims[k] = v
            except Exception:
                logger.warning("OIDC id_token payload unreadable; amr/acr/group claims unavailable")
        from siorf.campaigns.service import service_for
        policy_svc = service_for(db)
        decision = await policy_svc.evaluate_oidc_login(idp_claims)
        if not decision["allowed"]:
            logger.warning("OIDC login denied by identity policy: %s", decision["reason"])
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=decision["reason"])
        user = await _resolve_or_provision_oidc_user(db, claims)
        previous_role = user.get("role")
        await policy_svc.apply_oidc_login(user, decision, idp_claims)
        user = await db.fetchone("SELECT * FROM users WHERE user_id = ?", (user["user_id"],)) or user
        if user.get("role") != previous_role:
            # Tokens issued earlier carry the old role.
            await revoke_sessions(db, user["user_id"], user["user_id"],
                                  "role changed by identity provider", relogin=True)
        result = await _issue_session_for_user(user, response, db, request)
        logger.info("User %s logged in via OIDC", user.get("username"))
        await record_auth_event(db, user["user_id"], "auth.login.success",
                                {"username": user.get("username"), "ip": client_ip(request), "method": "oidc"})
        return result
    except HTTPException as e:
        await record_auth_event(db, "anonymous", "auth.login.failure",
                                {"method": "oidc", "reason": str(e.detail)[:300], "ip": client_ip(request)})
        raise
    except Exception as e:
        logger.error("OIDC callback failed: %s", e, exc_info=True)
        await record_auth_event(db, "anonymous", "auth.login.failure",
                                {"method": "oidc", "reason": "callback_error", "ip": client_ip(request)})
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC authentication failed",
        ) from e


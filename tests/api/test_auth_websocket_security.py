"""Regression tests: production secrets, WebSocket authentication/authorisation, session revocation,
login throttling, OIDC state binding, /status auth, auth audit events and rate-limiter fallback."""

import asyncio
import importlib.util
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException, Response
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from siorf.api import dependencies as api_deps
from siorf.api.auth import jwt_handler
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.jwt_handler import create_access_token
from siorf.api.auth.login_throttle import LoginThrottle, login_throttle
from siorf.api.auth.password import hash_password
from siorf.api.middleware.rate_limit import RateLimitMiddleware
from siorf.api.middleware.rate_limit_redis import RedisRateLimiter
from siorf.api.models import UserUpdate
from siorf.api.routers import api_keys, auth, status as status_router
from siorf.api.services.binary_analysis_service import BinaryAnalysisService
from siorf.api.services.user_service import UserService
from siorf.api.websocket import auth as ws_auth
from siorf.api.websocket.connection_manager import get_connection_manager
from siorf.api.websocket.router import router as websocket_router
from siorf.config import Config
from siorf.runtime_engine import frida_runner
from siorf.storage.database import Database

ROOT = Path(__file__).resolve().parents[2]
USERS = {"alice": "operator", "bob": "operator", "root": "admin", "vera": "viewer"}


# --- environment -------------------------------------------------------------

def _job(owner):
    return SimpleNamespace(config={"_owner_user_id": owner})


class _Scans:
    jobs = {"scan-a": _job("alice"), "scan-b": _job("bob")}

    async def get_scan(self, scan_id, requesting_user=None):
        return self.jobs.get(scan_id)


@pytest.fixture
def env(tmp_path, monkeypatch):
    app = FastAPI()
    app.include_router(websocket_router)
    app.include_router(auth.router)
    holder = {}

    async def setup():
        db = Database(str(tmp_path / "auth.db"))
        await db.connect()
        await db.execute("CREATE TABLE IF NOT EXISTS refresh_tokens (token TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER, created_at INTEGER)")
        for name, role in USERS.items():
            await db.upsert_user({"user_id": name, "username": name, "role": role, "active": True,
                                  "password_hash": hash_password("pw-" + name)})
        holder["db"] = db

    monkeypatch.setattr(ws_auth, "_scan_service", lambda: _Scans())
    monkeypatch.setenv("WEBSOCKET_SESSION_RECHECK_SECONDS", "0.05")
    login_throttle.reset()
    with TestClient(app) as client:
        client.portal.call(setup)
        monkeypatch.setattr(api_deps, "_db_instance", holder["db"])
        client.db = holder["db"]
        yield client
        client.portal.call(holder["db"].close)
    login_throttle.reset()


def _token(user, **kwargs):
    return create_access_token({"sub": user, "role": USERS.get(user, "admin")}, **kwargs)


def _refused(client, url):
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(url) as socket:
            socket.receive_json()
    assert exc.value.code == 1008


def _actions(client):
    rows = client.portal.call(client.db.fetchall, "SELECT action, actor FROM audits ORDER BY id")
    return [r["action"] for r in rows]


def _user_service(client):
    return UserService(client.db)


# --- 1. production secrets -----------------------------------------------------

_GOOD_FERNET = "q3Jm1f0uQ3m9m7k3vXk0m2u7h1c2o8s5n4b6a9d0e1U="


def _production(monkeypatch, **overrides):
    values = {"ENVIRONMENT": "production", "JWT_SECRET_KEY": "k" * 20 + "9f8e7d6c5b4a39281706",
              "CREDENTIAL_ENCRYPTION_KEY": _GOOD_FERNET, "DATABASE_TYPE": "sqlite",
              "SIORF_ENABLE_DEV_USER": "false", "ANAVESHAK_ENABLE_DEV_USER": "false", **overrides}
    for name in Config._SECRET_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    Config.__new__(Config)._validate_production_config()


def test_real_secrets_pass_production_validation(monkeypatch):
    _production(monkeypatch)


@pytest.mark.parametrize("name,value", [
    ("JWT_SECRET_KEY", "your-secure-jwt-secret-key-change-this-in-production"),
    ("CREDENTIAL_ENCRYPTION_KEY", "default-placeholder"),
    ("POSTGRES_PASSWORD", "your-secure-postgres-password-change-this"),
    ("REDIS_URL", "redis://default:your-secure-redis-password-change-this@redis:6379/0"),
])
def test_example_secrets_are_rejected_in_production(monkeypatch, name, value):
    with pytest.raises(ValueError) as exc:
        _production(monkeypatch, **{name: value})
    assert name in str(exc.value) and value not in str(exc.value)


def test_jwt_validator_rejects_the_example_secret(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setattr(jwt_handler, "JWT_SECRET_KEY", "your-secure-jwt-secret-key-change-this-in-production")
    with pytest.raises(ValueError):
        jwt_handler.validate_jwt_secret_key()


def test_env_example_ships_empty_secrets_and_setup_env_fills_them(monkeypatch):
    spec = importlib.util.spec_from_file_location("setup_env", ROOT / "setup-env.py")
    setup_env = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup_env)
    example = (ROOT / ".env.example").read_text(encoding="utf-8")

    def parse(text):
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))

    for name in ("JWT_SECRET_KEY", "CREDENTIAL_ENCRYPTION_KEY", "POSTGRES_PASSWORD",
                 "REDIS_PASSWORD", "REDIS_URL", "DATABASE_URL"):
        assert parse(example)[name] == "", name
    filled = parse(setup_env.fill_secrets(example, setup_env.generate_secrets()))
    assert filled["POSTGRES_PASSWORD"] in filled["DATABASE_URL"]
    assert filled["REDIS_PASSWORD"] in filled["REDIS_URL"]
    for name in Config._SECRET_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    for name, value in filled.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("SIORF_ENABLE_DEV_USER", "false")
    monkeypatch.setenv("ANAVESHAK_ENABLE_DEV_USER", "false")
    Config.__new__(Config)._validate_production_config()


# --- 2. broadcast ----------------------------------------------------------------

def _publish(client, scan_id, data):
    message = {"type": "progress", "scan_id": scan_id, "data": data}
    client.portal.call(get_connection_manager().broadcast, message)
    return message


def test_broadcast_reaches_only_users_who_may_view_the_scan(env):
    with env.websocket_connect(f"/ws/dashboard?token={_token('alice')}") as alice, \
         env.websocket_connect(f"/ws/dashboard?token={_token('bob')}") as bob, \
         env.websocket_connect(f"/ws/dashboard?token={_token('root')}") as root:
        for socket in (alice, bob, root):
            socket.receive_json()
        stats = {"findings_count": 3, "discovered_endpoints": [{"url": "https://x/secret"}],
                 "auth_session": {"name": "admin"}}
        original = _publish(env, "scan-a", {"progress": {}, "stats": stats})
        _publish(env, "scan-b", {"progress": {}})
        first = alice.receive_json()
        assert first["scan_id"] == "scan-a" and first["data"]["stats"] == {"findings_count": 3}
        assert bob.receive_json()["scan_id"] == "scan-b"            # scan-a never reached bob
        assert [root.receive_json()["scan_id"] for _ in range(2)] == ["scan-a", "scan-b"]
        assert original["data"]["stats"] is stats and "auth_session" in stats   # caller's data untouched
        alice.send_text("ping")
        assert alice.receive_json() == {"type": "pong"}             # and scan-b never reached alice


def test_orchestrator_still_gets_a_connection_manager():
    from siorf.controller import orchestrator  # noqa: F401 - guards against an import cycle
    assert get_connection_manager() is not None


# --- 3. per-scan ownership -----------------------------------------------------

@pytest.mark.parametrize("path", [
    "/ws/scans/scan-a?", "/ws/scans/scan-a/logs?", "/ws/multi-scan?scan_ids=scan-a&",
    "/ws/scans/findings?", "/ws/scans/dashboard_alice?", "/ws/scans/missing?",
    "/ws/binary-analysis/unknown?",
])
def test_other_users_scans_are_refused(env, path):
    _refused(env, f"{path}token={_token('bob')}")


def test_owner_and_admin_can_subscribe(env):
    for user in ("alice", "root"):
        for path in ("/ws/scans/scan-a", "/ws/scans/scan-a/logs"):
            with env.websocket_connect(f"{path}?token={_token(user)}") as socket:
                assert socket.receive_json()["type"] == "connected"


def test_multi_scan_filters_and_refuses_foreign_subscribe(env):
    with env.websocket_connect(f"/ws/multi-scan?scan_ids=scan-a,scan-b&token={_token('alice')}") as socket:
        assert socket.receive_json()["scan_ids"] == ["scan-a"]
        socket.send_text("subscribe:scan-b")
        assert socket.receive_json()["type"] == "error"
        assert not get_connection_manager().active_connections.get("scan-b")
        socket.send_text("unsubscribe:scan-a")
        assert socket.receive_json()["type"] == "unsubscribed"
        assert not get_connection_manager().active_connections.get("scan-a")


def test_binary_analysis_socket_checks_the_uploader(env):
    async def seed():
        await BinaryAnalysisService(env.db).save_analysis("bin-a", "a.bin", "0" * 64, "static", {}, uploaded_by="alice")

    env.portal.call(seed)
    _refused(env, f"/ws/binary-analysis/bin-a?token={_token('bob')}")
    with env.websocket_connect(f"/ws/binary-analysis/bin-a?token={_token('alice')}") as socket:
        assert socket.receive_json()["type"] == "connected"


# --- 5. websocket session --------------------------------------------------------

def test_disabled_deleted_and_revoked_accounts_are_refused(env):
    token = _token("alice")
    env.portal.call(env.db.execute, "UPDATE users SET active = 0 WHERE user_id = 'alice'")
    _refused(env, f"/ws/dashboard?token={token}")
    _refused(env, f"/ws/dashboard?token={_token('ghost')}")
    bob = _token("bob")
    env.portal.call(_user_service(env)._revoke_sessions, "root", "bob", "test")
    _refused(env, f"/ws/dashboard?token={bob}")


def test_token_role_claim_is_not_trusted(env):
    forged = create_access_token({"sub": "bob", "role": "admin"})
    _refused(env, f"/ws/scans/scan-a?token={forged}")


def test_open_socket_closes_when_the_session_is_revoked(env):
    with env.websocket_connect(f"/ws/scans/scan-a?token={_token('alice')}") as socket:
        socket.receive_json()
        env.portal.call(env.db.execute, "UPDATE users SET active = 0 WHERE user_id = 'alice'")
        with pytest.raises(WebSocketDisconnect) as exc:
            socket.receive_json()
        assert exc.value.code == 1008
        assert not get_connection_manager().active_connections.get("scan-a")


def test_open_socket_closes_at_token_expiry(env, monkeypatch):
    monkeypatch.setenv("WEBSOCKET_SESSION_RECHECK_SECONDS", "60")
    token = _token("alice", expires_delta=timedelta(seconds=2))
    started = time.time()
    with env.websocket_connect(f"/ws/dashboard?token={token}") as socket:
        socket.receive_json()
        with pytest.raises(WebSocketDisconnect) as exc:
            socket.receive_json()
    assert exc.value.code == 1008 and time.time() - started < 15


# --- 4. frida ----------------------------------------------------------------------

def test_frida_socket_needs_device_test_permission(env, monkeypatch):
    monkeypatch.setenv("SIORF_MOBILE_DYNAMIC_ENABLED", "true")
    _refused(env, f"/ws/workbench/runtime?token={_token('alice')}")   # operator has scans:create


def test_frida_socket_needs_the_feature_flag(env, monkeypatch):
    monkeypatch.delenv("SIORF_MOBILE_DYNAMIC_ENABLED", raising=False)
    monkeypatch.delenv("SIORF_MOBILE_DYNAMIC", raising=False)
    with env.websocket_connect(f"/ws/workbench/runtime?token={_token('root')}") as socket:
        assert "disabled" in socket.receive_json()["message"]
        with pytest.raises(WebSocketDisconnect):
            socket.receive_json()


def test_frida_socket_validates_the_target_and_audits(env, monkeypatch):
    monkeypatch.setenv("SIORF_MOBILE_DYNAMIC_ENABLED", "true")
    monkeypatch.setenv("SIORF_FRIDA_DRY_RUN", "1")
    with env.websocket_connect(f"/ws/workbench/runtime?token={_token('root')}") as socket:
        assert socket.receive_json()["type"] == "ready"
        for bad in ({"package": "/bin/sh"}, {"package": "-p"}, {"package": "com.example.app", "device_id": "local"}):
            socket.send_json({"action": "start", **bad})
            assert socket.receive_json()["type"] == "error"
        socket.send_json({"action": "start", "package": "com.example.app"})
        assert [socket.receive_json()["type"] for _ in range(3)] == ["frida_start", "runtime_log", "frida_exit"]
        socket.send_json({"action": "start", "package": "bad"})
        assert socket.receive_json()["type"] == "error"
    actions = _actions(env)
    assert actions.count("mobile.dynamic.runtime_started") == 1
    assert actions.count("mobile.dynamic.runtime_finished") == 1


def test_frida_runner_never_targets_the_local_system(monkeypatch):
    seen = {}

    async def spawn(*cmd, **kwargs):
        seen["cmd"] = cmd
        raise RuntimeError("stop")

    monkeypatch.delenv("SIORF_FRIDA_DRY_RUN", raising=False)
    monkeypatch.setattr(frida_runner, "resolve_frida_executable", lambda required=True: "frida")
    monkeypatch.setattr(frida_runner.asyncio, "create_subprocess_exec", spawn)
    with pytest.raises(RuntimeError):
        asyncio.run(frida_runner.stream_frida_logs("com.example.app", "ssl_bypass", None))
    assert seen["cmd"][1] == "-U"


# --- 6. role change / deactivate / delete revoke tokens -----------------------------

def _rest_user(client, token):
    request = SimpleNamespace(url=SimpleNamespace(path="/api/v1/scans"), cookies={})
    credentials = SimpleNamespace(credentials=token)
    return client.portal.call(get_current_user_dependency, request, credentials)


@pytest.mark.parametrize("change", ["demote", "deactivate", "delete"])
def test_account_changes_revoke_existing_tokens(env, change):
    token = _token("alice")
    assert _rest_user(env, token)["user_id"] == "alice"
    env.portal.call(env.db.execute, "INSERT INTO refresh_tokens VALUES ('r1', 'alice', 9999999999, 1)")
    service = _user_service(env)

    async def apply():
        if change == "demote":
            await service.update_user("alice", UserUpdate(role="viewer"), actor="root")
        elif change == "deactivate":
            await service.update_user("alice", UserUpdate(active=False), actor="root")
        else:
            await service.delete_user("alice", actor="root")

    env.portal.call(apply)
    with pytest.raises(HTTPException) as exc:
        _rest_user(env, token)
    assert exc.value.status_code == 401
    assert not env.portal.call(env.db.fetchall, "SELECT * FROM refresh_tokens WHERE user_id = 'alice'")
    expected = {"demote": "users.role_changed", "deactivate": "users.deactivated", "delete": "users.delete"}
    assert expected[change] in _actions(env)


def test_unrelated_update_keeps_the_session(env):
    token = _token("alice")
    env.portal.call(_user_service(env).update_user, "alice", UserUpdate(username="alice2"), "root")
    assert _rest_user(env, token)["user_id"] == "alice"


# --- 7 and 10. login throttle and audit ---------------------------------------------

def _login(client, username, password, ip="203.0.113.5"):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password},
                       headers={"x-forwarded-for": ip})


def test_failed_logins_lock_the_account_for_that_address_and_are_audited(env, monkeypatch):
    monkeypatch.setenv("LOGIN_MAX_FAILURES", "3")
    monkeypatch.setenv("RATE_LIMIT_TRUSTED_PROXIES", "0.0.0.0/0")
    monkeypatch.setattr("siorf.api.auth.events.client_ip", lambda r: "unused")
    monkeypatch.setattr(auth, "client_ip", lambda r: r.headers.get("x-forwarded-for"))
    assert [_login(env, "alice", "bad").status_code for _ in range(3)] == [401, 401, 401]
    blocked = _login(env, "alice", "pw-alice")
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
    ok = _login(env, "alice", "pw-alice", ip="198.51.100.7")
    assert ok.status_code == 200
    env.cookies.clear()
    out = env.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {ok.json()['access_token']}"})
    assert out.status_code == 200
    actions = _actions(env)
    assert actions.count("auth.login.failure") == 3 and actions.count("auth.login.lockout") == 1
    assert "auth.login.success" in actions and "auth.logout" in actions


def test_throttle_account_cap_expiry_and_success_reset(monkeypatch):
    monkeypatch.setenv("LOGIN_MAX_FAILURES", "2")
    monkeypatch.setenv("LOGIN_ACCOUNT_MAX_FAILURES", "4")
    monkeypatch.setenv("LOGIN_LOCKOUT_SECONDS", "100")
    now = [1000.0]
    throttle = LoginThrottle(clock=lambda: now[0])
    for i in range(10):                                   # successes never accumulate
        assert throttle.register_attempt("u", "ip") is None
        throttle.success("u", "ip")
    for i in range(4):                                    # rotating addresses hits the account cap
        assert throttle.register_attempt("U", f"ip{i}") is None
    assert throttle.register_attempt("u", "fresh") == 100
    now[0] += 101
    assert throttle.register_attempt("u", "fresh") is None


def test_api_key_create_and_revoke_are_audited(env, monkeypatch):
    monkeypatch.setattr(api_keys, "shared_database", lambda: env.db)

    async def run():
        await env.db.execute("CREATE TABLE IF NOT EXISTS api_keys (key_id TEXT PRIMARY KEY, user_id TEXT, name TEXT, key_hash TEXT, permissions TEXT, created_at REAL, expires_at REAL, last_used REAL, usage_count INTEGER)")
        user = {"user_id": "root"}
        made = await api_keys.create_api_key(api_keys.APIKeyCreate(name="ci"), current_user=user)
        await api_keys.revoke_api_key(made["key_id"], current_user=user)
        rows = await env.db.fetchall("SELECT action, detail FROM audits")
        assert made["api_key"] not in str([dict(r) for r in rows])

    env.portal.call(run)
    assert _actions(env) == ["auth.api_key.created", "auth.api_key.revoked"]


@pytest.mark.asyncio
async def test_anonymous_requests_from_a_trusted_peer_are_rate_limited():
    async def app(scope, receive, send):
        pass

    middleware = RateLimitMiddleware(app, per_ip_limit=2, trusted_proxies=("172.16.0.0/12",), exempt_paths=())
    middleware.redis_limiter.use_redis = False

    async def call_next(request):
        return Response()

    def request(headers):
        return SimpleNamespace(method="POST", headers=headers, cookies={}, state=SimpleNamespace(),
                               client=SimpleNamespace(host="172.18.0.5"),
                               url=SimpleNamespace(path="/api/v1/auth/login"))

    codes = [(await middleware.dispatch(request({}), call_next)).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    signed_in = {"authorization": f"Bearer {_token('alice')}"}
    assert (await middleware.dispatch(request(signed_in), call_next)).status_code == 200


# --- 8. OIDC state is bound to the browser -------------------------------------------

def test_oidc_state_requires_the_matching_cookie(env, monkeypatch):
    async def discovery():
        return {}

    async def exchange(code):
        raise RuntimeError("reached the code exchange")

    monkeypatch.setattr(auth.oidc_client, "oidc_configured", lambda: True)
    monkeypatch.setattr(auth.oidc_client, "fetch_discovery", discovery)
    monkeypatch.setattr(auth.oidc_client, "build_authorization_url", lambda state: f"https://idp.example/a?state={state}")
    monkeypatch.setattr(auth.oidc_client, "exchange_code", exchange)
    started = env.get("/api/v1/auth/oidc/login", follow_redirects=False)
    cookie = started.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    state = started.headers["location"].split("state=")[1]
    env.cookies.clear()                                           # a different browser
    stolen = env.get("/api/v1/auth/oidc/callback", params={"code": "c", "state": state})
    assert stolen.status_code == 400
    env.cookies.set("oidc_state", state)
    own = env.get("/api/v1/auth/oidc/callback", params={"code": "c", "state": state})
    assert own.status_code == 401                                 # past the state check, stopped at the stubbed IdP


# --- 9. /status ----------------------------------------------------------------------

def test_status_requires_authentication(monkeypatch):
    class Service:
        async def get_system_status(self):
            return {"active_scans": 0, "queue_size": 0, "worker_stats": {}, "total_scans": 0, "total_findings": 0}

    monkeypatch.setattr(status_router, "scan_service", Service())
    app = FastAPI()
    app.include_router(status_router.router)
    with TestClient(app) as client:
        assert client.get("/api/v1/status").status_code == 401
        app.dependency_overrides[get_current_user_dependency] = lambda: {"permissions": ["scans:read"]}
        assert client.get("/api/v1/status").status_code == 200
        assert client.get("/api/v1/health").status_code == 200


# --- 11. Redis outage ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_redis_error_falls_back_to_memory_and_retries_later(monkeypatch):
    class Flaky:
        calls, down = 0, True

        async def zadd(self, *a):
            self.calls += 1
            if self.down:
                raise ConnectionError("down")

        async def zremrangebyscore(self, *a):
            pass

        async def zcard(self, *a):
            return 1

        async def expire(self, *a):
            pass

    now = [100.0]
    monkeypatch.setattr("siorf.api.middleware.rate_limit_redis.time.monotonic", lambda: now[0])
    limiter = RedisRateLimiter()
    limiter.redis_client, limiter.use_redis = Flaky(), True
    results = [(await limiter.check_rate_limit("ip", 2, "ip"))[0] for _ in range(4)]
    assert results == [True, True, False, False] and limiter.redis_client.calls == 1   # still limited
    now[0] += 1.5
    await limiter.check_rate_limit("ip", 2, "ip")
    assert limiter.redis_client.calls == 2 and limiter.redis_backoff == 2.0
    limiter.redis_client.down = False
    now[0] += 2.5
    assert (await limiter.check_rate_limit("ip", 2, "ip"))[0] and limiter.redis_backoff == 0.0

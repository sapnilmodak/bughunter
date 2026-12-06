"""Local-account TOTP MFA, SCIM 2.0 provisioning and the identity migration."""

import base64
import json
import time
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from siorf.api import dependencies as api_deps
from siorf.api.auth import totp
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.identity_schema import DDL
from siorf.api.auth.jwt_handler import verify_token
from siorf.api.auth.login_throttle import login_throttle
from siorf.api.auth.mfa import mfa_throttle
from siorf.api.auth.password import hash_password
from siorf.api.routers import auth, auth_mfa, scim
from siorf.api.services.user_service import UserService
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import service_for
from siorf.storage.database import Database

USERS = {"alice": "operator", "root": "admin"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    app = FastAPI()
    for router in (auth.router, auth_mfa.router, scim.router, scim.admin_router):
        app.include_router(router)
    holder = {}

    async def setup():
        db = Database(str(tmp_path / "identity.db"))
        await db.connect()
        await db.execute("CREATE TABLE IF NOT EXISTS refresh_tokens (token TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER, created_at INTEGER)")
        for name, role in USERS.items():
            await db.upsert_user({"user_id": name, "username": name, "role": role, "active": True,
                                  "password_hash": hash_password("pw-" + name)})
        holder["db"] = db

    login_throttle.reset()
    mfa_throttle.reset()
    with TestClient(app) as client:
        client.portal.call(setup)
        monkeypatch.setattr(api_deps, "_db_instance", holder["db"])
        client.db = holder["db"]
        yield client
        client.portal.call(holder["db"].close)
    login_throttle.reset()
    mfa_throttle.reset()


def _login(client, user="alice"):
    client.cookies.clear()
    response = client.post("/api/v1/auth/login", json={"username": user, "password": "pw-" + user})
    client.cookies.clear()
    return response


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def _session(client, user="alice"):
    return _bearer(_login(client, user).json()["access_token"])


def _code(secret, offset=0):
    return totp.code_at(secret, int(time.time() // 30) + offset)


def _actions(client):
    return [r["action"] for r in client.portal.call(client.db.fetchall, "SELECT action FROM audits ORDER BY id")]


def _enrol(client, user="alice"):
    headers = _session(client, user)
    setup = client.post("/api/v1/auth/mfa/setup", json={"password": "pw-" + user}, headers=headers)
    secret = setup.json()["secret"]
    # The previous step, so that the current one is still unused for the next login.
    enabled = client.post("/api/v1/auth/mfa/enable", json={"code": _code(secret, -1)}, headers=headers)
    assert enabled.status_code == 200, enabled.text
    return secret, enabled.json()["recovery_codes"], headers


# --- TOTP ----------------------------------------------------------------------

@pytest.mark.parametrize("when,expected", [
    (59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (20000000000, "65353130"),
])
def test_totp_matches_rfc6238_vectors(when, expected):
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, when // 30, digits=8) == expected


def test_totp_window_and_replay():
    secret = totp.generate_secret()
    now = 1_000_000_000
    step = now // 30
    for offset in (-1, 0, 1):
        assert totp.matching_step(secret, totp.code_at(secret, step + offset), now=now) == step + offset
    assert totp.matching_step(secret, totp.code_at(secret, step - 3), now=now) is None
    assert totp.matching_step(secret, totp.code_at(secret, step), after_step=step, now=now) is None


# --- MFA -------------------------------------------------------------------------

def test_login_is_unchanged_without_mfa(env):
    body = _login(env).json()
    assert body["access_token"] and body["role"] == "operator" and "mfa_required" not in body


def test_enrolment_stores_no_plaintext_and_login_needs_the_code(env):
    secret, codes, _ = _enrol(env)
    rows = env.portal.call(env.db.fetchall, "SELECT * FROM identity_mfa")
    hashes = env.portal.call(env.db.fetchall, "SELECT * FROM identity_mfa_recovery")
    assert rows[0]["secret_enc"] != secret and rows[0]["secret_enc"].startswith("gAAAAA")
    stored = str([dict(r) for r in hashes])
    assert len(codes) == 10 and not any(c in stored or c.replace("-", "") in stored for c in codes)

    first = _login(env)
    body = first.json()
    assert body["mfa_required"] and not body["enrollment_required"] and "access_token" not in body
    assert "set-cookie" not in first.headers
    # The step-two token is not a session.
    assert env.get("/api/v1/auth/me", headers=_bearer(body["mfa_token"])).status_code == 401
    with pytest.raises(HTTPException):
        verify_token(body["mfa_token"], "access")

    wrong = env.post("/api/v1/auth/mfa/verify", json={"mfa_token": body["mfa_token"], "code": "000000x"})
    assert wrong.status_code == 403
    code = _code(secret)
    ok = env.post("/api/v1/auth/mfa/verify", json={"mfa_token": body["mfa_token"], "code": code})
    assert ok.status_code == 200 and ok.json()["access_token"]
    again = env.post("/api/v1/auth/mfa/verify",
                     json={"mfa_token": _login(env).json()["mfa_token"], "code": code})
    assert again.status_code == 403                                   # a code works once
    actions = _actions(env)
    for expected in ("auth.mfa.enabled", "auth.login.mfa_required", "auth.mfa.failure", "auth.login.success"):
        assert expected in actions


def test_recovery_code_works_once(env):
    _, codes, _ = _enrol(env)

    def use():
        return env.post("/api/v1/auth/mfa/verify",
                        json={"mfa_token": _login(env).json()["mfa_token"], "code": codes[0]}).status_code

    assert [use(), use()] == [200, 403]
    assert "auth.mfa.recovery_code_used" in _actions(env)


def test_mfa_codes_are_rate_limited(env, monkeypatch):
    secret, _, _ = _enrol(env)
    monkeypatch.setenv("LOGIN_MAX_FAILURES", "3")
    token = _login(env).json()["mfa_token"]
    codes = [env.post("/api/v1/auth/mfa/verify", json={"mfa_token": token, "code": "abcdefgh"}).status_code
             for _ in range(3)]
    blocked = env.post("/api/v1/auth/mfa/verify", json={"mfa_token": token, "code": _code(secret)})
    assert codes == [403] * 3 and blocked.status_code == 429


def test_correct_password_does_not_reset_the_wrong_code_count(env, monkeypatch):
    secret, _, headers = _enrol(env)
    monkeypatch.setenv("LOGIN_MAX_FAILURES", "3")
    body = {"password": "pw-alice", "code": "999999x"}
    codes = [env.post("/api/v1/auth/mfa/disable", json=body, headers=headers).status_code for _ in range(4)]
    assert codes == [403, 403, 403, 429]


def test_required_role_forces_enrolment_at_login(env):
    admin = _session(env, "root")
    assert env.put("/api/v1/auth/mfa/policy", json={"required_roles": ["nobody"]}, headers=admin).status_code == 422
    assert env.put("/api/v1/auth/mfa/policy", json={"required_roles": ["operator"]},
                   headers=admin).status_code == 200
    body = _login(env).json()
    assert body["enrollment_required"] and "access_token" not in body
    token = body["mfa_token"]
    # An enrolment token cannot be used as a verification token.
    assert env.post("/api/v1/auth/mfa/verify", json={"mfa_token": token, "code": "123456"}).status_code == 401
    secret = env.post("/api/v1/auth/mfa/enroll/start", json={"mfa_token": token}).json()["secret"]
    done = env.post("/api/v1/auth/mfa/enroll/confirm", json={"mfa_token": token, "code": _code(secret)})
    assert done.status_code == 200 and done.json()["access_token"] and len(done.json()["recovery_codes"]) == 10
    # Once enrolled the same token cannot replace the authenticator.
    assert env.post("/api/v1/auth/mfa/enroll/start", json={"mfa_token": token}).status_code == 409
    disable = env.post("/api/v1/auth/mfa/disable", json={"password": "pw-alice", "code": _code(secret, 1)},
                       headers=_bearer(done.json()["access_token"]))
    assert disable.status_code == 403
    assert env.get("/api/v1/auth/mfa/policy", headers=_bearer(done.json()["access_token"])).status_code == 403


def test_disable_needs_password_and_code_and_admin_reset_revokes(env):
    secret, _, headers = _enrol(env)
    url = "/api/v1/auth/mfa/disable"
    assert env.post(url, json={"password": "bad", "code": _code(secret)}, headers=headers).status_code == 403
    assert env.post(url, json={"password": "pw-alice", "code": "999999x"}, headers=headers).status_code == 403
    assert env.post(url, json={"password": "pw-alice", "code": _code(secret)}, headers=headers).status_code == 200
    assert _login(env).json()["access_token"]
    _, _, headers = _enrol(env)
    assert env.delete("/api/v1/auth/mfa/users/alice", headers=headers).status_code == 403
    reset = env.delete("/api/v1/auth/mfa/users/alice", headers=_session(env, "root"))
    assert reset.status_code == 200
    assert env.get("/api/v1/auth/me", headers=headers).status_code == 401
    time.sleep(1.05)
    assert _login(env).json()["access_token"]


def test_deleting_a_user_removes_the_second_factor(env):
    _enrol(env)
    env.portal.call(UserService(env.db).delete_user, "alice", "root")
    assert not env.portal.call(env.db.fetchall, "SELECT * FROM identity_mfa")


# --- SCIM --------------------------------------------------------------------------

def _scim(client):
    made = client.post("/api/v1/identity/scim/tokens", json={"name": "idp"}, headers=_session(client, "root"))
    assert made.status_code == 201, made.text
    return made.json(), _bearer(made.json()["token"])


def _rest(client, token):
    request = SimpleNamespace(url=SimpleNamespace(path="/api/v1/scans"), cookies={})
    return client.portal.call(get_current_user_dependency, request, SimpleNamespace(credentials=token))


def _row(client, user_id):
    return dict(client.portal.call(client.db.fetchone, "SELECT * FROM users WHERE user_id = ?", (user_id,)))


def _create(client, headers, name="carol@corp.example"):
    response = client.post("/api/v1/scim/v2/Users", headers={**headers, "Content-Type": "application/scim+json"},
                           content=json.dumps({"userName": name, "externalId": "ext-1", "active": True}))
    assert response.status_code == 201, response.text
    return response.json()


def test_scim_token_is_hashed_admin_managed_and_revocable(env):
    assert env.post("/api/v1/identity/scim/tokens", json={"name": "x"},
                    headers=_session(env)).status_code == 403
    made, headers = _scim(env)
    stored = str([dict(r) for r in env.portal.call(env.db.fetchall, "SELECT * FROM identity_scim_tokens")])
    assert made["token"] not in stored
    assert env.get("/api/v1/scim/v2/Users", headers=headers).status_code == 200
    for bad in ({}, _bearer("scim_wrong"), _session(env, "root")):
        denied = env.get("/api/v1/scim/v2/Users", headers=bad)
        assert denied.status_code == 401 and denied.json()["status"] == "401"
    env.delete(f"/api/v1/identity/scim/tokens/{made['token_id']}", headers=_session(env, "root"))
    assert env.get("/api/v1/scim/v2/Users", headers=headers).status_code == 401


def test_scim_cannot_see_or_take_over_local_accounts(env):
    _, headers = _scim(env)
    assert env.get("/api/v1/scim/v2/Users", headers=headers).json()["totalResults"] == 0
    assert env.get("/api/v1/scim/v2/Users/root", headers=headers).status_code == 404
    assert env.delete("/api/v1/scim/v2/Users/root", headers=headers).status_code == 404
    clash = env.post("/api/v1/scim/v2/Users", headers=headers, json={"userName": "ROOT"})
    assert clash.status_code == 409 and clash.json()["scimType"] == "uniqueness"
    assert _row(env, "root")["active"]


def test_scim_user_lifecycle_revokes_on_deactivate(env):
    from siorf.api.auth.jwt_handler import create_access_token

    _, headers = _scim(env)
    created = _create(env, headers)
    user_id = created["id"]
    assert _row(env, user_id)["role"] == "viewer"
    found = env.get('/api/v1/scim/v2/Users?filter=userName eq "CAROL@corp.example"', headers=headers).json()
    assert [u["id"] for u in found["Resources"]] == [user_id]
    assert env.get("/api/v1/scim/v2/Users?filter=userName co \"c\"", headers=headers).status_code == 400
    token = create_access_token({"sub": user_id, "role": "viewer"})
    assert _rest(env, token)["user_id"] == user_id
    patched = env.patch(f"/api/v1/scim/v2/Users/{user_id}", headers=headers, json={
        "schemas": [], "Operations": [{"op": "Replace", "path": "active", "value": "False"}]})
    assert patched.status_code == 200 and patched.json()["active"] is False
    with pytest.raises(HTTPException) as exc:
        _rest(env, token)
    assert exc.value.status_code == 401
    replaced = env.put(f"/api/v1/scim/v2/Users/{user_id}", headers=headers,
                       json={"userName": "carol@corp.example", "active": True, "displayName": "Carol"})
    assert replaced.json()["active"] is True and replaced.json()["displayName"] == "Carol"
    assert env.delete(f"/api/v1/scim/v2/Users/{user_id}", headers=headers).status_code == 204
    assert env.get(f"/api/v1/scim/v2/Users/{user_id}", headers=headers).status_code == 404
    assert not _row(env, user_id)["active"]
    assert _create(env, headers)["id"] == user_id                      # re-provisioned, same account
    for action in ("scim.user.created", "scim.user.updated", "users.deactivated", "scim.user.deleted"):
        assert action in _actions(env)


def test_scim_groups_map_to_roles_and_never_to_admin_by_default(env):
    admin = Actor("root", True, frozenset({"system:admin"}))

    async def mappings():
        service = service_for(env.db)
        await service.set_group_map(admin, "soc", "operator", None, None)

    env.portal.call(mappings)
    _, headers = _scim(env)
    user_id = _create(env, headers)["id"]
    group = env.post("/api/v1/scim/v2/Groups", headers=headers,
                     json={"displayName": "soc", "members": [{"value": user_id}]})
    assert group.status_code == 201, group.text
    assert _row(env, user_id)["role"] == "operator"
    outsider = env.post("/api/v1/scim/v2/Groups", headers=headers,
                        json={"displayName": "other", "members": [{"value": "root"}]})
    assert outsider.status_code == 400                                 # local accounts cannot be members
    group_id = group.json()["id"]
    removed = env.patch(f"/api/v1/scim/v2/Groups/{group_id}", headers=headers, json={
        "Operations": [{"op": "remove", "path": f'members[value eq "{user_id}"]'}]})
    assert removed.status_code == 200 and removed.json()["members"] == []
    assert _row(env, user_id)["role"] == "viewer"
    env.patch(f"/api/v1/scim/v2/Groups/{group_id}", headers=headers, json={
        "Operations": [{"op": "add", "path": "members", "value": [{"value": user_id}]}]})
    assert _row(env, user_id)["role"] == "operator"
    # An admin mapping that the identity policy does not allow grants nothing.
    env.portal.call(env.db.execute, "UPDATE cg_idp_group_map SET platform_role = 'admin' WHERE idp_group = 'soc'")
    env.post("/api/v1/identity/scim/resync", headers=_session(env, "root"))
    assert _row(env, user_id)["role"] == "viewer"
    assert env.delete(f"/api/v1/scim/v2/Groups/{group_id}", headers=headers).status_code == 204


def test_disabled_sso_account_is_not_reprovisioned_by_oidc(env):
    _, headers = _scim(env)
    user_id = _create(env, headers, "dave")["id"]
    claims = {"sub": "S1", "preferred_username": "dave"}
    linked = env.portal.call(auth._resolve_or_provision_oidc_user, env.db, claims)
    assert linked["user_id"] == user_id
    env.delete(f"/api/v1/scim/v2/Users/{user_id}", headers=headers)
    with pytest.raises(HTTPException) as exc:
        env.portal.call(auth._resolve_or_provision_oidc_user, env.db, claims)
    assert exc.value.status_code == 403


# --- migration ------------------------------------------------------------------

def test_migration_creates_the_same_columns_as_the_runtime_schema(tmp_path):
    import importlib.util
    import sqlite3
    import sys
    from pathlib import Path

    import sqlalchemy as sa

    root = Path(__file__).resolve().parents[2]
    # The repository's own alembic/ directory shadows the library: import with the root off sys.path.
    saved_path = list(sys.path)
    for name in [m for m in sys.modules if m == "alembic" or m.startswith("alembic.")]:
        del sys.modules[name]
    sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != root]
    try:
        from alembic.operations import Operations
        from alembic.runtime.migration import MigrationContext
        spec = importlib.util.spec_from_file_location("m066", root / "alembic" / "versions" / "066_identity_mfa_scim.py")
        migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(migration)
    finally:
        sys.path[:] = saved_path
    assert (migration.revision, migration.down_revision) == ("066_identity_mfa_scim", "065")

    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    with engine.begin() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            migration.upgrade()                                        # idempotent
    runtime = sqlite3.connect(":memory:")
    for statement in DDL:
        runtime.execute(statement)
    names = [r[0] for r in runtime.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    inspector = sa.inspect(engine)
    for name in names:
        expected = {r[1] for r in runtime.execute(f"PRAGMA table_info({name})")}
        assert {c["name"] for c in inspector.get_columns(name)} == expected, name
    with engine.begin() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            migration.downgrade()
    assert not set(names) & set(sa.inspect(engine).get_table_names())

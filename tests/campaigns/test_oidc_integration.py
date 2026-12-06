"""The EXISTING /api/v1/auth/oidc/callback with the Phase 4 identity policy wired in. The identity provider is stubbed (token + userinfo endpoints); everything else
(state check, provisioning, session issue, policy, group mapping, DB writes) is the real code."""
import base64
import json
import shutil
import time

import pytest

try:
    import siorf.api.routers.auth as auth_router
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from fastapi import FastAPI
from fastapi.testclient import TestClient

from siorf.api.dependencies import get_database
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import CampaignService
from siorf.storage.database import Database
from tests.intelligence.helpers import AuditSink

ADMIN = Actor("root", True, frozenset({"system:admin"}))


def id_token(claims):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b({'alg': 'none'})}.{b(claims)}.sig"


@pytest.fixture
def env(tmp_path, template_db, monkeypatch):
    p = str(tmp_path / "oidc.db")
    shutil.copy(template_db, p)
    holder = {}

    async def fake_db():
        if "db" not in holder:
            d = Database(p)
            await d.connect()
            holder["db"] = d
        return holder["db"]

    state = {"userinfo": {}, "id_claims": {}}

    async def exchange_code(code):
        return {"access_token": "at", "id_token": id_token(state["id_claims"])}

    async def fetch_userinfo(tok):
        return state["userinfo"]

    monkeypatch.setattr(auth_router.oidc_client, "oidc_configured", lambda: True)
    monkeypatch.setattr(auth_router.oidc_client, "exchange_code", exchange_code)
    monkeypatch.setattr(auth_router.oidc_client, "fetch_userinfo", fetch_userinfo)
    monkeypatch.setattr("siorf.api.routers.auth.create_access_token", lambda data, **k: "access." + data["sub"])
    monkeypatch.setattr("siorf.api.routers.auth.create_refresh_token", lambda data, **k: "refresh." + data["sub"] + str(time.time()))
    app = FastAPI()
    app.include_router(auth_router.router)
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        c.portal.call(fake_db)
        c.db, c.state = holder["db"], state
        c.svc = CampaignService(holder["db"], audit=AuditSink())
        yield c


def login(c, sub="S9", username="carol", **claims):
    c.state["userinfo"] = {"sub": sub, "preferred_username": username, "email": f"{username}@corp.example"}
    c.state["id_claims"] = {"sub": sub, **claims}
    auth_router._oidc_pending_states["st"] = time.time()
    c.cookies.set("oidc_state", "st")          # the state is bound to the browser that started the flow
    return c.get("/api/v1/auth/oidc/callback", params={"code": "c", "state": "st"})


async def user_row(c, username):
    return await c.db.fetchone("SELECT * FROM users WHERE username=?", (username,))


def test_default_policy_keeps_existing_behaviour(env):
    r = login(env, groups=["anyone"])
    assert r.status_code == 200 and r.json()["role"] == "viewer"                                    # unmapped groups grant nothing; new accounts are viewers


def test_mfa_required_blocks_login_before_any_account_is_created(env):
    env.portal.call(env.svc.set_policy, ADMIN, True, ["mfa", "otp"], [], "groups", False)
    r = login(env, username="dave", groups=["g"], amr=["pwd"])
    assert r.status_code == 403 and "MFA" in r.json()["detail"]
    assert env.portal.call(user_row, env, "dave") is None                                            # nothing was provisioned
    r = login(env, username="dave", groups=["g"], amr=["pwd", "otp"])
    assert r.status_code == 200 and env.portal.call(user_row, env, "dave") is not None


def test_group_mapping_sets_role_membership_and_attribution(env):
    env.portal.call(env.svc.set_group_map, ADMIN, "soc-analysts", "operator", "w1", "analyst")
    r = login(env, username="erin", groups=["soc-analysts"], amr=["hwk"])
    assert r.status_code == 200 and r.json()["role"] == "operator"
    u = env.portal.call(user_row, env, "erin")
    md = json.loads(u["metadata"])
    assert u["role"] == "operator" and md["idp_groups"] == ["soc-analysts"] and md["oidc_sub"] == "S9" and md["auth_provider"] == "oidc"
    assert env.portal.call(env.db.fetchone, "SELECT 1 AS x FROM workspace_members WHERE workspace_id='w1' AND user_id=?", (u["user_id"],))
    env.portal.call(env.svc.set_group_map, ADMIN, "soc-analysts", "auditor", "w1", "analyst")
    r = login(env, username="erin", groups=["soc-analysts"], amr=["hwk"])
    assert r.json()["role"] == "auditor"                                                             # role follows the IdP on the next login
    r = login(env, username="erin", groups=[], amr=["hwk"])
    assert not env.portal.call(env.db.fetchone, "SELECT 1 AS x FROM workspace_members WHERE workspace_id='w1' AND user_id=?", (u["user_id"],))   # group removed -> access removed


def test_idp_cannot_elevate_a_local_account_that_shares_its_username(env):
    env.portal.call(env.svc.set_group_map, ADMIN, "soc-analysts", "operator", None, None)
    r = login(env, username="obs", groups=["soc-analysts"], amr=["otp"])                              # 'obs' is a local viewer account in the template DB
    assert r.status_code == 403 and "not linked" in r.json()["detail"]                              # the IdP cannot sign in as, or change, a local account
    assert env.portal.call(user_row, env, "obs")["role"] == "viewer"


def test_returning_idp_user_matches_on_subject(env):
    assert login(env, sub="S1", username="hank").status_code == 200
    assert login(env, sub="S1", username="hank").status_code == 200                                   # same subject: same account
    assert login(env, sub="OTHER", username="hank").status_code == 403                                # same name, different subject: refused


def test_admin_mapping_requires_explicit_policy(env):
    env.portal.call(env.svc.set_policy, ADMIN, False, None, [], "groups", True)
    env.portal.call(env.svc.set_group_map, ADMIN, "idp-admins", "admin", None, None)
    assert login(env, username="frank", groups=["idp-admins"]).json()["role"] == "admin"
    env.portal.call(env.svc.set_policy, ADMIN, False, None, [], "groups", False)
    assert login(env, username="gina", groups=["idp-admins"]).json()["role"] == "viewer"             # policy turned off -> the mapping is ignored

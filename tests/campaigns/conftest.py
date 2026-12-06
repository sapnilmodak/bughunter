import time

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from siorf.campaigns.agents import AgentCA
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.reasoning.service import ReasoningService
from siorf.storage.database import Database
from tests.intelligence.helpers import AuditSink, add_workspace, make_sources
from tests.reasoning.conftest import put_asset, put_finding


class Clock:
    def __init__(self):
        self.t = time.time()          # certificates are signed with real wall-clock validity, so the fake clock must start at real "now"

    def __call__(self):
        self.t += 0.001          # strictly increasing so event ordering by time is also stable
        return self.t

    def advance(self, seconds: float):
        self.t += seconds


@pytest.fixture
def clock():
    return Clock()


def pytest_configure(config):
    config.addinivalue_line("markers", "asyncio: async test")


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    """Migrating the platform schema takes ~25 s, so build one fully prepared database per session and copy the file for each test."""
    import asyncio
    import shutil
    path = str(tmp_path_factory.mktemp("tpl") / "template.db")

    async def build():
        d = Database(path)
        await d.connect()
        await make_sources(d)
        await d.execute("CREATE TABLE IF NOT EXISTS refresh_tokens (token TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER, created_at INTEGER)")
        await d.execute("CREATE TABLE IF NOT EXISTS user_sessions (session_id TEXT PRIMARY KEY, user_id TEXT, ip_address TEXT, user_agent TEXT, created_at REAL, last_activity REAL, expires_at REAL)")
        for ws in ("w1", "w2"):
            await add_workspace(d, ws)
        for uid, role in (("lead", "operator"), ("op", "operator"), ("appr1", "operator"), ("appr2", "operator"), ("obs", "viewer"), ("outsider", "operator"), ("w2user", "operator")):
            await d.execute("INSERT INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)", (uid, uid, "x", role, 1, "{}", 1.0, 1.0))
            if uid not in ("outsider", "w2user"):
                await d.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)", ("w1", uid, "analyst", 1.0))
        await d.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)", ("w2", "w2user", "analyst", 1.0))
        await ReasoningService(d, audit=AuditSink()).ensure_schema()
        await CampaignService(d, audit=AuditSink()).ensure_schema()
        await d.close()

    asyncio.run(build())
    return path


@pytest_asyncio.fixture
async def db(tmp_path, template_db):
    import shutil
    p = str(tmp_path / "cg.db")
    shutil.copy(template_db, p)
    d = Database(p)
    await d.connect()
    yield d


@pytest.fixture
def audit():
    return AuditSink()


@pytest_asyncio.fixture
async def svc(db, audit, tmp_path, clock):
    ReasoningService(db, audit=audit)          # only to create the intelligence/reasoning tables the report reads
    await ReasoningService(db, audit=audit).ensure_schema()
    s = CampaignService(db, store=LocalStore(str(tmp_path / "blobs")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=audit, clock=clock)
    await s.ensure_schema()
    return s


ADMIN = Actor("root", True, frozenset({"system:admin"}))
ADMIN2 = Actor("root2", True, frozenset({"system:admin"}))            # a second administrator (legal holds need two people)
LEAD, OP, APPR1, APPR2, OBS, OUT = (Actor(u, False, frozenset()) for u in ("lead", "op", "appr1", "appr2", "obs", "outsider"))
ROE = {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "forbidden_actions": ["denial_of_service"], "required_approvals": 1}


async def make_active(svc, clock, ws="w1", roe=None, approvers=(APPR1,)):
    """campaign owned by LEAD with an operator, one approver, scope, ROE, approved and activated."""
    c = await svc.create_campaign(ws, LEAD, "Q4 external", ["find exposed admin panels"], "d", None, clock() + 86400 * 30)
    cid = c["campaign_id"]
    await svc.add_member(ws, LEAD, cid, "op", "operator")
    for a in approvers:
        await svc.add_member(ws, LEAD, cid, a.user_id, "approver")
    await svc.add_member(ws, LEAD, cid, "obs", "observer")
    await svc.change_scope(ws, LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}, {"kind": "exclude", "target_type": "domain", "value": "pay.example.com"}], [], None)
    await svc.propose_roe(ws, LEAD, cid, roe or ROE)
    req = await svc.request_activation(ws, LEAD, cid)
    for a in approvers[: req["required_approvals"]]:
        await svc.vote(ws, a, req["approval_id"], "approve", "ok")
    return await svc.activate(ws, LEAD, cid)

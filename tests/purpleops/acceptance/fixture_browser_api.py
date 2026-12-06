"""Loopback-only browser acceptance harness with disposable evidence and SQLite storage."""
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers.campaigns import get_service, router as campaign_router
from siorf.api.routers.payloads import router as payload_router
from siorf.api.routers.purple_ops import platform, router as purple_router
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.platform import PurplePlatform
from siorf.storage.database import Database
from tests.intelligence.helpers import AuditSink, add_workspace
from tests.campaigns.conftest import ADMIN, OP, Clock, make_active
from tests.purpleops.conftest import MemorySource
from tests.purpleops.test_workflow import event, run, scenario, send

USER = {"user_id": "browser-test", "username": "browser-test", "role": "admin",
        "permissions": [p.value for p in ROLE_PERMISSIONS[Role.ADMIN]]}


@asynccontextmanager
async def lifespan(app):
    with tempfile.TemporaryDirectory() as root:
        db = Database(str(Path(root) / "fixture.db"))
        await db.connect()
        await add_workspace(db, "w1")
        for uid in ("lead", "op", "appr1", "obs"):
            await db.execute(
                "INSERT INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (uid, uid, "unused", "operator", 1, "{}", 1.0, 1.0),
            )
            await db.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)",
                             ("w1", uid, "analyst", 1.0))
        app.state.db = db
        clock = Clock()
        service = CampaignService(db, store=LocalStore(str(Path(root) / "evidence")),
                                  signer=Signer(Ed25519PrivateKey.generate()), audit=AuditSink(), clock=clock)
        app.state.service = service
        source = MemorySource()
        source.add("1.0")
        purple = PurplePlatform(db, campaigns=service, attack=AttackIntelligenceService(db, source=source, clock=clock), clock=clock)
        app.state.purple = purple
        try:
            await purple.ensure_schema()
            await purple.attack.sync(ADMIN, "enterprise-attack")
            campaign = await make_active(service, clock)
            control = await purple.controls.create("w1", ADMIN, {
                "name": "Synthetic acceptance control", "category": "siem", "vendor": "test", "product": "test",
            })
            telemetry = await purple.telemetry.create_source("w1", ADMIN, "fixture-browser-source", "generic",
                                                              control_id=control["control_id"])
            env = SimpleNamespace(p=purple, cid=campaign["campaign_id"], control=control["control_id"],
                                  src=telemetry["source_id"], clock=clock)
            validation = await run(env, await scenario(env, key="browser-coverage"))
            await send(env, event(env), event(env, "endpoint_alert", rule_ref="R-1"))
            await purple.validations.add_mark("w1", OP, validation["validation_id"], "acknowledged", clock(), "TEST-1")
            result = await purple.validations.evaluate("w1", OP, validation["validation_id"], close_window=True)
            if result["detection_status"] != "DETECTED" or not result["evidence_artifact_id"]:
                raise RuntimeError("Synthetic coverage setup did not produce verified detection evidence")
            yield
        finally:
            await db.close()


app = FastAPI(lifespan=lifespan)
app.include_router(payload_router)
app.include_router(purple_router)
app.include_router(campaign_router)
app.dependency_overrides[get_current_user_dependency] = lambda: USER
app.dependency_overrides[get_database] = lambda: app.state.db
app.dependency_overrides[get_service] = lambda: app.state.service
app.dependency_overrides[platform] = lambda: app.state.purple


@app.get("/api/v1/auth/me")
def identity():
    return USER


@app.get("/api/v1/workspaces")
def workspaces():
    return {"workspaces": [{"workspace_id": "w1", "name": "Fixture acceptance"}], "count": 1}

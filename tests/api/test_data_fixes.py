"""Backup, alerts, sessions, webhooks, file shares, shared items, notifications and schedule resume.

Runs on SQLite, and also on PostgreSQL when TEST_PG_URL points at a throwaway server
(the backup tests there need pg_dump/psql).
"""

import asyncio
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException, Response

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.password import hash_password
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.routers import auth, backup, files, notifications, realtime, sessions, webhooks, workspaces
from siorf.api.services.file_service import FileService, get_file_service
from siorf.api.services.notification_service import NotificationService, get_notification_service
from siorf.api.services.schedule_service import ScheduleService
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.safe_http import SafeResponse

pytestmark = pytest.mark.asyncio

ROOT = Path(__file__).resolve().parents[2]
PG_URL = os.getenv("TEST_PG_URL")


def _user(user_id="u1", role="operator"):
    return {"user_id": user_id, "role": role, "permissions": [p.value for p in get_permissions_for_role(role)]}


def _migrate(env):
    subprocess.run(["alembic", "upgrade", "head"], cwd=ROOT, check=True,
                   capture_output=True, env={**os.environ, **env})


@pytest_asyncio.fixture(params=["sqlite"] + (["postgresql"] if PG_URL else []))
async def db(request, tmp_path, monkeypatch):
    """The schema built the way entrypoint.sh builds it: connect(), then alembic upgrade head."""
    if request.param == "sqlite":
        database = Database(db_path=str(tmp_path / "t.db"))
        env = {"DATABASE_TYPE": "sqlite", "DATABASE_PATH": database.db_path}
    else:
        base, name = PG_URL.rsplit("/", 1)[0], f"t_{uuid.uuid4().hex[:12]}"
        admin = PostgreSQLDatabase(PG_URL, 1, 1)
        await admin.connect()
        await admin.execute(f"CREATE DATABASE {name}")
        await admin.close()
        database = PostgreSQLDatabase(f"{base}/{name}", 1, 5)
        env = {"DATABASE_TYPE": "postgresql", "DATABASE_URL": database.database_url}
    await database.connect()
    _migrate(env)
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: database)
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path / "backups"))
    for user_id, role in (("admin", "admin"), ("u1", "operator"), ("u2", "operator")):
        await database.upsert_user({"user_id": user_id, "username": user_id, "role": role, "active": True,
                                    "password_hash": hash_password("pw-" + user_id),
                                    "metadata": {"email": f"{user_id}@example.test"}})
    yield database
    await database.close()


def _client(router, user, overrides=None):
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_current_user_dependency] = lambda: user
    app.dependency_overrides.update(overrides or {})
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def test_routers_use_the_shared_database():
    names = ("backup notifications api_keys comments cve_templates exploitdb files payloads realtime rules "
             "sessions templates webhooks workspaces").split()
    for name in names:
        source = (ROOT / "siorf" / "api" / "routers" / f"{name}.py").read_text(encoding="utf-8")
        assert "create_database" not in source, name


# --- backup -----------------------------------------------------------------

def _needs_pg_tools(database):
    if isinstance(database, PostgreSQLDatabase) and not (shutil.which("pg_dump") and shutil.which("psql")):
        pytest.skip("postgresql-client not installed")


async def _rule_names(database):
    return sorted(r["name"] for r in await database.fetchall("SELECT name FROM alert_rules"))


async def test_backup_and_restore_round_trip(db):
    _needs_pg_tools(db)
    admin = _user("admin", "admin")
    await notifications.create_alert_rule({"name": "before"}, current_user=admin)
    made = await backup.create_backup(current_user=admin)
    await notifications.create_alert_rule({"name": "after"}, current_user=admin)

    result = await backup.restore_backup(backup_id=made.backup_id, current_user=admin)

    assert await _rule_names(db) == ["before"]
    listed = {b["backup_id"] for b in await backup.list_backups(current_user=admin)}
    assert {made.backup_id, result["safety_backup_id"]} <= listed
    # the safety copy really holds the pre-restore state
    await backup.restore_backup(backup_id=result["safety_backup_id"], current_user=admin)
    assert await _rule_names(db) == ["after", "before"]


async def test_restore_refuses_a_modified_or_foreign_file(db, tmp_path):
    _needs_pg_tools(db)
    admin = _user("admin", "admin")
    made = await backup.create_backup(current_user=admin)
    row = await db.fetchone("SELECT path FROM backups WHERE backup_id = ?", (made.backup_id,))
    with open(row["path"], "ab") as handle:
        handle.write(b"tampered")
    await notifications.create_alert_rule({"name": "keep"}, current_user=admin)

    with pytest.raises(HTTPException) as exc:
        await backup.restore_backup(backup_id=made.backup_id, current_user=admin)
    assert exc.value.status_code == 400 and "checksum" in exc.value.detail

    outside = tmp_path / ("x.sql" if isinstance(db, PostgreSQLDatabase) else "x.db")
    outside.write_bytes(b"anything")
    await db.execute("UPDATE backups SET path = ? WHERE backup_id = ?", (str(outside), made.backup_id))
    for call in (backup.restore_backup, backup.download_backup):
        with pytest.raises(HTTPException) as exc:
            await call(backup_id=made.backup_id, current_user=admin)
        assert exc.value.status_code == 404
    assert await _rule_names(db) == ["keep"]


async def test_failed_postgres_restore_changes_nothing(db):
    if not isinstance(db, PostgreSQLDatabase):
        pytest.skip("PostgreSQL only")
    _needs_pg_tools(db)
    admin = _user("admin", "admin")
    await notifications.create_alert_rule({"name": "in-backup"}, current_user=admin)
    made = await backup.create_backup(current_user=admin)
    row = await db.fetchone("SELECT path FROM backups WHERE backup_id = ?", (made.backup_id,))
    path = Path(row["path"])
    marker = b"-- PostgreSQL database dump complete"
    path.write_bytes(path.read_bytes().replace(marker, b"SELECT no_such_column;\n" + marker))
    Path(str(path) + ".sha256").write_text(hashlib.sha256(path.read_bytes()).hexdigest())
    await notifications.create_alert_rule({"name": "newer"}, current_user=admin)

    with pytest.raises(HTTPException) as exc:
        await backup.restore_backup(backup_id=made.backup_id, current_user=admin)

    assert exc.value.status_code == 500 and "unchanged" in exc.value.detail
    assert await _rule_names(db) == ["in-backup", "newer"]


async def test_postgres_without_client_tools_is_501(monkeypatch):
    fake = SimpleNamespace(database_url="postgresql://u:secret@h/db")
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: fake)
    monkeypatch.setattr(backup.shutil, "which", lambda name: None)

    with pytest.raises(HTTPException) as exc:
        await backup.create_backup(current_user=_user("admin", "admin"))

    assert exc.value.status_code == 501 and "pg_dump" in exc.value.detail


def test_database_password_stays_off_the_command_line():
    url, env = backup._pg_connection("postgresql://user:p%40ss@db:5432/app?sslmode=require")
    assert url == "postgresql://user@db:5432/app?sslmode=require"
    assert env["PGPASSWORD"] == "p@ss"


# --- alerts and realtime ----------------------------------------------------

async def test_alert_rules_round_trip_and_errors_are_reported(db, monkeypatch):
    user = _user("u1")
    await notifications.create_alert_rule({"name": "r", "condition": {"a": 1}, "enabled": False}, current_user=user)
    rules = await notifications.list_alert_rules(current_user=user)
    assert rules["rules"][0]["condition"] == {"a": 1} and rules["rules"][0]["enabled"] is False
    assert await notifications.list_alerts(limit=50, offset=0, severity=None, current_user=user) == {"alerts": [], "count": 0}

    broken = SimpleNamespace(fetchall=AsyncMock(side_effect=RuntimeError("no table")))
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: broken)
    for call in (lambda: notifications.list_alerts(limit=50, offset=0, severity=None, current_user=user),
                 lambda: notifications.list_alert_rules(current_user=user),
                 lambda: realtime.list_subscriptions(current_user=user)):
        with pytest.raises(HTTPException) as exc:
            await call()
        assert exc.value.status_code == 500


async def test_realtime_unsubscribe(db):
    user = _user("u1")
    made = await realtime.create_subscription(realtime.SubscriptionCreate(channel="scans"), current_user=user)
    assert (await realtime.list_subscriptions(current_user=user))["count"] == 1
    await realtime.unsubscribe(made["subscription_id"], current_user=user)
    assert (await realtime.list_subscriptions(current_user=user))["count"] == 0


# --- sessions ---------------------------------------------------------------

async def _login(db, name="u1"):
    request = SimpleNamespace(client=SimpleNamespace(host="10.0.0.9"), headers={"user-agent": "pytest-agent"})
    return await auth.login(auth.LoginRequest(username=name, password="pw-" + name), Response(), db, request=request)


async def test_login_and_refresh_record_sessions_and_revoke_ends_them(db):
    user = _user("u1")
    first = await _login(db)
    second = await _login(db)
    listed = await sessions.list_sessions(current_user=user)
    assert len(listed) == 2 and listed[0].ip_address == "10.0.0.9" and listed[0].user_agent == "pytest-agent"
    assert await sessions.list_sessions(current_user=_user("u2")) == []

    first_id = sessions.session_id_for(first.refresh_token)
    with pytest.raises(HTTPException):
        await sessions.revoke_session(first_id, current_user=_user("u2"))
    before = (await sessions.get_session(first_id, current_user=user)).expires_at
    assert (await sessions.refresh_session(first_id, current_user=user))["expires_at"] == before

    await sessions.revoke_session(first_id, current_user=user)
    with pytest.raises(HTTPException) as exc:
        await auth.refresh_token(Response(), auth.RefreshRequest(refresh_token=first.refresh_token), None, db)
    assert exc.value.status_code == 401
    assert (await auth.refresh_token(Response(), auth.RefreshRequest(refresh_token=second.refresh_token), None, db)).access_token
    assert [s.session_id for s in await sessions.list_sessions(current_user=user)] == [
        sessions.session_id_for(second.refresh_token)]

    await sessions.revoke_all_sessions(current_user=user)
    assert await sessions.list_sessions(current_user=user) == []
    with pytest.raises(HTTPException):
        await auth.refresh_token(Response(), auth.RefreshRequest(refresh_token=second.refresh_token), None, db)


async def test_refresh_records_a_session_signed_in_earlier_and_logout_removes_it(db):
    token = (await _login(db)).refresh_token
    await db.execute("DELETE FROM user_sessions")
    await auth.refresh_token(Response(), auth.RefreshRequest(refresh_token=token), None, db)
    assert len(await sessions.list_sessions(current_user=_user("u1"))) == 1
    await auth.logout(Response(), current_user=_user("u1"), db=db)
    assert await db.fetchall("SELECT * FROM user_sessions") == []


async def test_login_still_works_if_the_session_cannot_be_recorded(db):
    await db.execute("DROP TABLE user_sessions")
    assert (await _login(db)).access_token


# --- webhooks ---------------------------------------------------------------

async def _hook(db, webhook_id, owner, events, url="https://hooks.example.test/x", secret="s3"):
    await db.execute(
        "INSERT INTO webhooks (webhook_id, user_id, url, events, secret, active, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (webhook_id, owner, url, json.dumps(events), secret, True, time.time(), time.time()))


async def test_scan_events_reach_only_the_owner_and_admins_and_are_signed(db, monkeypatch):
    sent = []

    async def post(self, url, data=None, json=None, headers=None):
        sent.append((url, data, headers))
        return SafeResponse(200, {}, b"", url)

    monkeypatch.setattr(webhooks.HTTPClient, "post", post)
    for webhook_id, owner in (("mine", "u1"), ("other", "u2"), ("boss", "admin")):
        await _hook(db, webhook_id, owner, ["scan.complete"], url=f"https://{webhook_id}.example.test/")
    await _hook(db, "unsubscribed", "u1", ["scan.failed"])

    job = SimpleNamespace(job_id="s1", target="https://user:pw@target.test/p?token=abc", config={"_owner_user_id": "u1"})
    await webhooks.emit_scan_event("scan.complete", job, db, {"state": "completed"})

    assert sorted(url for url, _, _ in sent) == ["https://boss.example.test/", "https://mine.example.test/"]
    _, body, headers = sent[0]
    assert headers["X-SIORF-Signature"] == "sha256=" + hmac.new(b"s3", body, hashlib.sha256).hexdigest()
    assert json.loads(body)["data"] == {"scan_id": "s1", "target": "https://target.test/p", "state": "completed"}

    sent.clear()
    await webhooks.trigger_webhook_event("scan.complete", {}, db=db)  # no owner: administrators only
    assert [url for url, _, _ in sent] == ["https://boss.example.test/"]


async def test_private_destinations_and_redirects_count_as_failures(db, monkeypatch):
    monkeypatch.delenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", raising=False)
    await _hook(db, "ssrf", "admin", ["scan.failed"], url="http://169.254.169.254/latest")
    await webhooks.trigger_webhook_event("scan.failed", {}, db=db)
    row = await db.fetchone("SELECT * FROM webhooks WHERE webhook_id = ?", ("ssrf",))
    assert row["failure_count"] == 1 and row["last_triggered"] is None

    async def redirect(self, url, data=None, json=None, headers=None):
        return SafeResponse(302, {}, b"", url)

    monkeypatch.setattr(webhooks.HTTPClient, "post", redirect)
    await webhooks.trigger_webhook_event("scan.failed", {}, db=db)
    assert (await db.fetchone("SELECT failure_count FROM webhooks WHERE webhook_id = ?", ("ssrf",)))["failure_count"] == 2


def test_finding_payload_has_no_evidence_and_is_capped():
    payload = webhooks.finding_summaries(
        [{"vulnerability": "xss", "severity": "high", "endpoint": "https://t/a?k=v", "payload": "<x>", "evidence": "e"}] * 150)
    assert payload["total"] == 150 and len(payload["findings"]) == 100 and payload["truncated"]
    assert payload["findings"][0] == {"vulnerability": "xss", "severity": "high", "endpoint": "https://t/a", "parameter": ""}


async def test_orchestrator_emits_scan_and_finding_events(tmp_path, monkeypatch):
    from siorf.controller.orchestrator import Orchestrator, ScanJob, ScanState

    emitted = []
    monkeypatch.setattr(webhooks, "emit_scan_event", lambda event, job, db, extra=None: emitted.append((event, extra)))
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: Database(str(tmp_path / "o.db")))
    orchestrator = Orchestrator({})
    orchestrator.storage = Database(str(tmp_path / "o.db"))
    job = ScanJob(job_id="s1", target="https://t.test", state=ScanState.RUNNING, config={},
                  created_at=time.time(), updated_at=time.time())

    added = await orchestrator._add_binary_engine_findings_to_job(
        job, {"static_analysis": {"vulnerabilities": [{"type": "overflow", "severity": "high"}]}}, "/tmp/x")
    assert added == 1 and emitted[0][0] == "finding.created" and emitted[0][1]["total"] == 1

    monkeypatch.setattr(orchestrator, "_run_auth_phase", AsyncMock(side_effect=RuntimeError("boom")))
    monkeypatch.setattr(orchestrator, "_run_discovery", AsyncMock(side_effect=RuntimeError("boom")))
    with pytest.raises(Exception):
        await orchestrator.coordinate_modules(job)
    assert emitted[-1] == ("scan.failed", {"state": "failed"})
    await orchestrator.storage.close()


# --- files ------------------------------------------------------------------

async def _file_client(db, user_id, service):
    return _client(files.router, _user(user_id), {get_file_service: lambda: service})


async def test_share_grants_read_to_the_named_user_only_and_owner_can_revoke(db):
    service = FileService.__new__(FileService)
    service.db, service.logger = db, SimpleNamespace(info=lambda *a: None, warning=lambda *a: None)
    service.file_storage = SimpleNamespace(get_file=AsyncMock(return_value=b"hello"), delete_file=AsyncMock())
    await db.save_file_metadata(file_id="f1", original_filename="a.txt", stored_path="/x",
                                content_type="text/plain", size=5, uploaded_by="u1")
    async with await _file_client(db, "u1", service) as owner, await _file_client(db, "u2", service) as friend, \
            await _file_client(db, "admin", service) as stranger:
        assert (await friend.get("/api/v1/files/f1")).status_code == 403
        for body in ({}, {"shared_with_user_id": "u2", "permission": "write"}):
            assert (await owner.post("/api/v1/files/f1/share", json=body)).status_code == 400
        assert (await owner.post("/api/v1/files/f1/share", json={"shared_with_user_id": "nobody"})).status_code == 404
        made = await owner.post("/api/v1/files/f1/share", json={"shared_with_user_id": "u2", "expires_in_days": 1})
        assert made.status_code == 200 and "share_token" not in made.json()

        assert (await friend.get("/api/v1/files/f1")).content == b"hello"
        assert (await friend.get("/api/v1/files/f1/preview")).json()["preview_data"] == "hello"
        shared = (await friend.get("/api/v1/files/shared")).json()
        assert [s["original_filename"] for s in shared] == ["a.txt"]
        assert (await stranger.get("/api/v1/files/f1")).status_code == 403
        # read only: nothing else opens up
        assert (await friend.get("/api/v1/files/f1/versions")).status_code == 403
        assert (await friend.get("/api/v1/files/f1/shares")).status_code == 403
        assert (await friend.delete("/api/v1/files/f1")).status_code == 403
        assert (await friend.delete("/api/v1/files/f1/share?shared_with_user_id=admin")).status_code == 403

        assert len((await owner.get("/api/v1/files/f1/shares")).json()) == 1
        assert (await owner.delete("/api/v1/files/f1/share?shared_with_user_id=u2")).json()["revoked"] == 1
        assert (await friend.get("/api/v1/files/f1")).status_code == 403
        assert (await owner.delete("/api/v1/files/f1/share")).status_code == 404

        await owner.post("/api/v1/files/f1/share", json={"shared_with_user_id": "u2"})
        await db.execute("UPDATE file_shares SET expires_at = ?", (time.time() - 3600,))
        assert (await friend.get("/api/v1/files/f1")).status_code == 403
        assert (await owner.delete("/api/v1/files/f1")).status_code == 200
        assert await db.fetchall("SELECT * FROM file_shares") == []


# --- workspace shared items -------------------------------------------------

async def test_sharing_needs_access_to_the_item_and_can_be_withdrawn(db):
    await db.upsert_job({"job_id": "s1", "target": "t", "state": "completed", "config": {"_owner_user_id": "u1"},
                         "findings": [{"vulnerability": "x"}]})

    async def share(user, item_type, reference):
        return await workspaces.share_item(item_type=item_type, item_reference=reference, shared_with_user_id="admin",
                                           workspace_id=None, current_user=user)

    for user, item_type, reference in ((_user("u2"), "scan", "s1"), (_user("u2"), "finding", "s1_0"),
                                       (_user("u1"), "finding", "s1_7"), (_user("u1"), "scan", "nope"),
                                       (_user("u1"), "binary_analysis", "nope")):
        with pytest.raises(HTTPException) as exc:
            await share(user, item_type, reference)
        assert exc.value.status_code == 404
    item = (await share(_user("u1"), "finding", "s1_0"))["item_id"]

    mine = (await workspaces.get_shared_items(workspace_id=None, current_user=_user("u1")))["items"]
    assert mine[0]["item_id"] == item and mine[0]["can_revoke"]
    with pytest.raises(HTTPException) as exc:
        await workspaces.unshare_item(item, current_user=_user("u2"))
    assert exc.value.status_code == 404
    await workspaces.unshare_item(item, current_user=_user("u1"))
    assert (await workspaces.get_shared_items(workspace_id=None, current_user=_user("u1")))["items"] == []


# --- notifications ----------------------------------------------------------

async def test_test_email_recipient_is_restricted(db):
    service = NotificationService(db)
    service.email_enabled, service.send_email = True, AsyncMock(return_value=True)
    overrides = {get_notification_service: lambda: service}
    async with _client(notifications.router, _user("u1"), overrides) as client:
        assert (await client.post("/api/v1/notifications/test", json={})).json()["email"] == "u1@example.test"
        refused = await client.post("/api/v1/notifications/test", json={"email": "victim@elsewhere.test"})
        assert refused.status_code == 403
    async with _client(notifications.router, _user("admin", "admin"), overrides) as client:
        ok = await client.post("/api/v1/notifications/test", json={"email": "ops@elsewhere.test"})
        assert ok.status_code == 200
        two = await client.post("/api/v1/notifications/test", json={"email": "a@x.test, b@x.test"})
        assert two.status_code == 400
    # an unknown account must not fall through to the requested address
    async with _client(notifications.router, _user("ghost"), overrides) as client:
        assert (await client.post("/api/v1/notifications/test", json={"email": "v@x.test"})).status_code == 403
    assert service.send_email.await_count == 2


@pytest.mark.parametrize("port,tls,expected", [("587", "true", (False, True)), ("465", "true", (True, False)),
                                               ("25", "false", (False, False))])
async def test_smtp_tls_mode(monkeypatch, port, tls, expected):
    for key, value in (("SMTP_HOST", "h"), ("SMTP_USER", "u@x.test"), ("SMTP_PASSWORD", "p"),
                       ("SMTP_PORT", port), ("SMTP_USE_TLS", tls)):
        monkeypatch.setenv(key, value)
    send = AsyncMock()
    monkeypatch.setitem(sys.modules, "aiosmtplib", SimpleNamespace(send=send))
    assert await NotificationService(None).send_email("a@x.test", "s", "b")
    assert (send.await_args.kwargs["use_tls"], send.await_args.kwargs["start_tls"]) == expected


async def test_mark_read_is_not_success_for_unknown_ids(db):
    service = NotificationService(db)
    known = await service.log_notification("u1", "t", "title", "message")
    async with _client(notifications.router, _user("u1"), {get_notification_service: lambda: service}) as client:
        assert (await client.put("/api/v1/notifications/nope/read")).status_code == 404
        assert (await client.put(f"/api/v1/notifications/{known}/read")).status_code == 200
        many = (await client.post("/api/v1/notifications/mark-read", json=[known, "nope"])).json()
        assert many["marked"] == [known] and many["failed"] == ["nope"]
    async with _client(notifications.router, _user("u2"), {get_notification_service: lambda: service}) as client:
        assert (await client.put(f"/api/v1/notifications/{known}/read")).status_code == 404


# --- schedules --------------------------------------------------------------

async def test_resume_recomputes_a_past_next_run(db, monkeypatch):
    monkeypatch.setattr("siorf.api.services.schedule_service.shared_database", lambda: db)
    service = ScheduleService()
    made = await service.create_schedule("u1", "n", "0 3 * * *", {"target": "https://t.test"}, active=False)
    sid, past = made["schedule_id"], time.time() - 86400
    await db.execute("UPDATE schedules SET next_run = ? WHERE schedule_id = ?", (past, sid))

    await service.resume_schedule(sid)
    row = await db.fetchone("SELECT next_run FROM schedules WHERE schedule_id = ?", (sid,))
    assert row["next_run"] > time.time()

    # resuming an already active schedule must not skip a run that is due
    await db.execute("UPDATE schedules SET next_run = ? WHERE schedule_id = ?", (past, sid))
    await service.resume_schedule(sid)
    row = await db.fetchone("SELECT next_run FROM schedules WHERE schedule_id = ?", (sid,))
    assert row["next_run"] < time.time()

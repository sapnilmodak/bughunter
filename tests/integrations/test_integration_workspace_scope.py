"""Workspace (tenant) isolation for the legacy integrations module.

Before migration 051, `integrations` had no workspace column at all: any
authenticated user with SETTINGS_READ/SETTINGS_UPDATE could list, read, test,
update or delete ANY workspace's configured credentials (Jira tokens, Slack
webhooks, etc.), and the inbound Jira/Slack webhooks assumed there was only one
enabled integration of each type on the whole instance. See
docs/phase6/PHASE_6_LEGACY_INTEGRATION_SECURITY_FIX.md.

These tests run the real router functions (siorf.api.routers.integrations) against
a real siorf.storage.database.Database backed by a throwaway SQLite file created in
pytest's tmp_path - never this repository's own siorf.db.
"""
from __future__ import annotations

import json
import time
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from siorf.api.routers import integrations as ir
from siorf.storage.database import Database

W1, W2 = "workspace-one", "workspace-two"
ALICE = {"user_id": "alice", "role": "member"}  # member of W1 only
BOB = {"user_id": "bob", "role": "member"}       # member of W2 only


async def _db(tmp_path, name="ws.db"):
    db = Database(str(tmp_path / name))
    await db.connect()
    await db.execute(
        "INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)",
        (W1, ALICE["user_id"], "member", time.time()),
    )
    await db.execute(
        "INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)",
        (W2, BOB["user_id"], "member", time.time()),
    )
    return db


@pytest.mark.asyncio
async def test_create_and_list_are_scoped_to_the_caller_workspace(tmp_path):
    db = await _db(tmp_path)
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        created = await ir.create_integration(
            ir.IntegrationCreate(name="alice-jira", type="jira", config={"url": "https://a.example", "api_token": "a-secret"}),
            workspace_id=W1, current_user=ALICE,
        )
        assert created["status"] == "success"

        alice_list = await ir.list_integrations(workspace_id=W1, current_user=ALICE)
        assert alice_list["count"] == 1 and alice_list["integrations"][0]["name"] == "alice-jira"

        bob_list = await ir.list_integrations(workspace_id=W2, current_user=BOB)
        assert bob_list["count"] == 0, "bob must not see alice's workspace's integration"
    await db.close()


@pytest.mark.asyncio
async def test_get_update_test_and_delete_404_for_a_non_member_workspace(tmp_path):
    db = await _db(tmp_path)
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        created = await ir.create_integration(
            ir.IntegrationCreate(name="alice-jira", type="jira", config={"url": "https://a.example", "api_token": "a-secret"}),
            workspace_id=W1, current_user=ALICE,
        )
        iid = created["integration_id"]

        # Alice can reach her own integration.
        got = await ir.get_integration(iid, workspace_id=W1, current_user=ALICE)
        assert got["integration_id"] == iid

        # Bob (a member of a DIFFERENT workspace) gets a plain 404 - not a 403 that would
        # at least confirm the row exists, and not the row's data either.
        with pytest.raises(HTTPException) as exc:
            await ir.get_integration(iid, workspace_id=W2, current_user=BOB)
        assert exc.value.status_code == 404

        with pytest.raises(HTTPException) as exc:
            await ir.update_integration(iid, ir.IntegrationUpdate(name="pwned"), workspace_id=W2, current_user=BOB)
        assert exc.value.status_code == 404

        with pytest.raises(HTTPException) as exc:
            await ir.rotate_webhook_secret(iid, workspace_id=W2, current_user=BOB)
        assert exc.value.status_code == 404

        # Delete under the wrong workspace is a silent no-op (the WHERE clause matches
        # nothing); the row must still exist afterwards.
        await ir.delete_integration(iid, workspace_id=W2, current_user=BOB)
        still_there = await db.fetchone("SELECT 1 AS x FROM integrations WHERE integration_id=?", (iid,))
        assert still_there, "a cross-workspace delete call must not remove someone else's row"

        # Alice can actually delete her own.
        await ir.delete_integration(iid, workspace_id=W1, current_user=ALICE)
        gone = await db.fetchone("SELECT 1 AS x FROM integrations WHERE integration_id=?", (iid,))
        assert not gone
    await db.close()


@pytest.mark.asyncio
async def test_workspace_id_is_required(tmp_path):
    db = await _db(tmp_path)
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        with pytest.raises(HTTPException) as exc:
            await ir.list_integrations(workspace_id="", current_user=ALICE)
        assert exc.value.status_code == 422
    await db.close()


@pytest.mark.asyncio
async def test_a_non_member_cannot_even_probe_a_foreign_workspace_id(tmp_path):
    """enforce_workspace (not just the SQL filter) must reject bob for W1 outright."""
    db = await _db(tmp_path)
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        with pytest.raises(HTTPException) as exc:
            await ir.list_integrations(workspace_id=W1, current_user=BOB)
        assert exc.value.status_code == 403
    await db.close()


@pytest.mark.asyncio
async def test_legacy_unscoped_row_is_admin_only(tmp_path):
    """A row created before migration 051 (workspace_id IS NULL) is invisible to an
    ordinary workspace member, even one who otherwise owns real integrations in that
    workspace, and reachable only through the admin path."""
    db = await _db(tmp_path)
    await db.execute(
        "INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
        ("legacy-1", "pre-existing", "jira", json.dumps({"url": "https://old.example"}), 1, 1.0, 1.0),
    )
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        with pytest.raises(HTTPException) as exc:
            await ir.get_integration("legacy-1", workspace_id=W1, current_user=ALICE)
        assert exc.value.status_code == 404

        admin = {"user_id": "root", "role": "admin"}
        got = await ir.get_integration("legacy-1", workspace_id=W1, current_user=admin)
        assert got["integration_id"] == "legacy-1"
    await db.close()


@pytest.mark.asyncio
async def test_inbound_jira_webhook_matches_the_right_workspace_by_secret_not_by_being_first(tmp_path):
    """Two workspaces can each have their own enabled Jira integration; the webhook
    (which has no authenticated caller) must authenticate against the matching one, not
    just whichever row happens to come first."""
    db = await _db(tmp_path)
    await db.execute(
        "INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?)",
        ("jira-w1", "w1-jira", "jira", json.dumps({"url": "https://w1.example", "webhook_secret": "secret-for-w1"}), 1, 1.0, 1.0, W1),
    )
    await db.execute(
        "INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?)",
        ("jira-w2", "w2-jira", "jira", json.dumps({"url": "https://w2.example", "webhook_secret": "secret-for-w2"}), 1, 1.0, 1.0, W2),
    )
    payload = {"issue": {"key": "SEC-42", "fields": {"status": {"name": "Done"}}}, "webhookEvent": "jira:issue_updated"}
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        result = await ir.jira_inbound_webhook(payload=payload, secret="secret-for-w2", workspace_id=None, x_anaveshak_webhook_secret=None)
        assert result["status"] == "ok"

        link = await db.fetchone("SELECT integration_id FROM integration_links WHERE provider='jira' AND external_id='SEC-42'")
        assert link["integration_id"] == "jira-w2", "the link must be attributed to the integration whose secret actually matched"

        with pytest.raises(HTTPException) as exc:
            await ir.jira_inbound_webhook(payload=payload, secret="not-a-real-secret", workspace_id=None, x_anaveshak_webhook_secret=None)
        assert exc.value.status_code == 401
    await db.close()


@pytest.mark.asyncio
async def test_inbound_slack_webhook_fails_closed_with_no_matching_signature(tmp_path):
    """Without a valid HMAC signature matching any enabled Slack integration (in any
    workspace), the inbound Slack webhook must reject - never silently pick a row."""
    db = await _db(tmp_path)
    await db.execute(
        "INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?)",
        ("slack-w1", "w1-slack", "slack", json.dumps({"webhook_url": "https://hooks.slack.example/w1", "signing_secret": "signing-w1"}), 1, 1.0, 1.0, W1),
    )

    class _FakeRequest:
        def __init__(self, raw: bytes):
            self._raw = raw

        async def body(self) -> bytes:
            return self._raw

    with patch("siorf.storage.database_factory.create_database", return_value=db):
        req = _FakeRequest(b'{"type":"event_callback"}')
        with pytest.raises(HTTPException) as exc:
            await ir.slack_inbound_webhook(req, workspace_id=None, x_slack_request_timestamp="123", x_slack_signature="v0=not-valid")
        assert exc.value.status_code == 401
    await db.close()


@pytest.mark.asyncio
async def test_integration_links_are_scoped_by_their_owning_integrations_workspace(tmp_path):
    """GET /links joins on integrations.workspace_id (migration 051) - no schema change of its own needed.
    A link created for workspace-one's integration must not appear in workspace-two's list."""
    db = await _db(tmp_path)
    await db.execute(
        "INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?)",
        ("jira-w1", "w1-jira", "jira", json.dumps({"url": "https://w1.example"}), 1, 1.0, 1.0, W1),
    )
    await db.execute(
        "INSERT INTO integration_links (link_id,integration_id,provider,external_id,created_at,updated_at) VALUES (?,?,?,?,?,?)",
        ("link-1", "jira-w1", "jira", "SEC-1", 1.0, 1.0),
    )
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        # provider/finding_fingerprint/limit all have FastAPI Query(...) defaults - only resolved to
        # their real default values when FastAPI itself calls this handler. Calling it directly (as
        # every test in this file does) must pass real values explicitly for every one of them, or the
        # Query sentinel object itself (truthy, not None) leaks through as a bind parameter.
        alice_links = await ir.list_integration_links(workspace_id=W1, provider=None, finding_fingerprint=None, limit=50, current_user=ALICE)
        assert alice_links["count"] == 1 and alice_links["links"][0]["link_id"] == "link-1"

        bob_links = await ir.list_integration_links(workspace_id=W2, provider=None, finding_fingerprint=None, limit=50, current_user=BOB)
        assert bob_links["count"] == 0, "bob must not see a link that belongs to workspace-one's integration"
    await db.close()


@pytest.mark.asyncio
async def test_jira_issues_cache_is_scoped_per_workspace(tmp_path):
    """GET /jira/issues (migration 052: jira_issues.workspace_id) must not leak another
    workspace's issue cache rows."""
    db = await _db(tmp_path)
    await db.execute(
        "INSERT INTO jira_issues (issue_key,issue_id,summary,status,scan_id,finding_id,created_at,workspace_id) VALUES (?,?,?,?,?,?,?,?)",
        ("SEC-1", "10001", "W1 finding", "Open", "scan-1", "f1", 1.0, W1),
    )
    await db.execute(
        "INSERT INTO jira_issues (issue_key,issue_id,summary,status,scan_id,finding_id,created_at,workspace_id) VALUES (?,?,?,?,?,?,?,?)",
        ("SEC-2", "10002", "W2 finding", "Open", "scan-2", "f2", 1.0, W2),
    )
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        alice_issues = await ir.list_jira_issues(workspace_id=W1, limit=50, current_user=ALICE)
        assert alice_issues["count"] == 1 and alice_issues["issues"][0]["issue_key"] == "SEC-1"

        bob_issues = await ir.list_jira_issues(workspace_id=W2, limit=50, current_user=BOB)
        assert bob_issues["count"] == 1 and bob_issues["issues"][0]["issue_key"] == "SEC-2"
    await db.close()

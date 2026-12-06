"""Integration secrets never leave the server (they used to be returned in plaintext by GET /integrations/{id}) and survive a masked round-trip."""
import json
from unittest.mock import patch

import pytest

from siorf.api.routers import integrations as ir
from siorf.integrations.sync import SECRET_MASK, dump_config, encrypt_stored_integrations, load_config, mask_secrets, preserve_secrets, redact_text
from siorf.storage.database import Database

CFG = {"url": "https://jira.example", "project_key": "SEC", "username": "bot", "api_token": "tok-123456", "webhook_secret": "whs-abcdef", "webhook_url": "https://hooks.slack.example/T0/B0/xyz",
       "client_secret": "cs-999999", "token_url": "https://idp.example/oauth/token", "headers": {"Authorization": "Bearer abc.def", "Accept": "application/json"},
       "proxy": "http://user:p4ssw0rd@proxy.example:8080", "nested": {"apiKey": "k-nested-1", "timeout": 5}, "keys": [{"private_key": "-----BEGIN"}], "ssl_bypass": False}
SECRETS = ["tok-123456", "whs-abcdef", "T0/B0/xyz", "cs-999999", "Bearer abc.def", "p4ssw0rd", "k-nested-1", "-----BEGIN"]


def test_every_secret_is_masked_and_ordinary_settings_are_kept():
    m = mask_secrets(CFG)
    blob = json.dumps(m)
    assert not [s for s in SECRETS if s in blob], blob
    assert m["url"] == CFG["url"] and m["project_key"] == "SEC" and m["username"] == "bot" and m["token_url"] == CFG["token_url"] and m["headers"]["Accept"] == "application/json"
    assert m["nested"]["timeout"] == 5 and m["ssl_bypass"] is False and m["proxy"] == f"http://{SECRET_MASK}@proxy.example:8080"
    assert CFG["api_token"] == "tok-123456", "the stored object is not modified"


def test_sending_the_masked_form_back_keeps_every_stored_secret():
    assert preserve_secrets(mask_secrets(CFG), CFG) == CFG
    changed = mask_secrets(CFG)
    changed["api_token"] = "new-token"
    changed["nested"]["timeout"] = 9
    out = preserve_secrets(changed, CFG)
    assert out["api_token"] == "new-token" and out["nested"] == {"apiKey": "k-nested-1", "timeout": 9} and out["client_secret"] == "cs-999999"
    assert "api_token" not in preserve_secrets({"api_token": SECRET_MASK}, {}), "a mask is never stored as a value"


def test_secrets_are_scrubbed_from_messages():
    assert "tok-123456" not in redact_text("401 from https://x?token=tok-123456", CFG)


ADMIN = {"user_id": "u", "role": "admin"}   # bypasses workspace membership; legacy rows (workspace_id IS NULL, see migration 051) are admin-only, so these secrets/masking tests use it rather than testing RBAC here


@pytest.mark.asyncio
async def test_get_and_update_over_the_router(tmp_path, monkeypatch):
    # Encryption is a no-op by design when no key is configured (see test_without_a_stable_key_nothing_is_encrypted
    # below) - set one explicitly so this test's outcome does not depend on whatever CREDENTIAL_ENCRYPTION_KEY
    # happens to be set in the ambient environment it runs in.
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "t0FyR0xq3l1xJ9n8c0m5m2k8w3c1n7y4Q2b6s8d0f1A=")
    db = Database(str(tmp_path / "i.db"))
    await db.connect()
    await db.execute("INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?)", ("i1", "n", "jira", json.dumps(CFG), 1, 1.0, 1.0))
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        got = await ir.get_integration("i1", workspace_id="w1", current_user=ADMIN)
        assert not [s for s in SECRETS if s in json.dumps(got)]
        await ir.update_integration("i1", ir.IntegrationUpdate(config=got["config"], name="renamed"), workspace_id="w1", current_user=ADMIN)
    row = await db.fetchone("SELECT config,name FROM integrations WHERE integration_id='i1'")
    # The row was seeded above as legacy plaintext (bypassing the router); every write THROUGH the router now encrypts
    # at rest (see siorf/integrations/sync.py's encrypt_config/dump_config), so the raw stored value must no longer be
    # the plaintext CFG - only the decrypted view (load_config) should match it.
    assert json.loads(row["config"]) != CFG, "update_integration must re-encrypt on write, not store plaintext"
    assert load_config(row["config"]) == CFG and row["name"] == "renamed"
    await db.close()


@pytest.mark.asyncio
async def test_secrets_are_encrypted_at_rest_and_old_plaintext_rows_are_migrated(tmp_path, monkeypatch):
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "t0FyR0xq3l1xJ9n8c0m5m2k8w3c1n7y4Q2b6s8d0f1A=")
    db = Database(str(tmp_path / "e.db"))
    await db.connect()
    await db.execute("INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?)", ("old", "n", "jira", json.dumps(CFG), 1, 1.0, 1.0))
    assert await encrypt_stored_integrations(db) == 1 and await encrypt_stored_integrations(db) == 0, "idempotent"
    stored = (await db.fetchone("SELECT config FROM integrations WHERE integration_id='old'"))["config"]
    assert not [s for s in SECRETS if s in stored], stored
    assert load_config(stored) == CFG and json.loads(stored)["project_key"] == "SEC"
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        made = await ir.create_integration(ir.IntegrationCreate(name="new", type="jira", config={"url": "https://j.example", "api_token": "fresh-secret-1"}), workspace_id="w1", current_user=ADMIN)
        got = await ir.get_integration("old", workspace_id="w1", current_user=ADMIN)   # "old" has no workspace_id (pre-051 row); only reachable by an admin
        await ir.update_integration("old", ir.IntegrationUpdate(config=got["config"]), workspace_id="w1", current_user=ADMIN)
    rows = [r["config"] for r in await db.fetchall("SELECT config FROM integrations")]
    assert made and not any(s in r for r in rows for s in SECRETS + ["fresh-secret-1"]), rows
    assert load_config((await db.fetchone("SELECT config FROM integrations WHERE integration_id='old'"))["config"]) == CFG
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "m0FyR0xq3l1xJ9n8c0m5m2k8w3c1n7y4Q2b6s8d0f1A=")            # the key was changed
    broken = load_config(stored)
    assert broken["api_token"].startswith("enc:") and dump_config(broken) == dump_config(broken) and "enc:enc:" not in dump_config(broken), "undecryptable values are kept, never destroyed"
    await db.close()


def test_without_a_stable_key_nothing_is_encrypted(monkeypatch):
    monkeypatch.delenv("CREDENTIAL_ENCRYPTION_KEY", raising=False)
    assert load_config(dump_config(CFG)) == CFG and "enc:" not in dump_config(CFG)

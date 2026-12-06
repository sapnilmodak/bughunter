import json

import pytest

from siorf.api.services.authenticated_dast_service import AuthenticatedDastProfileService
from siorf.scanner_modules.p0_handlers import _resolve_secret_ref
from siorf.storage.database import Database


def _profile_payload():
    return {
        "name": "Analyst Login",
        "login_url": "https://app.example.test/login",
        "username_selector": "#email",
        "password_selector": "#password",
        "submit_selector": "button[type=submit]",
        "success_indicator": "[data-testid=dashboard]",
        "username_secret_ref": "demo_user",
        "password_secret_ref": "demo_pass",
        "target_scope": "https://app.example.test",
    }


@pytest.mark.asyncio
async def test_profile_store_rejects_raw_secret_values(tmp_path):
    service = AuthenticatedDastProfileService(store_path=tmp_path / "profiles.json")
    payload = {**_profile_payload(), "password": "plaintext"}

    with pytest.raises(ValueError, match="Raw secret fields"):
        await service.create_profile(payload)

    assert not (tmp_path / "profiles.json").exists()


@pytest.mark.asyncio
async def test_profile_store_persists_redacted_profile_and_replay_bundle(tmp_path):
    service = AuthenticatedDastProfileService(store_path=tmp_path / "profiles.json")

    profile = await service.create_profile(_profile_payload())
    stored = json.loads((tmp_path / "profiles.json").read_text(encoding="utf-8"))
    bundle = await service.build_profile_replay_bundle(profile["id"])

    assert profile["name"] == "Analyst Login"
    assert "password" not in profile
    assert stored["profiles"][0]["password_secret_ref"] == "demo_pass"
    assert bundle["redaction_applied"] is True
    assert bundle["stores_secret_values"] is False
    assert bundle["steps"][1]["value"] == "[SECRET_REF]"
    assert "plaintext" not in json.dumps(bundle)


@pytest.mark.asyncio
async def test_profile_delete_returns_false_for_missing_profile(tmp_path):
    service = AuthenticatedDastProfileService(store_path=tmp_path / "profiles.json")
    profile = await service.create_profile(_profile_payload())

    assert await service.delete_profile(profile["id"]) is True
    assert await service.delete_profile(profile["id"]) is False
    assert await service.list_profiles() == []


@pytest.mark.asyncio
async def test_profile_store_uses_database_when_available(tmp_path):
    db = Database(str(tmp_path / "profiles.db"))
    await db.connect()
    service = AuthenticatedDastProfileService(db=db)

    profile = await service.create_profile(_profile_payload(), user_id="tester")
    profiles = await service.list_profiles()
    bundle = await service.build_profile_replay_bundle(profile["id"])

    assert profiles[0]["id"] == profile["id"]
    assert "password" not in profiles[0]
    assert bundle["login_profile"]["password_secret_ref"] == "demo_pass"
    await db.close()


def test_secret_ref_resolver_supports_env_prefix_and_normalized_names(monkeypatch):
    monkeypatch.setenv("AUTH_USER", "alice@example.test")
    monkeypatch.setenv("SIORF_SECRET_DEMO_PASS", "correct-horse")

    assert _resolve_secret_ref("env:AUTH_USER") == "alice@example.test"
    assert _resolve_secret_ref("demo-pass") == "correct-horse"
    assert _resolve_secret_ref("missing-secret") == ""

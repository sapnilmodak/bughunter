"""Tests for gated live secret validators (skipped path + shape checks)."""

from __future__ import annotations

import pytest

from siorf.secret_probe.validator import (
    is_live_validation_enabled,
    live_validate_secret,
    offline_shape_valid,
    resolve_live_provider,
)


def test_resolve_live_provider_maps_rule_ids():
    assert resolve_live_provider("github_token") == "github_pat"
    assert resolve_live_provider("aws_access_key_id") == "aws_access_key"
    assert resolve_live_provider("slack_token") == "slack"
    assert resolve_live_provider("stripe_key") == "stripe"
    assert resolve_live_provider("pem_private_key") is None


def test_offline_shape_valid_known_providers():
    assert offline_shape_valid("github_pat", "ghp_" + ("a" * 36)) is True
    assert offline_shape_valid("aws_access_key", "AKI\x41ABCDEFGHIJKLMNOP") is True
    assert offline_shape_valid("slack", "xoxb-1234567890-abcdefghij") is True
    assert offline_shape_valid("stripe", "sk_live_" + ("a" * 24)) is True
    assert offline_shape_valid("github_pat", "not-a-token") is False


def test_live_validation_disabled_by_default(monkeypatch):
    monkeypatch.delenv("SIORF_SECRETS_LIVE_VALIDATE", raising=False)
    assert is_live_validation_enabled() is False


@pytest.mark.asyncio
async def test_live_validate_returns_skipped_disabled(monkeypatch):
    monkeypatch.delenv("SIORF_SECRETS_LIVE_VALIDATE", raising=False)
    result = await live_validate_secret(
        "github_token",
        secret_value="ghp_" + ("a" * 36),
    )
    assert result["status"] == "skipped_disabled"
    assert result["live_status"] == "skipped_disabled"
    assert result["provider"] == "github_pat"
    assert result["offline_shape_validated"] is True
    assert "credential_hint" in result
    assert result.get("live_status") != "not_implemented"


@pytest.mark.asyncio
async def test_live_validate_unsupported_rule_skipped_path(monkeypatch):
    monkeypatch.delenv("SIORF_SECRETS_LIVE_VALIDATE", raising=False)
    result = await live_validate_secret("pem_private_key", secret_value="-----BEGIN PRIVATE KEY-----")
    assert result["status"] == "unsupported"
    assert result["live_status"] == "unsupported"


@pytest.mark.asyncio
async def test_live_validate_enabled_shape_only_aws_without_secret_key(monkeypatch):
    monkeypatch.setenv("SIORF_SECRETS_LIVE_VALIDATE", "true")
    # Reset rate limiter window by using a high limit.
    monkeypatch.setenv("SIORF_SECRETS_LIVE_RATE_LIMIT", "1000")
    result = await live_validate_secret(
        "aws_access_key_id",
        secret_value="AKI\x41ABCDEFGHIJKLMNOP",
    )
    assert result["status"] == "ok"
    assert result["offline_shape_validated"] is True
    assert result["live_status"] == "shape_only"


@pytest.mark.asyncio
async def test_live_validate_github_valid_with_mocked_http(monkeypatch):
    monkeypatch.setenv("SIORF_SECRETS_LIVE_VALIDATE", "true")
    monkeypatch.setenv("SIORF_SECRETS_LIVE_RATE_LIMIT", "1000")

    async def _fake_get(provider, url, headers):
        assert provider == "github_pat"
        assert "api.github.com" in url
        return {"ok": True, "status_code": 200, "body_snippet": "{}"}

    monkeypatch.setattr(
        "siorf.secret_probe.validator._http_get_allowed",
        _fake_get,
    )
    result = await live_validate_secret("github_token", secret_value="ghp_" + ("b" * 36))
    assert result["live_status"] == "valid"
    assert result["status"] == "ok"
    assert "***" in (result.get("credential_hint") or "")


@pytest.mark.asyncio
async def test_live_validate_slack_invalid_auth(monkeypatch):
    monkeypatch.setenv("SIORF_SECRETS_LIVE_VALIDATE", "true")
    monkeypatch.setenv("SIORF_SECRETS_LIVE_RATE_LIMIT", "1000")

    async def _fake_request(provider, url, **kwargs):
        assert provider == "slack"
        return {
            "ok": True,
            "status_code": 200,
            "body_snippet": '{"ok":false,"error":"invalid_auth"}',
        }

    monkeypatch.setattr(
        "siorf.secret_probe.validator._http_request_allowed",
        _fake_request,
    )
    result = await live_validate_secret(
        "slack_token",
        secret_value="xoxb-1234567890-abcdefghij",
    )
    assert result["live_status"] == "invalid"


@pytest.mark.asyncio
async def test_live_validate_stripe_401(monkeypatch):
    monkeypatch.setenv("SIORF_SECRETS_LIVE_VALIDATE", "true")
    monkeypatch.setenv("SIORF_SECRETS_LIVE_RATE_LIMIT", "1000")

    async def _fake_get(provider, url, headers):
        assert provider == "stripe"
        assert "Authorization" in headers
        return {"ok": True, "status_code": 401, "body_snippet": ""}

    monkeypatch.setattr(
        "siorf.secret_probe.validator._http_get_allowed",
        _fake_get,
    )
    result = await live_validate_secret(
        "stripe_key",
        secret_value="sk_live_" + ("c" * 24),
    )
    assert result["live_status"] == "invalid"


@pytest.mark.asyncio
async def test_live_validate_rate_limited(monkeypatch):
    monkeypatch.setenv("SIORF_SECRETS_LIVE_VALIDATE", "true")
    monkeypatch.setenv("SIORF_SECRETS_LIVE_RATE_LIMIT", "1")
    monkeypatch.setenv("SIORF_SECRETS_LIVE_RATE_WINDOW_SEC", "60")

    async def _fake_get(provider, url, headers):
        return {"ok": True, "status_code": 200, "body_snippet": "{}"}

    monkeypatch.setattr(
        "siorf.secret_probe.validator._http_get_allowed",
        _fake_get,
    )
    # Force rate window reset
    import siorf.secret_probe.validator as v

    v._RATE_WINDOW_START = 0.0
    v._RATE_COUNT = 0

    first = await live_validate_secret("github_token", secret_value="ghp_" + ("d" * 36))
    assert first["live_status"] == "valid"
    second = await live_validate_secret("github_token", secret_value="ghp_" + ("e" * 36))
    assert second["status"] == "rate_limited"
    assert second["live_status"] == "rate_limited"

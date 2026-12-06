"""Unit tests for integration webhook helpers (Jira / Slack)."""

from __future__ import annotations

import hashlib
import hmac
import time

from siorf.integrations.sync import (
    map_jira_status_to_lifecycle,
    normalize_jira_config,
    normalize_slack_config,
    verify_jira_webhook_secret,
    verify_slack_signature,
)


def test_map_jira_status_to_lifecycle():
    assert map_jira_status_to_lifecycle("In Progress") == "in-progress"
    assert map_jira_status_to_lifecycle("Done") == "fixed"
    assert map_jira_status_to_lifecycle("False Positive") == "false-positive"
    assert map_jira_status_to_lifecycle("") is None
    assert map_jira_status_to_lifecycle("Unknown Status") is None


def test_normalize_jira_and_slack_config_aliases():
    jira = normalize_jira_config(
        {
            "url": "https://example.atlassian.net/",
            "username": "user@example.com",
            "api_token": "tok",
            "project_key": "SEC",
        }
    )
    assert jira["jira_url"] == "https://example.atlassian.net"
    assert jira["jira_email"] == "user@example.com"
    assert jira["jira_api_token"] == "tok"
    assert jira["jira_project_key"] == "SEC"

    slack = normalize_slack_config(
        {"url": "https://hooks.slack.com/services/x", "signing_secret": "s3cret"}
    )
    assert slack["webhook_url"].startswith("https://hooks.slack.com/")
    assert slack["signing_secret"] == "s3cret"


def test_verify_jira_webhook_secret_fails_closed():
    # An unconfigured secret must NOT open the webhook to anonymous callers.
    assert verify_jira_webhook_secret("", None) is False
    assert verify_jira_webhook_secret("", "anything") is False
    assert verify_jira_webhook_secret("expected", None) is False
    assert verify_jira_webhook_secret("expected", "wrong") is False
    assert verify_jira_webhook_secret("expected", "expected") is True


def test_verify_slack_signature_accepts_valid_hmac():
    secret = "signing-secret"
    ts = str(int(time.time()))
    body = b'{"type":"event_callback"}'
    base = f"v0:{ts}:{body.decode('utf-8')}"
    sig = "v0=" + hmac.new(secret.encode(), base.encode(), hashlib.sha256).hexdigest()
    assert verify_slack_signature(secret, ts, body, sig) is True
    assert verify_slack_signature(secret, ts, body, "v0=deadbeef") is False
    assert verify_slack_signature(secret, "not-a-ts", body, sig) is False
    assert verify_slack_signature("", ts, body, sig) is False


def test_preserve_secrets_keeps_stored_values_when_form_leaves_them_blank():
    from siorf.integrations.sync import preserve_secrets
    old = {"url": "https://j", "api_token": "tok", "webhook_secret": "ws"}
    merged = preserve_secrets({"url": "https://new", "api_token": "", "webhook_secret": None}, old)
    assert merged == {"url": "https://new", "api_token": "tok", "webhook_secret": "ws"}
    assert preserve_secrets({"api_token": "rotated"}, old)["api_token"] == "rotated"   # explicit value wins
    assert "api_token" not in preserve_secrets({"url": "u"}, {"url": "x"})              # nothing invented


def test_inbound_readiness_and_warnings_never_expose_secret():
    from siorf.integrations.sync import inbound_ready, inbound_warnings, new_webhook_secret
    assert inbound_ready("jira", {"webhook_secret": "x"}) is True and inbound_ready("jira", {}) is False
    assert inbound_ready("slack", {"signing_secret": "x"}) is True and inbound_ready("slack", {}) is False
    assert inbound_ready("email", {"webhook_secret": "x"}) is None
    assert "Signing Secret" in inbound_warnings("slack", {})[0] and inbound_warnings("slack", {"signing_secret": "s"}) == []
    assert "rotate" in inbound_warnings("jira", {})[0]
    a, b = new_webhook_secret(), new_webhook_secret()
    assert a != b and len(a) >= 40


def test_verify_slack_inbound_fails_closed_and_accepts_hmac_or_legacy_token():
    from siorf.integrations.sync import verify_slack_inbound
    secret, body = "signing-secret", b'{"type":"event_callback"}'
    ts = str(int(time.time()))
    sig = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:{body.decode()}".encode(), hashlib.sha256).hexdigest()
    assert verify_slack_inbound("", ts, body, sig) is False              # no secret configured -> reject
    assert verify_slack_inbound("", None, body, None, legacy_token="x") is False
    assert verify_slack_inbound(secret, ts, body, sig) is True           # real Slack HMAC
    assert verify_slack_inbound(secret, ts, body, "v0=bad") is False
    assert verify_slack_inbound(secret, None, body, None) is False       # unsigned request
    assert verify_slack_inbound(secret, None, body, None, legacy_token=secret) is True
    assert verify_slack_inbound(secret, None, body, None, legacy_token="nope") is False
    old = str(int(time.time()) - 3600)                                   # replay of a stale signature
    old_sig = "v0=" + hmac.new(secret.encode(), f"v0:{old}:{body.decode()}".encode(), hashlib.sha256).hexdigest()
    assert verify_slack_inbound(secret, old, body, old_sig) is False

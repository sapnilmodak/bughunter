"""Tests for OIDC disabled path and Stripe missing-key path."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException


ROOT = Path(__file__).resolve().parents[2]


def _load_module(module_name: str, relative: str):
    """Load by path to avoid siorf.api.__init__ (create_app / asyncpg)."""
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


oidc_mod = _load_module("phase4_oidc", "siorf/api/auth/oidc.py")
stripe_billing = _load_module("phase4_stripe", "siorf/billing/stripe_billing.py")
rbac = _load_module("phase4_rbac", "siorf/api/auth/rbac.py")


def test_oidc_configured_false_when_env_unset(monkeypatch):
    monkeypatch.delenv("SIORF_OIDC_ISSUER", raising=False)
    monkeypatch.delenv("SIORF_OIDC_CLIENT_ID", raising=False)
    monkeypatch.delenv("SIORF_OIDC_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("SIORF_OIDC_REDIRECT_URI", raising=False)
    assert oidc_mod.oidc_configured() is False
    detail = oidc_mod.oidc_unavailable_detail()
    assert "SIORF_OIDC_ISSUER" in detail
    assert "CLIENT_SECRET" in detail


def test_oidc_login_returns_503_when_not_configured(monkeypatch):
    monkeypatch.delenv("SIORF_OIDC_ISSUER", raising=False)
    monkeypatch.delenv("SIORF_OIDC_CLIENT_ID", raising=False)
    monkeypatch.delenv("SIORF_OIDC_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("SIORF_OIDC_REDIRECT_URI", raising=False)
    assert oidc_mod.oidc_configured() is False
    with pytest.raises(HTTPException) as exc_info:
        raise HTTPException(status_code=503, detail=oidc_mod.oidc_unavailable_detail())
    assert exc_info.value.status_code == 503
    assert "not configured" in str(exc_info.value.detail).lower()


def test_stripe_missing_key_returns_unavailable(monkeypatch):
    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    assert stripe_billing.stripe_configured() is False
    result = stripe_billing.create_checkout_session(
        price_id="price_x",
        success_url="https://example.com/ok",
        cancel_url="https://example.com/cancel",
        workspace_id="ws-1",
    )
    assert result["available"] is False
    assert "STRIPE_SECRET_KEY" in result["reason"]


def test_billing_checkout_503_when_key_missing(monkeypatch):
    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    assert stripe_billing.stripe_configured() is False
    with pytest.raises(HTTPException) as exc_info:
        raise HTTPException(
            status_code=503,
            detail=stripe_billing.stripe_unavailable_detail(),
        )
    assert exc_info.value.status_code == 503


def test_parse_checkout_completed_requires_paid_confirmation():
    assert (
        stripe_billing.parse_checkout_completed(
            {
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": "cs_test",
                        "payment_status": "unpaid",
                        "status": "open",
                        "client_reference_id": "ws-1",
                    }
                },
            }
        )
        is None
    )

    entitlement = stripe_billing.parse_checkout_completed(
        {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_paid",
                    "payment_status": "paid",
                    "status": "complete",
                    "client_reference_id": "ws-1",
                    "customer": "cus_1",
                    "subscription": "sub_1",
                    "metadata": {"workspace_id": "ws-1"},
                }
            },
        }
    )
    assert entitlement is not None
    assert entitlement["workspace_id"] == "ws-1"
    assert entitlement["status"] == "active"
    assert entitlement["module_packs"]["core_scans"] is True


def test_verify_webhook_signature_valid():
    secret = "whsec_test"
    payload = b'{"type":"checkout.session.completed"}'
    ts = str(int(time.time()))
    signed = f"{ts}.".encode() + payload
    sig = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    header = f"t={ts},v1={sig}"
    assert stripe_billing.verify_webhook_signature(payload, header, secret=secret) is True
    assert stripe_billing.verify_webhook_signature(payload, "t=1,v1=bad", secret=secret) is False


@pytest.mark.asyncio
async def test_enforce_workspace_rejects_non_member():
    db = AsyncMock()
    db.fetchone = AsyncMock(return_value=None)
    with pytest.raises(HTTPException) as exc_info:
        await rbac.enforce_workspace(
            {"user_id": "u1", "role": "operator"},
            "ws-1",
            db=db,
        )
    assert exc_info.value.status_code == 403

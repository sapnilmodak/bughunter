"""``siorf_`` API keys authenticate CI calls, with least privilege and fail-closed checks."""

import asyncio
import hashlib
import json
import time

import pytest
from fastapi import HTTPException

from siorf.api.auth import dependencies
from siorf.storage import shared_db

KEY = "siorf_test-key"


class _DB:
    def __init__(self, record, user):
        self.record, self.user, self.updates = record, user, 0

    async def fetchone(self, query, params):
        if self.record and params[0] == hashlib.sha256(KEY.encode()).hexdigest():
            return self.record
        return None

    async def get_user(self, user_id):
        return self.user

    async def execute(self, query, params):
        self.updates += 1


class _Request:
    def __init__(self, path):
        self.url = type("U", (), {"path": path})()
        self.cookies = {}


class _Credentials:
    def __init__(self, token):
        self.credentials = token


def _auth(monkeypatch, path="/api/v1/ssdlc/w1/release-gate", record=None, user=None, revoked=False, token=KEY):
    base = {"key_id": "k1", "user_id": "u1", "created_at": time.time(), "expires_at": None,
            "permissions": json.dumps(["ssdlc:read", "users:delete"])}
    base.update(record or {})
    owner = {"user_id": "u1", "username": "ci", "role": "viewer", "active": True}
    owner.update(user or {})
    db = _DB(base, owner)

    async def is_revoked(user_id, iat):
        return revoked

    monkeypatch.setattr(shared_db, "shared_database", lambda: db)
    monkeypatch.setattr(dependencies, "_is_session_revoked", is_revoked)
    return asyncio.run(dependencies.get_current_user_dependency(_Request(path), _Credentials(token)))


def test_key_gets_only_permissions_the_owner_still_holds(monkeypatch):
    user = _auth(monkeypatch)
    assert user["permissions"] == ["ssdlc:read"]
    assert user["role"] == "api_key"
    assert user["user_id"] == "u1"


def test_admin_owned_key_does_not_become_admin(monkeypatch):
    user = _auth(monkeypatch, user={"role": "admin"}, record={"permissions": ["ssdlc:read"]})
    assert user["role"] == "api_key"
    assert user["permissions"] == ["ssdlc:read"]


@pytest.mark.parametrize("path", ["/api/v1/users", "/api/v1/ssdlc-other", "/api/v1/auth/change-password"])
def test_key_is_refused_outside_allowed_paths(monkeypatch, path):
    with pytest.raises(HTTPException) as exc:
        _auth(monkeypatch, path=path)
    assert exc.value.status_code == 403


@pytest.mark.parametrize("kwargs", [
    {"token": "siorf_wrong"},
    {"record": {"expires_at": time.time() - 1}},
    {"user": {"active": False}},
    {"revoked": True},
    {"record": {"permissions": "[]"}},
    {"record": {"permissions": "not json"}},
])
def test_invalid_keys_are_refused(monkeypatch, kwargs):
    with pytest.raises(HTTPException) as exc:
        _auth(monkeypatch, **kwargs)
    assert exc.value.status_code == 401

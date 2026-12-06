"""Bulk finding update is allow-listed (it must not bypass the justification / proof gates),
saved filters need findings:read, and a retest cannot name an unknown profile."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from siorf.api.auth.rbac import Permission
from siorf.api.routers import findings as fr

USER = {"user_id": "u1", "role": "operator"}


@pytest.fixture
def store(monkeypatch):
    data = [{"vulnerability": "xss", "endpoint": "https://t.test/", "severity": "high", "status": "open"}]
    writes = []

    async def get_findings(scan_id, **_):
        return [dict(item) for item in data]

    async def replace_findings(scan_id, findings, requesting_user=None):
        writes.append(findings)
        return True

    monkeypatch.setattr(fr, "scan_service", SimpleNamespace(get_findings=get_findings, replace_findings=replace_findings))

    class StatusDb:
        async def fetchone(self, *_):
            return None

        async def execute(self, *_):
            return None

    status_db = StatusDb()
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: status_db)
    return writes


async def _bulk(updates):
    return await fr.bulk_update_findings(fr.BulkUpdateRequest(finding_ids=["scan_1_0"], updates=updates), current_user=USER)


@pytest.mark.asyncio
@pytest.mark.parametrize("updates", [
    {"verified": True},
    {"poc_verified": True},
    {"proof": {"status": "confirmed"}},
    {"lifecycle": {"false_positive_reason": ""}},
    {"exploit_validation": {"confirmed": True}},
    {"status": "verified"},
    {"status": "false-positive"},
    {"status": "false_positive"},
    {"status": "accepted-risk"},
    {"status": "revoke_recommended"},
    {"status": "fixed", "verification_method": "automated_confirmed"},
    {"severity": "none-at-all"},
    {},
])
async def test_gated_or_unknown_fields_are_refused_and_nothing_is_written(store, updates):
    with pytest.raises(HTTPException) as err:
        await _bulk(updates)
    assert err.value.status_code == 400
    assert store == []


@pytest.mark.asyncio
async def test_allowed_fields_are_applied_with_lifecycle_and_fresh_proof(store):
    result = await _bulk({"status": "in_progress", "severity": "LOW"})
    assert result["updated_count"] == 1
    written = store[0][0]
    assert written["status"] == "in-progress" and written["severity"] == "low"
    assert written["lifecycle"]["status"] == "in-progress" and written["lifecycle"]["last_changed_by"] == "u1"
    assert written["proof"] and "verified" not in written


def test_listing_saved_filters_requires_findings_read():
    route = next(r for r in fr.router.routes if r.path.endswith("/findings/filters") and "GET" in r.methods)
    required = [
        cell.cell_contents
        for dep in route.dependant.dependencies
        for cell in (dep.call.__closure__ or ())
    ]
    assert Permission.FINDINGS_READ in required


@pytest.mark.asyncio
async def test_retest_with_unknown_profile_is_refused_before_the_finding_changes(store):
    with pytest.raises(HTTPException) as err:
        await fr.request_finding_retest("scan_1", 0, fr.FindingRetestRequest(profile="turbo"), current_user=USER)
    assert err.value.status_code == 422
    assert store == []

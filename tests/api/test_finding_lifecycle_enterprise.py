from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers import findings as findings_router


class FakeLifecycleDb:
    def __init__(self):
        self.status = None
        self.history = []

    async def fetchone(self, query, params=()):
        if "finding_statuses" in query and self.status:
            return self.status
        return None

    async def fetchall(self, query, params=()):
        if "finding_status_history" in query:
            return self.history
        return []

    async def execute(self, query, params=()):
        if "finding_statuses" in query and "INSERT" in query:
            self.status = {
                "finding_id": params[0],
                "scan_id": params[1],
                "status": params[2],
                "created_at": params[3],
                "updated_at": params[4],
                "created_by": params[5],
                "updated_by": params[6],
            }
        elif "finding_statuses" in query and "UPDATE" in query:
            self.status = {
                **(self.status or {}),
                "status": params[0],
                "updated_at": params[1],
                "updated_by": params[2],
                "finding_id": params[3],
            }
        elif "finding_status_history" in query:
            self.history.append({
                "finding_id": params[0],
                "status": params[1],
                "comment": params[2],
                "changed_by": params[3],
                "changed_at": params[4],
            })


def _finding():
    return {
        "vulnerability": "idor",
        "endpoint": "https://api.example.test/users/123",
        "method": "GET",
        "parameter": "user_id",
        "payload": "123",
        "severity": "high",
        "confidence": 0.8,
        "evidence": {"module_id": "api-security", "rule_id": "idor_candidate_routes"},
    }


def _scan(scan_id="scan-1"):
    return SimpleNamespace(job_id=scan_id, target="https://api.example.test", config={})


@pytest.fixture
def lifecycle_context(monkeypatch):
    db = FakeLifecycleDb()
    finding = _finding()
    fake_service = SimpleNamespace(
        get_finding=AsyncMock(return_value=finding),
        get_findings=AsyncMock(return_value=[dict(finding)]),
        replace_findings=AsyncMock(return_value=True),
        get_scan=AsyncMock(return_value=_scan()),
        create_scan=AsyncMock(return_value=(_scan("scan-retest"), False)),
    )
    monkeypatch.setattr(findings_router, "scan_service", fake_service)
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)
    return db, fake_service


@pytest.fixture
def lifecycle_list_context(monkeypatch):
    now = 2_000_000_000.0
    findings = [
        {
            **_finding(),
            "severity": "critical",
            "status": "triaged",
            "fingerprint": "fp-triaged",
            "lifecycle": {
                "status": "triaged",
                "fingerprint": "fp-triaged",
                "owner": "alice",
                "due_date": now - 100,
                "sla_policy": "critical-7d",
            },
        },
        {
            **_finding(),
            "severity": "high",
            "status": "accepted-risk",
            "fingerprint": "fp-risk",
            "lifecycle": {
                "status": "accepted-risk",
                "fingerprint": "fp-risk",
                "owner": "bob",
                "due_date": now - 200,
                "sla_policy": "exception",
                "risk_acceptance_reason": "Compensating control",
            },
        },
        {
            **_finding(),
            "severity": "medium",
            "status": "retest-needed",
            "fingerprint": "fp-retest",
            "lifecycle": {
                "status": "retest-needed",
                "fingerprint": "fp-retest",
                "owner": "alice",
                "due_date": now + 1000,
                "sla_policy": "medium-30d",
            },
        },
    ]
    fake_service = SimpleNamespace(
        list_scans=AsyncMock(return_value=([_scan()], 1)),
        get_scan=AsyncMock(return_value=_scan()),
        get_findings=AsyncMock(return_value=findings),
    )
    monkeypatch.setattr(findings_router, "scan_service", fake_service)
    monkeypatch.setattr(findings_router.time, "time", lambda: now)
    return fake_service


@pytest.mark.asyncio
async def test_accepted_risk_requires_reason(lifecycle_context):
    with pytest.raises(HTTPException) as exc_info:
        await findings_router.update_finding_status(
            "scan-1",
            0,
            findings_router.FindingStatusUpdate(status="accepted-risk"),
            current_user={"user_id": "analyst-1", "role": "operator"},
        )

    assert exc_info.value.status_code == 400


@pytest.mark.asyncio
async def test_false_positive_requires_reason(lifecycle_context):
    with pytest.raises(HTTPException) as exc_info:
        await findings_router.update_finding_status(
            "scan-1",
            0,
            findings_router.FindingStatusUpdate(status="false-positive"),
            current_user={"user_id": "analyst-1", "role": "operator"},
        )

    assert exc_info.value.status_code == 400


@pytest.mark.asyncio
async def test_update_status_persists_enterprise_lifecycle_metadata(lifecycle_context):
    _db, service = lifecycle_context

    result = await findings_router.update_finding_status(
        "scan-1",
        0,
        findings_router.FindingStatusUpdate(
            status="triaged",
            comment="Validated from evidence",
            owner="analyst-2",
            due_date=1893456000.0,
            sla_policy="critical-7d",
            tags=["api", "customer-data", "api"],
        ),
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert result["status"] == "triaged"
    assert result["fingerprint"]
    persisted = service.replace_findings.call_args.args[1][0]
    assert persisted["status"] == "triaged"
    assert persisted["fingerprint"] == result["fingerprint"]
    assert persisted["lifecycle"]["owner"] == "analyst-2"
    assert persisted["lifecycle"]["due_date"] == 1893456000.0
    assert persisted["lifecycle"]["sla_policy"] == "critical-7d"
    assert persisted["lifecycle"]["tags"] == ["api", "customer-data"]
    assert persisted["proof"]["status"] == "validated"


@pytest.mark.asyncio
async def test_get_proof_redacts_request_secrets(lifecycle_context):
    _db, service = lifecycle_context
    service.get_finding.return_value = {
        **_finding(),
        "request": {
            "method": "POST",
            "url": "https://api.example.test/users",
            "headers": {"Authorization": "Bearer secret-token"},
            "body": {"password": "cleartext", "name": "alice"},
        },
        "test_results": {"status_code": 200, "response_text": "ok"},
    }

    proof = await findings_router.get_finding_proof(
        "scan-1",
        0,
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert proof["evidence_type"] == "request_response"
    assert proof["redacted_request"]["headers"]["Authorization"] == "[REDACTED]"
    assert proof["redacted_request"]["body"]["password"] == "[REDACTED]"
    assert proof["redacted_request"]["body"]["name"] == "alice"


@pytest.mark.asyncio
async def test_replay_bundle_uses_standard_proof(lifecycle_context):
    _db, service = lifecycle_context
    service.get_finding.return_value = {
        **_finding(),
        "test_results": {"status_code": 403, "response_text": "blocked"},
    }

    bundle = await findings_router.get_finding_replay_bundle(
        "scan-1",
        0,
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert bundle["bundle_id"] == "replay-scan-1-0"
    assert bundle["redaction_applied"] is True
    assert bundle["steps"][0]["request"]["url"] == "https://api.example.test/users/123"


@pytest.mark.asyncio
async def test_request_retest_persists_lifecycle_and_starts_scan(lifecycle_context):
    _db, service = lifecycle_context

    result = await findings_router.request_finding_retest(
        "scan-1",
        0,
        findings_router.FindingRetestRequest(reason="Fix merged"),
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert result["status"] == "retest-needed"
    assert result["retest_scan_id"] == "scan-retest"
    persisted = service.replace_findings.call_args.args[1][0]
    assert persisted["status"] == "retest-needed"
    assert persisted["lifecycle"]["retest_requested_at"]
    assert persisted["lifecycle"]["last_retest_scan_id"] == "scan-retest"
    assert persisted["lifecycle"]["retest_history"][-1]["scan_id"] == "scan-retest"
    assert persisted["lifecycle"]["retest_history"][-1]["result"] == "started"
    assert persisted["proof"]["finding_id"] == "scan-1_0"
    assert persisted["proof"]["retest_history"][-1]["scan_id"] == "scan-retest"


@pytest.mark.asyncio
async def test_verify_finding_persists_verified_status(lifecycle_context):
    _db, service = lifecycle_context

    result = await findings_router.verify_finding(
        "scan-1",
        0,
        verified=True,
        notes="Retest passed",
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert result["verified"] is True
    persisted = service.replace_findings.call_args.args[1][0]
    assert persisted["verified"] is True
    assert persisted["status"] == "verified"
    assert persisted["lifecycle"]["status"] == "verified"
    assert persisted["proof"]["status"] == "validated"


@pytest.mark.asyncio
async def test_verify_false_positive_tracks_noise_reason(lifecycle_context):
    _db, service = lifecycle_context

    result = await findings_router.verify_finding(
        "scan-1",
        0,
        verified=False,
        notes="Response came from the global error handler",
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert result["verified"] is False
    persisted = service.replace_findings.call_args.args[1][0]
    assert persisted["status"] == "false-positive"
    assert persisted["lifecycle"]["false_positive_reason"] == "Response came from the global error handler"
    assert persisted["proof"]["false_positive_reason"] == "Response came from the global error handler"


@pytest.mark.asyncio
async def test_get_status_returns_lifecycle_payload(lifecycle_context):
    db, service = lifecycle_context
    finding = dict(_finding())
    finding["status"] = "retest-needed"
    finding["fingerprint"] = "stable-fingerprint"
    finding["lifecycle"] = {
        "fingerprint": "stable-fingerprint",
        "status": "retest-needed",
        "owner": "analyst-2",
        "due_date": 1893456000.0,
    }
    service.get_finding.return_value = finding
    db.status = {
        "finding_id": "scan-1_0",
        "scan_id": "scan-1",
        "status": "retest-needed",
        "updated_at": 10.0,
        "updated_by": "analyst-1",
    }

    result = await findings_router.get_finding_status(
        "scan-1",
        0,
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert result["current_status"] == "retest-needed"
    assert result["fingerprint"] == "stable-fingerprint"
    assert result["lifecycle"]["owner"] == "analyst-2"
    assert result["lifecycle"]["due_date"] == 1893456000.0


@pytest.mark.asyncio
async def test_get_all_findings_filters_by_lifecycle_status_owner_and_overdue(lifecycle_list_context):
    triaged = await findings_router.get_all_findings(
        severity=None,
        type=None,
        scan_id=None,
        status="triaged",
        owner="alice",
        sla_policy=None,
        fingerprint=None,
        due_before=None,
        due_after=None,
        overdue_only=True,
        date_from=None,
        date_to=None,
        confidence_min=None,
        confidence_max=None,
        endpoint_pattern=None,
        parameter_pattern=None,
        limit=50,
        offset=0,
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert len(triaged) == 1
    assert triaged[0].status == "triaged"
    assert triaged[0].owner == "alice"
    assert triaged[0].fingerprint == "fp-triaged"


@pytest.mark.asyncio
async def test_lifecycle_summary_counts_enterprise_buckets(lifecycle_list_context):
    summary = await findings_router.get_lifecycle_summary(
        current_user={"user_id": "analyst-1", "role": "operator"},
    )

    assert summary["total"] == 3
    assert summary["by_status"]["triaged"] == 1
    assert summary["by_status"]["accepted-risk"] == 1
    assert summary["by_owner"]["alice"] == 2
    assert summary["accepted_risk"] == 1
    assert summary["retest_needed"] == 1
    assert summary["overdue"] == 1

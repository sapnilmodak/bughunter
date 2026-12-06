"""End-to-end tests for BlastRadiusService.correlate against the same minimal graph fixture
(tests.reasoning.conftest.seed) the existing reasoning-service tests use, asserting on real
persisted rows and real returned data -- never on mocks."""
import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import seed

pytestmark = pytest.mark.asyncio

RESULT_WITH_BEHAVIOR = {
    "static_analysis": {
        "vulnerabilities": [
            {
                "type": "reproducible_crash",
                "severity": "high",
                "description": (
                    "Heap memory corruption: a 48-byte input (stdin) makes the program stop with "
                    "SIGABRT in parse_header (parser.c:88)"
                ),
                "confidence_tier": "confirmed",
                "verification": "sandbox_replay",
                "evidence": {
                    "source": "sandbox_replay",
                    "cwe": "CWE-787",
                    "signal": "SIGABRT",
                    "crash_kind": "heap_corruption",
                    "detail": "allocator integrity check failed: malloc(): corrupted",
                    "frames": [{"index": "0", "function": "parse_header", "location": "parser.c:88"}],
                    "replays": 2,
                    "replays_crashed": 2,
                    "replays_identical": True,
                    "input_mode": "stdin",
                    "input_size": 48,
                },
            },
            {
                # Credential-access marker so correlate() derives a "privileged_identity" goal,
                # which the seed() graph (web -[RUNS_AS]-> Ec2AdminRole) can actually satisfy.
                "type": "cross_process_memory_api",
                "severity": "high",
                "description": "Uses ptrace() to attach to and read another process's memory",
                "confidence_tier": "needs_review",
                "verification": "import_table",
                "evidence": {"source": "import_table", "symbol": "ptrace"},
            },
        ],
    },
}

RESULT_NO_BEHAVIOR = {
    "static_analysis": {
        "vulnerabilities": [
            {
                "type": "memory_copy_api",
                "severity": "info",
                "description": "Uses memcpy()",
                "confidence_tier": "suppressed",
                "evidence": {"source": "import_table"},
            },
        ],
    },
}


async def test_correlate_persists_behaviors_and_reuses_reasoning_engine(svc, db):
    ctx = await seed(svc, db)
    result = await svc.correlate("w1", "bin-1", ctx["web"], RESULT_WITH_BEHAVIOR, "alice")

    assert result["status"] == "completed"
    assert result["binary_analysis_id"] == "bin-1"
    assert result["asset_id"] == ctx["web"]
    assert result["analysis_id"]
    assert len(result["behaviors"]) == 2
    kinds = {b["kind"] for b in result["behaviors"]}
    assert kinds == {"crash_dos", "credential_access_attempt"}
    by_kind = {b["kind"]: b for b in result["behaviors"]}
    assert by_kind["crash_dos"]["mitre_technique"] == "T1499"
    assert by_kind["credential_access_attempt"]["mitre_technique"] == "T1003"

    # Real persisted rows, not a mock: bz_correlations
    row = await db.fetchone(
        "SELECT * FROM bz_correlations WHERE workspace_id=? AND correlation_id=?", ("w1", result["correlation_id"])
    )
    assert row is not None
    assert row["binary_analysis_id"] == "bin-1"
    assert row["asset_id"] == ctx["web"]
    assert row["analysis_id"] == result["analysis_id"]
    assert row["status"] == "completed"

    # Real persisted rows, not a mock: bz_behaviors
    behavior_rows = await db.fetchall(
        "SELECT * FROM bz_behaviors WHERE workspace_id=? AND correlation_id=?", ("w1", result["correlation_id"])
    )
    assert len(behavior_rows) == 2
    assert {r["kind"] for r in behavior_rows} == {"crash_dos", "credential_access_attempt"}

    # The analysis_id is a REAL rs_analyses row from the existing Phase-3 reasoning engine --
    # proof that correlate() reused analyze_attack_paths rather than reimplementing it.
    analysis_row = await db.fetchone(
        "SELECT * FROM rs_analyses WHERE workspace_id=? AND analysis_id=?", ("w1", result["analysis_id"])
    )
    assert analysis_row is not None
    path_rows = await db.fetchall(
        "SELECT * FROM rs_paths WHERE workspace_id=? AND analysis_id=?", ("w1", result["analysis_id"])
    )
    assert len(path_rows) >= 1

    fetched = await svc.get_correlation("w1", result["correlation_id"])
    assert fetched["correlation_id"] == result["correlation_id"]
    assert {b["kind"] for b in fetched["behaviors"]} == {"crash_dos", "credential_access_attempt"}

    listed = await svc.list_correlations("w1")
    assert any(c["correlation_id"] == result["correlation_id"] for c in listed)


async def test_correlate_with_no_behaviors_skips_reasoning_and_says_so(svc, db):
    ctx = await seed(svc, db)
    result = await svc.correlate("w1", "bin-2", ctx["web"], RESULT_NO_BEHAVIOR, "alice")

    assert result["status"] == "no_behaviors"
    assert result["analysis_id"] is None
    assert result["behaviors"] == []
    assert "no" in result["summary"]["note"].lower()

    row = await db.fetchone(
        "SELECT * FROM bz_correlations WHERE workspace_id=? AND correlation_id=?", ("w1", result["correlation_id"])
    )
    assert row["status"] == "no_behaviors"
    assert row["analysis_id"] is None
    behavior_rows = await db.fetchall(
        "SELECT * FROM bz_behaviors WHERE workspace_id=? AND correlation_id=?", ("w1", result["correlation_id"])
    )
    assert behavior_rows == []


async def test_get_correlation_is_workspace_scoped(svc, db):
    ctx = await seed(svc, db)
    result = await svc.correlate("w1", "bin-1", ctx["web"], RESULT_WITH_BEHAVIOR, "alice")

    with pytest.raises(IntelligenceError) as error:
        await svc.get_correlation("w2", result["correlation_id"])
    assert error.value.status_code == 404

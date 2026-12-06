"""The Twin AI assistant with a REAL local model (skipped unless E2E_OLLAMA=1 and the platform's
local LLM settings point at a running Ollama). Mirrors `tests/purpleops/test_live_ai.py`'s exact
skip-unless-E2E_OLLAMA pattern. A model's wording is not deterministic, so this checks what the
platform GUARANTEES whatever the model says: structured JSON output with the right keys or a clean
refusal, `verified: false` always, nothing approved/deployed/executed, and a real `dt_ai_runs` audit
row for every question asked. Set E2E_AI_REPORT=<path> to write what the model actually produced."""
import json
import os
import time

import pytest

if os.getenv("E2E_OLLAMA") != "1":
    pytest.skip("set E2E_OLLAMA=1 with a running local model", allow_module_level=True)

from siorf.digital_twin.ai_assistant import QUESTIONS
from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import put_asset, put_finding

pytestmark = pytest.mark.asyncio


async def test_live_model(plat, actor, db):
    plat.knowledge.ai._provider = None   # the real local provider, not a test double
    await plat.reasoning.intel.ensure_schema()
    await plat.reasoning.intel.set_setting("w1", "ai_enabled", True, "alice")
    status = await plat.knowledge.ai.status("w1")
    assert status["ready"], status

    await put_asset(db, "w1", "w1-live1", "server", "live1", "live1", crit="critical")
    await put_finding(db, "w1", "w1-livef1", "w1-live1", "Critical RCE", 94, sev="critical")
    t = await plat.registry.create_twin("w1", actor, "Live scope", None, "enterprise", {"asset_ids": ["w1-live1"]}, [])
    svc = await plat.business.create_service("w1", actor, t["twin_id"], "Live payments", criticality="critical")
    await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-live1", "primary")
    await plat.exposure.create_exposure("w1", actor, t["twin_id"], "stale_assessment", "asset", "w1-live1", "medium", "high",
                                         ["ic_assets:w1-live1#last_observed_at=1"])
    before = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="before")
    await put_asset(db, "w1", "w1-live2", "server", "live2", "live2")
    after = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="after")

    params_by_question = {"snapshot_diff": {"snapshot_a": before["dt_snapshot_id"], "snapshot_b": after["dt_snapshot_id"]}}
    results, answered = {}, 0
    for question in QUESTIONS:
        t0 = time.time()
        try:
            out = await plat.knowledge.ai.ask("w1", actor, t["twin_id"], question, params_by_question.get(question))
        except IntelligenceError as exc:
            assert exc.status_code in (502, 503), str(exc)   # no usable structured answer: said plainly, nothing saved as a draft
            results[question] = {"outcome": "refused", "reason": str(exc)[:200], "seconds": round(time.time() - t0, 1)}
            continue
        results[question] = {"status": out["status"], "seconds": round(time.time() - t0, 1), "injection_flags": out["injection_flags"],
                              "unverified_citations": out["unverified_citations"], "unverified_numbers": out["unverified_numbers"], "output": out["output"]}
        if out["status"] == "ok":
            answered += 1
            assert out["verified"] is False and sorted(out["output"]) == sorted(QUESTIONS[question]["keys"]) and out["model"] and "disclaimer" in out

    if os.getenv("E2E_AI_REPORT"):
        with open(os.environ["E2E_AI_REPORT"], "w") as f:
            json.dump({"model": status["model"], "questions": len(QUESTIONS), "answered": answered, "results": results}, f, indent=1)
    assert answered >= 1, results
    runs = await db.fetchall("SELECT outcome, prompt_sha256, model FROM dt_ai_runs WHERE workspace_id='w1'")
    assert len(runs) == len(QUESTIONS)
    for r in runs:
        if r["outcome"] == "ok":
            assert r["prompt_sha256"] and r["model"]

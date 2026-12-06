"""Phase 2/3 attack-path overlay and Phase 4E evidence integrity on purple team results. The graph is seeded from the Phase 3 test fixtures (synthetic)."""
import pytest

from siorf.evidence_intel.anchor import DirAnchor
from siorf.evidence_intel.service import EvidenceIntelService
from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.platform import PurplePlatform
from siorf.reasoning.service import ReasoningService
from tests.campaigns.conftest import ADMIN, make_active
from tests.intelligence.helpers import AuditSink
from tests.purpleops.test_workflow import event, run, scenario, send
from tests.reasoning.conftest import seed

pytestmark = pytest.mark.asyncio


async def build(db, svc, clock, source):
    p = PurplePlatform(db, campaigns=svc, reasoning=ReasoningService(db, audit=AuditSink()), attack=AttackIntelligenceService(db, source=source, clock=clock), clock=clock)
    await p.ensure_schema()
    await p.attack.sync(ADMIN, "enterprise-attack")
    return p


async def test_evidence_has_a_signed_manifest_and_verifies(db, svc, clock, source, tmp_path):
    p = await build(db, svc, clock, source)

    class E:
        pass
    e = E()
    e.p, e.clock = p, clock
    e.cid = (await make_active(svc, clock))["campaign_id"]
    e.control = (await p.controls.create("w1", ADMIN, {"name": "siem", "category": "siem", "vendor": "v", "product": "p"}))["control_id"]
    e.src = (await p.telemetry.create_source("w1", ADMIN, "s", "generic", control_id=e.control))["source_id"]
    v = await run(e, await scenario(e))
    await send(e, event(e))
    done = await p.validations.evaluate("w1", ADMIN, v["validation_id"], close_window=True)
    aid = done["evidence_artifact_id"]
    ei = EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor")))
    await ei.ensure_schema()
    m = await db.fetchone("SELECT at_ingestion FROM ei_manifests WHERE workspace_id='w1' AND artifact_id=?", (aid,))
    assert m and m["at_ingestion"] == 1, "a manifest is signed the moment purple team evidence is stored"
    await ei.create_checkpoint("w1", ADMIN)
    check = await ei.verify_integrity("w1", ADMIN, aid)
    assert check["checks"]["digest"]["ok"] and check["checks"]["manifest_signature"]["ok"] and check["checks"]["custody_chain"]["ok"] and check["checks"]["checkpoint"]["ok"], check
    await p.validations.evaluate("w1", ADMIN, v["validation_id"])                       # re-evaluation adds a version, it never rewrites
    versions = (await svc.get_artifact("w1", aid, ADMIN))["versions"]
    assert len(versions) == 2 and versions[0]["sha256"] != versions[1]["sha256"]


async def test_attack_path_overlay_never_claims_a_path_is_blocked(db, svc, clock, source):
    p = await build(db, svc, clock, source)
    reasoning = p.graph.reasoning
    ids = await seed(reasoning, db)
    a = await reasoning.analyze_attack_paths("w1", {"type": "external"}, None, None, "alice")
    paths = await reasoning.list_paths("w1", a["analysis_id"])
    assert paths["items"]
    overlay = await p.graph.analysis("w1", a["analysis_id"])
    assert overlay["total_paths"] == paths["total"] and sum(overlay["counts"].values()) == overlay["classified"]
    assert overlay["counts"]["validated_coverage"] == 0, "no validation exists"
    control = await p.controls.create("w1", ADMIN, {"name": "edr", "category": "edr", "vendor": "v", "product": "p"})
    await p.controls.set_assets("w1", ADMIN, control["control_id"], [ids["web"]], [])
    await p.rules.create("w1", ADMIN, "r", "opensearch", "a:b", {"techniques": ["T9001"]})
    one = await p.graph.path("w1", a["analysis_id"], paths["items"][0]["path_id"])
    assert any(s["asset_id"] == ids["web"] and s["controls"] for s in one["steps"]), one["steps"]
    assert one["classification"] != "validated_coverage" and "does not make a path impossible" in one["note"]
    asset = await p.graph.asset("w1", ids["web"])
    assert asset["controls"][0]["name"] == "edr" and asset["validations"] == []
    with pytest.raises(IntelligenceError) as x:
        await p.graph.path("w2", a["analysis_id"], paths["items"][0]["path_id"])
    assert x.value.status_code == 404

"""Phase 1 completion: governance (tenancy/checkpoints/DQ/views/settings/merges), correlation, risk, graph extensions."""
import pytest

from siorf.intelligence.errors import IntelligenceError
from siorf.intelligence.records import AssetIn, EvidenceIn, FindingIn, RelationshipIn, asset_ref, finding_ref
from siorf.intelligence.risk import POLICY_V1, score_factors, validate_policy
from tests.intelligence.helpers import FakeAdapter, rec

pytestmark = pytest.mark.asyncio


def finding(asset_key, fp, engine="dast", sev="high", cves=(), cwe=(), title="Issue", atype="url", conf="high", ver="confirmed"):
    return FindingIn(asset=asset_ref(atype, asset_key), category="vuln", title=title, severity=sev, confidence=conf, verification=ver,
                     fingerprint=fp, source_engine=engine, observed_at=200.0,
                     refs=[("CVE", c) for c in cves] + [("CWE", c) for c in cwe], evidence=[EvidenceIn("note", {"fp": fp})])


def asset(atype, key, name=None):
    return AssetIn(atype, key, name or key, 200.0, identifiers=[(atype, key)])


async def load(svc, records, ws="w1"):
    b = await svc.ingest(FakeAdapter(records), ws, "alice", {})
    assert b["status"] == "completed", b
    return b


# ------------------------------------------------------------------ pure risk maths
def test_score_excludes_missing_factors_and_reports_completeness():
    c = score_factors(POLICY_V1, {"severity": "high"})
    assert c["score"] == 75.0                      # only severity available -> its own normalised value, NOT diluted by zeros
    assert c["completeness"] == pytest.approx(0.35)
    assert sum(1 for r in c["rows"] if r["missing"]) == 5


def test_score_sums_contributions_and_never_treats_missing_as_zero():
    c = score_factors(POLICY_V1, {"severity": "critical", "cvss": 9.0, "verification": "confirmed"})
    assert round(sum(r["contribution"] for r in c["rows"] if not r["missing"]), 1) == pytest.approx(c["score"], abs=0.1)
    low = score_factors(POLICY_V1, {"severity": "critical", "cvss": 9.0, "verification": "failed_verification"})
    assert low["score"] < c["score"]


def test_nothing_known_is_unscored_not_zero():
    c = score_factors(POLICY_V1, {})
    assert c["score"] is None and c["level"] == "unscored"


def test_policy_validation_rejects_bad_definitions():
    bad = {**POLICY_V1, "levels": [{"min": 10, "level": "x"}]}
    with pytest.raises(IntelligenceError):
        validate_policy(bad)
    with pytest.raises(IntelligenceError):
        validate_policy({"factors": {"a": {"weight": 2, "basis": "x", "map": {}}}, "levels": POLICY_V1["levels"], "min_completeness_for_final": 0.5, "asset": POLICY_V1["asset"]})
    validate_policy(POLICY_V1)


# ------------------------------------------------------------------ risk persistence
async def test_risk_assessment_is_explainable_versioned_and_idempotent(svc):
    # unverified + unspecified confidence are MISSING factors, so completeness (severity only = 35%) is below the 50% policy minimum
    await load(svc, [rec("1", assets=[asset("url", "https://a.example.com/")], findings=[finding("https://a.example.com/", "fp1", conf="unspecified", ver="unverified")])])
    out = await svc.recalculate_workspace("w1")
    assert out["findings_scored"] == 1
    items = (await svc.list_risks("w1", "finding"))["items"]
    r = await svc.get_risk("w1", items[0]["assessment_id"])
    assert r["policy_version"] == 1 and r["score"] is not None
    assert any(f["missing"] and f["factor"] == "asset_criticality" for f in r["factors"])
    assert "MISSING" in r["explanation"] and r["provisional"] is True
    again = await svc.recalculate_workspace("w1")
    assert again["findings_changed"] == 0 and again["assets_changed"] == 0          # same inputs -> no new history rows
    assert len(await svc.risk_history("w1", "finding", items[0]["entity_id"])) == 1


async def test_criticality_change_rescored_with_history(svc, audit):
    await load(svc, [rec("1", assets=[asset("url", "https://a.example.com/")], findings=[finding("https://a.example.com/", "fp1")])])
    await svc.recalculate_workspace("w1")
    a = (await svc.list_assets("w1"))["items"][0]
    fid = (await svc.list_findings("w1"))["items"][0]["finding_id"]
    await svc.set_asset_criticality("w1", a["asset_id"], "critical", "alice")
    hist = await svc.risk_history("w1", "finding", fid)
    assert len(hist) == 2 and sum(h["is_current"] for h in hist) == 1
    assert hist[0]["score"] > hist[1]["score"]
    assert any(e[1] == "intelligence.asset.criticality" for e in audit.entries)
    with pytest.raises(IntelligenceError):
        await svc.set_asset_criticality("w1", a["asset_id"], "bogus", "alice")
    with pytest.raises(IntelligenceError):
        await svc.set_asset_criticality("w2", a["asset_id"], "low", "alice")          # other tenant: not found


async def test_resolved_finding_not_scored_and_policy_versioning(svc):
    await load(svc, [rec("1", assets=[asset("url", "https://a.example.com/")], findings=[finding("https://a.example.com/", "fp1")])])
    fid = (await svc.list_findings("w1"))["items"][0]["finding_id"]
    await svc.transition_finding("w1", fid, "false_positive", "alice", "not real", None)
    r = await svc.recalculate_finding("w1", fid)
    assert r["level"] == "resolved" and r["score"] is None
    p = {**POLICY_V1, "factors": {**POLICY_V1["factors"], "severity": {**POLICY_V1["factors"]["severity"], "weight": 0.9}}}
    v = await svc.create_policy(p, "heavier severity", "alice")
    assert v["policy_version"] == 2 and (await svc.active_policy())[0] == 1          # creating never activates
    await svc.activate_policy(2, "alice")
    assert (await svc.active_policy())[0] == 2
    with pytest.raises(IntelligenceError):
        await svc.activate_policy(99, "alice")


async def test_risk_event_consumer_scores_new_findings(svc):
    await load(svc, [rec("1", assets=[asset("url", "https://a.example.com/")], findings=[finding("https://a.example.com/", "fp1")])])
    res = await svc.dispatch_events({"finding.created": svc.on_risk_event, "finding.updated": svc.on_risk_event, "asset.updated": svc.on_risk_event})
    assert res["processed"] >= 1 and res["dead"] == 0
    assert (await svc.list_risks("w1", "finding"))["total"] == 1 and (await svc.list_risks("w1", "asset"))["total"] == 1


async def test_risk_is_tenant_isolated(svc):
    await load(svc, [rec("1", assets=[asset("url", "https://a.example.com/")], findings=[finding("https://a.example.com/", "fp1")])])
    await svc.recalculate_workspace("w1")
    assert (await svc.list_risks("w2"))["total"] == 0
    aid = (await svc.list_risks("w1"))["items"][0]["assessment_id"]
    with pytest.raises(IntelligenceError):
        await svc.get_risk("w2", aid)


# ------------------------------------------------------------------ correlation
async def test_shared_cve_correlation_is_inferred_explained_and_reviewable(svc):
    await load(svc, [
        rec("1", assets=[asset("url", "https://a.example.com/")], findings=[finding("https://a.example.com/", "fp1", cves=["CVE-2024-0001"])]),
        rec("2", assets=[asset("url", "https://b.example.com/")], findings=[finding("https://b.example.com/", "fp2", engine="sast", cves=["CVE-2024-0001"])]),
        rec("3", assets=[asset("url", "https://c.example.com/")], findings=[finding("https://c.example.com/", "fp3", cves=["CVE-2024-9999"])]),
    ])
    out = await svc.run_correlation("w1")
    groups = (await svc.list_correlations("w1", rule_id="shared-cve"))["items"]
    assert len(groups) == 1 and groups[0]["status"] == "suggested" and groups[0]["confidence"] == pytest.approx(0.95)
    g = await svc.get_correlation("w1", groups[0]["group_id"])
    assert len([m for m in g["members"] if m["entity_kind"] == "finding"]) == 2 and "CVE-2024-0001" in str(g["explanation"]) and g["explanation"]["match"] == "exact identifier"
    again = await svc.run_correlation("w1")
    assert again["created"] == 0                                                # idempotent
    with pytest.raises(IntelligenceError):
        await svc.review_correlation("w1", g["group_id"], "reject", "alice", None)   # rejection needs a reason
    done = await svc.review_correlation("w1", g["group_id"], "confirm", "alice", "same advisory")
    assert done["status"] == "confirmed"
    await svc.run_correlation("w1")
    assert (await svc.get_correlation("w1", g["group_id"]))["status"] == "confirmed"   # a re-run never overwrites a human decision
    assert (await svc.list_correlations("w2"))["total"] == 0


# ------------------------------------------------------------------ merge workflow
async def test_merge_suggestion_approve_reverse(svc):
    await load(svc, [rec("1", assets=[asset("subdomain", "app.example.com"), asset("hostname", "app.example.com")])])
    assert (await svc.suggest_merges("w1"))["created"] == 1
    assert (await svc.suggest_merges("w1"))["created"] == 0
    m = (await svc.list_merges("w1"))["items"][0]
    assert m["status"] == "suggested" and (await svc.list_assets("w1"))["total"] == 2          # a suggestion changes nothing
    with pytest.raises(IntelligenceError):
        await svc.decide_merge("w1", m["merge_id"], "approve", "alice", "")                   # comment required
    await svc.decide_merge("w1", m["merge_id"], "approve", "alice", "same host")
    assert (await svc.list_assets("w1"))["total"] == 1
    assert len(await svc.asset_group("w1", m["primary_id"])) == 2
    await svc.decide_merge("w1", m["merge_id"], "reverse", "alice", "wrong")
    assert (await svc.list_assets("w1"))["total"] == 2                                           # fully reversible, nothing deleted
    with pytest.raises(IntelligenceError):
        await svc.decide_merge("w2", m["merge_id"], "approve", "alice", "x")


# ------------------------------------------------------------------ graph
async def test_graph_paths_search_history_and_tenant_scope(svc):
    rel = lambda a, b: RelationshipIn("RESOLVES_TO", asset_ref("hostname", a), asset_ref("ip_address", b), "observed", 200.0)
    await load(svc, [rec("1", assets=[asset("hostname", "a.example.com"), asset("ip_address", "10.0.0.1"), asset("hostname", "b.example.com")], relationships=[rel("a.example.com", "10.0.0.1"), rel("b.example.com", "10.0.0.1")])])
    ids = {n["label"]: n["id"] for n in await svc.search_nodes("w1", "example.com")}
    p = await svc.find_paths("w1", ids["a.example.com"], ids["b.example.com"])
    assert p["found"] and p["hops"] == 2 and p["weakest_confidence"] == pytest.approx(0.8)
    none = await svc.find_paths("w1", ids["a.example.com"], ids["b.example.com"], max_depth=1)
    assert none["found"] is False and "not proof" in none["note"]
    h = await svc.relationship_history("w1", p["edges"][0]["rel_id"])
    assert h["observation_count"] == 1 and h["observations"][0]["source_engine"] == "fake"
    q = await svc.graph_query("w1", rel_types=["RESOLVES_TO"], min_confidence=0.5)
    assert len(q["edges"]) == 2 and not q["truncated"]
    assert (await svc.graph_query("w1", min_confidence=0.99))["edges"] == []
    with pytest.raises(IntelligenceError):
        await svc.find_paths("w2", ids["a.example.com"], ids["b.example.com"])
    assert await svc.search_nodes("w2", "example.com") == []
    with pytest.raises(IntelligenceError):
        await svc.search_nodes("w1", "a")


# ------------------------------------------------------------------ governance
async def test_source_ownership_blocks_second_workspace_until_released(svc, audit):
    await svc.assign_source("w1", "sast_scans", "alice")
    with pytest.raises(IntelligenceError) as e:
        await svc.assign_source("w2", "sast_scans", "bob")
    assert e.value.status_code == 409
    await svc.assign_source("w2", "sast_scans", "admin", force=True)
    assert await svc.source_owner("sast_scans") == "w2"
    with pytest.raises(IntelligenceError):
        await svc.release_source("w1", "sast_scans", "alice")
    await svc.release_source("w2", "sast_scans", "bob")
    assert await svc.source_owner("sast_scans") is None
    assert [e[1] for e in audit.entries].count("intelligence.source.assign") == 2


async def test_ingestion_enforces_single_owner_and_resumes_from_checkpoint(svc, db):
    from siorf.intelligence.adapters import ADAPTERS
    from tests.intelligence.helpers import add_asm
    asm = ADAPTERS["asm-assets"]
    await add_asm(db, "domain", "example.com", updated=100.0)
    b = await svc.ingest(asm, "w1", "alice", {})
    assert b["status"] == "failed" and "not assigned" in b["errors"][0]["error"]                  # nobody owns it yet: refused
    await svc.assign_source("w1", "asm_assets", "alice")
    b = await svc.ingest(asm, "w1", "alice", {})                                                    # explicit assignment: no per-run flag needed
    assert b["status"] == "completed" and b["counts"]["records_ok"] == 1
    other = await svc.ingest(asm, "w2", "bob", {"assign_unscoped": True})                           # the flag never takes an owned table
    assert other["status"] == "failed" and "owned by another workspace" in other["errors"][0]["error"]
    assert (await svc.list_assets("w2"))["total"] == 0
    assert await svc.get_checkpoint("w1", "asm-assets") > 0
    again = await svc.ingest(asm, "w1", "alice", {"resume": True})
    assert again["counts"]["records_ok"] == 0                                                       # nothing changed since the checkpoint
    await add_asm(db, "domain", "new.example.com", updated=9e9)
    assert (await svc.ingest(asm, "w1", "alice", {"resume": True}))["counts"]["records_ok"] == 1


async def test_checkpoint_only_moves_forward_and_resets(svc):
    await svc.set_checkpoint("w1", "asm-assets", 100.0, "b1")
    await svc.set_checkpoint("w1", "asm-assets", 50.0, "b2")
    assert await svc.get_checkpoint("w1", "asm-assets") == 100.0
    await svc.reset_checkpoint("w1", "asm-assets", "alice")
    assert await svc.get_checkpoint("w1", "asm-assets") == 0.0


async def test_dq_issues_persist_resolve_and_reopen(svc):
    await load(svc, [rec("1", assets=[AssetIn("url", "https://x.example.com/", "x", 200.0)])])      # no identifiers -> DQ issue
    s = await svc.sync_dq_issues("w1")
    assert s["detected"] >= 1
    issue = (await svc.list_dq_issues("w1", status="open"))["items"][0]
    with pytest.raises(IntelligenceError):
        await svc.resolve_dq_issue("w1", issue["issue_id"], "resolved", "alice", " ")
    done = await svc.resolve_dq_issue("w1", issue["issue_id"], "wont_fix", "alice", "accepted")
    assert done["status"] == "wont_fix"
    await svc.sync_dq_issues("w1")
    assert (await svc.db.fetchone("SELECT status FROM ic_dq_issues WHERE issue_id=?", (issue["issue_id"],)))["status"] == "wont_fix"
    assert (await svc.list_dq_issues("w2"))["total"] == 0


async def test_views_and_settings_validation(svc):
    v = await svc.save_view("w1", "alice", "assets", "My view", {"filters": {"asset_type": "url"}, "password": "hunter2hunter2"})
    assert (await svc.list_views("w1", "alice", "assets"))[0]["name"] == "My view"
    assert "hunter2" not in str(await svc.list_views("w1", "alice", "assets"))                        # secrets redacted before storage
    with pytest.raises(IntelligenceError):
        await svc.save_view("w1", "alice", "nonsense", "x", {})
    assert (await svc.list_views("w1", "bob", "assets")) == []                                          # private to owner unless shared
    await svc.delete_view("w1", "alice", v["view_id"])
    assert (await svc.set_setting("w1", "stale_asset_days", 45, "alice"))
    with pytest.raises(IntelligenceError):
        await svc.set_setting("w1", "stale_asset_days", 0, "alice")
    with pytest.raises(IntelligenceError):
        await svc.set_setting("w1", "unknown_key", 1, "alice")

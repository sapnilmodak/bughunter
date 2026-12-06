from siorf.reasoning import rules as R
from siorf.reasoning.engine import discover, reverify
from siorf.reasoning.graph import UnifiedGraph, apply_changes
from tests.reasoning.fixtures import NOW, ROLE_ADMIN, scenario

ENTRY = {"type": "external"}


def run(g, **kw):
    return discover(g, R.baseline_rules(), kw.pop("entry", ENTRY), **kw)


def admin_paths(res):
    return [p for p in res["paths"] if p["goal"].get("capability") == "aws.admin" and p["goal"].get("identity") == ROLE_ADMIN]


def test_chain_found_but_not_validated():
    res = run(scenario())
    ps = admin_paths(res)
    assert ps, [p["goal"]["label"] for p in res["paths"]]
    p = ps[0]
    kinds = [s["kind"] for s in p["steps"]]
    assert kinds[:3] == ["network", "vuln", "pivot"] or kinds[:2] == ["network", "vuln"]
    assert p["path_status"] in ("CONDITIONAL", "NEEDS_EVIDENCE")
    assert p["assessment"]["logical_feasibility"] != "established"


def test_confirmed_finding_still_conditional_because_of_credentials():
    p = admin_paths(run(scenario(verification="confirmed")))[0]
    assert p["path_status"] == "CONDITIONAL"
    assert any(pr["kind"] == "workload_credentials_accessible" and pr["status"] == "CONDITIONAL" for s in p["steps"] for pr in s["preconditions"])


def test_false_positive_finding_breaks_path():
    res = run(scenario(lifecycle="false_positive"))
    assert not admin_paths(res)
    assert any("false positive" in w for n in res["not_traversable"] for w in n["why"])


def test_decoy_xss_not_a_step():
    for p in run(scenario())["paths"]:
        assert all(s["refs"].get("finding_id") != "f2" for s in p["steps"])


def test_inferred_relationship_is_conditional():
    p = admin_paths(run(scenario(rels_status="inferred")))[0]
    assert p["steps"][0]["state_class"] in ("LOGICALLY_DERIVED", "CONDITIONAL")


def test_deterministic_and_snapshot_roundtrip():
    g = scenario()
    a = run(g)
    g2 = UnifiedGraph.unpack(g.pack())
    assert g2.digest() == g.digest()
    b = run(g2)
    key = lambda r: [(p["path_key"], p["priority"]["score"]) for p in r["paths"]]
    assert key(a) == key(b)


def test_cycle_terminates():
    assert run(scenario())["truncated"] == []


def test_budget_truncation_reported():
    assert "max_nodes_visited" in run(scenario(), limits={"max_nodes_visited": 3})["truncated"]


def test_patch_simulation_removes_path():
    g = scenario()
    sim, _ = apply_changes(g, [{"op": "patch_finding", "finding_id": "f1"}])
    assert admin_paths(run(g)) and not admin_paths(run(sim))
    assert g.findings["f1"]["lifecycle_status"] == "open"


def test_stale_evidence_detected():
    res = run(scenario(verification="confirmed"))
    old = scenario(verification="confirmed")
    old.findings["f1"]["evidence"][0]["collected_at"] = NOW - 200 * 86400
    assert any(c["changed"] for c in reverify(res["paths"], old))


def test_asset_entry_and_no_asm_entry():
    g = scenario()
    g.assets["url1"]["attributes"] = {}
    res = run(g)
    assert res["paths"] == [] and res["notes"]
    assert admin_paths(run(g, entry={"type": "asset", "id": "web1"}))

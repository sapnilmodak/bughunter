import pytest

from tests.reasoning.conftest import put_asset, put_finding, put_rel


@pytest.mark.asyncio
async def test_two_paths_converge_without_double_counting(plat, actor, db):
    """Diamond: S -> A -> D and S -> B -> D. D is reachable via two distinct paths, both of length 2.
    The no-double-counting rule (shortest-hop-wins, single global visited set) must score D exactly
    once at hop 2 -- source_score * attenuation**2 -- never the sum of the 'two paths' worth of score,
    while still recording BOTH A and B as contributing predecessors."""
    await put_asset(db, "w1", "w1-S", "server", "S", "S", crit="critical")
    await put_finding(db, "w1", "w1-Sf1", "w1-S", "Critical RCE", 94, sev="critical")
    await put_asset(db, "w1", "w1-A", "server", "A", "A")
    await put_asset(db, "w1", "w1-B", "server", "B", "B")
    await put_asset(db, "w1", "w1-D", "server", "D", "D")
    await put_rel(db, "w1", "r-sa", "DEPENDS_ON", "w1-S", "w1-A")
    await put_rel(db, "w1", "r-sb", "DEPENDS_ON", "w1-S", "w1-B")
    await put_rel(db, "w1", "r-ad", "DEPENDS_ON", "w1-A", "w1-D")
    await put_rel(db, "w1", "r-bd", "DEPENDS_ON", "w1-B", "w1-D")

    t = await plat.registry.create_twin("w1", actor, "Propagation scope", None, "enterprise", {}, [])
    res = await plat.risk_intel.propagation.propagate("w1", actor, t["twin_id"], "asset", "w1-S", attenuation_factor=0.5, max_hops=3)

    assert res["status"] == "ok"
    source_score = res["source_score"]
    assert source_score is not None

    by_id = {r["entity_id"]: r for r in res["results"]}
    assert "w1-D" in by_id
    d_rows = [r for r in res["results"] if r["entity_id"] == "w1-D"]
    assert len(d_rows) == 1, "D must appear exactly once in the results, not once per converging path"

    d = by_id["w1-D"]
    assert d["hop_distance"] == 2
    expected_score = round(source_score * (0.5 ** 2), 4)
    assert d["propagated_score"] == expected_score
    # proof the merge is NOT a naive sum of both paths' contributions:
    naive_double_counted = round(2 * source_score * (0.5 ** 2), 4)
    assert d["propagated_score"] != naive_double_counted
    assert sorted(d["paths_contributing"]) == ["w1-A", "w1-B"]

    a, b = by_id["w1-A"], by_id["w1-B"]
    assert a["hop_distance"] == 1 and a["propagated_score"] == round(source_score * 0.5, 4)
    assert b["hop_distance"] == 1 and b["propagated_score"] == round(source_score * 0.5, 4)

    row = await db.fetchone("SELECT * FROM dt_risk_propagation_runs WHERE workspace_id=? AND run_id=?", ("w1", res["run_id"]))
    assert row is not None
    # S-A-D-B-S IS a real 4-cycle in the undirected graph this module traverses (convergence and
    # "cycle" are the same structure once edges are treated as undirected); the module's documented
    # non-tree-edge rule correctly flags it (both of D's non-tree-edge probes count), it just never
    # lets that inflate D's score (proven above: D is scored exactly once, at its shortest hop).
    assert row["cycles_detected"] == 2


@pytest.mark.asyncio
async def test_cycle_terminates_and_is_detected(plat, actor, db):
    """S -> X -> Y -> Z -> S is a real 4-node cycle. The traversal must terminate (it is synchronous
    code; a real infinite loop would hang this test) and report cycles_detected >= 1."""
    for nid in ("S", "X", "Y", "Z"):
        await put_asset(db, "w1", f"w1-{nid}", "server", nid, nid, crit=("critical" if nid == "S" else None))
    await put_finding(db, "w1", "w1-Sf1", "w1-S", "Critical RCE", 94, sev="critical")
    await put_rel(db, "w1", "r-sx", "DEPENDS_ON", "w1-S", "w1-X")
    await put_rel(db, "w1", "r-xy", "DEPENDS_ON", "w1-X", "w1-Y")
    await put_rel(db, "w1", "r-yz", "DEPENDS_ON", "w1-Y", "w1-Z")
    await put_rel(db, "w1", "r-zs", "DEPENDS_ON", "w1-Z", "w1-S")

    t = await plat.registry.create_twin("w1", actor, "Cycle scope", None, "enterprise", {}, [])
    res = await plat.risk_intel.propagation.propagate("w1", actor, t["twin_id"], "asset", "w1-S", attenuation_factor=0.5, max_hops=5)

    assert res["status"] == "ok"
    assert res["cycles_detected"] >= 1
    entity_ids = {r["entity_id"] for r in res["results"]}
    assert entity_ids == {"w1-X", "w1-Y", "w1-Z"}
    for r in res["results"]:
        assert r["hop_distance"] <= 5


@pytest.mark.asyncio
async def test_max_hops_bounds_the_traversal(plat, actor, db):
    await put_asset(db, "w1", "w1-S", "server", "S", "S", crit="critical")
    await put_finding(db, "w1", "w1-Sf1", "w1-S", "Critical RCE", 94, sev="critical")
    await put_asset(db, "w1", "w1-A", "server", "A", "A")
    await put_asset(db, "w1", "w1-B", "server", "B", "B")
    await put_rel(db, "w1", "r-sa", "DEPENDS_ON", "w1-S", "w1-A")
    await put_rel(db, "w1", "r-ab", "DEPENDS_ON", "w1-A", "w1-B")

    t = await plat.registry.create_twin("w1", actor, "Hop bound scope", None, "enterprise", {}, [])
    res = await plat.risk_intel.propagation.propagate("w1", actor, t["twin_id"], "asset", "w1-S", attenuation_factor=0.5, max_hops=1)

    entity_ids = {r["entity_id"] for r in res["results"]}
    assert entity_ids == {"w1-A"}  # B is 2 hops away, beyond max_hops=1


@pytest.mark.asyncio
async def test_propagate_insufficient_data_for_unsupported_source_kind(plat, actor, db):
    """UnifiedGraph.rels only connects 'asset' entities today; any other source_entity_kind has no
    edges to traverse and must degrade gracefully rather than erroring or fabricating a result."""
    t = await plat.registry.create_twin("w1", actor, "Unsupported kind scope", None, "enterprise", {}, [])
    res = await plat.risk_intel.propagation.propagate("w1", actor, t["twin_id"], "identity", "some-identity")
    assert res["status"] == "insufficient_data"

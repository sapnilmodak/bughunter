"""IdentityService end to end on SQLite: connector -> collection -> canonical graph -> snapshot -> analyses -> persistence, with tenancy."""
import copy

import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.identity.fixtures import A, LINUX, arn, aws_doc, k8s_doc

pytestmark = pytest.mark.asyncio


async def aws_connector(svc, ws="w1", name="prod-aws", **kw):
    return await svc.create_connector(ws, "aws", name, kw.get("mode", "import"), None, kw.get("config", {}), kw.get("credential_ref"), "alice")


async def collect_all(svc, ws="w1"):
    c1 = await aws_connector(svc, ws)
    j1 = await svc.collect(ws, c1["connector_id"], aws_doc(), "alice")
    c2 = await svc.create_connector(ws, "kubernetes", "prod-k8s", "import", None, {"cluster": "prod"}, None, "alice")
    j2 = await svc.collect(ws, c2["connector_id"], k8s_doc(), "alice")
    c3 = await svc.create_connector(ws, "linux", "web01", "import", None, {}, None, "alice")
    j3 = await svc.collect(ws, c3["connector_id"], LINUX, "alice")
    return c1, c2, c3, j1, j2, j3


# ------------------------------------------------------------------ connectors
async def test_connector_validation_rejects_secrets_bad_names_and_unsupported_modes(svc):
    with pytest.raises(IntelligenceError) as e:
        await aws_connector(svc, config={"aws_secret_access_key": "AKIA..."})
    assert e.value.status_code == 422 and "secrets" in str(e.value)
    with pytest.raises(IntelligenceError):
        await aws_connector(svc, credential_ref="a secret value with spaces!")
    with pytest.raises(IntelligenceError):
        await svc.create_connector("w1", "linux", "x", "live", None, {}, None, "alice")           # no live linux collector
    with pytest.raises(IntelligenceError):
        await svc.create_connector("w1", "okta", "x", "import", None, {}, None, "alice")          # no such collector
    with pytest.raises(IntelligenceError):
        await aws_connector(svc, name="bad/name")
    await aws_connector(svc)
    with pytest.raises(IntelligenceError) as e2:
        await aws_connector(svc)
    assert e2.value.status_code == 409
    got = (await svc.list_connectors("w1"))[0]
    assert got["credential_ref"] is None and "secret" not in str(got).lower().replace("secrets", "")
    assert await svc.list_connectors("w2") == []


async def test_validate_import_and_live_with_fake_fetchers(db, audit):
    from siorf.identity.service import IdentityService
    calls = []
    fake = {"aws": {"validate": lambda cfg: calls.append("v") or {"account": A}, "fetch": lambda cfg: aws_doc()}}
    s = IdentityService(db, audit=audit, fetchers=fake)
    await s.ensure_schema()
    live = await s.create_connector("w1", "aws", "live-aws", "live", None, {"profile": "audit"}, "profile:audit", "alice")
    assert (await s.validate_connector("w1", live["connector_id"], "alice"))["ok"] is True and calls == ["v"]
    job = await s.collect("w1", live["connector_id"], None, "alice")                              # no payload: it fetches
    assert job["status"] == "completed" and job["counts"]["nodes"] > 10
    imp = await s.create_connector("w1", "kubernetes", "imp", "import", None, {}, None, "alice")
    with pytest.raises(IntelligenceError):
        await s.collect("w1", imp["connector_id"], None, "alice")                                 # import connectors need a payload


# ------------------------------------------------------------------ collection
async def test_collection_builds_canonical_graph_with_evidence_and_audit(svc, db, audit):
    c1, *_ = await aws_connector(svc), None
    j = await svc.collect("w1", c1["connector_id"], aws_doc(), "alice")
    assert j["status"] == "completed" and j["counts"]["scope"] == A and j["caveats"] and j["warnings"] == []
    # canonical Phase 1 model: identities/roles/groups/policies are assets, edges are registered relationship types
    kinds = {r["asset_type"] for r in await db.fetchall("SELECT DISTINCT asset_type FROM ic_assets WHERE workspace_id='w1'")}
    assert {"identity", "group", "role", "policy", "tenant"} <= kinds
    rels = {r["rel_type"] for r in await db.fetchall("SELECT DISTINCT rel_type FROM ic_relationships WHERE workspace_id='w1'")}
    assert {"MEMBER_OF", "TRUSTS", "BOUND_TO"} <= rels
    ev = await db.fetchone("SELECT COUNT(*) AS c FROM ic_evidence WHERE workspace_id='w1' AND evidence_type='identity_source'")
    assert ev["c"] > 10
    e = (await svc.graph_edges("w1", edge_type="TRUSTS", src=arn("role", "AuditRole")))["items"][0]
    assert e["conditions"] == ["Bool:aws:MultiFactorAuthPresent"] and e["evidence"]["locator"].endswith("Statement[0]") and e["evidence"]["collector"].startswith("identity-collectors")
    assert any(a[1] == "identity.collect" for a in audit.entries) and any(a[1] == "intelligence.ingest" for a in audit.entries)
    blob = str(await db.fetchall("SELECT * FROM id_nodes")) + str(await db.fetchall("SELECT * FROM id_policies")) + str(await db.fetchall("SELECT * FROM ic_assets"))
    for needle in ("password", "SecretAccessKey", "AKIA"):
        assert needle not in blob


async def test_failed_collection_is_recorded_not_swallowed(svc):
    c = await aws_connector(svc)
    j = await svc.collect("w1", c["connector_id"], {"hello": "world"}, "alice")
    assert j["status"] == "failed" and "not an IAM authorization-details export" in j["error"]
    assert (await svc.get_connector("w1", c["connector_id"]))["status"] == "error"
    assert (await svc.overview("w1"))["collection_failures_7d"] == 1
    assert (await svc.load_model("w1")).nodes == {}


async def test_idempotency_key_replays_the_job(svc):
    c = await aws_connector(svc)
    a = await svc.collect("w1", c["connector_id"], aws_doc(), "alice", "k1")
    b = await svc.collect("w1", c["connector_id"], aws_doc(), "alice", "k1")
    assert b["job_id"] == a["job_id"] and b["replayed"] is True
    assert len(await svc.list_jobs("w1", c["connector_id"])) == 1


async def test_recollection_uses_latest_configuration_only(svc, db):
    c = await aws_connector(svc)
    await svc.collect("w1", c["connector_id"], aws_doc(), "alice")
    before = await svc.overview("w1")
    assert arn("user", "carol") in (await svc.load_model("w1")).nodes
    smaller = copy.deepcopy(aws_doc())
    smaller["UserDetailList"] = [u for u in smaller["UserDetailList"] if u["UserName"] != "carol"]
    await svc.collect("w1", c["connector_id"], smaller, "alice")
    m = await svc.load_model("w1")
    assert arn("user", "carol") not in m.nodes and arn("user", "alice") in m.nodes             # a deleted identity leaves the CURRENT model
    assert await db.fetchone("SELECT 1 AS x FROM id_nodes WHERE workspace_id='w1' AND name='carol'")   # its row remains as history (older job)
    # ...but explorers and counts show the same current configuration the analysis uses
    assert (await svc.principals("w1", q="carol"))["total"] == 0 and (await svc.graph_nodes("w1", q="carol"))["total"] == 0
    assert (await svc.graph_edges("w1", src=arn("user", "carol")))["total"] == 0
    after = await svc.overview("w1")
    assert after["identities_total"] == before["identities_total"] - 1
    assert (await svc.graph_nodes("w1", limit=500))["total"] == len(m.nodes)


async def test_graph_query_does_not_create_a_snapshot(svc):
    c = await aws_connector(svc)
    await svc.collect("w1", c["connector_id"], aws_doc(), "alice")
    q = await svc.graph_query("w1", arn("user", "alice"), 1, None, 50, False, None, "auditor")
    assert q["nodes"] and q["snapshot_id"] is None and await svc.list_snapshots("w1") == []
    snap = await svc.create_snapshot("w1", None, "alice")
    assert (await svc.graph_query("w1", arn("user", "alice"), 1, None, 50, False, None, "auditor"))["snapshot_id"] == snap["snapshot_id"]


async def test_all_seven_providers_in_one_workspace_collect_analyze_and_stay_separate(svc, db):
    from tests.identity import fixtures_ext as fx
    await collect_all(svc)
    for prov, name, doc, cfg in (("active_directory", "ad", fx.ad_doc(), {}), ("entra", "entra", fx.entra_doc(), {}), ("azure", "az", fx.azure_doc(), {}), ("gcp", "gcp", fx.gcp_doc(), {})):
        c = await svc.create_connector("w1", prov, name, "import", None, cfg, None, "alice")
        j = await svc.collect("w1", c["connector_id"], doc, "alice")
        assert j["status"] == "completed", (prov, j["error"])
        assert j["counts"]["ingestion_status"] == "completed" and j["counts"]["ingestion"]["records_failed"] == 0, (prov, j["warnings"][:2])   # no partially-ingested graph
    prov ={r["provider"] for r in await db.fetchall("SELECT DISTINCT provider FROM id_nodes WHERE workspace_id='w1'")}
    assert prov == {"aws", "kubernetes", "linux", "active_directory", "entra", "azure", "gcp"}
    a = await svc.analyze("w1", None, None, "alice")
    assert a["paths"] > 0 and a["privilege_findings"] > 20 and not a["derived_edges_truncated"]
    rules = {f["rule_id"] for f in (await svc.list_findings("w1", limit=200))["items"]}
    assert {"kerberoastable_config", "external_identity_privileged", "custom_role_wildcard", "public_binding", "public_trust", "broad_group_binding", "uid0_non_root"} <= rules
    rel = {r["rel_type"] for r in await db.fetchall("SELECT DISTINCT rel_type FROM ic_relationships WHERE workspace_id='w1'")}
    assert {"MEMBER_OF", "ASSIGNED_ROLE", "TRUSTS", "DELEGATES_TO", "MANAGES", "CONTAINS", "CAN_IMPERSONATE", "CAN_MODIFY"} <= rel          # all registered edge types, validated on write
    ev = await svc.evaluate("w1", "gcp:user:contractor@x.com", "compute.instances.delete", "projects/p2", {}, "alice")
    assert ev["result"] == "CONDITIONAL"
    cond = await svc.evaluate("w1", arn("user", "frank"), "s3:GetObject", "arn:aws:s3:::b/k", {"aws:SourceIp": "10.9.9.9"}, "alice")
    assert cond["result"] == "ALLOWED"                                                             # context supplied through the API/service is really evaluated
    blob = str(await db.fetchall("SELECT * FROM id_nodes WHERE provider='active_directory'")) + str(await db.fetchall("SELECT * FROM id_policies"))
    assert "unicodePwd" not in blob


# ------------------------------------------------------------------ snapshots and analyses
async def test_snapshots_are_versioned_and_deduplicated_by_configuration(svc):
    await collect_all(svc)
    s1 = await svc.create_snapshot("w1", "baseline", "alice")
    s2 = await svc.create_snapshot("w1", "again", "alice")
    assert s2["snapshot_id"] == s1["snapshot_id"] and s2["reused"] is True                      # same configuration, same snapshot
    c = (await svc.list_connectors("w1"))[0]
    changed = copy.deepcopy(aws_doc())
    changed["UserDetailList"][0]["GroupList"] = []
    await svc.collect("w1", c["connector_id"], changed, "alice")
    s3 = await svc.create_snapshot("w1", "after change", "alice")
    assert s3["snapshot_id"] != s1["snapshot_id"] and len(await svc.list_snapshots("w1")) == 2
    with pytest.raises(IntelligenceError):
        await svc.create_snapshot("w2", None, "bob")                                            # nothing collected in w2


async def test_analysis_persists_paths_and_findings_and_overview_is_honest(svc):
    ov0 = await svc.overview("w1")
    assert ov0["attack_paths"] is None and ov0["privileged_identities"] is None and ov0["analysed"] is False   # unknown, never 0
    await collect_all(svc)
    r = await svc.analyze("w1", None, None, "alice")
    assert r["paths"] > 0 and r["privilege_findings"] > 0 and r["paths_by_classification"] and r["derived_edges"] > 0
    paths = await svc.list_paths("w1")
    assert paths["total"] == r["paths"] and paths["snapshot_id"] == r["snapshot_id"]
    p = (await svc.list_paths("w1", classification="INFERRED_PATH", severity="critical"))["items"][0]
    assert (await svc.get_path("w1", p["path_id"]))["steps"]
    f = await svc.list_findings("w1", rule_id="public_trust")
    assert f["total"] == 1 and (await svc.get_finding("w1", f["items"][0]["finding_key"]))["evidence"]
    ov = await svc.overview("w1")
    assert ov["attack_paths"] == r["paths"] and ov["privileged_identities"] >= 3 and ov["analysed"] and ov["snapshot"]["snapshot_id"] == r["snapshot_id"]
    assert ov["identities_total"] > 5 and ov["conditional_relationships"] >= 1
    priv = await svc.principals("w1", privileged=True)
    assert all(i["privileged"] for i in priv["items"]) and priv["total"] >= 3
    before_total = (await svc.list_findings("w1"))["total"]
    first_seen = {x["finding_key"]: x["first_seen"] for x in (await svc.list_findings("w1", limit=200))["items"]}
    again = await svc.analyze("w1", None, None, "alice")                                       # re-analysis of unchanged configuration
    after = (await svc.list_findings("w1", limit=200))["items"]
    assert again["snapshot_id"] == r["snapshot_id"] and len(after) == before_total             # nothing duplicated, same snapshot reused
    assert {x["finding_key"]: x["first_seen"] for x in after} == first_seen                    # first_seen is preserved across analyses


async def test_finding_no_longer_detected_is_marked_not_deleted(svc):
    c1, *_ = await collect_all(svc)
    await svc.analyze("w1", None, None, "alice")
    assert (await svc.list_findings("w1", rule_id="public_trust", status="open"))["total"] == 1
    fixed = copy.deepcopy(aws_doc())
    fixed["RoleDetailList"] = [r for r in fixed["RoleDetailList"] if r["RoleName"] != "PublicRole"]
    await svc.collect("w1", c1["connector_id"], fixed, "alice")
    await svc.analyze("w1", None, None, "alice")
    assert (await svc.list_findings("w1", rule_id="public_trust", status="open"))["total"] == 0
    assert (await svc.list_findings("w1", rule_id="public_trust", status="not_detected"))["total"] == 1


async def test_evaluate_blast_and_simulation_are_persisted_and_audited(svc, db, audit):
    await collect_all(svc)
    ev = await svc.evaluate("w1", arn("user", "eve"), "iam:DeleteUser", "*", {}, "alice")
    assert ev["result"] == "DENIED" and (await svc.get_evaluation("w1", ev["evaluation_id"]))["trace"]
    with pytest.raises(IntelligenceError):
        await svc.evaluate("w1", "arn:aws:iam::1:user/nobody", "s3:Get*", "*", {}, "alice")
    br = await svc.blast("w1", arn("user", "alice"), None, "alice")
    assert (await svc.get_blast("w1", br["blast_id"]))["counts"]
    sim = await svc.simulate("w1", None, [{"op": "remove_membership", "member": arn("user", "alice"), "group": arn("group", "Developers")}], "alice")
    assert sim["live_systems_modified"] is False and sim["eliminated"]
    assert (await svc.get_simulation("w1", sim["sim_id"]))["changes"][0]["op"] == "remove_membership"
    live = await svc.load_model("w1")
    assert any(e.type == "MEMBER_OF" and e.src == arn("user", "alice") for e in live.edges)     # the live model still has the membership
    with pytest.raises(IntelligenceError):
        await svc.simulate("w1", None, [{"op": "format_disk"}], "alice")
    with pytest.raises(IntelligenceError):
        await svc.simulate("w1", None, [], "alice")
    assert {"identity.permission.evaluate", "identity.blast", "identity.simulate"} <= {a[1] for a in audit.entries}


async def test_graph_query_is_bounded_and_scoped(svc):
    await collect_all(svc)
    q = await svc.graph_query("w1", arn("user", "alice"), 2, None, 50, True, None, "alice")
    assert q["nodes"] and any(e["type"] == "CAN_ASSUME_ROLE" for e in q["edges"]) and not q["truncated"]
    tiny = await svc.graph_query("w1", arn("user", "alice"), 3, None, 2, True, None, "alice")
    assert tiny["truncated"] is True and len(tiny["nodes"]) <= 2
    with pytest.raises(IntelligenceError):
        await svc.graph_query("w1", "nope", 1, None, 10, False, None, "alice")


async def test_principal_detail_explains_effective_access_and_gaps(svc):
    await collect_all(svc)
    d = await svc.principal_detail("w1", arn("user", "alice"))
    assert any(g["name"] == "Developers" for g in d["groups"])
    inherited = [p for p in d["policies"] if p["inherited"] and p["name"] == "DevPolicy"]
    assert inherited and inherited[0]["statements"] and d["caveats"]
    assert d["evidence"]["locator"].startswith("UserDetailList[")


async def test_tenant_isolation_across_every_read(svc):
    await collect_all(svc, "w1")
    await svc.analyze("w1", None, None, "alice")
    assert (await svc.principals("w2"))["total"] == 0 and (await svc.list_paths("w2"))["total"] == 0
    assert (await svc.graph_nodes("w2"))["total"] == 0 and (await svc.graph_edges("w2"))["total"] == 0 and (await svc.list_findings("w2"))["total"] == 0
    assert (await svc.overview("w2"))["identities_total"] == 0 and await svc.list_snapshots("w2") == []
    with pytest.raises(IntelligenceError):
        await svc.principal_detail("w2", arn("user", "alice"))
    with pytest.raises(IntelligenceError):
        await svc.evaluate("w2", arn("user", "alice"), "s3:*", "*", {}, "bob")
    c = (await svc.list_connectors("w1"))[0]
    with pytest.raises(IntelligenceError):
        await svc.get_connector("w2", c["connector_id"])

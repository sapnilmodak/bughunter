import json

import pytest

from siorf.intelligence import schema as sc
from siorf.intelligence.adapters import ADAPTERS
from siorf.intelligence.records import AssetIn, EvidenceIn, FindingIn, RelationshipIn, asset_ref
from siorf.intelligence.service import IntelligenceError
from tests.intelligence.helpers import FakeAdapter, add_asm, add_dast, add_job, add_scan, rec, sqli

pytestmark = pytest.mark.asyncio
ASM, NET, DAST = ADAPTERS["asm-assets"], ADAPTERS["network-scans"], ADAPTERS["dast-findings"]
OPEN = {"assign_unscoped": True}
ADMIN = {**OPEN, "_admin": True}  # what the router adds for a platform administrator


async def count(db, table, ws=None):
    q = f"SELECT COUNT(*) AS c FROM {table}" + (" WHERE workspace_id=?" if ws else "")
    return (await db.fetchone(q, (ws,) if ws else ()))["c"]


async def seed_asm(db):
    await add_asm(db, "domain", "Example.COM")
    await add_asm(db, "subdomain", "www.example.com")
    await add_asm(db, "ip", "10.0.0.5", evidence={"source": "subdomain_resolution", "host": "WWW.example.com"})
    await add_asm(db, "service", "10.0.0.5:443", evidence={"port": 443, "service_guess": "https"})
    await add_asm(db, "endpoint", "HTTP://WWW.Example.com:80/a#frag")


# ------------------------------------------------------------------------------------------ ASM adapter
async def test_asm_ingest_builds_canonical_assets_relationships_and_provenance(db, svc):
    await seed_asm(db)
    b = await svc.ingest(ASM, "w1", "alice", OPEN)
    assert b["status"] == "completed" and b["counts"]["records_ok"] == 5 and b["counts"]["records_failed"] == 0
    assets = (await svc.list_assets("w1", limit=100))["items"]
    got = {(a["asset_type"], a["canonical_key"]) for a in assets}
    assert got == {("domain", "example.com"), ("subdomain", "www.example.com"), ("ip_address", "10.0.0.5"), ("network_service", "10.0.0.5:443"),
                   ("url", "http://www.example.com/a"), ("web_application", "http://www.example.com")}
    rels = (await svc.list_relationships("w1"))["items"]
    assert sorted(r["rel_type"] for r in rels) == ["BELONGS_TO", "HOSTS", "RESOLVES_TO"]
    assert all(r["status"] == "observed" and r["confidence"] == sc.CONFIDENCE_BY_STATUS["observed"] for r in rels)
    ip = next(a for a in assets if a["asset_type"] == "ip_address")
    detail = await svc.get_asset("w1", ip["asset_id"])
    assert {(s["source_engine"], s["source_table"]) for s in detail["sources"]} == {("asm", "asm_assets")}
    assert ("ip", "10.0.0.5") in {(i["id_type"], i["id_value"]) for i in detail["identifiers"]} and detail["observations"]
    assert await count(db, "ic_evidence", "w1") == 2


async def test_unscoped_source_requires_explicit_assignment(db, svc):
    await seed_asm(db)
    b = await svc.ingest(ASM, "w1", "alice", {})
    assert b["status"] == "failed" and "assign_unscoped" in b["errors"][0]["error"]
    assert await count(db, "ic_assets") == 0                       # nothing was ingested without the explicit assignment


async def test_reingest_is_idempotent_and_never_duplicates(db, svc):
    await seed_asm(db)
    await svc.ingest(ASM, "w1", "alice", OPEN)
    before = {t: await count(db, t) for t in ("ic_assets", "ic_asset_observations", "ic_asset_identifiers", "ic_relationships", "ic_relationship_observations", "ic_evidence", "ic_evidence_links", "ic_source_records")}
    ev_before = (await db.fetchone("SELECT COUNT(*) AS c FROM ic_events WHERE event_type IN ('asset.discovered','relationship.created')"))["c"]
    b2 = await svc.ingest(ASM, "w1", "alice", OPEN)
    assert b2["counts"]["assets_created"] == b2["counts"]["relationships_created"] == b2["counts"]["evidence_created"] == 0
    assert {t: await count(db, t) for t in before} == before
    assert (await db.fetchone("SELECT COUNT(*) AS c FROM ic_events WHERE event_type IN ('asset.discovered','relationship.created')"))["c"] == ev_before


async def test_incremental_ingestion_with_since(db, svc):
    await add_asm(db, "domain", "a.example.com", last=100.0, updated=100.0)
    await svc.ingest(ASM, "w1", "alice", OPEN)
    await add_asm(db, "domain", "b.example.com", last=500.0, updated=500.0)
    b = await svc.ingest(ASM, "w1", "alice", {**OPEN, "since": 100.0})
    assert b["counts"]["records_ok"] == 1 and b["counts"]["assets_created"] == 1


async def test_bad_rows_are_reported_not_skipped_and_good_rows_still_land(db, svc):
    bad1 = await add_asm(db, "bogus", "x")
    bad2 = await add_asm(db, "endpoint", "ftp://nope.example.com")
    await add_asm(db, "domain", "ok.example.com")
    b = await svc.ingest(ASM, "w1", "alice", OPEN)
    assert b["status"] == "partial" and (b["counts"]["records_ok"], b["counts"]["records_failed"]) == (1, 2)
    assert {e["source_id"] for e in b["errors"]} == {bad1, bad2}
    assert [a["canonical_key"] for a in (await svc.list_assets("w1"))["items"]] == ["ok.example.com"]


async def test_missing_source_table_fails_the_batch_clearly(db, svc):
    await db.execute("DROP TABLE findings")
    b = await svc.ingest(DAST, "w1", "alice", {})
    assert b["status"] == "failed" and "not readable" in b["errors"][0]["error"]


async def test_unknown_workspace_is_rejected_before_anything_runs(svc):
    with pytest.raises(IntelligenceError) as e:
        await svc.ingest(ASM, "does-not-exist", "alice", OPEN)
    assert e.value.status_code == 404


async def test_idempotency_key_replays_the_original_batch(db, svc):
    await add_asm(db, "domain", "a.example.com")
    first = await svc.ingest(ASM, "w1", "alice", OPEN, idempotency_key="k1")
    second = await svc.ingest(ASM, "w1", "alice", OPEN, idempotency_key="k1")
    assert second["replayed"] is True and second["batch_id"] == first["batch_id"] and await count(db, "ic_batches") == 1


# ------------------------------------------------------------------------------------ network + identity
async def test_cross_engine_same_ip_resolves_to_one_asset_and_services_are_not_guessed_equal(db, svc):
    await add_asm(db, "ip", "10.0.0.5")
    await add_asm(db, "service", "10.0.0.5:443")
    await add_scan(db, [{"ip": "10.0.0.5", "ports": [{"port": 443, "protocol": "tcp", "service_guess": "https", "banner": "nginx"}]}])
    await svc.ingest(ASM, "w1", "a", OPEN)
    b = await svc.ingest(NET, "w1", "a", OPEN)
    assert b["status"] == "completed"
    ips = (await svc.list_assets("w1", asset_type="ip_address"))["items"]
    assert len(ips) == 1
    detail = await svc.get_asset("w1", ips[0]["asset_id"])
    assert {s["source_engine"] for s in detail["sources"]} == {"asm", "network_discovery"}      # both engines discovered the same asset
    keys = {a["canonical_key"] for a in (await svc.list_assets("w1", asset_type="network_service"))["items"]}
    assert keys == {"10.0.0.5:443", "10.0.0.5:443/tcp"}        # ASM recorded no protocol; the two are not merged on a guess


async def test_network_adapter_only_completed_scans_and_warns_on_bad_entries(db, svc):
    await add_scan(db, [{"ip": "999.9.9.9", "ports": []}, {"ip": "10.0.0.9", "ports": [{"protocol": "tcp"}, {"port": 22}]}])
    await add_scan(db, [{"ip": "10.9.9.9", "ports": [{"port": 1}]}], status="running")
    await add_scan(db, [], results="not json")
    b = await svc.ingest(NET, "w1", "a", OPEN)
    assert b["counts"]["records_ok"] == 1 and b["counts"]["warnings"] == 2          # running scan ignored; bad host + bad port reported
    assert {a["canonical_key"] for a in (await svc.list_assets("w1", limit=100))["items"]} == {"10.0.0.9", "10.0.0.9:22/tcp"}
    assert b["status"] == "partial" and len(b["errors"]) == 1                       # the unparsable scan is an error, not silence


async def test_identifier_conflict_is_reported_and_never_silently_merged(db, svc):
    a = AssetIn("ip_address", "1.1.1.1", "1.1.1.1", 10.0, identifiers=[("alias", "shared")])
    b = AssetIn("hostname", "b.example.com", "b.example.com", 10.0, identifiers=[("alias", "shared")])
    batch = await svc.ingest(FakeAdapter([rec("1", assets=[a]), rec("2", assets=[b])]), "w1", "x")
    assert batch["status"] == "completed" and batch["counts"]["warnings"] >= 1 and await count(db, "ic_assets", "w1") == 2
    owner = await db.fetchone("SELECT a.canonical_key FROM ic_asset_identifiers i JOIN ic_assets a ON a.asset_id=i.asset_id WHERE i.id_value='shared'")
    assert owner["canonical_key"] == "1.1.1.1"                                      # the existing owner keeps it


async def test_invalid_asset_type_and_lifecycle_are_rejected(db, svc):
    ok = AssetIn("domain", "ok.example.com", "ok.example.com", 1.0)
    bad_t = AssetIn("spaceship", "x", "x", 1.0)
    bad_l = AssetIn("domain", "y.example.com", "y", 1.0, lifecycle="deleted")
    b = await svc.ingest(FakeAdapter([rec("1", assets=[ok]), rec("2", assets=[bad_t]), rec("3", assets=[bad_l])]), "w1", "x")
    assert (b["counts"]["records_ok"], b["counts"]["records_failed"]) == (1, 2) and await count(db, "ic_assets") == 1   # failed records roll back whole


async def test_latest_observation_wins_and_an_old_replay_never_rewinds_state(db, svc):
    mk = lambda life, t: rec(f"s{t}", t, assets=[AssetIn("domain", "d.example.com", "d", t, {"v": t}, lifecycle=life)])   # noqa: E731
    await svc.ingest(FakeAdapter([mk("active", 300.0)]), "w1", "x")
    await svc.ingest(FakeAdapter([mk("inactive", 100.0)]), "w1", "x")               # an OLDER observation arrives later
    a = (await svc.list_assets("w1"))["items"][0]
    assert a["lifecycle_status"] == "active" and a["attributes"] == {"v": 300.0} and (a["first_seen"], a["last_seen"]) == (100.0, 300.0)


# ----------------------------------------------------------------------------------------------- DAST + tenancy
async def seed_dast(db):
    await add_job(db, "j1", "w1")
    await add_job(db, "j2", "w2")
    await add_dast(db, "j1", sqli())
    await add_dast(db, "j1", sqli(vulnerability="XSS", parameter="q", severity=None, evidence=None, cwe=79, cve=None, poc_verified=None))
    await add_dast(db, "j2", sqli())


async def test_dast_adapter_is_workspace_strict_and_maps_fields(db, svc):
    await seed_dast(db)
    b = await svc.ingest(DAST, "w1", "alice", {})
    assert b["status"] == "completed" and b["counts"]["findings_created"] == 2          # w2's job is never read into w1
    fs = {f["title"]: f for f in (await svc.list_findings("w1"))["items"]}
    s = await svc.get_finding("w1", fs["SQL Injection"]["finding_id"])
    assert (s["severity"], s["verification_status"], s["lifecycle_status"], s["category"]) == ("high", "confirmed", "new", "web_vulnerability")
    assert [(r["ref_type"], r["ref_value"]) for r in s["refs"]] == [("CVE", "CVE-2021-1234"), ("CWE", "CWE-89")]
    assert b["counts"]["warnings"] >= 1                                                  # 'bogus' CVE reported, not silently dropped
    assert s["asset"]["canonical_key"] == "https://app.example.com/login?x=1" and s["history"][0]["to_status"] == "new"
    assert s["occurrences"][0]["source_engine"] == "dast" and s["occurrences"][0]["source_table"] == "findings"
    assert fs["XSS"]["severity"] == "unknown" and fs["XSS"]["verification_status"] == "unverified"   # missing severity is not 'low'
    rels = (await svc.list_relationships("w1", rel_type="AFFECTED_BY"))["items"]
    assert len(rels) == 2 and all(r["target_kind"] == "finding" for r in rels)


async def test_tenant_isolation_same_source_different_workspaces_never_cross(db, svc):
    await seed_dast(db)
    await svc.ingest(DAST, "w1", "a", {})
    await svc.ingest(DAST, "w2", "a", {})
    f1 = (await svc.list_findings("w1", q="SQL"))["items"][0]
    f2 = (await svc.list_findings("w2", q="SQL"))["items"][0]
    assert f1["finding_id"] != f2["finding_id"] and f1["fingerprint"] == f2["fingerprint"]       # same fingerprint allowed per tenant
    assert (await svc.list_findings("w2"))["total"] == 1 and (await svc.list_findings("w1"))["total"] == 2
    for call in (svc.get_finding("w2", f1["finding_id"]), svc.get_asset("w2", f1["asset_id"]), svc.neighbors("w2", "asset", f1["asset_id"]),
                 svc.transition_finding("w2", f1["finding_id"], "triaged", "mallory")):
        with pytest.raises(IntelligenceError) as e:
            await call
        assert e.value.status_code == 404
    ev = (await svc.finding_evidence("w1", f1["finding_id"]))[0]["evidence_id"]
    with pytest.raises(IntelligenceError):
        await svc.get_evidence("w2", ev)
    assert (await svc.overview("w2"))["findings_total"] == 1


async def test_dast_legacy_rows_without_workspace_belong_to_one_workspace_only(db, svc):
    await seed_dast(db)
    await add_job(db, "legacy", None)
    await add_dast(db, "legacy", sqli(vulnerability="Open Redirect", parameter="next"))
    first = await svc.ingest(DAST, "w1", "root", ADMIN)
    assert first["counts"]["findings_created"] == 3 and await svc.source_owner("findings") == "w1"
    second = await svc.ingest(DAST, "w2", "bob", OPEN)
    assert second["status"] == "completed" and second["counts"]["findings_created"] == 1      # w2's own row, not the claimed legacy one
    assert second["errors"][0]["source_id"] == "legacy-rows"
    assert [f["title"] for f in (await svc.list_findings("w2"))["items"]] == ["SQL Injection"]


async def test_dast_legacy_rows_already_ingested_elsewhere_are_not_claimed_silently(db, svc):
    await add_job(db, "legacy", None)
    await add_dast(db, "legacy", sqli())
    await svc.ingest(DAST, "w1", "root", ADMIN)
    await svc.release_source("w1", "findings", "root")
    b = await svc.ingest(DAST, "w2", "root", ADMIN)
    assert b["counts"]["findings_created"] == 0 and (await svc.list_findings("w2"))["total"] == 0


async def test_dast_legacy_rows_are_claimed_only_by_a_platform_admin_and_audited(db, svc, audit):
    await add_job(db, "legacy", None)
    await add_dast(db, "legacy", sqli())
    refused = await svc.ingest(DAST, "w1", "alice", OPEN)
    assert refused["counts"]["findings_created"] == 0 and "platform administrator" in refused["errors"][0]["error"]
    assert await svc.source_owner("findings") is None
    with pytest.raises(IntelligenceError) as denied:
        await svc.assign_source("w1", "findings", "alice", note="[platform-admin claim] forged")
    assert denied.value.status_code == 403
    # An assignment a non-administrator made before this rule is not honoured.
    await db.execute("INSERT INTO ic_source_assignments VALUES (?,?,?,?,?)", ("findings", "w1", "alice", 1.0, "old"))
    stale = await svc.ingest(DAST, "w1", "alice", OPEN)
    assert stale["counts"]["findings_created"] == 0
    await svc.assign_source("w1", "findings", "root", by_admin=True)
    after = await svc.ingest(DAST, "w1", "alice", OPEN)
    assert after["counts"]["findings_created"] == 1
    assert any(a[1] == "intelligence.source.assign" and a[2]["by_platform_admin"] for a in audit.entries)


async def test_finding_identity_is_asset_plus_type_plus_location_not_the_title(db, svc):
    await add_job(db, "j1", "w1")
    await add_dast(db, "j1", sqli(), created=100.0)
    await add_dast(db, "j1", sqli(), created=200.0)                                  # same issue seen again in a later scan
    await add_dast(db, "j1", sqli(parameter="other"), created=150.0)                 # same title, different parameter => different finding
    await add_dast(db, "j1", sqli(endpoint="https://app.example.com/other"), created=160.0)   # same title, different asset
    await svc.ingest(DAST, "w1", "a", {})
    fs = (await svc.list_findings("w1"))["items"]
    assert len(fs) == 3
    main = next(f for f in fs if f["last_seen"] == 200.0)
    d = await svc.get_finding("w1", main["finding_id"])
    assert len(d["occurrences"]) == 2 and (main["first_seen"], main["last_seen"]) == (100.0, 200.0)


# --------------------------------------------------------------------------------------------- lifecycle
async def one_finding(db, svc):
    await add_job(db, "j1", "w1")
    await add_dast(db, "j1", sqli(), created=100.0)
    await svc.ingest(DAST, "w1", "a", {})
    return (await svc.list_findings("w1"))["items"][0]["finding_id"]


async def test_lifecycle_valid_path_history_and_audit(db, svc, audit):
    fid = await one_finding(db, svc)
    for to, comment in [("triaged", None), ("confirmed", None), ("remediation_planned", None), ("remediated", None), ("retest_pending", None), ("closed", None)]:
        await svc.transition_finding("w1", fid, to, "alice", comment)
    d = await svc.get_finding("w1", fid)
    assert d["lifecycle_status"] == "closed" and [h["to_status"] for h in d["history"]] == ["new", "triaged", "confirmed", "remediation_planned", "remediated", "retest_pending", "closed"]
    assert d["allowed_transitions"] == ["reopened"]
    assert [a for a in audit.entries if a[1] == "intelligence.finding.status"][-1][2]["to"] == "closed"
    assert any(a[1] == "intelligence.ingest" for a in audit.entries)


async def test_lifecycle_rejects_invalid_transitions_missing_justification_and_stale_versions(db, svc):
    fid = await one_finding(db, svc)
    with pytest.raises(IntelligenceError) as e:
        await svc.transition_finding("w1", fid, "closed", "a")                       # new -> closed is not allowed
    assert e.value.status_code == 409 and "triaged" in str(e.value)
    with pytest.raises(IntelligenceError) as e:
        await svc.transition_finding("w1", fid, "accepted_risk", "a", "  ")           # justification required
    assert e.value.status_code == 422
    with pytest.raises(IntelligenceError) as e:
        await svc.transition_finding("w1", fid, "nonsense", "a")
    assert e.value.status_code == 422
    v = (await svc.get_finding("w1", fid))["version"]
    await svc.transition_finding("w1", fid, "accepted_risk", "a", "owner accepted", expected_version=v)
    with pytest.raises(IntelligenceError) as e:
        await svc.transition_finding("w1", fid, "reopened", "b", expected_version=v)  # someone else changed it meanwhile
    assert e.value.status_code == 409 and "concurrently" in str(e.value)


async def test_resolved_finding_reopens_when_observed_again_but_an_old_replay_does_not(db, svc):
    fid = await one_finding(db, svc)
    for to in ("triaged", "confirmed", "remediation_planned", "remediated"):
        await svc.transition_finding("w1", fid, to, "a")
    await svc.ingest(DAST, "w1", "a", {})                                            # unchanged data, same observation time
    assert (await svc.get_finding("w1", fid))["lifecycle_status"] == "remediated"
    await add_dast(db, "j1", sqli(), created=900.0)                                  # genuinely re-observed later
    await svc.ingest(DAST, "w1", "a", {})
    d = await svc.get_finding("w1", fid)
    assert d["lifecycle_status"] == "reopened" and d["history"][-1]["actor"] == "system" and "re-observed" in d["history"][-1]["comment"]


# ---------------------------------------------------------------------------------- relationships / registry
async def test_relationship_registry_rejects_unknown_types_and_wrong_kinds(db, svc):
    a1, a2 = AssetIn("ip_address", "1.1.1.1", "1.1.1.1", 1.0), AssetIn("hostname", "h.example.com", "h", 1.0)
    r = lambda t: RelationshipIn(t, asset_ref("ip_address", "1.1.1.1"), asset_ref("hostname", "h.example.com"), "observed", 1.0)   # noqa: E731
    b = await svc.ingest(FakeAdapter([rec("1", assets=[a1, a2], relationships=[r("TELEPORTS_TO")]), rec("2", assets=[a1, a2], relationships=[r("MEMBER_OF")]),
                                      rec("3", assets=[a1, a2], relationships=[RelationshipIn("RESOLVES_TO", asset_ref("ip_address", "1.1.1.1"), asset_ref("hostname", "h.example.com"), "magic", 1.0)])]), "w1", "x")
    assert b["counts"]["records_failed"] == 3 and await count(db, "ic_relationships") == 0
    msgs = " | ".join(e["error"] for e in b["errors"])
    assert "not in the registry" in msgs and "does not allow" in msgs and "invalid relationship status" in msgs


async def test_relationship_status_only_strengthens_and_rejection_is_final(db, svc):
    mk = lambda st, i: rec(f"r{i}", float(i), assets=[AssetIn("ip_address", "1.1.1.1", "1.1.1.1", float(i)), AssetIn("network_service", "1.1.1.1:80/tcp", "s", float(i))],   # noqa: E731
                           relationships=[RelationshipIn("HOSTS", asset_ref("ip_address", "1.1.1.1"), asset_ref("network_service", "1.1.1.1:80/tcp"), st, float(i))])
    await svc.ingest(FakeAdapter([mk("inferred", 1)]), "w1", "x")
    await svc.ingest(FakeAdapter([mk("verified", 2)]), "w1", "x")
    await svc.ingest(FakeAdapter([mk("inferred", 3)]), "w1", "x")                    # weaker evidence later does not downgrade
    r = (await svc.list_relationships("w1"))["items"][0]
    assert (r["status"], r["confidence"]) == ("verified", 1.0) and (r["first_observed"], r["last_observed"]) == (1.0, 3.0)
    await db.execute("UPDATE ic_relationships SET status='rejected' WHERE rel_id=?", (r["rel_id"],))   # an analyst rejected it
    await svc.ingest(FakeAdapter([mk("observed", 4)]), "w1", "x")
    assert (await svc.list_relationships("w1"))["items"][0]["status"] == "rejected"                      # never resurrected by a scanner
    root = (await svc.list_assets("w1", asset_type="ip_address"))["items"][0]["asset_id"]
    assert (await svc.neighbors("w1", "asset", root))["edges"] == []
    assert len((await svc.neighbors("w1", "asset", root, include_rejected=True))["edges"]) == 1


async def test_neighbors_is_bounded_clamped_and_confidence_filtered(db, svc):
    hub = AssetIn("ip_address", "9.9.9.9", "9.9.9.9", 1.0)
    recs = []
    for i in range(300):
        key = f"9.9.9.9:{i + 1}/tcp"
        recs.append(rec(f"s{i}", 1.0, assets=[hub, AssetIn("network_service", key, key, 1.0)],
                        relationships=[RelationshipIn("HOSTS", asset_ref("ip_address", "9.9.9.9"), asset_ref("network_service", key), "observed", 1.0)]))
    await svc.ingest(FakeAdapter(recs), "w1", "x")
    hub_id = (await svc.list_assets("w1", asset_type="ip_address"))["items"][0]["asset_id"]
    g = await svc.neighbors("w1", "asset", hub_id, depth=9, max_nodes=50)
    assert len(g["nodes"]) <= 50 and g["truncated"] is True and g["limits"]["depth"] == 2
    assert all(e["source_id"] in {n["id"] for n in g["nodes"]} and e["target_id"] in {n["id"] for n in g["nodes"]} for e in g["edges"])   # no dangling edges
    assert (await svc.neighbors("w1", "asset", hub_id, min_confidence=0.9))["edges"] == []
    assert len((await svc.neighbors("w1", "asset", hub_id, rel_types=["HOSTS"], max_nodes=200))["nodes"]) <= 200


# --------------------------------------------------------------------------------------------- evidence
async def test_evidence_is_redacted_hashed_integrity_checked_and_tamper_detected(db, svc):
    fid = await one_finding(db, svc)
    ev = (await svc.finding_evidence("w1", fid))
    assert len(ev) == 1 and ev[0]["integrity_status"] == "verified"
    full = await svc.get_evidence("w1", ev[0]["evidence_id"])
    assert "abcdefghijkl1234" not in full["content"] and "[REDACTED]" in full["content"] and {l["entity_kind"] for l in full["links"]} == {"finding", "asset"}
    assert (await svc.verify_evidence("w1", full["evidence_id"]))["integrity_status"] == "verified"
    await db.execute("UPDATE ic_evidence SET content=? WHERE evidence_id=?", ('{"tampered":true}', full["evidence_id"]))
    assert (await svc.verify_evidence("w1", full["evidence_id"]))["integrity_status"] == "failed"
    assert (await svc.overview("w1"))["evidence_integrity_failures"] == 1
    dq = {c["check"]: c for c in await svc.data_quality("w1")}
    assert dq["evidence_integrity_failed"]["count"] == 1 and dq["evidence_integrity_failed"]["severity"] == "critical"
    assert "content" not in (await svc.list_evidence("w1"))["items"][0]                          # list views carry no content


async def test_oversized_evidence_is_truncated_and_its_hash_matches_what_is_stored(db, svc):
    f = FindingIn(asset_ref("domain", "d.example.com"), "web_vulnerability", "Big", "low", "low", "unverified", "fp-big", "fake", 1.0, evidence=[EvidenceIn("scanner_result", {"rows": ["x" * 3000] * 20})])   # strings are capped at 4000 by redaction; the payload cap applies to the whole
    await svc.ingest(FakeAdapter([rec("1", assets=[AssetIn("domain", "d.example.com", "d", 1.0)], findings=[f])]), "w1", "x")
    e = (await svc.list_evidence("w1"))["items"][0]
    assert e["truncated"] == 1 and e["size_bytes"] == 16 * 1024
    assert (await svc.verify_evidence("w1", e["evidence_id"]))["integrity_status"] == "verified"


# ------------------------------------------------------------------------------------------------ events
async def test_outbox_dedupes_delivers_retries_dead_letters_and_replays(db, svc):
    await seed_asm(db)
    b = await svc.ingest(ASM, "w1", "a", OPEN)
    evs = (await svc.list_events("w1", event_type="asset.discovered", limit=100))["items"]
    assert len(evs) == 6 and all(e["status"] == "pending" and e["correlation_id"] == b["batch_id"] and e["schema_version"] == 1 and e["trace_id"] for e in evs)
    await svc.ingest(ASM, "w1", "a", OPEN)
    assert (await svc.list_events("w1", event_type="asset.discovered", limit=100))["total"] == 6              # replay creates no duplicate events
    seen = []

    async def ok(e):
        seen.append(e["event_id"])
    r = await svc.dispatch_events({"asset.discovered": ok}, now=1e12)
    assert r["processed"] > 0 and len(seen) == 6
    assert (await svc.dispatch_events({"asset.discovered": ok}, now=1e12))["processed"] == 0                  # already processed: not redelivered

    async def boom(e):
        raise RuntimeError("consumer down")
    await db.execute("UPDATE ic_events SET status='pending', attempts=0, processed_at=NULL WHERE event_type='asset.discovered'")
    out = [await svc.dispatch_events({"asset.discovered": boom}, now=1e12 + i * 1e6) for i in range(5)]
    assert out[0]["retried"] == 6 and out[-1]["dead"] == 6
    dead = (await svc.list_events("w1", status="dead"))["items"]
    assert len(dead) == 6 and dead[0]["attempts"] == 5 and "consumer down" in dead[0]["last_error"]
    assert next(c for c in await svc.data_quality("w1") if c["check"] == "events_dead_lettered")["count"] == 6
    re = await svc.replay_event("w1", dead[0]["event_id"], "alice")
    assert re["status"] == "pending" and re["attempts"] == 0
    with pytest.raises(IntelligenceError):
        await svc.replay_event("w2", dead[1]["event_id"], "mallory")                                          # cross-tenant replay denied


async def test_manual_dispatch_delivers_only_the_requested_workspace(db, svc):
    await seed_dast(db)
    await svc.ingest(DAST, "w1", "a", {})
    await svc.ingest(DAST, "w2", "a", {})
    seen = []

    async def ok(e):
        seen.append(e["workspace_id"])
    res = await svc.dispatch_events({"finding.created": ok}, now=1e12, workspace_id="w2")
    assert seen == ["w2"] and res["processed"] == (await svc.list_events("w2"))["total"]
    assert (await svc.list_events("w1", status="pending"))["total"] == (await svc.list_events("w1"))["total"] > 0


# --------------------------------------------------------------------------------- overview / DQ / paging
async def test_overview_numbers_match_the_rows_and_unknowns_are_null_not_zero(db, svc):
    empty = await svc.overview("w1")
    assert empty["assets_total"] == 0 and empty["ingestion_success_rate"] is None and empty["correlation_groups"] == 0 and empty["high_risk_assets"] is None
    await seed_dast(db)
    await seed_asm(db)
    await svc.ingest(DAST, "w1", "a", {})
    await svc.ingest(ASM, "w1", "a", OPEN)
    await svc.ingest(ADAPTERS["network-scans"], "w1", "a", {})                                                 # failed: unscoped table nobody owns
    o = await svc.overview("w1")
    assert o["assets_total"] == await count(db, "ic_assets", "w1") and sum(o["assets_by_type"].values()) == o["assets_total"]
    assert o["findings_total"] == 2 and o["findings_verified"] == 1 and o["findings_unverified"] == 1 and o["findings_by_severity"] == {"high": 1, "unknown": 1}
    assert o["ingestion_batches"] == {"completed": 2, "failed": 1} and o["ingestion_success_rate"] == round(2 / 3, 4) and o["ingestion_failed"] == 1
    assert o["relationships_total"] == await count(db, "ic_relationships", "w1")


async def test_data_quality_detects_orphans_dangling_edges_unknown_severity(db, svc):
    await seed_dast(db)
    await svc.ingest(DAST, "w1", "a", {})
    await db.execute("INSERT INTO ic_evidence (evidence_id,workspace_id,evidence_type,content_hash,size_bytes,storage_kind,content,collected_at) VALUES ('orph','w1','note','h',1,'inline','x',1.0)")
    await db.execute("INSERT INTO ic_relationships VALUES ('dang','w1','HOSTS','asset','ghost','asset','ghost2','observed',0.8,NULL,NULL,1.0,1.0,1.0)")
    dq = {c["check"]: c for c in await svc.data_quality("w1")}
    assert dq["evidence_orphaned"]["count"] == 1 and dq["evidence_orphaned"]["sample_ids"] == ["orph"]
    assert dq["relationships_dangling"]["count"] == 1 and dq["findings_unknown_severity"]["count"] == 1
    assert dq["findings_without_occurrence"]["count"] == 0 and all("recommended_action" in c for c in dq.values())
    assert (await svc.data_quality("w2"))[0]["count"] == 0                                                    # checks are tenant-scoped too


async def test_pagination_is_clamped_sort_is_whitelisted_and_queries_are_parameterised(db, svc):
    await seed_asm(db)
    await svc.ingest(ASM, "w1", "a", OPEN)
    p = await svc.list_assets("w1", limit=99999, offset=-5, sort="last_seen; DROP TABLE ic_assets", desc=False)
    assert p["limit"] == 500 and p["offset"] == 0 and p["total"] == 6 and await count(db, "ic_assets") == 6
    assert (await svc.list_assets("w1", q="x' OR '1'='1"))["total"] == 0
    assert len((await svc.list_assets("w1", limit=2))["items"]) == 2 and (await svc.list_assets("w1", limit=2, offset=2))["total"] == 6


# ------------------------------------------------------------------------------------------ schema guards
async def test_critical_queries_use_indexes_and_graph_hops_do_not_scan_the_workspace(db, svc):
    """Regression for a measured defect: `source_id=? OR target_id=?` produced `SEARCH ... (workspace_id=?)` (a per-hop workspace scan)."""
    await seed_asm(db)
    await svc.ingest(ASM, "w1", "a", OPEN)

    async def plan(sql, *p):
        return " | ".join(r["detail"] for r in await db.fetchall("EXPLAIN QUERY PLAN " + sql, p))
    both = await plan("SELECT * FROM (SELECT * FROM ic_relationships WHERE workspace_id=? AND source_id=? UNION ALL SELECT * FROM ic_relationships WHERE workspace_id=? AND target_id=? AND source_id<>?)", "w1", "x", "w1", "x", "x")
    assert "ix_ic_rel_src (workspace_id=? AND source_id=?)" in both and "ix_ic_rel_tgt (workspace_id=? AND target_id=?)" in both      # both ends use the full index key
    assert "SCAN ic_relationships" not in both
    assert "USING INDEX ix_ic_assets_ws_type (workspace_id=? AND asset_type=?)" in await plan("SELECT * FROM ic_assets WHERE workspace_id=? AND asset_type=? ORDER BY last_seen DESC LIMIT 50", "w1", "subdomain")
    assert "TEMP B-TREE" not in await plan("SELECT * FROM ic_assets WHERE workspace_id=? AND asset_type=? ORDER BY last_seen DESC LIMIT 50", "w1", "subdomain")
    for sql, idx in [("SELECT * FROM ic_findings WHERE workspace_id=? AND lifecycle_status=?", "ix_ic_findings_ws_status"), ("SELECT * FROM ic_findings WHERE asset_id=?", "ix_ic_findings_asset"),
                     ("SELECT * FROM ic_evidence_links WHERE workspace_id=? AND entity_kind=? AND entity_id=?", "ix_ic_evlinks_entity")]:
        assert idx in await plan(sql, *(["w1", "new"] if "lifecycle" in sql else ["x"] if "asset_id=?" in sql else ["w1", "finding", "x"]))


async def test_schema_creation_is_idempotent_and_registry_is_seeded(db, svc):
    s2 = type(svc)(db)
    await s2.ensure_schema()
    await s2.ensure_schema()
    assert await count(db, "ic_relationship_types") == len(sc.RELATIONSHIP_TYPES)
    assert {r["rel_type"] for r in await db.fetchall("SELECT rel_type FROM ic_relationship_types")} >= {"HOSTS", "AFFECTED_BY", "MEMBER_OF", "RESOLVES_TO"}

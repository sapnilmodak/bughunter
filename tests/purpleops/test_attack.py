"""ATT&CK ingestion, versioning, mappings and threat profiles (synthetic fixture bundles)."""
import asyncio
import json

import pytest

from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.attack.source import DirectorySource, OfficialSource, SourceError
from siorf.purpleops.attack.stix import AttackFormatError, parse_bundle
from tests.purpleops.conftest import ADMIN, LEAD, OP, make_bundle, sid
from tests.reasoning.conftest import put_asset

pytestmark = pytest.mark.asyncio


def edit(raw, fn):
    b = json.loads(raw)
    fn(b)
    return json.dumps(b).encode()


async def code(coro):
    with pytest.raises(IntelligenceError) as e:
        await coro
    return e.value.status_code


# ---------------------------------------------------------------- parser and source
async def test_parser_keeps_published_structure_and_reports_problems():
    p = parse_bundle(make_bundle("1.0"), "enterprise-attack", "1.0")
    assert p.version == "1.0" and p.stats["techniques"] == 3 and p.stats["subtechniques"] == 1
    sub = next(o for o in p.objects if o["external_id"] == "T9001.001")
    assert sub["parent_external_id"] == "T9001" and sub["tactics"] == ["execution"]
    dangling = edit(make_bundle(), lambda b: b["objects"].append({"type": "relationship", "id": sid("relationship", "x"), "relationship_type": "uses", "source_ref": sid("tool", "gone"), "target_ref": sid("tool", "gone2")}))
    assert parse_bundle(dangling, "enterprise-attack").stats["problems"]["dangling_relationship"]["count"] == 1


@pytest.mark.parametrize("raw,why", [
    (b"not json", "JSON"), (b'{"type":"x"}', "STIX bundle"),
    (edit(make_bundle(), lambda b: b["objects"].pop(0)), "version"),
    (edit(make_bundle(), lambda b: b["objects"].append(dict(b["objects"][-1]))), "duplicate"),
    (edit(make_bundle(), lambda b: b.__setitem__("objects", [o for o in b["objects"] if o["type"] != "x-mitre-tactic"])), "tactic"),
    (edit(make_bundle(), lambda b: [o for o in b["objects"] if o["type"] == "attack-pattern"][0]["external_references"][0].__setitem__("external_id", "T1;DROP")), "malformed"),
    (edit(make_bundle(), lambda b: [o for o in b["objects"] if o["type"] == "attack-pattern"][0].__setitem__("kill_chain_phases", [{"kill_chain_name": "mitre-attack", "phase_name": "invented"}])), "does not define"),
    (edit(make_bundle(), lambda b: b["objects"][2].__setitem__("id", "bad id")), "well-formed"),
])
async def test_parser_rejects_structurally_invalid_bundles(raw, why):
    with pytest.raises(AttackFormatError, match=why):
        parse_bundle(raw, "enterprise-attack")


async def test_parser_rejects_wrong_expected_version_and_domain():
    with pytest.raises(AttackFormatError):
        parse_bundle(make_bundle("1.0"), "enterprise-attack", "2.0")
    with pytest.raises(AttackFormatError):
        parse_bundle(make_bundle(), "cloud-attack")


async def test_sources_cannot_be_pointed_elsewhere(tmp_path):
    for url in ("https://evil.example/enterprise.json", "http://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/x", "file:///etc/passwd"):
        with pytest.raises(SourceError, match="outside the official"):
            OfficialSource()._get(url, 10)
    d = DirectorySource(str(tmp_path))
    for name in ("../secret", "/etc/passwd", "sub/x"):
        with pytest.raises(SourceError):
            d._read(name, 100)
    with pytest.raises(SourceError, match="invalid version"):
        await d.fetch("enterprise-attack", {"version": "../1"})


# ---------------------------------------------------------------- synchronization and history
async def test_only_a_platform_admin_can_sync(attack):
    assert await code(attack.sync(LEAD, "enterprise-attack")) == 403
    assert await code(attack.sync(ADMIN, "other")) == 422
    assert await code(attack.sync(ADMIN, "enterprise-attack", "9.9")) == 404
    assert await code(attack.techniques()) == 404, "nothing is served before a successful import"


async def test_import_then_unchanged_without_downloading_again(attack, source):
    r = await attack.sync(ADMIN)
    assert r["outcome"] == "imported" and r["dataset"]["status"] == "active" and r["dataset"]["stats"]["techniques"] == 3
    again = await attack.sync(ADMIN)
    assert again["outcome"] == "unchanged" and source.fetches == 1
    assert [e["outcome"] for e in (await attack.datasets())["recent_syncs"]] == ["unchanged", "imported"]


async def test_upgrade_keeps_history_and_diff_reports_changes(loaded, source):
    source.add("2.0", revoke=("T9002",), deprecate=("T9001.001",), extra_techniques=("T9004",))
    r = await loaded.sync(ADMIN)
    assert r["outcome"] == "imported" and r["previous_version"] == "1.0"
    ds = {d["version"]: d["status"] for d in (await loaded.datasets())["items"]}
    assert ds == {"1.0": "superseded", "2.0": "active"}
    assert (await loaded.technique("T9002", version="1.0"))["technique"]["revoked"] is False, "history is preserved"
    now = await loaded.technique("T9002")
    assert now["technique"]["revoked"] and now["revoked_by"] == ["T9003"]
    assert (await loaded.technique_status("enterprise-attack", "T9002"))["status"] == "revoked"
    d = await loaded.diff("enterprise-attack", "1.0", "2.0")
    assert [x["id"] for x in d["added"]] == ["T9004"] and [x["id"] for x in d["newly_revoked"]] == ["T9002"] and [x["id"] for x in d["newly_deprecated"]] == ["T9001.001"]
    live = {t["id"] for t in (await loaded.techniques())["items"]}
    assert live == {"T9001", "T9003", "T9004"}
    back = await loaded.sync(ADMIN, version="1.0")
    assert back["outcome"] == "reactivated" and (await loaded.resolve_dataset("enterprise-attack"))["version"] == "1.0"


async def test_failed_imports_never_replace_the_active_dataset(loaded, source, monkeypatch):
    source.add("2.0", raw=b"garbage")
    assert await code(loaded.sync(ADMIN)) == 422
    assert (await loaded.resolve_dataset("enterprise-attack"))["version"] == "1.0"
    source.add("3.0")
    real = loaded.bulk_insert
    calls = {"n": 0}

    async def flaky(sql, rows):
        calls["n"] += 1
        if "relationships" in sql:
            raise RuntimeError("disk full")
        await real(sql, rows)
    monkeypatch.setattr(loaded, "bulk_insert", flaky)
    assert await code(loaded.sync(ADMIN, version="3.0")) == 500
    assert (await loaded.resolve_dataset("enterprise-attack"))["version"] == "1.0"
    failed = [d for d in (await loaded.datasets())["items"] if d["status"] == "failed"]
    assert failed and "disk full" in failed[0]["error"]
    n = await loaded.db.fetchone("SELECT COUNT(*) AS n FROM px_attack_objects WHERE dataset_id=?", (failed[0]["dataset_id"],))
    assert n["n"] == 0, "partial rows are removed"
    monkeypatch.setattr(loaded, "bulk_insert", real)
    assert (await loaded.sync(ADMIN, version="3.0"))["outcome"] == "imported", "a failed import can be retried"


async def test_bulk_insert_is_all_or_nothing(loaded):
    row = ("log-1", "enterprise-attack", None, "x", "", None, "a", 1.0, 1.0)
    sql = "INSERT INTO px_attack_sync_log (log_id,domain,requested_version,outcome,detail,dataset_id,actor,started_at,finished_at) VALUES (?,?,?,?,?,?,?,?,?)"
    with pytest.raises(Exception):
        await loaded.bulk_insert(sql, [row, row])
    assert not await loaded.db.fetchone("SELECT 1 AS x FROM px_attack_sync_log WHERE log_id='log-1'")


async def test_concurrent_syncs_import_once(attack):
    res = await asyncio.gather(attack.sync(ADMIN), attack.sync(ADMIN), return_exceptions=True)
    assert sum(1 for r in res if isinstance(r, dict) and r["outcome"] == "imported") == 1, res
    assert all(isinstance(r, dict) or getattr(r, "status_code", None) == 409 for r in res), res
    assert len([d for d in (await attack.datasets())["items"] if d["status"] == "active"]) == 1


# ---------------------------------------------------------------- queries
async def test_technique_detail_contains_only_published_relationships(loaded):
    t = await loaded.technique("T9001")
    assert [s["id"] for s in t["subtechniques"]] == ["T9001.001"]
    assert [m["id"] for m in t["mitigations"]] == ["M9001"] and [g["id"] for g in t["groups"]] == ["G9001"] and t["campaigns"] == []
    a = t["detection_strategies"][0]["analytics"][0]
    assert a["log_sources"] == [{"name": "auditd:SYSCALL", "channel": "execve", "data_component": "Process Creation"}]
    assert t["groups"][0]["references"][0]["source_name"] == "SYNTHETIC report"
    assert await code(loaded.technique("T0000")) == 404
    tac = await loaded.tactics()
    assert [x["shortname"] for x in tac["items"]] == ["execution", "persistence"] and tac["items"][0]["technique_count"] == 3


async def test_search_filters_are_literal_and_bounded(loaded):
    assert (await loaded.techniques(q="t9001"))["total"] == 2
    assert (await loaded.techniques(q="%"))["total"] == 0, "wildcards are matched literally"
    assert (await loaded.techniques(tactic="persistence"))["total"] == 1
    assert (await loaded.techniques(subtechniques=True))["total"] == 1
    assert await code(loaded.techniques(tactic="%")) == 422
    assert (await loaded.techniques(limit=1, offset=1))["items"][0]["id"] == "T9001.001"


# ---------------------------------------------------------------- mappings
async def test_mapping_rules_review_and_tenancy(mappings, db):
    await put_asset(db, "w1", "a1", "host", "h1", "h1")
    m = await mappings.create("w1", OP, "asset", "a1", "T9001", source="ai_suggestion")
    assert m["status"] == "suggested" and m["dataset_version"] == "1.0" and "does not establish" in m["note"]
    assert await code(mappings.create("w1", OP, "asset", "a1", "T9001")) == 409
    assert await code(mappings.create("w2", OP, "asset", "a1", "T9001")) == 404, "another workspace's asset cannot be referenced"
    assert await code(mappings.create("w1", OP, "asset", "a1", "T0001")) == 422
    assert await code(mappings.create("w1", OP, "nonsense", "a1", "T9001")) == 422
    assert await code(mappings.create("w1", OP, "detection_rule", "r1", "T9001", evidence=[{"artifact_id": "missing"}])) == 422
    assert await code(mappings.review("w1", OP, m["mapping_id"], "verify", evidence=[{"note": "x"}], methodology="m")) == 403, "the author cannot verify"
    assert await code(mappings.review("w1", LEAD, m["mapping_id"], "verify")) == 422, "needs evidence and methodology"
    v = await mappings.review("w1", LEAD, m["mapping_id"], "verify", methodology="analyst compared telemetry", evidence=[{"reference": "https://example.test/ticket"}], confidence="high")
    assert v["status"] == "verified" and v["reviewed_by"] == "lead" and v["last_verified_at"]
    assert await code(mappings.get("w2", m["mapping_id"])) == 404
    assert (await mappings.list("w2"))["total"] == 0


async def test_dataset_upgrade_marks_mappings_stale_without_repointing(mappings, loaded, source):
    a = await mappings.create("w1", OP, "detection_rule", "r1", "T9002")
    b = await mappings.create("w1", OP, "detection_rule", "r1", "T9001")
    source.add("2.0", revoke=("T9002",))
    await loaded.sync(ADMIN)
    res = await mappings.revalidate("enterprise-attack")
    assert res["mappings_marked_stale"] == 1
    s = await mappings.get("w1", a["mapping_id"])
    assert s["status"] == "stale" and "T9003" in s["status_reason"] and s["technique_id"] == "T9002"
    assert (await mappings.get("w1", b["mapping_id"]))["status"] == "suggested"
    assert await code(mappings.create("w1", OP, "scenario", "s", "T9002")) == 422


# ---------------------------------------------------------------- threat profiles
async def test_profile_assessment_lists_documented_techniques_and_claims_no_coverage(profiles, mappings):
    for bad in ({"name": "x"}, {"name": "x", "group_ids": ["G0000"]}, {"name": "x", "manual_techniques": [{"technique_id": "T9001"}]},
                {"name": "x", "manual_techniques": [{"technique_id": "T0000", "reference": "https://e.test"}]}, {"name": "<script>", "group_ids": ["G9001"]}):
        assert await code(profiles.create("w1", OP, bad)) == 422, bad
    p = await profiles.create("w1", OP, {"name": "Synthetic profile", "group_ids": ["G9001"], "campaign_ids": ["C9001"], "industry": "finance",
                                          "manual_techniques": [{"technique_id": "T9001.001", "reference": "https://example.test/advisory", "note": "seen in advisory"}]})
    assert await code(profiles.create("w1", OP, {"name": "Synthetic profile", "group_ids": ["G9001"]})) == 409
    m = await mappings.create("w1", OP, "detection_rule", "r9", "T9001")
    a = await profiles.assessment("w1", p["profile_id"])
    by = {t["technique_id"]: t for t in a["techniques"]}
    assert set(by) == {"T9001", "T9001.001", "T9002", "T9003"}
    assert by["T9001"]["documented_by"][0]["source"] == "G9001" and by["T9001.001"]["documented_by"][0]["source"] == "analyst"
    assert by["T9001"]["mitigations"][0]["id"] == "M9001" and by["T9001"]["detection_strategies"][0]["log_sources"] == ["auditd:SYSCALL"]
    assert by["T9001"]["has_verified_rule_mapping"] is False, "a suggested mapping does not count"
    await mappings.review("w1", LEAD, m["mapping_id"], "verify", methodology="read the rule", evidence=[{"note": "rule r9"}])
    a2 = await profiles.assessment("w1", p["profile_id"])
    assert a2["summary"]["without_verified_detection_rule_mapping"] == 3
    assert "not a validated detection" in a2["limitations"] and "coverage" not in a2["summary"]
    assert await code(profiles.assessment("w2", p["profile_id"])) == 404

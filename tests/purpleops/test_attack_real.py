"""The OFFICIAL ATT&CK bundles (skipped unless ATTACK_TEST_DIR holds the official index.json and the bundle files): all three domains, a real version upgrade, counts reconciled against an
independent reading of the raw JSON, published relationships spot-checked."""
import json
import os
import time

import pytest

from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.attack.source import DirectorySource
from siorf.purpleops.mapping import MappingService
from siorf.purpleops.threats import ThreatProfileService
from tests.purpleops.conftest import ADMIN, OP

DIR = os.getenv("ATTACK_TEST_DIR")
if not DIR:
    pytest.skip("set ATTACK_TEST_DIR to a directory with the official ATT&CK index.json and bundles", allow_module_level=True)
pytestmark = pytest.mark.asyncio


def raw(domain, version):
    with open(os.path.join(DIR, f"{domain}-{version}.json"), encoding="utf-8") as f:
        return json.load(f)["objects"]


def expected(domain, version):
    ap = [o for o in raw(domain, version) if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")]
    return sum(1 for o in ap if not o.get("x_mitre_is_subtechnique")), sum(1 for o in ap if o.get("x_mitre_is_subtechnique"))


async def test_official_enterprise_upgrade_and_other_domains(db, clock):
    attack = AttackIntelligenceService(db, source=DirectorySource(DIR), clock=clock)
    t0 = time.perf_counter()
    old = await attack.sync(ADMIN, "enterprise-attack", "19.1")
    t_old = time.perf_counter() - t0
    assert old["outcome"] == "imported"
    stats = old["dataset"]["stats"]
    assert (stats["techniques"], stats["subtechniques"]) == expected("enterprise-attack", "19.1")
    mappings = MappingService(db, attack, clock=clock)
    d0 = await attack.diff("enterprise-attack", "19.1", "19.1")
    assert not any(d0[k] for k in ("added", "newly_revoked", "newly_deprecated", "removed", "renamed", "tactics_changed"))

    t0 = time.perf_counter()
    new = await attack.sync(ADMIN, "enterprise-attack")
    t_new = time.perf_counter() - t0
    assert new["dataset"]["version"] == "20.1" and new["previous_version"] == "19.1", new
    stats = new["dataset"]["stats"]
    assert (stats["techniques"], stats["subtechniques"]) == expected("enterprise-attack", "20.1")
    n_obj = (await db.fetchone("SELECT COUNT(*) AS n FROM px_attack_objects WHERE dataset_id=?", (new["dataset"]["dataset_id"],)))["n"]
    n_rel = (await db.fetchone("SELECT COUNT(*) AS n FROM px_attack_relationships WHERE dataset_id=?", (new["dataset"]["dataset_id"],)))["n"]
    src = raw("enterprise-attack", "20.1")
    ids = {o["id"] for o in src}
    assert n_rel == sum(1 for o in src if o["type"] == "relationship" and o["source_ref"] in ids and o["target_ref"] in ids)
    assert n_obj == sum(stats["objects_by_type"].values())
    print(f"\nOFFICIAL enterprise import: 19.1 {t_old:.1f}s, 20.1 {t_new:.1f}s, {n_obj} objects, {n_rel} relationships; stats={json.dumps(stats)}")

    diff = await attack.diff("enterprise-attack", "19.1", "20.1")
    before = {o["external_references"][0]["external_id"] for o in raw("enterprise-attack", "19.1") if o["type"] == "attack-pattern"}
    after_live = {o["external_references"][0]["external_id"] for o in src if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")}
    assert {x["id"] for x in diff["added"]} == after_live - before
    print("diff 19.1->20.1:", {k: len(v) for k, v in diff.items() if isinstance(v, list)})

    tac = await attack.tactics()
    assert len(tac["items"]) == sum(1 for o in src if o["type"] == "x-mitre-tactic" and not o.get("revoked") and not o.get("x_mitre_deprecated"))
    t = await attack.technique("T1059")
    published_subs = {o["external_references"][0]["external_id"] for o in src if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")
                      and o["external_references"][0]["external_id"].startswith("T1059.")}
    assert {s["id"] for s in t["subtechniques"]} == published_subs and len(published_subs) >= 5
    assert t["mitigations"] and t["groups"] and t["detection_strategies"] and t["detection_strategies"][0]["analytics"]
    assert any(ls["data_component"] for a in t["detection_strategies"][0]["analytics"] for ls in a["log_sources"])
    src_desc = next(o["description"] for o in src if o["type"] == "attack-pattern" and o["external_references"][0]["external_id"] == "T1059" and not o.get("revoked"))
    assert t["technique"]["description"] == src_desc[:20000], "descriptions are stored exactly as published"

    g = (await attack.entities("intrusion-set", q="APT29"))["items"]
    assert g, "a published group is searchable by name or alias"
    profiles = ThreatProfileService(db, attack, clock=clock)
    p = await profiles.create("w1", OP, {"name": "Official group profile", "group_ids": [g[0]["id"]]})
    t0 = time.perf_counter()
    a = await profiles.assessment("w1", p["profile_id"])
    print(f"assessment of {g[0]['id']} {g[0]['name']}: {a['technique_total']} techniques in {time.perf_counter() - t0:.1f}s")
    assert a["technique_total"] > 20 and all(x["documented_by"] for x in a["techniques"]) and not a["unresolved_references"]
    m = await mappings.create("w1", OP, "scenario", "s1", a["techniques"][0]["technique_id"])
    assert m["dataset_version"] == "20.1"

    for domain in ("mobile-attack", "ics-attack"):
        r = await attack.sync(ADMIN, domain)
        s = r["dataset"]["stats"]
        assert (s["techniques"], s["subtechniques"]) == expected(domain, "20.1"), domain
        assert (await attack.tactics(domain))["items"]
        print(domain, r["dataset"]["version"], s["techniques"], s["subtechniques"], "problems:", list(s["problems"]))
    assert {d["domain"] for d in (await attack.datasets())["items"] if d["status"] == "active"} == {"enterprise-attack", "mobile-attack", "ics-attack"}

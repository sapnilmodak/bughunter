"""Phase 6 fixtures. `make_bundle` builds a SMALL SYNTHETIC test bundle (invented ids/names, clearly marked) so unit tests need no network; test_attack_real.py uses the official bundles."""
import json
import uuid

import pytest
import pytest_asyncio

from tests.campaigns.conftest import *  # noqa: F401,F403  (clock, template_db, db, actors)
from tests.campaigns.conftest import ADMIN, LEAD, OP, OBS  # noqa: F401

from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.mapping import MappingService
from siorf.purpleops.threats import ThreatProfileService

NS = uuid.UUID("12345678-1234-5678-1234-567812345678")


def sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, kind + key)}"


def make_bundle(version="1.0", revoke=(), deprecate=(), extra_techniques=()):
    """tactics: execution, persistence; techniques T9001 (+ T9001.001), T9002, T9003; a group G9001 using T9001/T9002; a campaign C9001; one mitigation; one detection strategy with an analytic."""
    def obj(kind, key, **kw):
        return {"type": kind, "id": sid(kind, key), "name": kw.pop("name", key), "created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z", **kw}

    def ext(eid):
        return [{"source_name": "mitre-attack", "external_id": eid, "url": f"https://example.test/{eid}"}, {"source_name": "SYNTHETIC test reference", "url": "https://example.test/ref", "description": "fixture"}]
    tactics = [obj("x-mitre-tactic", t, name=t.title(), x_mitre_shortname=t, external_references=ext(f"TA90{i:02d}")) for i, t in enumerate(("execution", "persistence"), 1)]
    objs = [{"type": "x-mitre-collection", "id": sid("x-mitre-collection", "c"), "x_mitre_version": version, "name": "SYNTHETIC"},
            obj("x-mitre-matrix", "m", name="Synthetic Matrix", tactic_refs=[tactics[0]["id"], tactics[1]["id"]], external_references=ext("enterprise-attack")), *tactics]
    techs = {"T9001": ("execution", False), "T9001.001": ("execution", True), "T9002": ("persistence", False), "T9003": ("execution", False)}
    for t in extra_techniques:
        techs[t] = ("execution", False)
    for eid, (tac, sub) in techs.items():
        o = obj("attack-pattern", eid, name=f"Synthetic {eid}", description=f"SYNTHETIC description of {eid}", external_references=ext(eid), x_mitre_is_subtechnique=sub,
                kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": tac}], x_mitre_platforms=["Linux", "Windows"])
        if eid in revoke:
            o["revoked"] = True
        if eid in deprecate:
            o["x_mitre_deprecated"] = True
        objs.append(o)
    group = obj("intrusion-set", "G9001", name="Synthetic Group", aliases=["SynthBear"], external_references=ext("G9001"))
    camp = obj("campaign", "C9001", name="Synthetic Campaign", external_references=ext("C9001"))
    mit = obj("course-of-action", "M9001", name="Synthetic Mitigation", external_references=ext("M9001"))
    comp = obj("x-mitre-data-component", "DC1", name="Process Creation", external_references=ext("DC9001"))
    analytic = obj("x-mitre-analytic", "AN1", name="Synthetic analytic", external_references=ext("AN9001"), x_mitre_platforms=["Linux"],
                   x_mitre_log_source_references=[{"name": "auditd:SYSCALL", "channel": "execve", "x_mitre_data_component_ref": comp["id"]}])
    strat = obj("x-mitre-detection-strategy", "DET1", name="Synthetic strategy", external_references=ext("DET9001"), x_mitre_analytic_refs=[analytic["id"]])
    objs += [group, camp, mit, comp, analytic, strat]

    def rel(kind, src, tgt, key, desc="SYNTHETIC relationship"):
        return {"type": "relationship", "id": sid("relationship", key), "relationship_type": kind, "source_ref": src, "target_ref": tgt, "description": desc,
                "external_references": [{"source_name": "SYNTHETIC report", "url": "https://example.test/report"}], "created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z"}
    t = lambda e: sid("attack-pattern", e)  # noqa: E731
    objs += [rel("subtechnique-of", t("T9001.001"), t("T9001"), "s1"), rel("uses", group["id"], t("T9001"), "u1"), rel("uses", group["id"], t("T9002"), "u2"), rel("uses", camp["id"], t("T9003"), "u3"),
             rel("mitigates", mit["id"], t("T9001"), "mi1"), rel("detects", strat["id"], t("T9001"), "d1")]
    for e in revoke:
        objs.append(rel("revoked-by", t(e), t("T9003"), f"rv{e}"))
    return json.dumps({"type": "bundle", "id": sid("bundle", version), "objects": objs}).encode()


class MemorySource:
    """Test source: same interface as the official source, content supplied by the test."""

    def __init__(self):
        self.bundles = {}
        self.fetches = 0

    def add(self, version, raw=None, domain="enterprise-attack", modified=None, **kw):
        self.bundles[(domain, version)] = (raw if raw is not None else make_bundle(version, **kw), modified or f"2020-0{len(self.bundles) + 1}-01T00:00:00Z")

    async def versions(self, domain):
        return [{"version": v, "url": f"memory://{d}/{v}", "modified": m} for (d, v), (_, m) in self.bundles.items() if d == domain]

    async def fetch(self, domain, entry):
        self.fetches += 1
        return self.bundles[(domain, entry["version"])][0]


@pytest.fixture
def source():
    s = MemorySource()
    s.add("1.0")
    return s


@pytest_asyncio.fixture
async def attack(db, source, clock):
    a = AttackIntelligenceService(db, source=source, clock=clock)
    await a.ensure_schema()
    return a


@pytest_asyncio.fixture
async def loaded(attack):
    await attack.sync(ADMIN, "enterprise-attack")
    return attack


@pytest_asyncio.fixture
async def mappings(db, loaded, clock):
    return MappingService(db, loaded, clock=clock)


@pytest_asyncio.fixture
async def profiles(db, loaded, clock):
    return ThreatProfileService(db, loaded, clock=clock)

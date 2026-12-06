"""Hand-built unified graphs for tests (inputs, not production data)."""
import time

from siorf.identity.collectors import aws
from siorf.identity.engine import IdentityModel
from siorf.reasoning.graph import UnifiedGraph
from tests.identity.fixtures import arn, aws_doc

NOW = time.time()
ROLE_ADMIN = arn("role", "Ec2AdminRole")


def asset(aid, atype, name, key=None, crit=None, attrs=None):
    return {"asset_id": aid, "asset_type": atype, "canonical_key": key or name, "display_name": name, "lifecycle_status": "active", "criticality": crit, "attributes": attrs or {}}


def rel(rid, typ, s, d, status="observed", last=None):
    return {"rel_id": rid, "rel_type": typ, "source_id": s, "target_id": d, "source_kind": "asset", "target_kind": "asset", "status": status, "confidence": 0.9, "first_observed": NOW, "last_observed": last or NOW}


def finding(fid, aid, title, cwes, verification="unverified", lifecycle="open", sev="high", cves=(), category="web_vulnerability", evidence=True, collected=None):
    return {"finding_id": fid, "asset_id": aid, "category": category, "title": title, "severity": sev, "confidence": 0.8, "verification_status": verification, "lifecycle_status": lifecycle,
            "source_engine": "test", "first_seen": NOW, "last_seen": NOW, "cves": list(cves), "cwes": list(cwes), "cvss": 9.0,
            "evidence": [{"evidence_id": "ev-" + fid, "type": "http", "integrity": "ok", "collected_at": collected or NOW}] if evidence else []}


def scenario(verification="unverified", lifecycle="open", rels_status="observed"):
    g = UnifiedGraph(identity=IdentityModel.from_bundles([aws.collect(aws_doc(), 1.0)]))
    for a in (asset("url1", "url", "https://shop.example", attrs={"root_target": True}), asset("web1", "server", "web1"), asset("db1", "database", "db1", crit="critical"),
              asset("role1", "role", "Ec2AdminRole", key=ROLE_ADMIN), asset("decoy", "server", "decoy")):
        g.assets[a["asset_id"]] = a
    g.rels = [rel("r1", "DEPLOYED_ON", "url1", "web1", rels_status), rel("r2", "RUNS_AS", "web1", "role1"), rel("r3", "CONNECTS_TO", "web1", "web1"), rel("r4", "COMMUNICATES_WITH", "decoy", "web1")]
    for f in (finding("f1", "web1", "RCE in app", [94], verification, lifecycle), finding("f2", "decoy", "XSS", [79])):
        g.findings[f["finding_id"]] = f
    g.reindex()
    return g

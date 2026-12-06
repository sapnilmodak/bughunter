"""End-to-end through the platform's REAL writers and REAL tables (not hand-made rows):

  ASMService.ingest_recon_result / NetworkDiscoveryService.save_scan / Database.upsert_job + add_finding
      -> ingestion adapters -> canonical assets, findings, evidence, relationships, events -> overview / graph / lifecycle.

Requires the API service package (container); skipped on hosts where it cannot be imported.
"""
import pytest
import pytest_asyncio

try:
    import siorf.api.services.asm_service as asm_mod
    import siorf.api.services.network_discovery_service as nd_mod
except ImportError as _e:                   # e.g. native DLLs blocked on a locked-down workstation: run in the project container
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)

from siorf.intelligence.adapters import ADAPTERS  # noqa: E402
from siorf.intelligence.service import IntelligenceService  # noqa: E402
from siorf.storage.database import Database  # noqa: E402
from tests.intelligence.helpers import AuditSink, add_workspace, sqli  # noqa: E402

pytestmark = pytest.mark.asyncio

RECON = {
    "target": "example.com", "root_ips": ["93.184.216.34"],
    "subdomains": [{"name": "www.example.com", "ips": ["93.184.216.34"], "discovered_via": "dns", "depth": 1},
                   {"name": "old.example.com", "ips": [], "discovered_via": "crt", "depth": 1}],
    "ports": [{"host": "93.184.216.34", "ip": "93.184.216.34", "port": 443, "service_guess": "https"}],
    "endpoints": [{"url": "https://www.example.com/login", "status_code": 200, "source": "crawl"}],
    "directories": [{"url": "https://www.example.com/admin/", "status_code": 403, "source": "bruteforce"}],
}


@pytest_asyncio.fixture
async def real(tmp_path):
    db = Database(str(tmp_path / "real.db"))
    await db.connect()                                         # creates the platform's own scan_jobs / findings / audits tables
    await db.execute("CREATE TABLE IF NOT EXISTS workspaces (workspace_id TEXT PRIMARY KEY, name TEXT, description TEXT, created_by TEXT, created_at REAL)")
    await add_workspace(db, "w1")
    await add_workspace(db, "w2")
    audit = AuditSink()
    svc = IntelligenceService(db, audit)
    await svc.ensure_schema()
    return db, svc, audit


async def run_all(svc, ws="w1"):
    return [await svc.ingest(ADAPTERS[a], ws, "analyst", {"assign_unscoped": a != "dast-findings"}) for a in ("asm-assets", "network-scans", "dast-findings")]


async def total_rows(db):
    return {t: (await db.fetchone(f"SELECT COUNT(*) AS c FROM {t}"))["c"] for t in ("ic_assets", "ic_asset_observations", "ic_findings", "ic_finding_occurrences", "ic_relationships",
                                                                                  "ic_relationship_observations", "ic_evidence", "ic_evidence_links", "ic_source_records", "ic_asset_identifiers")}


async def seed_engines(db):
    await asm_mod.ASMService(db).ingest_recon_result("example.com", "recon-1", RECON, "tester")
    await nd_mod.NetworkDiscoveryService(db).save_scan("scan-1", "10.0.0.0/24", {"hosts": [{"ip": "10.0.0.5", "ports": [{"port": 22, "protocol": "tcp", "service_guess": "ssh", "banner": "OpenSSH_8.9 password=hunter2"}]}]}, created_by="tester")
    await db.upsert_job({"job_id": "job-A", "target": "https://www.example.com", "state": "completed", "workspace_id": "w1"})
    await db.upsert_job({"job_id": "job-B", "target": "https://other.example.org", "state": "completed", "workspace_id": "w2"})
    await db.add_finding("job-A", sqli(endpoint="https://www.example.com/login", evidence={"module_id": "sqli", "request": {"Cookie": "sid=abc"}}))   # real writer: no workspace on the row
    await db.add_finding("job-B", sqli(endpoint="https://other.example.org/x"))


async def test_every_engine_flows_into_the_canonical_core_and_one_ip_is_one_asset(real):
    db, svc, audit = real
    await seed_engines(db)
    batches = await run_all(svc)
    assert [b["status"] for b in batches] == ["completed", "completed", "completed"], [b["errors"] for b in batches]
    assets = {(a["asset_type"], a["canonical_key"]): a for a in (await svc.list_assets("w1", limit=200))["items"]}
    # ASM produced all six canonical kinds from one real recon result
    for k in [("domain", "example.com"), ("subdomain", "www.example.com"), ("subdomain", "old.example.com"), ("ip_address", "93.184.216.34"),
              ("network_service", "93.184.216.34:443"), ("url", "https://www.example.com/login"), ("url", "https://www.example.com/admin/"), ("web_application", "https://www.example.com")]:
        assert k in assets, k
    assert len([a for a in assets if a[0] == "ip_address" and a[1] == "93.184.216.34"]) == 1       # root_ips AND subdomain resolution => one asset
    assert ("network_service", "10.0.0.5:22/tcp") in assets and ("ip_address", "10.0.0.5") in assets    # network engine
    # DAST: only w1's job; the finding row had no workspace of its own (real writer), the join supplied it
    fs = (await svc.list_findings("w1"))["items"]
    assert [f["title"] for f in fs] == ["SQL Injection"] and (await svc.list_findings("w2"))["total"] == 0
    f = await svc.get_finding("w1", fs[0]["finding_id"])
    assert f["asset"]["canonical_key"] == "https://www.example.com/login" and f["occurrences"][0]["source_engine"] == "dast"
    # evidence from the network engine had a secret in the banner: redacted before storage
    banner_ev = [e for e in (await svc.list_evidence("w1", limit=100))["items"]]
    for e in banner_ev:
        assert "hunter2" not in (await svc.get_evidence("w1", e["evidence_id"]))["content"]
    # relationships across engines, each with provenance
    types = {r["rel_type"] for r in (await svc.list_relationships("w1", limit=500))["items"]}
    assert {"HOSTS", "RESOLVES_TO", "BELONGS_TO", "AFFECTED_BY"} <= types
    # the analyst workflow: asset -> findings -> evidence -> relationships -> lifecycle
    url_asset = assets[("url", "https://www.example.com/login")]
    assert (await svc.asset_findings("w1", url_asset["asset_id"]))["total"] == 1
    ev = await svc.asset_evidence("w1", url_asset["asset_id"])
    assert len(ev) == 2 and len({e["content_hash"] for e in ev}) == 2        # ASM's crawl result AND DAST's finding evidence, on ONE canonical asset
    assert url_asset["finding_count"] == 1                                    # list view carries the drill-down count
    g = await svc.neighbors("w1", "asset", url_asset["asset_id"])
    assert {n["kind"] for n in g["nodes"]} == {"asset", "finding"}
    await svc.transition_finding("w1", f["finding_id"], "triaged", "analyst")
    o = await svc.overview("w1")
    assert o["findings_by_status"] == {"triaged": 1} and o["assets_total"] == len(assets) and o["ingestion_success_rate"] == 1.0
    assert any(a[1] == "intelligence.ingest" for a in audit.entries)


async def test_rerunning_every_adapter_over_unchanged_real_data_creates_nothing(real):
    db, svc, _ = real
    await seed_engines(db)
    await run_all(svc)
    before = await total_rows(db)
    again = await run_all(svc)
    assert all(b["counts"]["assets_created"] == b["counts"]["findings_created"] == b["counts"]["relationships_created"] == b["counts"]["evidence_created"] == 0 for b in again)
    assert await total_rows(db) == before


async def test_assets_that_vanish_from_a_rescan_become_inactive_but_are_never_deleted(real):
    db, svc, _ = real
    await seed_engines(db)
    await run_all(svc)
    shrunk = {**RECON, "subdomains": [RECON["subdomains"][0]]}                      # old.example.com disappears from the recon result
    await asm_mod.ASMService(db).ingest_recon_result("example.com", "recon-2", shrunk, "tester")   # the real writer marks it 'removed'
    await svc.ingest(ADAPTERS["asm-assets"], "w1", "analyst", {"assign_unscoped": True})
    old = (await svc.list_assets("w1", q="old.example.com", asset_type="subdomain"))["items"][0]
    assert old["lifecycle_status"] == "inactive"                                    # absence => inactive, not deleted
    detail = await svc.get_asset("w1", old["asset_id"])
    assert len(detail["observations"]) >= 2                                         # the change is in the observation history
    assert next(a for a in (await svc.list_assets("w1", q="www.example.com", asset_type="subdomain"))["items"])["lifecycle_status"] == "active"


async def test_a_finding_from_a_later_scan_reopens_a_remediated_one_end_to_end(real):
    db, svc, _ = real
    await seed_engines(db)
    await run_all(svc)
    fid = (await svc.list_findings("w1"))["items"][0]["finding_id"]
    for to in ("triaged", "confirmed", "remediation_planned", "remediated"):
        await svc.transition_finding("w1", fid, to, "analyst")
    import asyncio
    await asyncio.sleep(0.02)
    await db.add_finding("job-A", sqli(endpoint="https://www.example.com/login", evidence={"module_id": "sqli", "request": {"Cookie": "sid=abc"}}))   # same issue found again
    await svc.ingest(ADAPTERS["dast-findings"], "w1", "analyst", {})
    d = await svc.get_finding("w1", fid)
    assert d["lifecycle_status"] == "reopened" and len(d["occurrences"]) == 2 and d["history"][-1]["actor"] == "system"

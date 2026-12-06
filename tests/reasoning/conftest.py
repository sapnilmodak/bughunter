import time

import pytest_asyncio

from siorf.reasoning.service import ReasoningService
from siorf.storage.database import Database
from tests.identity.fixtures import aws_doc
from tests.intelligence.helpers import AuditSink, add_workspace, make_sources


@pytest_asyncio.fixture
async def db(tmp_path):
    d = Database(str(tmp_path / "rs.db"))
    await d.connect()
    await make_sources(d)
    for ws in ("w1", "w2"):
        await add_workspace(d, ws)
    yield d


@pytest_asyncio.fixture
async def audit():
    return AuditSink()


@pytest_asyncio.fixture
async def svc(db, audit):
    s = ReasoningService(db, audit=audit)
    await s.ensure_schema()
    return s


async def put_asset(db, ws, aid, atype, key, name, crit=None, attrs="{}"):
    t = time.time()
    await db.execute("INSERT INTO ic_assets (asset_id,workspace_id,asset_type,canonical_key,display_name,lifecycle_status,criticality,classification,attributes,first_seen,last_seen,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (aid, ws, atype, key, name, "active", crit, "internal", attrs, t, t, t, t))


async def put_rel(db, ws, rid, typ, s, d, status="observed"):
    t = time.time()
    await db.execute("INSERT INTO ic_relationships (rel_id,workspace_id,rel_type,source_kind,source_id,target_kind,target_id,status,confidence,first_observed,last_observed,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                     (rid, ws, typ, "asset", s, "asset", d, status, 0.9, t, t, t))


async def put_finding(db, ws, fid, aid, title, cwe, verification="unverified", lifecycle="open", sev="high"):
    t = time.time()
    await db.execute("INSERT INTO ic_findings (finding_id,workspace_id,asset_id,category,title,severity,confidence,verification_status,lifecycle_status,fingerprint,source_engine,first_seen,last_seen,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (fid, ws, aid, "web_vulnerability", title, sev, "high", verification, lifecycle, fid + ws, "test", t, t, t, t))
    await db.execute("INSERT INTO ic_finding_refs (ref_id,finding_id,workspace_id,ref_type,ref_value) VALUES (?,?,?,?,?)", ("ref" + fid, fid, ws, "CWE", f"CWE-{cwe}"))
    await db.execute("INSERT INTO ic_evidence (evidence_id,workspace_id,evidence_type,content_hash,size_bytes,storage_kind,content,collected_at,integrity_status) VALUES (?,?,?,?,?,?,?,?,?)", ("ev" + fid, ws, "http", fid, 1, "inline", "x", t, "verified"))
    await db.execute("INSERT INTO ic_evidence_links (link_id,workspace_id,evidence_id,entity_kind,entity_id) VALUES (?,?,?,?,?)", ("lk" + fid, ws, "ev" + fid, "finding", fid))


async def seed(svc, db, ws="w1", lifecycle="open"):
    """AWS identities (Phase 2 import) + an externally discovered url -> web server running as the admin role, with an RCE finding."""
    c = await svc.create_connector(ws, "aws", "acct", "import", None, {}, None, "alice")
    await svc.collect(ws, c["connector_id"], aws_doc(), "alice")
    from tests.reasoning.fixtures import ROLE_ADMIN
    role = await db.fetchone("SELECT asset_id FROM ic_assets WHERE workspace_id=? AND canonical_key=?", (ws, ROLE_ADMIN))
    assert role, "the Phase 2 collection must have created a canonical asset for the role"
    p = ws + "-"
    await put_asset(db, ws, p + "url", "url", "https://shop.example", "https://shop.example", attrs='{"root_target": true}')
    await put_asset(db, ws, p + "web", "server", "web1", "web1")
    await put_rel(db, ws, p + "r1", "DEPLOYED_ON", p + "url", p + "web")
    await put_rel(db, ws, p + "r2", "RUNS_AS", p + "web", role["asset_id"])
    await put_finding(db, ws, p + "f1", p + "web", "RCE in app", 94, lifecycle=lifecycle)
    return {"role": role["asset_id"], "web": p + "web", "finding": p + "f1"}

"""Fixtures that create the REAL source-table schemas used by the adapters (see test_schema_guards for the drift check)."""
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.intelligence.records import Record, SourceRef

SOURCE_DDL = [
    """CREATE TABLE IF NOT EXISTS asm_assets (asset_id TEXT PRIMARY KEY, asset_key TEXT NOT NULL UNIQUE, root_target TEXT NOT NULL,
        asset_type TEXT NOT NULL, value TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL, risk_score INTEGER NOT NULL,
        evidence TEXT, metadata TEXT, source_scan_id TEXT, first_seen REAL NOT NULL, last_seen REAL NOT NULL, updated_at REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS network_discovery_scans (scan_id TEXT PRIMARY KEY, target TEXT, status TEXT, results TEXT, progress TEXT,
        statistics TEXT, created_by TEXT, created_at REAL, updated_at REAL)""",
    "CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT, finding TEXT, created_at REAL, workspace_id TEXT)",
    """CREATE TABLE IF NOT EXISTS scan_jobs (job_id TEXT PRIMARY KEY, target TEXT, state TEXT, config TEXT, progress TEXT, stats TEXT,
        findings TEXT, report TEXT, created_at REAL, updated_at REAL, workspace_id TEXT)""",
    "CREATE TABLE IF NOT EXISTS workspaces (workspace_id TEXT PRIMARY KEY, name TEXT, description TEXT, created_by TEXT, created_at REAL)",
    """CREATE TABLE IF NOT EXISTS users (user_id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT, role TEXT DEFAULT 'viewer',
        active INTEGER DEFAULT 1, metadata TEXT, created_at REAL, updated_at REAL)""",
    """CREATE TABLE IF NOT EXISTS workspace_members (workspace_id TEXT, user_id TEXT, role TEXT NOT NULL, joined_at REAL NOT NULL, PRIMARY KEY (workspace_id, user_id))""",
] + [f"""CREATE TABLE IF NOT EXISTS {t} (scan_id TEXT PRIMARY KEY, file_path TEXT NOT NULL, file_hash TEXT NOT NULL, status TEXT NOT NULL,
        results TEXT, progress TEXT, statistics TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)""" for t in ("sca_scans", "sast_scans", "secrets_scans")]
SOURCE_DDL += [f"""CREATE TABLE IF NOT EXISTS {t} (scan_id TEXT PRIMARY KEY, {extra} TEXT NOT NULL, file_path TEXT NOT NULL, file_hash TEXT NOT NULL, status TEXT NOT NULL,
        results TEXT, progress TEXT, statistics TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)""" for t, extra in (("container_scans", "scan_mode"), ("cspm_scans", "scan_mode"), ("mobile_scans", "platform"))]
UPLOAD_COLUMNS = {"scan_id", "file_path", "file_hash", "status", "results", "created_at", "updated_at"}
# columns the adapters actually read, per table (guarded against the real repo DDL)
ADAPTER_COLUMNS = {
    "asm_assets": {"asset_id", "asset_type", "value", "status", "severity", "risk_score", "evidence", "metadata", "source_scan_id", "root_target", "first_seen", "last_seen", "updated_at"},
    "network_discovery_scans": {"scan_id", "target", "status", "results", "created_at", "updated_at"},
    "findings": {"id", "job_id", "finding", "created_at", "workspace_id"},
    "scan_jobs": {"job_id", "target", "workspace_id"},
    "sca_scans": set(), "sast_scans": set(), "secrets_scans": set(),
    "users": {"user_id", "username", "role", "active", "created_at", "updated_at"},
    "workspace_members": {"workspace_id", "user_id", "role", "joined_at"},
}
ADAPTER_COLUMNS.update({
    "pa_runs": {"run_id", "status", "scope_root", "scope_key", "target_type", "completed_at"},
    "pa_findings": {"run_id", "fingerprint", "kind", "title", "severity", "severity_rank", "component", "source_path", "line", "description", "impact",
                    "remediation", "verification_status", "status"},
    "pa_evidence": {"run_id", "owner_kind", "owner_key", "path", "line_start", "line_end", "sha256"},
})
ADAPTER_COLUMNS.update({t: set(UPLOAD_COLUMNS) for t in ("sca_scans", "sast_scans", "secrets_scans")})
ADAPTER_COLUMNS.update({"container_scans": UPLOAD_COLUMNS | {"scan_mode"}, "cspm_scans": UPLOAD_COLUMNS | {"scan_mode"}, "mobile_scans": UPLOAD_COLUMNS | {"platform"}})  # owner_id is ALTERed in, which the static scanner does not parse


async def add_mode_scan(db, table: str, mode: str, results: dict, file_hash: str = "def456", status: str = "completed", updated: float = 200.0, owner: Optional[str] = None, tenant: Optional[str] = "default") -> str:
    """`tenant` defaults to workspace w1, except for mobile rows, which have none unless one is given."""
    if tenant == "default":
        tenant = None if table == "mobile_scans" else "w1"
    sid = str(uuid.uuid4())
    mode_column = "platform" if table == "mobile_scans" else "scan_mode"
    await db.execute(f"INSERT INTO {table} (scan_id,{mode_column},file_path,file_hash,status,results,progress,statistics,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)", (sid, mode,"bundle.zip", file_hash, status, json.dumps(results), "{}", "{}", 100.0, updated))
    if owner is not None:
        await db.execute(f"UPDATE {table} SET owner_id=? WHERE scan_id=?", (owner, sid))
    if tenant is not None:
        await db.execute(f"UPDATE {table} SET tenant_workspace_id=? WHERE scan_id=?", (tenant, sid))
    return sid


async def add_upload_scan(db, table: str, results: dict, file_hash: str = "abc123", file_path: str = "app.zip", status: str = "completed", updated: float = 200.0, tenant: Optional[str] = "w1") -> str:
    sid = str(uuid.uuid4())
    await db.execute(f"INSERT INTO {table} (scan_id,file_path,file_hash,status,results,progress,statistics,created_at,updated_at,tenant_workspace_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (sid, file_path, file_hash, status, json.dumps(results), "{}", "{}", 100.0, updated, tenant))
    return sid


class AuditSink:
    def __init__(self):
        self.entries: List[tuple] = []

    async def add_audit(self, actor, action, detail):
        self.entries.append((actor, action, detail))


async def make_sources(db) -> None:
    for stmt in SOURCE_DDL:
        await db.execute(stmt)
    try:
        await db.execute("ALTER TABLE mobile_scans ADD COLUMN owner_id TEXT")  # added by ALTER in the real storage layer too
    except Exception:
        pass  # the real schema already created it
    # added by ALTER in the real services too; source assignment only covers rows with an owner
    for table, column in (("asm_assets", "owner_user_id"), ("asm_assets", "tenant_workspace_id"),
                          ("network_discovery_scans", "tenant_workspace_id")):
        try:
            await db.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
        except Exception:
            pass
    try:
        await db.execute("ALTER TABLE mobile_scans ADD COLUMN tenant_workspace_id TEXT")  # migration 060
    except Exception:
        pass
    for table in ("sca_scans", "sast_scans", "secrets_scans", "container_scans", "cspm_scans"):
        try:
            await db.execute(f"ALTER TABLE {table} ADD COLUMN tenant_workspace_id TEXT")  # migration 062
        except Exception:
            pass


SOURCE_OWNER = "tester"  # creator of the seeded ASM and network rows


async def add_workspace(db, ws: str) -> None:
    await db.execute("INSERT OR IGNORE INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?)", (ws, ws, "", "test", time.time()))
    await db.execute("INSERT OR IGNORE INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?)", (ws, SOURCE_OWNER, "member", 1.0))


async def add_asm(db, asset_type: str, value: str, status: str = "active", evidence: Optional[dict] = None, first: float = 100.0, last: float = 200.0,
                  updated: Optional[float] = None, asset_id: Optional[str] = None) -> str:
    aid = asset_id or str(uuid.uuid4())
    await db.execute("INSERT INTO asm_assets (asset_id,asset_key,root_target,asset_type,value,status,severity,risk_score,evidence,metadata,source_scan_id,first_seen,last_seen,updated_at,owner_user_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (aid, f"root|{asset_type}|{value}", "example.com", asset_type, value, status, "info", 8, json.dumps(evidence or {}), json.dumps({}), "scan-1", first, last, updated or last, SOURCE_OWNER))
    return aid


async def add_scan(db, hosts: List[dict], status: str = "completed", target: str = "10.0.0.0/24", created: float = 100.0, updated: float = 200.0, results: Any = None) -> str:
    sid = str(uuid.uuid4())
    await db.execute("INSERT INTO network_discovery_scans (scan_id,target,status,results,progress,statistics,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                     (sid, target, status, results if results is not None else json.dumps({"hosts": hosts}), "{}", "{}", SOURCE_OWNER, created, updated))
    return sid


async def add_job(db, job_id: str, ws: Optional[str], target: str = "https://app.example.com") -> None:
    await db.execute("INSERT INTO scan_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?)", (job_id, target, "completed", "{}", "{}", "{}", "[]", "{}", 100.0, 100.0, ws))


async def add_dast(db, job_id: str, finding: Any, created: float = 150.0, ws: Optional[str] = None) -> int:
    payload = finding if isinstance(finding, str) else json.dumps(finding)
    await db.execute("INSERT INTO findings (job_id, finding, created_at, workspace_id) VALUES (?,?,?,?)", (job_id, payload, created, ws))
    return (await db.fetchone("SELECT MAX(id) AS m FROM findings"))["m"]


def sqli(**over) -> dict:
    f = {"vulnerability": "SQL Injection", "endpoint": "https://App.example.com/login?x=1", "method": "POST", "parameter": "id", "severity": "High",
         "description": "boolean-based blind", "cwe": 89, "cve": "CVE-2021-1234, bogus", "confidence": "high", "poc_verified": True,
         "evidence": {"module_id": "sqli", "request": {"Authorization": "Bearer abcdefghijkl1234", "url": "https://app.example.com/login"}}}
    f.update(over)
    return f


class FakeAdapter:
    """Feeds hand-built records through the real service (for registry / merge / graph tests)."""
    adapter_id, source_engine, source_table, workspace_scoped, schema_version = "fake", "fake", "fake_table", True, 1

    def __init__(self, records: List[Any]):
        self.records = records

    async def read(self, db, ws, options):
        for r in self.records:
            yield r


def rec(sid: str, observed: float = 200.0, **kw) -> Record:
    return Record(SourceRef("fake", "fake_table", sid, f"hash-{sid}"), observed, **kw)

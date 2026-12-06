"""Identity intelligence service: connectors, collection jobs, canonical-graph ingestion (through the Phase 1 core), versioned snapshots,
and persistence of evaluations, attack paths, privilege findings, blast radius and what-if simulations. Everything is workspace-scoped."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from siorf.identity import analysis as an
from siorf.identity import live
from siorf.identity import schema as sch
from siorf.identity.collectors import ad as c_ad
from siorf.identity.collectors import aws as c_aws
from siorf.identity.collectors import azure as c_azure
from siorf.identity.collectors import entra as c_entra
from siorf.identity.collectors import gcp as c_gcp
from siorf.identity.collectors import kubernetes as c_k8s
from siorf.identity.collectors import linux as c_linux
from siorf.identity.engine import IdentityModel, PermissionEngine
from siorf.identity.model import PROVIDERS, Attachment, Bundle, CollectorError, Edge, Evidence, Node, Policy
from siorf.identity.tasks import TaskCancelled, TaskMixin
from siorf.intelligence.errors import IntelligenceError
from siorf.intelligence.records import AssetIn, EvidenceIn, Record, RelationshipIn, SourceRef, asset_ref
from siorf.intelligence.service import IntelligenceService

MAX_PAYLOAD_BYTES = 25 * 1024 * 1024
MAX_CHANGES = 50
MAX_PATHS = 2000
LIVE_TIMEOUT_S = 180
SECRETISH = re.compile(r"pass(word)?|secret|token|private|api[_-]?key|credential|access[_-]?key", re.I)
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")
CRED_REF = re.compile(r"^[A-Za-z0-9_.:/\-]{1,128}$")
PRINCIPAL_KINDS = ("user", "service_account", "group", "role")


def _j(o: Any) -> str:
    return json.dumps(o, sort_keys=True, default=str)


def _l(s: Optional[str], default: Any = None) -> Any:
    return json.loads(s) if s else default


# ------------------------------------------------------------------------------------------------ default live fetchers (untested against real providers here)
def _aws_validate(cfg: Dict[str, Any]) -> Dict[str, Any]:
    import boto3
    s = boto3.session.Session(profile_name=cfg.get("profile"))
    return {"account": s.client("sts").get_caller_identity().get("Account")}


def _aws_fetch(cfg: Dict[str, Any]) -> Any:
    import boto3
    return c_aws.fetch_live(boto3.session.Session(profile_name=cfg.get("profile")))


def _k8s_validate(cfg: Dict[str, Any]) -> Dict[str, Any]:
    from kubernetes import client, config
    config.load_kube_config(config_file=cfg.get("kubeconfig_path"), context=cfg.get("context"))
    return {"server_version": client.VersionApi().get_code().git_version}


def _ad_fetch(cfg: Dict[str, Any]) -> Any:
    for k in ("server", "base_dn", "bind_dn"):
        if not cfg.get(k):
            raise CollectorError(f"config.{k} is required for live Active Directory collection")
    return c_ad.fetch_live(cfg["server"], cfg["base_dn"], cfg["bind_dn"], cfg.get("_credential_ref") or "", cfg.get("use_ssl", True))


DEFAULT_FETCHERS: Dict[str, Dict[str, Callable]] = {
    "aws": {"validate": _aws_validate, "fetch": _aws_fetch},
    "kubernetes": {"validate": _k8s_validate, "fetch": lambda cfg: c_k8s.fetch_live(cfg.get("kubeconfig_path"), cfg.get("context"))},
    "active_directory": {"validate": lambda cfg: {"note": "bind is attempted at collection time", "server": cfg.get("server")}, "fetch": _ad_fetch},
    "entra": {"validate": live.validate_entra, "fetch": live.fetch_entra},
    "azure": {"validate": live.validate_azure, "fetch": live.fetch_azure},
    "gcp": {"validate": live.validate_gcp, "fetch": live.fetch_gcp},
}


# ------------------------------------------------------------------------------------------------ Phase 1 bridge
class BundleAdapter:
    """Feeds a collected Bundle through the Phase 1 ingestion pipeline so identities, groups, roles, policies and edges become canonical
    assets/relationships with provenance, tenancy checks, events and idempotency."""
    source_engine, source_table, workspace_scoped, schema_version = "identity", "identity_bundle", True, 1
    description = "Identity bundle collected by a Phase 2 connector"

    def __init__(self, bundle: Bundle, job_id: str):
        self.b, self.job_id = bundle, job_id
        self.adapter_id = f"identity-{bundle.provider}"

    async def read(self, db, ws, options):
        b, ts = self.b, self.b.collected_at
        nodes = list(b.nodes.values())
        for i in range(0, len(nodes), 200):
            chunk = nodes[i:i + 200]
            rec = Record(SourceRef("identity", "identity_bundle", f"{self.job_id}:nodes:{i // 200}", hashlib.sha256(_j([n.key for n in chunk]).encode()).hexdigest()), ts)
            for n in chunk:
                rec.assets.append(AssetIn(n.asset_type, n.key, n.name, ts, {"kind": n.kind, "provider": n.provider, "scope": b.scope, **n.attrs}, [("provider_id", n.key)], "active", None,
                                          [EvidenceIn("identity_source", n.evidence.as_dict())] if n.evidence else []))
            yield rec
        edges = [e for e in b.edges if e.src in b.nodes and e.dst in b.nodes]
        for i in range(0, len(edges), 200):
            chunk = edges[i:i + 200]
            rec = Record(SourceRef("identity", "identity_bundle", f"{self.job_id}:edges:{i // 200}", hashlib.sha256(_j([(e.type, e.src, e.dst) for e in chunk]).encode()).hexdigest()), ts)
            for e in chunk:
                s, d = b.nodes[e.src], b.nodes[e.dst]
                rec.relationships.append(RelationshipIn(e.type, asset_ref(s.asset_type, s.key), asset_ref(d.asset_type, d.key), e.status if e.status in ("observed", "inferred", "verified") else "observed", ts))
            yield rec


def _ev(e: Optional[Evidence]) -> Optional[str]:
    return _j(e.as_dict()) if e else None


def _ev_from(s: Optional[str]) -> Optional[Evidence]:
    d = _l(s)
    return Evidence(**d) if d else None


# ------------------------------------------------------------------------------------------------ model (de)serialisation
def model_to_json(m: IdentityModel) -> Dict[str, Any]:
    return {"nodes": [{"key": n.key, "kind": n.kind, "name": n.name, "provider": n.provider, "attrs": n.attrs, "evidence": n.evidence.as_dict() if n.evidence else None} for n in m.nodes.values()],
            "edges": [{"type": e.type, "src": e.src, "dst": e.dst, "status": e.status, "conditions": e.conditions, "method": e.method, "detail": e.detail, "evidence": e.evidence.as_dict() if e.evidence else None} for e in m.edges],
            "policies": [{"key": p.key, "name": p.name, "provider": p.provider, "kind": p.kind, "document": p.document, "evidence": p.evidence.as_dict() if p.evidence else None} for p in m.policies.values()],
            "attachments": [{"principal": a.principal, "policy": a.policy, "role": a.role, "scope": a.scope, "condition": a.condition, "evidence": a.evidence.as_dict() if a.evidence else None} for lst in m.attachments.values() for a in lst],
            "caveats": m.caveats}


def model_from_json(d: Dict[str, Any]) -> IdentityModel:
    m = IdentityModel()
    ev = lambda x: Evidence(**x) if x else None
    for n in d["nodes"]:
        m.nodes[n["key"]] = Node(n["key"], n["kind"], n["name"], n["provider"], n["attrs"], ev(n["evidence"]))
    for p in d["policies"]:
        m.policies[p["key"]] = Policy(p["key"], p["name"], p["provider"], p["kind"], p["document"], ev(p["evidence"]))
    for a in d["attachments"]:
        m.attachments.setdefault(a["principal"], []).append(Attachment(a["principal"], a["policy"], a["role"], ev(a["evidence"]), a["scope"], a.get("condition")))
    for e in d["edges"]:
        m.add_edge(Edge(e["type"], e["src"], e["dst"], e["status"], e["conditions"], e["method"], ev(e["evidence"]), e["detail"]))
    m.caveats = d.get("caveats", {})
    return m


def model_digest(m: IdentityModel) -> str:
    """Digest of the CONFIGURATION (no timestamps/evidence): identical configuration gives an identical snapshot id, so re-collecting does not create noise."""
    j = model_to_json(m)
    core = {"nodes": sorted((n["key"], n["kind"], n["name"], _j(n["attrs"])) for n in j["nodes"]),
            "edges": sorted((e["type"], e["src"], e["dst"], e["status"], _j(e["conditions"])) for e in j["edges"]),
            "policies": sorted((p["key"], hashlib.sha256(_j(p["document"]).encode()).hexdigest()) for p in j["policies"]),
            "attachments": sorted((a["principal"], a["policy"], a["role"], a["scope"], _j(a.get("condition"))) for a in j["attachments"])}
    return hashlib.sha256(_j(core).encode()).hexdigest()


class IdentityService(TaskMixin):
    def __init__(self, db: Any, intel: Optional[IntelligenceService] = None, audit: Any = None, fetchers: Optional[Dict[str, Dict[str, Callable]]] = None):
        self.db = db
        self.intel = intel or IntelligenceService(db, audit)
        self.fetchers = fetchers if fetchers is not None else DEFAULT_FETCHERS
        self._ready = False

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await self.intel.ensure_schema()
        for stmt in sch.DDL:
            await self.db.execute(stmt)
        self._ready = True
        await self.recover_tasks()

    async def _audit(self, actor: str, action: str, detail: Dict[str, Any]) -> None:
        await self.intel._audit_log(actor, action, detail)

    # ------------------------------------------------------------------ connectors
    async def create_connector(self, ws: str, provider: str, name: str, mode: str, scope: Optional[str], config: Dict[str, Any], credential_ref: Optional[str], actor: str) -> Dict[str, Any]:
        await self.ensure_schema()
        if not await self.intel.workspace_exists(ws):
            raise IntelligenceError(f"Workspace '{ws}' does not exist", 404)
        if provider not in PROVIDERS:
            raise IntelligenceError(f"provider must be one of {list(PROVIDERS)} (no collector exists for others)", 422)
        if mode not in ("import", "live"):
            raise IntelligenceError("mode must be 'import' or 'live'", 422)
        if mode == "live" and provider not in DEFAULT_FETCHERS:
            raise IntelligenceError(f"live collection is not supported for {provider}; use mode 'import' with the file contents", 422)
        if mode == "live" and provider in ("entra", "azure", "gcp", "active_directory") and not credential_ref:
            raise IntelligenceError(f"live {provider} collection needs a credential_ref: the NAME of a server-side environment variable holding the bearer token / bind password (never the secret itself)", 422)
        if not NAME.match(name or ""):
            raise IntelligenceError("name must be 1-64 characters (letters, digits, space, . _ -)", 422)
        bad = [k for k in (config or {}) if SECRETISH.search(str(k))]
        if bad:
            raise IntelligenceError(f"config must not contain secrets (rejected keys: {bad}); give a credential_ref instead", 422)
        if credential_ref and not CRED_REF.match(credential_ref):
            raise IntelligenceError("credential_ref must be a reference name (letters, digits, . _ : / -), never a secret value", 422)
        if len(_j(config or {})) > 4096:
            raise IntelligenceError("config too large", 422)
        if await self.db.fetchone("SELECT 1 AS x FROM id_connectors WHERE workspace_id=? AND name=?", (ws, name)):
            raise IntelligenceError("A connector with this name already exists in the workspace", 409)
        cid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO id_connectors (connector_id,workspace_id,provider,name,mode,scope,config,credential_ref,status,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                              (cid, ws, provider, name, mode, scope, _j(config or {}), credential_ref, "configured", actor, time.time()))
        await self._audit(actor, "identity.connector.create", {"workspace_id": ws, "connector_id": cid, "provider": provider, "mode": mode})
        return await self.get_connector(ws, cid)

    @staticmethod
    def _conn_out(r: Dict[str, Any]) -> Dict[str, Any]:
        return {**r, "config": _l(r.get("config"), {}), "credential_ref": r.get("credential_ref")}      # the reference name only: no secret exists to leak

    async def get_connector(self, ws: str, cid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM id_connectors WHERE workspace_id=? AND connector_id=?", (ws, cid))
        if not r:
            raise IntelligenceError("Connector not found", 404)
        return self._conn_out(r)

    async def list_connectors(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return [self._conn_out(r) for r in await self.db.fetchall("SELECT * FROM id_connectors WHERE workspace_id=? ORDER BY name", (ws,))]

    async def validate_connector(self, ws: str, cid: str, actor: str) -> Dict[str, Any]:
        c = await self.get_connector(ws, cid)
        checks: List[Dict[str, Any]] = []
        ok = True
        if c["mode"] == "import":
            checks.append({"check": "mode", "ok": True, "detail": "import mode reads documents you submit; no remote access is made"})
        else:
            fn = self.fetchers.get(c["provider"], {}).get("validate")
            if fn is None:
                ok = False
                checks.append({"check": "fetcher", "ok": False, "detail": "no live validator for this provider"})
            else:
                try:
                    res = await asyncio.wait_for(asyncio.to_thread(fn, {**c["config"], "_credential_ref": c["credential_ref"]}), 30)
                    checks.append({"check": "connect", "ok": True, "detail": res})
                except Exception as exc:
                    ok = False
                    checks.append({"check": "connect", "ok": False, "detail": f"{type(exc).__name__}: {exc}"[:300]})
        await self.db.execute("UPDATE id_connectors SET last_validated=?, status=?, last_error=? WHERE connector_id=?", (time.time(), "ready" if ok else "error", None if ok else _j(checks)[:500], cid))
        await self._audit(actor, "identity.connector.validate", {"workspace_id": ws, "connector_id": cid, "ok": ok})
        return {"connector_id": cid, "ok": ok, "checks": checks, "least_privilege": {"aws": "iam:GetAccountAuthorizationDetails (+ sts:GetCallerIdentity)", "kubernetes": "list on RBAC kinds, serviceaccounts and workloads", "linux": "read of /etc/passwd, /etc/group, /etc/sudoers*"}.get(c["provider"])}

    # ------------------------------------------------------------------ collection
    async def list_jobs(self, ws: str, cid: Optional[str] = None, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        sql, p = "SELECT * FROM id_jobs WHERE workspace_id=?", [ws]
        if cid:
            sql += " AND connector_id=?"; p.append(cid)
        rows = await self.db.fetchall(sql + " ORDER BY started_at DESC LIMIT ?", tuple(p) + (max(1, min(limit, 200)),))
        return [{**r, "counts": _l(r["counts"], {}), "warnings": _l(r["warnings"], []), "caveats": _l(r["caveats"], [])} for r in rows]

    async def get_job(self, ws: str, jid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM id_jobs WHERE workspace_id=? AND job_id=?", (ws, jid))
        if not r:
            raise IntelligenceError("Job not found", 404)
        return {**r, "counts": _l(r["counts"], {}), "warnings": _l(r["warnings"], []), "caveats": _l(r["caveats"], [])}

    async def collect(self, ws: str, cid: str, payload: Any, actor: str, idempotency_key: Optional[str] = None, cancel: Optional[Callable] = None) -> Dict[str, Any]:
        c = await self.get_connector(ws, cid)
        if idempotency_key:
            prior = await self.db.fetchone("SELECT job_id FROM id_jobs WHERE workspace_id=? AND connector_id=? AND idempotency_key=?", (ws, cid, idempotency_key))
            if prior:
                return {**(await self.get_job(ws, prior["job_id"])), "replayed": True}
        if c["mode"] == "import":
            if payload is None:
                raise IntelligenceError("Import connectors need a 'payload' (the provider document)", 422)
            if len(_j(payload)) > MAX_PAYLOAD_BYTES:
                raise IntelligenceError("payload exceeds the 25 MB limit", 413)
        jid, now = str(uuid.uuid4()), time.time()
        phash = hashlib.sha256(_j(payload).encode()).hexdigest() if payload is not None else None
        await self.db.execute("INSERT INTO id_jobs (job_id,workspace_id,connector_id,status,started_at,progress,created_by,idempotency_key,payload_hash) VALUES (?,?,?,?,?,?,?,?,?)",
                              (jid, ws, cid, "running", now, _j({"stage": "fetching"}), actor, idempotency_key, phash))
        try:
            if c["mode"] == "live":
                fn = self.fetchers.get(c["provider"], {}).get("fetch")
                if fn is None:
                    raise CollectorError("no live fetcher for this provider")
                payload = await asyncio.wait_for(asyncio.to_thread(fn, {**c["config"], "_credential_ref": c["credential_ref"]}), LIVE_TIMEOUT_S)
            bundle = await asyncio.to_thread(self._parse, c, payload, now)
            if isinstance(payload, dict) and payload.get("_truncated"):
                bundle.warnings.insert(0, f"the live fetch hit its item cap for {payload['_truncated']}: the collected data is INCOMPLETE")
            await self._check(cancel)
            await self.db.execute("UPDATE id_jobs SET progress=? WHERE job_id=?", (_j({"stage": "ingesting", **bundle.stats()}), jid))
            batch = await self.intel.ingest(BundleAdapter(bundle, jid), ws, actor, {})
            if batch["status"] == "failed":
                raise CollectorError(f"canonical ingestion failed: {batch['errors'][:2]}")
            if batch["status"] == "partial":                # never hide a partly-ingested graph behind a "completed" job
                bundle.warnings.insert(0, f"canonical graph ingestion was PARTIAL: {batch['counts'].get('records_failed')} record(s) failed ({'; '.join(e['error'] for e in batch['errors'][:2])}); the graph may be missing relationships")
            await self._check(cancel)
            await self._persist(ws, bundle, jid)
            counts = {**bundle.stats(), "ingestion": batch["counts"], "ingestion_status": batch["status"], "scope": bundle.scope, "provider": bundle.provider}
            await self.db.execute("UPDATE id_jobs SET status=?, completed_at=?, counts=?, warnings=?, caveats=?, progress=? WHERE job_id=?",
                                  ("completed", time.time(), _j(counts), _j(bundle.warnings[:100]), _j(bundle.caveats), _j({"stage": "done"}), jid))
            await self.db.execute("UPDATE id_connectors SET last_success=?, status='ready', last_error=NULL, scope=? WHERE connector_id=?", (time.time(), bundle.scope, cid))
        except TaskCancelled:
            await self.db.execute("UPDATE id_jobs SET status='cancelled', completed_at=?, error=?, progress=? WHERE job_id=?", (time.time(), "cancelled at a stage boundary", _j({"stage": "cancelled"}), jid))
            raise
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"[:500]
            await self.db.execute("UPDATE id_jobs SET status='failed', completed_at=?, error=?, progress=? WHERE job_id=?", (time.time(), msg, _j({"stage": "failed"}), jid))
            await self.db.execute("UPDATE id_connectors SET status='error', last_error=? WHERE connector_id=?", (msg, cid))
        await self._audit(actor, "identity.collect", {"workspace_id": ws, "connector_id": cid, "job_id": jid})
        return await self.get_job(ws, jid)

    @staticmethod
    def _parse(c: Dict[str, Any], payload: Any, ts: float) -> Bundle:
        cfg = c["config"]
        if c["provider"] == "aws":
            return c_aws.collect(payload, ts)
        if c["provider"] == "kubernetes":
            return c_k8s.collect(payload, cfg.get("cluster") or c.get("scope") or c["name"], ts)
        if c["provider"] == "linux":
            return c_linux.collect(payload, ts)
        if c["provider"] == "active_directory":
            return c_ad.collect(payload, ts)
        if c["provider"] == "entra":
            return c_entra.collect(payload, ts)
        if c["provider"] == "azure":
            return c_azure.collect(payload, ts)
        if c["provider"] == "gcp":
            return c_gcp.collect(payload, ts)
        raise CollectorError(f"no collector for {c['provider']}")

    async def _persist(self, ws: str, b: Bundle, jid: str) -> None:
        ids: Dict[str, str] = {}
        keys = list(b.nodes)
        for i in range(0, len(keys), 400):
            part = keys[i:i + 400]
            for r in await self.db.fetchall(f"SELECT asset_id, canonical_key FROM ic_assets WHERE workspace_id=? AND canonical_key IN ({','.join('?' * len(part))})", (ws, *part)):
                ids[r["canonical_key"]] = r["asset_id"]
        ts = b.collected_at
        async with self.db.transaction():
            for n in b.nodes.values():
                await self.db.execute("INSERT INTO id_nodes VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (workspace_id, node_key) DO UPDATE SET provider=excluded.provider, scope=excluded.scope, kind=excluded.kind, name=excluded.name, asset_id=excluded.asset_id, attrs=excluded.attrs, evidence=excluded.evidence, job_id=excluded.job_id, collected_at=excluded.collected_at",
                                      (ws, n.key, b.provider, b.scope, n.kind, n.name, ids.get(n.key), _j(n.attrs), _ev(n.evidence), jid, ts))
            for e in b.edges:
                if e.src in b.nodes and e.dst in b.nodes:
                    await self.db.execute("INSERT INTO id_edges VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (workspace_id, edge_type, src, dst) DO UPDATE SET status=excluded.status, method=excluded.method, conditions=excluded.conditions, detail=excluded.detail, evidence=excluded.evidence, job_id=excluded.job_id, collected_at=excluded.collected_at, scope=excluded.scope, provider=excluded.provider",
                                          (ws, e.type, e.src, e.dst, b.provider, b.scope, e.status, e.method, _j(e.conditions), _j(e.detail), _ev(e.evidence), None, jid, ts))
            for p in b.policies.values():
                await self.db.execute("INSERT INTO id_policies VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (workspace_id, policy_key) DO UPDATE SET provider=excluded.provider, scope=excluded.scope, name=excluded.name, kind=excluded.kind, document=excluded.document, digest=excluded.digest, evidence=excluded.evidence, job_id=excluded.job_id, collected_at=excluded.collected_at",
                                      (ws, p.key, b.provider, b.scope, p.name, p.kind, _j(p.document), p.digest, _ev(p.evidence), jid, ts))
            for a in b.attachments:
                await self.db.execute("INSERT INTO id_attachments VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT (workspace_id, principal_key, policy_key, role, scope_ns) DO UPDATE SET evidence=excluded.evidence, job_id=excluded.job_id, condition=excluded.condition",
                                      (ws, a.principal, a.policy, a.role, a.scope or "", b.provider, b.scope, _ev(a.evidence), jid, _j(a.condition) if a.condition else None))

    # ------------------------------------------------------------------ model + snapshots
    async def _latest_collections(self, ws: str) -> Dict[Tuple[str, str], Tuple[float, str]]:
        """(provider, scope) -> (collected_at, job_id) of its latest collection."""
        latest: Dict[Tuple[str, str], Tuple[float, str]] = {}
        for r in await self.db.fetchall("SELECT provider, scope, job_id, MAX(collected_at) AS t FROM id_nodes WHERE workspace_id=? GROUP BY provider, scope, job_id", (ws,)):
            k = (r["provider"], r["scope"])
            if k not in latest or r["t"] > latest[k][0]:
                latest[k] = (r["t"], r["job_id"])
        return latest

    async def _current_where(self, ws: str) -> Tuple[str, List[Any]]:
        """WHERE clause limiting id_nodes / id_edges to the current configuration (what analysis uses), not every row ever collected."""
        jobs = sorted({v[1] for v in (await self._latest_collections(ws)).values()})
        if not jobs:
            return "workspace_id=? AND 1=0", [ws]
        return f"workspace_id=? AND job_id IN ({','.join('?' * len(jobs))})", [ws, *jobs]

    async def load_model(self, ws: str) -> IdentityModel:
        """The CURRENT configuration: for every (provider, scope) only rows written by its latest collection (rows of vanished objects keep an older job id)."""
        await self.ensure_schema()
        latest = await self._latest_collections(ws)
        jobs = {v[1] for v in latest.values()}
        m = IdentityModel()
        if not jobs:
            return m
        marks = ",".join("?" * len(jobs))
        jl = tuple(jobs)
        for r in await self.db.fetchall(f"SELECT * FROM id_nodes WHERE workspace_id=? AND job_id IN ({marks})", (ws, *jl)):
            m.nodes[r["node_key"]] = Node(r["node_key"], r["kind"], r["name"], r["provider"], _l(r["attrs"], {}), _ev_from(r["evidence"]))
        for r in await self.db.fetchall(f"SELECT * FROM id_policies WHERE workspace_id=? AND job_id IN ({marks})", (ws, *jl)):
            m.policies[r["policy_key"]] = Policy(r["policy_key"], r["name"], r["provider"], r["kind"], _l(r["document"], {}), _ev_from(r["evidence"]))
        for r in await self.db.fetchall(f"SELECT * FROM id_attachments WHERE workspace_id=? AND job_id IN ({marks})", (ws, *jl)):
            m.attachments.setdefault(r["principal_key"], []).append(Attachment(r["principal_key"], r["policy_key"], r["role"], _ev_from(r["evidence"]), r["scope_ns"] or "", _l(r["condition"])))
        for r in await self.db.fetchall(f"SELECT * FROM id_edges WHERE workspace_id=? AND job_id IN ({marks})", (ws, *jl)):
            m.add_edge(Edge(r["edge_type"], r["src"], r["dst"], r["status"], _l(r["conditions"], []), r["method"], _ev_from(r["evidence"]), _l(r["detail"], {})))
        for (prov, scope), _ in latest.items():
            jr = await self.db.fetchone("SELECT caveats FROM id_jobs WHERE workspace_id=? AND job_id=?", (ws, latest[(prov, scope)][1]))
            m.caveats[f"{prov}:{scope}"] = _l(jr["caveats"], []) if jr else []
        return m

    async def create_snapshot(self, ws: str, label: Optional[str], actor: str) -> Dict[str, Any]:
        model = await self.load_model(ws)
        if not model.nodes:
            raise IntelligenceError("Nothing has been collected in this workspace yet; run a connector first", 409)
        digest = model_digest(model)
        ex = await self.db.fetchone("SELECT snapshot_id, label, created_at, counts FROM id_snapshots WHERE workspace_id=? AND digest=?", (ws, digest))
        if ex:
            return {**ex, "counts": _l(ex["counts"]), "digest": digest, "reused": True}
        sid = str(uuid.uuid4())
        counts = {"nodes": len(model.nodes), "edges": len(model.edges), "policies": len(model.policies)}
        await self.db.execute("INSERT INTO id_snapshots (snapshot_id,workspace_id,label,digest,counts,data,created_by,created_at) VALUES (?,?,?,?,?,?,?,?)",
                              (sid, ws, (label or "")[:120] or None, digest, _j(counts), _j(model_to_json(model)), actor, time.time()))
        await self._audit(actor, "identity.snapshot.create", {"workspace_id": ws, "snapshot_id": sid, "digest": digest[:16]})
        return {"snapshot_id": sid, "label": label, "digest": digest, "counts": counts, "created_at": time.time(), "reused": False}

    async def list_snapshots(self, ws: str, limit: int = 50) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return [{**r, "counts": _l(r["counts"])} for r in await self.db.fetchall("SELECT snapshot_id, label, digest, counts, created_by, created_at FROM id_snapshots WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?", (ws, max(1, min(limit, 200))))]

    async def snapshot_model(self, ws: str, snapshot_id: Optional[str], actor: str = "system") -> Tuple[str, IdentityModel]:
        if snapshot_id is None:
            s = await self.create_snapshot(ws, None, actor)
            snapshot_id = s["snapshot_id"]
        r = await self.db.fetchone("SELECT data FROM id_snapshots WHERE workspace_id=? AND snapshot_id=?", (ws, snapshot_id))
        if not r:
            raise IntelligenceError("Snapshot not found", 404)
        return snapshot_id, await asyncio.to_thread(model_from_json, json.loads(r["data"]))

    # ------------------------------------------------------------------ evaluation
    async def evaluate(self, ws: str, principal: str, action: str, resource: str, context: Optional[Dict[str, Any]], actor: str) -> Dict[str, Any]:
        await self.ensure_schema()
        model = await self.load_model(ws)
        if principal not in model.nodes:
            raise IntelligenceError("Principal not found in this workspace's collected identities", 404)
        ev = PermissionEngine(model).evaluate(principal, action, resource, context).as_dict()
        ev["created_at"] = time.time()
        await self.db.execute("INSERT INTO id_evaluations VALUES (?,?,?,?,?,?,?,?,?)", (ev["evaluation_id"], ws, principal, action, resource, ev["result"], _j(ev), actor, ev["created_at"]))
        await self._audit(actor, "identity.permission.evaluate", {"workspace_id": ws, "principal": principal, "action": action, "result": ev["result"]})
        return ev

    async def get_evaluation(self, ws: str, eid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT data FROM id_evaluations WHERE workspace_id=? AND evaluation_id=?", (ws, eid))
        if not r:
            raise IntelligenceError("Evaluation not found", 404)
        return json.loads(r["data"])

    # ------------------------------------------------------------------ analyses
    async def _check(self, cancel: Optional[Callable]) -> None:
        if cancel is not None and await cancel():
            raise TaskCancelled()

    async def analyze(self, ws: str, snapshot_id: Optional[str], start: Optional[str], actor: str, cancel: Optional[Callable] = None) -> Dict[str, Any]:
        """Attack paths + privilege findings + graph structure over a (versioned) snapshot. `start` limits to one identity."""
        snapshot_id, model = await self.snapshot_model(ws, snapshot_id, actor)
        if start and start not in model.nodes:
            raise IntelligenceError("Start identity not found in the snapshot", 404)

        def compute():
            view = an.GraphView(model)
            paths = view.paths_from(start) if start else view.all_paths(MAX_PATHS + 1)
            findings = [] if start else an.privilege_findings(view)
            sccs = view.sccs()
            cb = None if start else view.betweenness()
            return view, paths, findings, sccs, cb
        view, paths, findings, sccs, cb = await asyncio.to_thread(compute)
        await self._check(cancel)                                    # results are discarded (not persisted) if cancellation was requested during the computation
        paths_truncated = len(paths) > MAX_PATHS
        paths = paths[:MAX_PATHS]
        now = time.time()
        async with self.db.transaction():
            if not start:
                await self.db.execute("DELETE FROM id_paths WHERE workspace_id=? AND snapshot_id=?", (ws, snapshot_id))
            for p in paths:
                await self.db.execute("INSERT INTO id_paths VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (workspace_id, snapshot_id, path_id) DO UPDATE SET data=excluded.data, created_at=excluded.created_at",
                                      (ws, snapshot_id, p["path_id"], p["start"], p["target"], p["capability"], p["severity"], p["classification"], p["hops"], p["confidence"], _j(p), actor, now))
            if not start:
                seen = set()
                for f in findings:
                    seen.add(f["finding_key"])
                    prev = await self.db.fetchone("SELECT status, first_seen FROM id_findings WHERE workspace_id=? AND finding_key=?", (ws, f["finding_key"]))
                    if prev:
                        await self.db.execute("UPDATE id_findings SET snapshot_id=?, severity=?, data=?, last_seen=?, status=CASE WHEN status='not_detected' THEN 'open' ELSE status END WHERE workspace_id=? AND finding_key=?", (snapshot_id, f["severity"], _j(f), now, ws, f["finding_key"]))
                    else:
                        await self.db.execute("INSERT INTO id_findings VALUES (?,?,?,?,?,?,?,?,?,?)", (ws, f["finding_key"], snapshot_id, f["rule_id"], f["severity"], f["principal"], _j(f), "open", now, now))
                for r in await self.db.fetchall("SELECT finding_key FROM id_findings WHERE workspace_id=? AND status='open'", (ws,)):
                    if r["finding_key"] not in seen:
                        await self.db.execute("UPDATE id_findings SET status='not_detected' WHERE workspace_id=? AND finding_key=?", (ws, r["finding_key"]))
        by_cls: Dict[str, int] = {}
        for p in paths:
            by_cls[p["classification"]] = by_cls.get(p["classification"], 0) + 1
        top = sorted(((model.nodes[k].name, round(v, 2)) for k, v in (cb or {}).items() if v > 0), key=lambda x: -x[1])[:10]
        await self._audit(actor, "identity.analyze", {"workspace_id": ws, "snapshot_id": snapshot_id, "paths": len(paths), "findings": len(findings)})
        return {"snapshot_id": snapshot_id, "paths": len(paths), "paths_by_classification": by_cls, "privilege_findings": len(findings),
                "strongly_connected_components": [[model.nodes[k].name for k in c] for c in sccs[:20]],
                "centrality": ({"top_identities_by_betweenness": top} if cb is not None else {"skipped": "graph exceeds the centrality size bound (3000 nodes)"} if not start else None),
                "derived_edges": len(view.derived), "derived_edges_truncated": view.derive_stats["truncated"], "paths_truncated": paths_truncated,
                "warning": ("; ".join(w for w in (f"Derived-edge generation hit its cap of {an.MAX_DERIVED}" if view.derive_stats["truncated"] else "",
                                                  f"more than {MAX_PATHS} paths exist and only the {MAX_PATHS} most severe/shortest are stored" if paths_truncated else "") if w) + ". The result is INCOMPLETE: analyse from a single identity to see the rest.") if (view.derive_stats["truncated"] or paths_truncated) else None,
                "limits": {"max_depth": an.MAX_DEPTH, "max_paths": MAX_PATHS, "max_derived_edges": an.MAX_DERIVED}}

    async def list_paths(self, ws: str, snapshot_id: Optional[str] = None, classification: Optional[str] = None, severity: Optional[str] = None, start: Optional[str] = None,
                         limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        if snapshot_id is None:
            r = await self.db.fetchone("SELECT snapshot_id FROM id_paths WHERE workspace_id=? ORDER BY created_at DESC LIMIT 1", (ws,))
            snapshot_id = r["snapshot_id"] if r else None
        if snapshot_id is None:
            return {"items": [], "total": 0, "snapshot_id": None, "note": "No attack-path analysis has been run for this workspace."}
        where, p = "workspace_id=? AND snapshot_id=?", [ws, snapshot_id]
        for col, v in (("classification", classification), ("severity", severity), ("start_key", start)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        limit = max(1, min(limit, 200))
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM id_paths WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT data FROM id_paths WHERE {where} ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, hops, path_id LIMIT ? OFFSET ?", tuple(p) + (limit, max(0, offset)))
        return {"items": [json.loads(r["data"]) for r in rows], "total": total, "snapshot_id": snapshot_id, "limit": limit, "offset": offset}

    async def get_path(self, ws: str, path_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT data, snapshot_id FROM id_paths WHERE workspace_id=? AND path_id=? ORDER BY created_at DESC LIMIT 1", (ws, path_id))
        if not r:
            raise IntelligenceError("Attack path not found", 404)
        return {**json.loads(r["data"]), "snapshot_id": r["snapshot_id"]}

    async def list_findings(self, ws: str, severity: Optional[str] = None, rule_id: Optional[str] = None, status: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col, v in (("severity", severity), ("rule_id", rule_id), ("status", status)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        limit = max(1, min(limit, 200))
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM id_findings WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT data, status, first_seen, last_seen, snapshot_id FROM id_findings WHERE {where} ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, rule_id, finding_key LIMIT ? OFFSET ?", tuple(p) + (limit, max(0, offset)))
        return {"items": [{**json.loads(r["data"]), "status": r["status"], "first_seen": r["first_seen"], "last_seen": r["last_seen"], "snapshot_id": r["snapshot_id"]} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_finding(self, ws: str, key: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT data, status, first_seen, last_seen FROM id_findings WHERE workspace_id=? AND finding_key=?", (ws, key))
        if not r:
            raise IntelligenceError("Finding not found", 404)
        return {**json.loads(r["data"]), "status": r["status"], "first_seen": r["first_seen"], "last_seen": r["last_seen"]}

    async def blast(self, ws: str, start: str, snapshot_id: Optional[str], actor: str, cancel: Optional[Callable] = None) -> Dict[str, Any]:
        snapshot_id, model = await self.snapshot_model(ws, snapshot_id, actor)
        if start not in model.nodes:
            raise IntelligenceError("Identity not found in the snapshot", 404)
        data = await asyncio.to_thread(lambda: an.GraphView(model).blast_radius(start))
        await self._check(cancel)
        bid = str(uuid.uuid4())
        data["blast_id"], data["snapshot_id"] = bid, snapshot_id
        await self.db.execute("INSERT INTO id_blast VALUES (?,?,?,?,?,?,?)", (bid, ws, snapshot_id, start, _j(data), actor, time.time()))
        await self._audit(actor, "identity.blast", {"workspace_id": ws, "start": start, "blast_id": bid})
        return data

    async def get_blast(self, ws: str, bid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT data FROM id_blast WHERE workspace_id=? AND blast_id=?", (ws, bid))
        if not r:
            raise IntelligenceError("Blast-radius assessment not found", 404)
        return json.loads(r["data"])

    async def simulate(self, ws: str, snapshot_id: Optional[str], changes: List[Dict[str, Any]], actor: str, cancel: Optional[Callable] = None) -> Dict[str, Any]:
        if not changes or len(changes) > MAX_CHANGES:
            raise IntelligenceError(f"provide between 1 and {MAX_CHANGES} changes", 422)
        snapshot_id, model = await self.snapshot_model(ws, snapshot_id, actor)
        try:
            res = await asyncio.to_thread(an.simulate, model, changes)
        except (ValueError, KeyError) as exc:
            raise IntelligenceError(f"invalid change: {exc}", 422)
        await self._check(cancel)
        sid = str(uuid.uuid4())
        res["sim_id"], res["snapshot_id"] = sid, snapshot_id
        await self.db.execute("INSERT INTO id_simulations VALUES (?,?,?,?,?,?,?)", (sid, ws, snapshot_id, _j(changes), _j(res), actor, time.time()))
        await self._audit(actor, "identity.simulate", {"workspace_id": ws, "sim_id": sid, "changes": len(changes), "eliminated": len(res["eliminated"])})
        return res

    async def get_simulation(self, ws: str, sid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT result, changes, created_at, created_by FROM id_simulations WHERE workspace_id=? AND sim_id=?", (ws, sid))
        if not r:
            raise IntelligenceError("Simulation not found", 404)
        return {**json.loads(r["result"]), "changes": json.loads(r["changes"]), "created_at": r["created_at"], "created_by": r["created_by"]}

    # ------------------------------------------------------------------ browse
    async def principals(self, ws: str, provider: Optional[str] = None, kind: Optional[str] = None, q: Optional[str] = None, privileged: Optional[bool] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = await self._current_where(ws)
        where += f" AND kind IN ({','.join('?' * len(PRINCIPAL_KINDS))})"; p += list(PRINCIPAL_KINDS)
        for col, v in (("provider", provider), ("kind", kind)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        if q:
            where += " AND (name LIKE ? OR node_key LIKE ?)"; p += [f"%{q}%"] * 2
        priv = {r["principal_key"] for r in await self.db.fetchall("SELECT principal_key FROM id_findings WHERE workspace_id=? AND rule_id='privileged_identity' AND status='open'", (ws,))}
        analysed = bool(await self.db.fetchone("SELECT 1 AS x FROM id_findings WHERE workspace_id=? LIMIT 1", (ws,)) or await self.db.fetchone("SELECT 1 AS x FROM id_paths WHERE workspace_id=? LIMIT 1", (ws,)))
        if privileged is not None:
            where += f" AND node_key {'IN' if privileged else 'NOT IN'} ({','.join('?' * max(1, len(priv)))})"; p += list(priv) or ["\u0000"]
        limit = max(1, min(limit, 200))
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM id_nodes WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT workspace_id, node_key, provider, scope, kind, name, asset_id, attrs, collected_at FROM id_nodes WHERE {where} ORDER BY provider, kind, name LIMIT ? OFFSET ?", tuple(p) + (limit, max(0, offset)))
        return {"items": [{**r, "attrs": _l(r["attrs"], {}), "privileged": (r["node_key"] in priv) if analysed else None} for r in rows], "total": total, "limit": limit, "offset": offset,
                "privileged_note": None if analysed else "privilege status is unknown until an analysis has been run"}

    async def principal_detail(self, ws: str, key: str) -> Dict[str, Any]:
        model = await self.load_model(ws)
        n = model.nodes.get(key)
        if n is None:
            raise IntelligenceError("Principal not found", 404)
        eng = PermissionEngine(model)
        policies = []
        for owner in [key] + model.groups_of(key):
            for a in model.attachments.get(owner, []):
                pol = model.policies.get(a.policy)
                policies.append({"via": model.nodes[owner].name if owner in model.nodes else owner, "inherited": owner != key, "role": a.role, "scope": a.scope or None, "policy": a.policy, "name": pol.name if pol else None,
                                 "kind": pol.kind if pol else None, "document_available": pol is not None, "evidence": a.evidence.as_dict() if a.evidence else None,
                                 "statements": ([{"effect": s.effect, "actions": s.actions or [f"NOT {x}" for x in s.not_actions], "resources": s.resources or [f"NOT {x}" for x in s.not_resources], "conditions": s.conditions}
                                                 for s in an.aws_statements(pol)] if pol and pol.provider == "aws" and a.role != "trust" else (pol.document.get("rules") if pol and pol.provider == "kubernetes" else [pol.document] if pol else []))})
        rels = [{"type": e.type, "direction": "out" if e.src == key else "in", "other": e.dst if e.src == key else e.src, "other_name": model.nodes[e.dst if e.src == key else e.src].name if (e.dst if e.src == key else e.src) in model.nodes else None,
                 "status": e.status, "conditions": e.conditions, "evidence": e.evidence.as_dict() if e.evidence else None} for e in model.edges if key in (e.src, e.dst)]
        return {"key": key, "kind": n.kind, "name": n.name, "provider": n.provider, "attrs": n.attrs, "evidence": n.evidence.as_dict() if n.evidence else None,
                "groups": [{"key": g, "name": model.nodes[g].name} for g in model.groups_of(key) if g in model.nodes], "capabilities_held_directly": an.own_capabilities(model, eng, key),
                "policies": policies, "relationships": rels[:300], "caveats": [c for cs in model.caveats.values() for c in cs][:6]}

    async def graph_nodes(self, ws: str, provider: Optional[str] = None, kind: Optional[str] = None, q: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = await self._current_where(ws)
        for col, v in (("provider", provider), ("kind", kind)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        if q:
            where += " AND (name LIKE ? OR node_key LIKE ?)"; p += [f"%{q}%"] * 2
        limit = max(1, min(limit, 500))
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM id_nodes WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT node_key, provider, scope, kind, name, asset_id, collected_at FROM id_nodes WHERE {where} ORDER BY provider, kind, name LIMIT ? OFFSET ?", tuple(p) + (limit, max(0, offset)))
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def graph_edges(self, ws: str, edge_type: Optional[str] = None, src: Optional[str] = None, dst: Optional[str] = None, conditional: Optional[bool] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = await self._current_where(ws)
        for col, v in (("edge_type", edge_type), ("src", src), ("dst", dst)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        if conditional is not None:
            where += " AND conditions " + ("<>" if conditional else "=") + " '[]'"
        limit = max(1, min(limit, 500))
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM id_edges WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT edge_type, src, dst, provider, scope, status, method, conditions, detail, evidence, collected_at FROM id_edges WHERE {where} ORDER BY edge_type, src, dst LIMIT ? OFFSET ?", tuple(p) + (limit, max(0, offset)))
        return {"items": [{**r, "conditions": _l(r["conditions"], []), "detail": _l(r["detail"], {}), "evidence": _l(r["evidence"])} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def graph_query(self, ws: str, start: str, depth: int, edge_types: Optional[List[str]], max_nodes: int, include_derived: bool, snapshot_id: Optional[str], actor: str) -> Dict[str, Any]:
        """Bounded, tenant-scoped neighbourhood over the snapshot (optionally including derived escalation/assume edges). Truncation is reported."""
        depth, max_nodes = max(1, min(depth, 3)), max(1, min(max_nodes, 300))
        if snapshot_id is None:
            # A query is a read (identity:read): use the current configuration without creating a snapshot; name one only if it already exists.
            model = await self.load_model(ws)
            if not model.nodes:
                raise IntelligenceError("Nothing has been collected in this workspace yet; run a connector first", 409)
            ex = await self.db.fetchone("SELECT snapshot_id FROM id_snapshots WHERE workspace_id=? AND digest=?", (ws, model_digest(model)))
            snapshot_id = ex["snapshot_id"] if ex else None
        else:
            snapshot_id, model = await self.snapshot_model(ws, snapshot_id, actor)
        if start not in model.nodes:
            raise IntelligenceError("Start node not found in the snapshot", 404)
        edges = list(model.edges) + (await asyncio.to_thread(an.derive_edges, model, PermissionEngine(model)) if include_derived else [])
        out_idx: Dict[str, List[Edge]] = {}
        for e in edges:
            if edge_types and e.type not in edge_types:
                continue
            out_idx.setdefault(e.src, []).append(e)
            out_idx.setdefault(e.dst, []).append(e)
        seen, frontier, got, truncated = {start}, [start], {}, False
        for _ in range(depth):
            nxt = []
            for u in frontier:
                for e in out_idx.get(u, []):
                    v = e.dst if e.src == u else e.src
                    if v not in seen:
                        if len(seen) >= max_nodes:
                            truncated = True
                            continue
                        seen.add(v)
                        nxt.append(v)
                    got[(e.type, e.src, e.dst)] = e
            frontier = nxt
        nodes = [{"key": k, "kind": model.nodes[k].kind, "name": model.nodes[k].name, "provider": model.nodes[k].provider} for k in seen if k in model.nodes]
        return {"snapshot_id": snapshot_id, "start": start, "nodes": nodes, "truncated": truncated, "limits": {"depth": depth, "max_nodes": max_nodes},
                "edges": [{"type": e.type, "src": e.src, "dst": e.dst, "status": e.status, "method": e.method, "conditions": e.conditions, "evidence": e.evidence.as_dict() if e.evidence else None, "mechanism": e.detail.get("mechanism")}
                          for e in got.values() if e.src in seen and e.dst in seen]}

    # ------------------------------------------------------------------ overview
    async def overview(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()

        async def one(sql: str, *p: Any) -> int:
            return (await self.db.fetchone(sql, (ws,) + p))["c"]
        current, cp = await self._current_where(ws)
        by = {f"{r['provider']}:{r['kind']}": r["c"] for r in await self.db.fetchall(f"SELECT provider, kind, COUNT(*) AS c FROM id_nodes WHERE {current} GROUP BY provider, kind", tuple(cp))}

        async def edges(op: str) -> int:
            return (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM id_edges WHERE {current} AND conditions{op}'[]'", tuple(cp)))["c"]
        analysed = (await one("SELECT COUNT(*) AS c FROM id_paths WHERE workspace_id=?")) > 0 or (await one("SELECT COUNT(*) AS c FROM id_findings WHERE workspace_id=?")) > 0
        last_snap = await self.db.fetchone("SELECT snapshot_id, created_at, counts FROM id_snapshots WHERE workspace_id=? ORDER BY created_at DESC LIMIT 1", (ws,))
        conns = await self.list_connectors(ws)
        week = time.time() - 7 * 86400
        pcls = {r["classification"]: r["c"] for r in await self.db.fetchall("SELECT classification, COUNT(*) AS c FROM id_paths WHERE workspace_id=? AND snapshot_id=(SELECT snapshot_id FROM id_paths WHERE workspace_id=? ORDER BY created_at DESC LIMIT 1) GROUP BY classification", (ws, ws))}
        fsev = {r["severity"]: r["c"] for r in await self.db.fetchall("SELECT severity, COUNT(*) AS c FROM id_findings WHERE workspace_id=? AND status='open' GROUP BY severity", (ws,))}
        return {
            "workspace_id": ws,
            "identities_total": sum(v for k, v in by.items() if k.split(":")[1] in ("user", "service_account")),
            "service_accounts": sum(v for k, v in by.items() if k.endswith(":service_account")),
            "groups_and_roles": sum(v for k, v in by.items() if k.split(":")[1] in ("group", "role")),
            "nodes_by_provider_kind": by,
            "privileged_identities": (await one("SELECT COUNT(DISTINCT principal_key) AS c FROM id_findings WHERE rule_id='privileged_identity' AND status='open' AND workspace_id=?")) if analysed else None,
            "connectors": len(conns), "providers_connected": sorted({c["provider"] for c in conns if c["last_success"]}),
            "configured_relationships": await edges("="),
            "conditional_relationships": await edges("<>"),
            "relationship_note": "Collection alone never marks a relationship 'verified': these counts are configuration facts (unconditional) and configuration facts that depend on unevaluated conditions.",
            "attack_paths": (sum(pcls.values()) if analysed else None), "attack_paths_by_classification": pcls if analysed else None,
            "high_risk_findings": ((fsev.get("critical", 0) + fsev.get("high", 0)) if analysed else None), "findings_by_severity": fsev if analysed else None,
            "collection_failures_7d": await one("SELECT COUNT(*) AS c FROM id_jobs WHERE workspace_id=? AND status='failed' AND started_at>?", week),
            "data_freshness": [{"connector": c["name"], "provider": c["provider"], "last_success": c["last_success"], "age_s": int(time.time() - c["last_success"]) if c["last_success"] else None} for c in conns],
            "snapshot": ({"snapshot_id": last_snap["snapshot_id"], "created_at": last_snap["created_at"], "counts": _l(last_snap["counts"])} if last_snap else None),
            "analysed": analysed,
        }

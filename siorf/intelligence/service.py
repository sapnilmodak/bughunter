"""Unified Intelligence Core service: canonical assets, findings, evidence, relationships, lifecycle, events.

Invariants (each has a test):
  * Every query and write is scoped by workspace_id; no method accepts an id without also taking the workspace.
  * Ingestion is idempotent: re-running an adapter over unchanged data creates no new rows (assets/findings/relationships
    are keyed by canonical identity; occurrences and observations by source record + content hash).
  * Two records are merged only when asset_type AND canonical_key are equal. An identifier that already belongs to a
    different asset is reported as a conflict and never silently re-pointed.
  * Provenance: every observation/occurrence points to an ``ic_source_records`` row (engine, table, id, payload hash).
  * Evidence is redacted BEFORE it is hashed/stored; the hash covers exactly what is stored.
  * A resolved finding that is observed again is reopened (with history); a human-rejected relationship is never resurrected.
  * Events are an at-least-once outbox with idempotent consumers, retry with backoff and dead-lettering.
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional, Tuple

from siorf.intelligence import normalize as nz
from siorf.intelligence import schema as sc
from siorf.intelligence.records import AssetIn, EvidenceIn, FindingIn, Record, RecordError, Ref, RelationshipIn
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

MAX_EVIDENCE_BYTES = 16 * 1024
MAX_EVENT_ATTEMPTS = 5
MAX_PAGE = 500
_HID_LAST = [0]


def _hid() -> str:
    """Time-sortable, strictly increasing history id. Timestamps alone tie within the clock's resolution (Windows ~15 ms), which made
    same-instant transitions order by random UUID; ordering by (created_at, history_id) is now the true insertion order."""
    n = max(time.time_ns(), _HID_LAST[0] + 1)
    _HID_LAST[0] = n
    return f"{n:020d}-{uuid.uuid4().hex[:8]}"


MAX_GRAPH_NODES = 200
MAX_GRAPH_EDGES = 500
MAX_GRAPH_DEPTH = 2
SORTABLE = {
    "assets": {"display_name", "asset_type", "last_seen", "first_seen", "lifecycle_status"},
    "findings": {"severity_rank", "title", "last_seen", "first_seen", "lifecycle_status", "category"},
    "evidence": {"collected_at", "evidence_type", "size_bytes"},
    "batches": {"started_at", "status"},
    "events": {"occurred_at", "event_type", "status"},
}
_SEV_RANK_SQL = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END"
_STATUS_STRENGTH = {"rejected": 99, "verified": 5, "observed": 4, "inferred": 3, "unverified": 2, "simulated": 1}


from siorf.intelligence.errors import IntelligenceError  # noqa: E402  (re-exported: callers import it from here)
from siorf.intelligence import schema_v2 as sc2  # noqa: E402
from siorf.intelligence.governance import GovernanceMixin  # noqa: E402
from siorf.intelligence.correlation import CorrelationMixin  # noqa: E402
from siorf.intelligence.risk import RiskMixin  # noqa: E402
from siorf.intelligence.graph_ext import GraphMixin  # noqa: E402
from siorf.intelligence.ops import OpsMixin  # noqa: E402
from siorf.intelligence.telemetry import TELEMETRY  # noqa: E402


def _j(v: Any) -> str:
    return nz.canonical_json(v)


def _load(s: Optional[str]) -> Any:
    if not s:
        return None
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        return None


class IntelligenceService(GovernanceMixin, CorrelationMixin, RiskMixin, GraphMixin, OpsMixin):
    def __init__(self, db: Any, audit: Optional[Any] = None):
        self.db = db
        self._audit = audit            # object with `async add_audit(actor, action, detail)`; defaults to the platform AuditService
        self._ready = False

    # ------------------------------------------------------------------ schema
    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in sc.DDL + sc2.DDL_V2:
            await self.db.execute(stmt)
        await self._seed_risk_policy()
        for t, (desc, src, tgt) in sc.RELATIONSHIP_TYPES.items():
            await self.db.execute(
                "INSERT INTO ic_relationship_types VALUES (?,?,?,?,?) ON CONFLICT (rel_type) DO NOTHING",
                (t, sc.REGISTRY_VERSION, desc, _j(sorted(src)), _j(sorted(tgt))),
            )
        self._ready = True

    async def _audit_log(self, actor: str, action: str, detail: Dict[str, Any]) -> None:
        if self._audit is None:
            from siorf.api.services.audit_service import AuditService   # lazy: keeps this module importable without the API stack
            self._audit = AuditService(self.db)
        await self._audit.add_audit(actor, action, detail)

    async def workspace_exists(self, ws: str) -> bool:
        try:
            return bool(await self.db.fetchone("SELECT 1 AS x FROM workspaces WHERE workspace_id=?", (ws,)))
        except Exception:                      # table absent => no workspace can exist
            return False

    # ------------------------------------------------------------------ events (outbox)
    async def _emit(self, ws: str, etype: str, kind: str, eid: str, source: str, corr: str, dedupe: str, payload: Optional[Dict[str, Any]] = None) -> None:
        now = time.time()      # one statement: UNIQUE(workspace_id, dedupe_key) makes a duplicate a no-op (was SELECT + INSERT)
        await self.db.execute("INSERT INTO ic_events (event_id,event_type,schema_version,workspace_id,entity_kind,entity_id,source,correlation_id,trace_id,occurred_at,next_attempt_at,dedupe_key,payload) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (workspace_id, dedupe_key) DO NOTHING",
                              (str(uuid.uuid4()), etype, sc.SCHEMA_VERSION, ws, kind, eid, source, corr, corr, now, now, dedupe, _j(nz.redact(payload or {}))))

    async def dispatch_events(self, handlers: Dict[str, Callable[[Dict[str, Any]], Awaitable[None]]], limit: int = 100, now: Optional[float] = None,
                              workspace_id: Optional[str] = None) -> Dict[str, int]:
        """Deliver pending events. At-least-once: a crash after a handler runs but before the mark re-delivers, so handlers
        must be idempotent. Failures back off exponentially and become 'dead' after MAX_EVENT_ATTEMPTS."""
        await self.ensure_schema()
        now = now or time.time()
        scope, scope_p = (" AND workspace_id=?", (workspace_id,)) if workspace_id is not None else ("", ())    # None: the background loop
        rows = await self.db.fetchall(f"SELECT * FROM ic_events WHERE status='pending' AND next_attempt_at<=?{scope} ORDER BY occurred_at LIMIT ?", (now, *scope_p, limit))
        out = {"processed": 0, "retried": 0, "dead": 0}
        for ev in rows:
            handler = handlers.get(ev["event_type"])
            try:
                if handler:
                    await handler({**ev, "payload": _load(ev["payload"])})
                await self.db.execute("UPDATE ic_events SET status='processed', processed_at=?, attempts=attempts+1, last_error=NULL WHERE event_id=?", (now, ev["event_id"]))
                out["processed"] += 1
            except Exception as exc:                          # recorded, never swallowed
                attempts = ev["attempts"] + 1
                dead = attempts >= MAX_EVENT_ATTEMPTS
                await self.db.execute("UPDATE ic_events SET status=?, attempts=?, last_error=?, next_attempt_at=? WHERE event_id=?",
                                      ("dead" if dead else "pending", attempts, f"{type(exc).__name__}: {exc}"[:500], now + min(5 * 2 ** attempts, 300), ev["event_id"]))
                out["dead" if dead else "retried"] += 1
        return out

    async def replay_event(self, ws: str, event_id: str, actor: str) -> Dict[str, Any]:
        ev = await self.db.fetchone("SELECT * FROM ic_events WHERE workspace_id=? AND event_id=?", (ws, event_id))
        if not ev:
            raise IntelligenceError("Event not found", 404)
        await self.db.execute("UPDATE ic_events SET status='pending', attempts=0, next_attempt_at=?, last_error=NULL, processed_at=NULL WHERE event_id=?", (time.time(), event_id))
        await self._audit_log(actor, "intelligence.event.replay", {"workspace_id": ws, "event_id": event_id, "type": ev["event_type"]})
        return await self.db.fetchone("SELECT * FROM ic_events WHERE event_id=?", (event_id,))

    # ------------------------------------------------------------------ ingestion
    async def create_batch(self, adapter: Any, ws: str, actor: str, idempotency_key: Optional[str] = None) -> Tuple[Dict[str, Any], bool]:
        """Register a 'running' batch. Returns (batch, replayed). A repeated idempotency key returns the original batch unchanged."""
        await self.ensure_schema()
        if not await self.workspace_exists(ws):
            raise IntelligenceError(f"Workspace '{ws}' does not exist", 404)
        if idempotency_key:
            prior = await self.db.fetchone("SELECT * FROM ic_batches WHERE workspace_id=? AND adapter_id=? AND idempotency_key=?", (ws, adapter.adapter_id, idempotency_key))
            if prior:
                return self._batch_out(prior), True
        batch_id = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ic_batches (batch_id,workspace_id,adapter_id,source_engine,status,idempotency_key,created_by,started_at) VALUES (?,?,?,?,?,?,?,?)",
                              (batch_id, ws, adapter.adapter_id, adapter.source_engine, "running", idempotency_key, actor, time.time()))
        return self._batch_out(await self.db.fetchone("SELECT * FROM ic_batches WHERE batch_id=?", (batch_id,))), False

    async def ingest(self, adapter: Any, ws: str, actor: str, options: Optional[Dict[str, Any]] = None, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Create and run a batch to completion."""
        batch, replayed = await self.create_batch(adapter, ws, actor, idempotency_key)
        if replayed:
            return {**batch, "replayed": True}
        return await self.run_batch(adapter, ws, actor, options, batch["batch_id"])

    async def run_batch(self, adapter: Any, ws: str, actor: str, options: Optional[Dict[str, Any]], batch_id: str) -> Dict[str, Any]:
        """Run an adapter and apply its records, one atomic transaction per source record. Partial failures are reported."""
        options = options or {}
        counts = {"records_ok": 0, "records_failed": 0, "assets_created": 0, "assets_updated": 0, "findings_created": 0, "findings_updated": 0,
                  "findings_reopened": 0, "relationships_created": 0, "evidence_created": 0, "warnings": 0}
        errors: List[Dict[str, str]] = []
        fatal: Optional[str] = None
        t0 = time.time()
        try:
            await self._enforce_tenancy(adapter, ws, actor, options)
            legacy, refused = await self._claim_legacy_rows(adapter, ws, actor, options)
            if refused:
                errors.append({"source_id": "legacy-rows", "error": refused})
            options = {**options, "_tenancy_checked": True, "_legacy_rows": legacy}
            if options.get("resume") is True and not options.get("since"):     # resumable incremental load from the stored high-water mark
                options = {**options, "since": await self.get_checkpoint(ws, adapter.adapter_id)}
            async for item in adapter.read(self.db, ws, options):
                if isinstance(item, RecordError):
                    counts["records_failed"] += 1
                    errors.append({"source_id": item.source_id, "error": item.message[:300]})
                    continue
                try:
                    async with self.db.transaction():
                        await self._apply(ws, batch_id, item, counts)
                    counts["records_ok"] += 1
                except Exception as exc:                       # the transaction rolled back; report, continue
                    counts["records_failed"] += 1
                    errors.append({"source_id": item.source.id, "error": f"{type(exc).__name__}: {exc}"[:300]})
        except Exception as exc:
            fatal = f"{type(exc).__name__}: {exc}"[:500]
        status = "failed" if fatal or (counts["records_failed"] and not counts["records_ok"]) else ("partial" if counts["records_failed"] else "completed")
        if fatal:
            errors.insert(0, {"source_id": "*", "error": fatal})
        TELEMETRY.observe("ingest.batch", time.time() - t0)
        TELEMETRY.incr(f"ingest.batches.{status}", adapter=adapter.adapter_id, records_ok=counts["records_ok"], records_failed=counts["records_failed"])
        if status == "completed" and not options.get("limit"):                # only a complete, unbounded run may advance the checkpoint
            await self.set_checkpoint(ws, adapter.adapter_id, t0, batch_id)
        await self.db.execute("UPDATE ic_batches SET status=?, completed_at=?, counts=?, errors=? WHERE batch_id=?",
                              (status, time.time(), _j(counts), _j(errors[:50]), batch_id))
        await self._emit(ws, "ingestion.completed" if status != "failed" else "ingestion.failed", "batch", batch_id, adapter.adapter_id, batch_id, f"batch:{batch_id}", {"status": status, **counts})
        await self._audit_log(actor, "intelligence.ingest", {"workspace_id": ws, "adapter": adapter.adapter_id, "batch_id": batch_id, "status": status, **{k: counts[k] for k in ("records_ok", "records_failed")}})
        return self._batch_out(await self.db.fetchone("SELECT * FROM ic_batches WHERE batch_id=?", (batch_id,)))

    async def _enforce_tenancy(self, adapter: Any, ws: str, actor: str, options: Dict[str, Any]) -> None:
        """Unscoped source tables are owned by exactly one workspace (see governance.py). `assign_unscoped=true` is shorthand for an
        explicit, audited assignment of an UNOWNED table; it never takes a table another workspace owns."""
        if getattr(adapter, "workspace_scoped", True):
            return
        table = adapter.source_table
        owner = await self.source_owner(table)
        if owner == ws:
            return
        if owner:
            raise IntelligenceError(f"Source '{table}' is owned by another workspace; it must be released or force-reassigned by an administrator before it can be ingested here", 409)
        if options.get("assign_unscoped") is True:
            await self.assign_source(ws, table, actor, note="assigned at ingestion by explicit request")
            return
        raise IntelligenceError(f"Source '{table}' has no workspace attribution and is not assigned to any workspace. Assign it to this workspace first (POST /sources/assign) or pass assign_unscoped=true.", 409)

    async def _claim_legacy_rows(self, adapter: Any, ws: str, actor: str, options: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """A workspace-scoped source may still hold legacy rows with no workspace at all. Only a platform administrator
        can claim them for a workspace (`assign_unscoped=true` on their own request, or POST /sources/assign); the claim is
        audited and no other workspace can then read them. Returns (include them, why not). The workspace's own rows are
        ingested either way. `_admin` is set by the router from the authenticated user."""
        if not getattr(adapter, "legacy_unscoped_rows", False) or options.get("assign_unscoped") is not True:
            return False, None
        table = adapter.source_table
        owner = await self.source_owner(table)
        if owner == ws and await self.admin_claimed(table):
            return True, None
        refused = "rows without a workspace were not read: they belong to another workspace"
        if owner and owner != ws:
            return False, refused
        unscoped = ("FROM findings f LEFT JOIN scan_jobs j ON j.job_id=f.job_id WHERE COALESCE(f.workspace_id, j.workspace_id) IS NULL")
        try:
            if not await self.db.fetchone(f"SELECT 1 AS x {unscoped} LIMIT 1"):
                return False, None                       # nothing to claim
        except Exception:                                # source unreadable: the adapter reports that itself
            return False, None
        if options.get("_admin") is not True:
            return False, "rows without a workspace were not read: only a platform administrator can assign them to a workspace"
        # Rows ingested elsewhere before ownership was recorded: an administrator has to decide (POST /sources/assign).
        if await self.db.fetchone(
                "SELECT 1 AS x FROM ic_source_records s WHERE s.source_table=? AND s.workspace_id<>? AND s.source_id IN "
                f"(SELECT CAST(f.id AS TEXT) {unscoped}) LIMIT 1", (table, ws)):
            return False, refused
        await self.assign_source(ws, table, actor, note="legacy rows without a workspace, assigned at ingestion by explicit request",
                                 by_admin=True)
        return True, None

    @staticmethod
    def _batch_out(b: Dict[str, Any]) -> Dict[str, Any]:
        return {**b, "counts": _load(b.get("counts")) or {}, "errors": _load(b.get("errors")) or []}

    async def _apply(self, ws: str, batch_id: str, rec: Record, counts: Dict[str, int]) -> None:
        now = time.time()
        counts["warnings"] += len(rec.warnings)
        src_id = await self._source_record(ws, rec.source, batch_id, now)
        ids: Dict[Tuple[str, str], str] = {}
        for a in rec.assets:
            ids[(a.asset_type, a.canonical_key)], created = await self._upsert_asset(ws, batch_id, src_id, a, counts)
        for f in rec.findings:
            await self._upsert_finding(ws, batch_id, src_id, f, ids, counts)
        for r in rec.relationships:
            await self._upsert_relationship(ws, batch_id, src_id, r, ids, counts)

    async def _source_record(self, ws: str, s: Any, batch_id: str, now: float) -> str:
        row = await self.db.fetchone("SELECT source_record_id FROM ic_source_records WHERE workspace_id=? AND source_engine=? AND source_table=? AND source_id=?", (ws, s.engine, s.table, s.id))
        if row:
            await self.db.execute("UPDATE ic_source_records SET content_hash=?, last_ingested_at=?, batch_id=? WHERE source_record_id=?", (s.payload_hash, now, batch_id, row["source_record_id"]))
            return row["source_record_id"]
        sid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ic_source_records VALUES (?,?,?,?,?,?,?,?,?)", (sid, ws, s.engine, s.table, s.id, s.payload_hash, now, now, batch_id))
        return sid

    async def _upsert_asset(self, ws: str, batch_id: str, src_id: str, a: AssetIn, counts: Dict[str, int]) -> Tuple[str, bool]:
        if a.asset_type not in sc.ASSET_TYPES:
            raise IntelligenceError(f"unsupported asset_type '{a.asset_type}'")
        if a.lifecycle not in sc.ASSET_LIFECYCLE:
            raise IntelligenceError(f"invalid asset lifecycle '{a.lifecycle}'")
        if not a.canonical_key:
            raise IntelligenceError("asset has no canonical key")
        now = time.time()
        attrs = nz.redact(a.attributes)
        ahash = nz.content_hash({"attrs": attrs, "life": a.lifecycle})
        row = await self.db.fetchone("SELECT * FROM ic_assets WHERE workspace_id=? AND asset_type=? AND canonical_key=?", (ws, a.asset_type, a.canonical_key))
        created = row is None
        if created:
            asset_id = str(uuid.uuid4())
            await self.db.execute("INSERT INTO ic_assets (asset_id,workspace_id,asset_type,canonical_key,display_name,lifecycle_status,attributes,first_seen,last_seen,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                  (asset_id, ws, a.asset_type, a.canonical_key, a.display_name, a.lifecycle, _j(attrs), a.first_seen or a.observed_at, a.observed_at, now, now))
            counts["assets_created"] += 1
            await self._emit(ws, "asset.discovered", "asset", asset_id, "intelligence", batch_id, f"asset.discovered:{asset_id}")
        else:
            asset_id = row["asset_id"]
            newer = a.observed_at >= row["last_seen"]            # the latest observation wins; an older replay never rewinds state
            await self.db.execute("UPDATE ic_assets SET first_seen=?, last_seen=?, lifecycle_status=?, attributes=?, updated_at=? WHERE asset_id=?",
                                  (min(row["first_seen"], a.first_seen or a.observed_at), max(row["last_seen"], a.observed_at),
                                   a.lifecycle if newer else row["lifecycle_status"], _j(attrs) if newer else row["attributes"], now, asset_id))
            if newer and (_load(row["attributes"]) != attrs or row["lifecycle_status"] != a.lifecycle):
                counts["assets_updated"] += 1
                await self._emit(ws, "asset.updated", "asset", asset_id, "intelligence", batch_id, f"asset.updated:{asset_id}:{ahash}")
        for id_type, id_val in dict.fromkeys(a.identifiers):
            owner = await self.db.fetchone("SELECT asset_id FROM ic_asset_identifiers WHERE workspace_id=? AND id_type=? AND id_value=?", (ws, id_type, id_val))
            if owner is None:
                await self.db.execute("INSERT INTO ic_asset_identifiers VALUES (?,?,?,?,?)", (str(uuid.uuid4()), asset_id, ws, id_type, id_val))
            elif owner["asset_id"] != asset_id:                  # ambiguous: report, do NOT merge or re-point
                counts["warnings"] += 1
                logger.warning("identifier conflict: %s=%s already belongs to another asset in this workspace", id_type, id_val)
        await self.db.execute("INSERT INTO ic_asset_observations VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (asset_id, source_record_id, attributes_hash) DO NOTHING", (str(uuid.uuid4()), asset_id, ws, src_id, batch_id, a.observed_at, ahash, _j(attrs)))
        for ev in a.evidence:
            await self._attach_evidence(ws, src_id, ev, "asset", asset_id, counts)
        return asset_id, created

    async def _resolve(self, ws: str, ref: Ref, ids: Dict[Tuple[str, str], str]) -> str:
        if ref.kind == "asset":
            if (ref.type, ref.key) in ids:
                return ids[(ref.type, ref.key)]
            row = await self.db.fetchone("SELECT asset_id FROM ic_assets WHERE workspace_id=? AND asset_type=? AND canonical_key=?", (ws, ref.type, ref.key))
            if row:
                return row["asset_id"]
        elif ref.kind == "finding":
            row = await self.db.fetchone("SELECT finding_id FROM ic_findings WHERE workspace_id=? AND fingerprint=?", (ws, ref.key))
            if row:
                return row["finding_id"]
        raise IntelligenceError(f"unresolved reference {ref.kind}:{ref.type}:{ref.key[:60]}")

    async def _upsert_finding(self, ws: str, batch_id: str, src_id: str, f: FindingIn, ids: Dict[Tuple[str, str], str], counts: Dict[str, int]) -> None:
        if f.severity not in (*nz.SEVERITIES, "unknown"):
            raise IntelligenceError(f"invalid severity '{f.severity}'")
        if f.verification not in sc.VERIFICATION or f.initial_status not in sc.FINDING_STATUSES:
            raise IntelligenceError("invalid verification/initial status")
        asset_id = await self._resolve(ws, f.asset, ids)
        now = time.time()
        row = await self.db.fetchone("SELECT * FROM ic_findings WHERE workspace_id=? AND fingerprint=?", (ws, f.fingerprint))
        if row is None:
            fid = str(uuid.uuid4())
            await self.db.execute("INSERT INTO ic_findings (finding_id,workspace_id,asset_id,category,title,description,severity,confidence,verification_status,lifecycle_status,fingerprint,source_engine,first_seen,last_seen,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (fid, ws, asset_id, f.category, f.title[:500], f.description[:4000], f.severity, f.confidence, f.verification, f.initial_status, f.fingerprint, f.source_engine, f.observed_at, f.observed_at, now, now))
            await self.db.execute("INSERT INTO ic_finding_history VALUES (?,?,?,?,?,?,?,?)", (_hid(), fid, ws, None, f.initial_status, "system", f"first observed by {f.source_engine}", now))
            counts["findings_created"] += 1
            await self._emit(ws, "finding.created", "finding", fid, f.source_engine, batch_id, f"finding.created:{fid}")
        else:
            fid = row["finding_id"]
            newer = f.observed_at >= row["last_seen"]
            status = row["lifecycle_status"]
            if status in sc.RESOLVED_STATES and f.observed_at > row["last_seen"]:
                status = "reopened"                                  # observed again after being resolved
                await self.db.execute("INSERT INTO ic_finding_history VALUES (?,?,?,?,?,?,?,?)", (_hid(), fid, ws, row["lifecycle_status"], "reopened", "system", "re-observed after resolution", now))
                counts["findings_reopened"] += 1
                await self._emit(ws, "finding.updated", "finding", fid, f.source_engine, batch_id, f"finding.reopened:{fid}:{f.observed_at}")
            changed = newer and (row["severity"], row["verification_status"]) != (f.severity, f.verification)
            await self.db.execute("UPDATE ic_findings SET first_seen=?, last_seen=?, severity=?, confidence=?, verification_status=?, lifecycle_status=?, updated_at=?, version=version+1 WHERE finding_id=?",
                                  (min(row["first_seen"], f.observed_at), max(row["last_seen"], f.observed_at), f.severity if newer else row["severity"], f.confidence if newer else row["confidence"],
                                   f.verification if newer else row["verification_status"], status, now, fid))
            if changed:
                counts["findings_updated"] += 1
                await self._emit(ws, "finding.updated", "finding", fid, f.source_engine, batch_id, f"finding.updated:{fid}:{f.severity}:{f.verification}")
        await self.db.execute("INSERT INTO ic_finding_occurrences VALUES (?,?,?,?,?,?,?) ON CONFLICT (finding_id, source_record_id) DO NOTHING", (str(uuid.uuid4()), fid, ws, src_id, batch_id, f.observed_at, _j(nz.redact(f.detail))))
        for rt, rv in dict.fromkeys(f.refs):
            await self.db.execute("INSERT INTO ic_finding_refs VALUES (?,?,?,?,?) ON CONFLICT (finding_id, ref_type, ref_value) DO NOTHING", (str(uuid.uuid4()), fid, ws, rt, rv))
        for stype, score, vector, ssrc in f.scores:             # source-reported scores are preserved as-is, never recalculated or overwritten by risk
            if score is not None and not (0 <= float(score) <= 10):
                raise IntelligenceError(f"score {score} out of range for {stype}")
            ex = await self.db.fetchone("SELECT score_id FROM ic_finding_scores WHERE finding_id=? AND score_type=? AND source=?", (fid, stype, ssrc))
            if ex:
                await self.db.execute("UPDATE ic_finding_scores SET score=?, vector=? WHERE score_id=?", (score, vector, ex["score_id"]))
            else:
                await self.db.execute("INSERT INTO ic_finding_scores VALUES (?,?,?,?,?,?,?)", (str(uuid.uuid4()), fid, ws, stype, score, vector, ssrc))
        for ev in f.evidence:
            eid = await self._attach_evidence(ws, src_id, ev, "finding", fid, counts)
            await self._link_evidence(ws, eid, "asset", asset_id)
        await self._upsert_relationship(ws, batch_id, src_id, RelationshipIn("AFFECTED_BY", f.asset, Ref("finding", "finding", f.fingerprint), "observed", f.observed_at), ids, counts)

    async def _attach_evidence(self, ws: str, src_id: str, ev: EvidenceIn, kind: str, entity_id: str, counts: Dict[str, int]) -> str:
        red = nz.redact(ev.content)
        text = red if isinstance(red, str) else _j(red)
        truncated = len(text.encode("utf-8")) > MAX_EVIDENCE_BYTES
        if truncated:
            text = text.encode("utf-8")[:MAX_EVIDENCE_BYTES].decode("utf-8", "ignore")
        h = nz.content_hash(text)                                    # hash of exactly what is stored
        row = await self.db.fetchone("SELECT evidence_id FROM ic_evidence WHERE workspace_id=? AND evidence_type=? AND content_hash=?", (ws, ev.evidence_type, h))
        if row:
            eid = row["evidence_id"]
        else:
            eid = str(uuid.uuid4())
            now = time.time()
            kind_, stored = self._encode_content(text)             # 'inline' or 'encrypted' (when INTELLIGENCE_EVIDENCE_KEY is configured)
            await self.db.execute("INSERT INTO ic_evidence (evidence_id,workspace_id,evidence_type,content_hash,size_bytes,storage_kind,content,truncated,classification,redaction_applied,source_record_id,collected_at,verified_at,integrity_status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (eid, ws, ev.evidence_type, h, len(text.encode("utf-8")), kind_, stored, int(truncated), ev.classification, 1, src_id, now, now, "verified"))
            counts["evidence_created"] += 1
        await self._link_evidence(ws, eid, kind, entity_id)
        return eid

    async def _link_evidence(self, ws: str, eid: str, kind: str, entity_id: str) -> None:
        await self.db.execute("INSERT INTO ic_evidence_links VALUES (?,?,?,?,?) ON CONFLICT (evidence_id, entity_kind, entity_id) DO NOTHING", (str(uuid.uuid4()), ws, eid, kind, entity_id))

    async def _upsert_relationship(self, ws: str, batch_id: str, src_id: str, r: RelationshipIn, ids: Dict[Tuple[str, str], str], counts: Dict[str, int]) -> None:
        reg = sc.RELATIONSHIP_TYPES.get(r.rel_type)
        if reg is None:
            raise IntelligenceError(f"relationship type '{r.rel_type}' is not in the registry (v{sc.REGISTRY_VERSION})")
        if r.status not in sc.REL_STATUSES:
            raise IntelligenceError(f"invalid relationship status '{r.status}'")
        sid, tid = await self._resolve(ws, r.source, ids), await self._resolve(ws, r.target, ids)
        for ref, allowed, role in ((r.source, reg[1], "source"), (r.target, reg[2], "target")):
            actual = ref.kind if ref.kind == "finding" else ("identity" if ref.type in sc.IDENTITY_TYPES else "asset")
            if actual not in allowed:
                raise IntelligenceError(f"{r.rel_type} does not allow a {actual} as {role}")
        now = time.time()
        row = await self.db.fetchone("SELECT * FROM ic_relationships WHERE workspace_id=? AND rel_type=? AND source_id=? AND target_id=?", (ws, r.rel_type, sid, tid))
        if row is None:
            rid = str(uuid.uuid4())
            await self.db.execute("INSERT INTO ic_relationships VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (rid, ws, r.rel_type, r.source.kind, sid, r.target.kind, tid, r.status, sc.CONFIDENCE_BY_STATUS[r.status], None, None, r.observed_at, r.observed_at, now))
            counts["relationships_created"] += 1
            await self._emit(ws, "relationship.created", "relationship", rid, "intelligence", batch_id, f"relationship.created:{rid}")
        else:
            rid = row["rel_id"]
            keep = row["status"]
            if keep != "rejected" and _STATUS_STRENGTH[r.status] > _STATUS_STRENGTH.get(keep, 0):
                keep = r.status                                       # evidence can strengthen a relationship; it never downgrades
            await self.db.execute("UPDATE ic_relationships SET status=?, confidence=?, first_observed=?, last_observed=? WHERE rel_id=?",
                                  (keep, sc.CONFIDENCE_BY_STATUS[keep], min(row["first_observed"], r.observed_at), max(row["last_observed"], r.observed_at), rid))
        await self.db.execute("INSERT INTO ic_relationship_observations VALUES (?,?,?,?,?,?) ON CONFLICT (rel_id, source_record_id) DO NOTHING", (str(uuid.uuid4()), rid, ws, src_id, batch_id, r.observed_at))

    # ------------------------------------------------------------------ lifecycle
    async def transition_finding(self, ws: str, finding_id: str, to_status: str, actor: str, comment: Optional[str] = None, expected_version: Optional[int] = None) -> Dict[str, Any]:
        if to_status not in sc.FINDING_STATUSES:
            raise IntelligenceError(f"status must be one of {list(sc.FINDING_STATUSES)}", 422)
        row = await self.db.fetchone("SELECT * FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, finding_id))
        if not row:
            raise IntelligenceError("Finding not found", 404)
        if expected_version is not None and expected_version != row["version"]:
            raise IntelligenceError(f"Finding was modified concurrently (version {row['version']}, expected {expected_version})", 409)
        if to_status not in sc.TRANSITIONS.get(row["lifecycle_status"], frozenset()):
            raise IntelligenceError(f"Invalid transition {row['lifecycle_status']} -> {to_status}; allowed: {sorted(sc.TRANSITIONS.get(row['lifecycle_status'], []))}", 409)
        if to_status in sc.COMMENT_REQUIRED and not (comment or "").strip():
            raise IntelligenceError(f"A justification comment is required to set '{to_status}'", 422)
        now = time.time()
        cur = await self.db.fetchone("SELECT version FROM ic_findings WHERE finding_id=?", (finding_id,))
        async with self.db.transaction():
            await self.db.execute("UPDATE ic_findings SET lifecycle_status=?, updated_at=?, version=version+1 WHERE finding_id=? AND version=?", (to_status, now, finding_id, cur["version"]))
            await self.db.execute("INSERT INTO ic_finding_history VALUES (?,?,?,?,?,?,?,?)", (_hid(), finding_id, ws, row["lifecycle_status"], to_status, actor, (comment or "")[:2000] or None, now))
            await self._emit(ws, "finding.updated", "finding", finding_id, "analyst", str(uuid.uuid4()), f"finding.status:{finding_id}:{row['version'] + 1}", {"from": row["lifecycle_status"], "to": to_status})
        await self._audit_log(actor, "intelligence.finding.status", {"workspace_id": ws, "finding_id": finding_id, "from": row["lifecycle_status"], "to": to_status})
        return await self.get_finding(ws, finding_id)

    # ------------------------------------------------------------------ queries (all workspace-scoped, bounded)
    @staticmethod
    def _clamp(limit: int, offset: int) -> Tuple[int, int]:
        return max(1, min(int(limit), MAX_PAGE)), max(0, int(offset))

    async def _page(self, table: str, where: str, params: List[Any], limit: int, offset: int, sort: str, desc: bool, default: str, kind: str, order_expr: Optional[str] = None) -> Dict[str, Any]:
        limit, offset = self._clamp(limit, offset)
        col = sort if sort in SORTABLE[kind] else default
        expr = order_expr if (col == "severity_rank" and order_expr) else col
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM {table} WHERE {where}", tuple(params)))["c"]
        rows = await self.db.fetchall(f"SELECT * FROM {table} WHERE {where} ORDER BY {expr} {'DESC' if desc else 'ASC'}, 1 ASC LIMIT ? OFFSET ?", tuple(params) + (limit, offset))
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def list_assets(self, ws: str, q: Optional[str] = None, asset_type: Optional[str] = None, lifecycle: Optional[str] = None,
                          limit: int = 50, offset: int = 0, sort: str = "last_seen", desc: bool = True, include_merged: bool = False) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        if not include_merged:                                # secondaries of APPROVED merges are shown under their primary (reversible)
            where += " AND asset_id NOT IN (SELECT secondary_id FROM ic_asset_merges WHERE workspace_id=? AND status='approved')"; p.append(ws)
        if q:
            where += " AND (display_name LIKE ? OR canonical_key LIKE ?)"; p += [f"%{q}%"] * 2
        for col, v in (("asset_type", asset_type), ("lifecycle_status", lifecycle)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        out = await self._page("ic_assets", where, p, limit, offset, sort, desc, "last_seen", "assets")
        counts: Dict[str, int] = {}
        if out["items"]:                                     # one grouped query for the page (not one per row)
            marks = ",".join("?" * len(out["items"]))
            counts = {r["asset_id"]: r["c"] for r in await self.db.fetchall(
                f"SELECT asset_id, COUNT(*) AS c FROM ic_findings WHERE workspace_id=? AND asset_id IN ({marks}) GROUP BY asset_id", (ws, *[a["asset_id"] for a in out["items"]]))}
        merged: Dict[str, List[str]] = {}
        if out["items"]:
            for r in await self.db.fetchall(f"SELECT primary_id, secondary_id FROM ic_asset_merges WHERE workspace_id=? AND status='approved' AND primary_id IN ({marks})", (ws, *[a["asset_id"] for a in out["items"]])):
                merged.setdefault(r["primary_id"], []).append(r["secondary_id"])
            extra = [s for v in merged.values() for s in v]
            if extra:
                m2 = ",".join("?" * len(extra))
                counts.update({r["asset_id"]: r["c"] for r in await self.db.fetchall(f"SELECT asset_id, COUNT(*) AS c FROM ic_findings WHERE workspace_id=? AND asset_id IN ({m2}) GROUP BY asset_id", (ws, *extra))})
        for a in out["items"]:
            a["attributes"] = _load(a["attributes"]) or {}
            group = [a["asset_id"]] + merged.get(a["asset_id"], [])
            a["finding_count"] = sum(counts.get(i, 0) for i in group)
            a["merged_asset_ids"] = group[1:]
        return out

    async def get_asset(self, ws: str, asset_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT * FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        if not a:
            raise IntelligenceError("Asset not found", 404)
        a["attributes"] = _load(a["attributes"]) or {}
        a["identifiers"] = await self.db.fetchall("SELECT id_type, id_value FROM ic_asset_identifiers WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        a["merged_into"] = await self.merged_into(ws, asset_id)
        a["merged_asset_ids"] = (await self.asset_group(ws, asset_id))[1:]
        a["sources"] = await self.db.fetchall(
            "SELECT DISTINCT s.source_engine, s.source_table, s.source_id, s.first_ingested_at, s.last_ingested_at FROM ic_asset_observations o JOIN ic_source_records s ON s.source_record_id=o.source_record_id "
            "WHERE o.workspace_id=? AND o.asset_id=?", (ws, asset_id))
        a["observations"] = [{**o, "attributes": _load(o["attributes"])} for o in await self.db.fetchall(
            "SELECT observation_id, observed_at, batch_id, source_record_id, attributes FROM ic_asset_observations WHERE workspace_id=? AND asset_id=? ORDER BY observed_at DESC LIMIT 50", (ws, asset_id))]
        return a

    async def asset_findings(self, ws: str, asset_id: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.get_asset(ws, asset_id)
        return await self.list_findings(ws, asset_id=asset_id, limit=limit, offset=offset)

    async def asset_evidence(self, ws: str, asset_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        await self.get_asset(ws, asset_id)
        ids = await self.asset_group(ws, asset_id)
        marks = ",".join("?" * len(ids))
        return await self.db.fetchall(
            "SELECT DISTINCT e.evidence_id, e.evidence_type, e.content_hash, e.size_bytes, e.collected_at, e.integrity_status, e.classification FROM ic_evidence e JOIN ic_evidence_links l ON l.evidence_id=e.evidence_id "
            f"WHERE e.workspace_id=? AND ((l.entity_kind='asset' AND l.entity_id IN ({marks})) OR (l.entity_kind='finding' AND l.entity_id IN (SELECT finding_id FROM ic_findings WHERE workspace_id=? AND asset_id IN ({marks})))) "
            "ORDER BY e.collected_at DESC LIMIT ?", (ws, *ids, ws, *ids, max(1, min(limit, MAX_PAGE))))

    async def list_findings(self, ws: str, q: Optional[str] = None, severity: Optional[str] = None, status: Optional[str] = None, category: Optional[str] = None,
                            asset_id: Optional[str] = None, verification: Optional[str] = None, limit: int = 50, offset: int = 0, sort: str = "severity_rank", desc: bool = False) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        if q:
            where += " AND (title LIKE ? OR description LIKE ?)"; p += [f"%{q}%"] * 2
        for col, v in (("severity", severity), ("lifecycle_status", status), ("category", category), ("verification_status", verification)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        if asset_id:                                          # an approved merge makes the secondary's findings part of the primary's view
            ids = await self.asset_group(ws, asset_id)
            where += f" AND asset_id IN ({','.join('?' * len(ids))})"; p += ids
        return await self._page("ic_findings", where, p, limit, offset, sort, desc, "severity_rank", "findings", _SEV_RANK_SQL)

    async def get_finding(self, ws: str, finding_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        f = await self.db.fetchone("SELECT * FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, finding_id))
        if not f:
            raise IntelligenceError("Finding not found", 404)
        f["refs"] = await self.db.fetchall("SELECT ref_type, ref_value FROM ic_finding_refs WHERE workspace_id=? AND finding_id=? ORDER BY ref_type, ref_value", (ws, finding_id))
        f["occurrences"] = [{**o, "detail": _load(o["detail"])} for o in await self.db.fetchall(
            "SELECT o.occurrence_id, o.observed_at, o.batch_id, o.detail, s.source_engine, s.source_table, s.source_id FROM ic_finding_occurrences o JOIN ic_source_records s ON s.source_record_id=o.source_record_id "
            "WHERE o.workspace_id=? AND o.finding_id=? ORDER BY o.observed_at DESC LIMIT 100", (ws, finding_id))]
        f["history"] = await self.db.fetchall("SELECT from_status, to_status, actor, comment, created_at FROM ic_finding_history WHERE workspace_id=? AND finding_id=? ORDER BY created_at, history_id", (ws, finding_id))
        f["evidence"] = await self.finding_evidence(ws, finding_id)
        f["asset"] = await self.db.fetchone("SELECT asset_id, asset_type, display_name, canonical_key FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, f["asset_id"]))
        f["allowed_transitions"] = sorted(sc.TRANSITIONS.get(f["lifecycle_status"], []))
        return f

    async def finding_evidence(self, ws: str, finding_id: str) -> List[Dict[str, Any]]:
        return await self.db.fetchall(
            "SELECT e.evidence_id, e.evidence_type, e.content_hash, e.size_bytes, e.truncated, e.collected_at, e.integrity_status, e.classification FROM ic_evidence e "
            "JOIN ic_evidence_links l ON l.evidence_id=e.evidence_id WHERE e.workspace_id=? AND l.entity_kind='finding' AND l.entity_id=? ORDER BY e.collected_at DESC", (ws, finding_id))

    async def list_evidence(self, ws: str, evidence_type: Optional[str] = None, integrity: Optional[str] = None, limit: int = 50, offset: int = 0, sort: str = "collected_at", desc: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col, v in (("evidence_type", evidence_type), ("integrity_status", integrity)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        out = await self._page("ic_evidence", where, p, limit, offset, sort, desc, "collected_at", "evidence")
        for e in out["items"]:
            e.pop("content", None)                      # list view never carries content
        return out

    async def get_evidence(self, ws: str, evidence_id: str) -> Dict[str, Any]:
        e = await self.db.fetchone("SELECT * FROM ic_evidence WHERE workspace_id=? AND evidence_id=?", (ws, evidence_id))
        if not e:
            raise IntelligenceError("Evidence not found", 404)
        e["content"] = nz.redact(self._decode_content(e))   # defence in depth: previews are re-redacted on the way out
        e["links"] = await self.db.fetchall("SELECT entity_kind, entity_id FROM ic_evidence_links WHERE workspace_id=? AND evidence_id=?", (ws, evidence_id))
        return e

    async def verify_evidence(self, ws: str, evidence_id: str) -> Dict[str, Any]:
        """Recompute the hash of the stored content and compare. A mismatch marks the evidence 'failed' (tampering/corruption)."""
        e = await self.db.fetchone("SELECT * FROM ic_evidence WHERE workspace_id=? AND evidence_id=?", (ws, evidence_id))
        if not e:
            raise IntelligenceError("Evidence not found", 404)
        now = time.time()
        if e["integrity_status"] == "expired":                       # content was removed by retention; the hash is all that remains
            return {"evidence_id": evidence_id, "integrity_status": "expired", "expected_hash": e["content_hash"], "verified_at": e["verified_at"]}
        try:
            text = self._decode_content(e) or ""
        except IntelligenceError:
            raise
        except Exception:                                             # undecryptable with the configured key => cannot be trusted
            text = None
        ok = text is not None and nz.content_hash(text) == e["content_hash"] and len(text.encode("utf-8")) == e["size_bytes"]
        await self.db.execute("UPDATE ic_evidence SET integrity_status=?, verified_at=? WHERE evidence_id=?", ("verified" if ok else "failed", now, evidence_id))
        return {"evidence_id": evidence_id, "integrity_status": "verified" if ok else "failed", "expected_hash": e["content_hash"], "verified_at": now}

    async def neighbors(self, ws: str, kind: str, node_id: str, depth: int = 1, rel_types: Optional[List[str]] = None, min_confidence: float = 0.0,
                        include_rejected: bool = False, max_nodes: int = MAX_GRAPH_NODES) -> Dict[str, Any]:
        """Bounded breadth-first expansion. Tenant scope is applied at EVERY hop; depth, node and edge counts are capped."""
        await self.ensure_schema()
        depth = max(1, min(depth, MAX_GRAPH_DEPTH))
        max_nodes = max(1, min(max_nodes, MAX_GRAPH_NODES))
        if not await self._node_exists(ws, kind, node_id):
            raise IntelligenceError("Node not found", 404)
        seen = {node_id: kind}
        edges: Dict[str, Dict[str, Any]] = {}
        frontier, truncated = [node_id], False
        for _ in range(depth):
            nxt: List[str] = []
            for nid in frontier:
                # Two index-driven lookups instead of `source_id=? OR target_id=?`: the OR defeats the (workspace_id, source_id) /
                # (workspace_id, target_id) indexes and degrades every hop into a scan of the workspace's relationships.
                rows = await self.db.fetchall(
                    "SELECT * FROM (SELECT * FROM ic_relationships WHERE workspace_id=? AND source_id=? "
                    "UNION ALL SELECT * FROM ic_relationships WHERE workspace_id=? AND target_id=? AND source_id<>?) t ORDER BY confidence DESC, rel_id LIMIT ?",
                    (ws, nid, ws, nid, nid, MAX_GRAPH_EDGES))
                for r in rows:
                    if (not include_rejected and r["status"] == "rejected") or r["confidence"] < min_confidence or (rel_types and r["rel_type"] not in rel_types):
                        continue
                    other, okind = (r["target_id"], r["target_kind"]) if r["source_id"] == nid else (r["source_id"], r["source_kind"])
                    if other not in seen:
                        if len(seen) >= max_nodes:
                            truncated = True
                            continue
                        seen[other] = okind
                        nxt.append(other)
                    if len(edges) < MAX_GRAPH_EDGES:
                        edges[r["rel_id"]] = {k: r[k] for k in ("rel_id", "rel_type", "source_id", "target_id", "status", "confidence", "first_observed", "last_observed")}
                    else:
                        truncated = True
            frontier = nxt
        nodes = []
        for nid, nk in seen.items():
            if nk == "asset":
                a = await self.db.fetchone("SELECT asset_id, asset_type, display_name, lifecycle_status FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, nid))
                if a:
                    nodes.append({"id": nid, "kind": "asset", "type": a["asset_type"], "label": a["display_name"], "status": a["lifecycle_status"]})
            else:
                f = await self.db.fetchone("SELECT finding_id, title, severity, lifecycle_status FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, nid))
                if f:
                    nodes.append({"id": nid, "kind": "finding", "type": "finding", "label": f["title"], "status": f["lifecycle_status"], "severity": f["severity"]})
        ids = {n["id"] for n in nodes}
        return {"root": node_id, "nodes": nodes, "edges": [e for e in edges.values() if e["source_id"] in ids and e["target_id"] in ids], "truncated": truncated,
                "limits": {"depth": depth, "max_nodes": max_nodes, "max_edges": MAX_GRAPH_EDGES}}

    async def _node_exists(self, ws: str, kind: str, node_id: str) -> bool:
        table, col = ("ic_assets", "asset_id") if kind == "asset" else ("ic_findings", "finding_id")
        return bool(await self.db.fetchone(f"SELECT 1 AS x FROM {table} WHERE workspace_id=? AND {col}=?", (ws, node_id)))

    async def list_relationships(self, ws: str, rel_type: Optional[str] = None, status: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self._clamp(limit, offset)
        where, p = "workspace_id=?", [ws]
        for col, v in (("rel_type", rel_type), ("status", status)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM ic_relationships WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT * FROM ic_relationships WHERE {where} ORDER BY last_observed DESC, rel_id LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def list_batches(self, ws: str, status: Optional[str] = None, limit: int = 25, offset: int = 0, sort: str = "started_at", desc: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        if status:
            where += " AND status=?"; p.append(status)
        out = await self._page("ic_batches", where, p, limit, offset, sort, desc, "started_at", "batches")
        out["items"] = [self._batch_out(b) for b in out["items"]]
        return out

    async def get_batch(self, ws: str, batch_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        b = await self.db.fetchone("SELECT * FROM ic_batches WHERE workspace_id=? AND batch_id=?", (ws, batch_id))
        if not b:
            raise IntelligenceError("Ingestion batch not found", 404)
        return self._batch_out(b)

    async def list_events(self, ws: str, event_type: Optional[str] = None, status: Optional[str] = None, limit: int = 50, offset: int = 0, sort: str = "occurred_at", desc: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col, v in (("event_type", event_type), ("status", status)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        out = await self._page("ic_events", where, p, limit, offset, sort, desc, "occurred_at", "events")
        for e in out["items"]:
            e["payload"] = _load(e["payload"])
        return out

    async def get_event(self, ws: str, event_id: str) -> Dict[str, Any]:
        e = await self.db.fetchone("SELECT * FROM ic_events WHERE workspace_id=? AND event_id=?", (ws, event_id))
        if not e:
            raise IntelligenceError("Event not found", 404)
        return {**e, "payload": _load(e["payload"])}

    async def overview(self, ws: str) -> Dict[str, Any]:
        """Every figure is a COUNT over this workspace's rows; each has a drill-down filter in the API/UI."""
        await self.ensure_schema()

        async def grp(sql: str, *p: Any) -> Dict[str, int]:
            return {str(r["k"]): r["c"] for r in await self.db.fetchall(sql, (ws,) + p)}

        async def one(sql: str, *p: Any) -> int:
            return (await self.db.fetchone(sql, (ws,) + p))["c"]
        batches = await grp("SELECT status AS k, COUNT(*) AS c FROM ic_batches WHERE workspace_id=? GROUP BY status")
        finished = sum(v for k, v in batches.items() if k != "running")
        dq = await self.data_quality(ws)
        fstatus = await grp("SELECT lifecycle_status AS k, COUNT(*) AS c FROM ic_findings WHERE workspace_id=? GROUP BY lifecycle_status")
        inactive = {"closed", "false_positive", "accepted_risk", "remediated"}
        return {
            "workspace_id": ws,
            "assets_total": await one("SELECT COUNT(*) AS c FROM ic_assets WHERE workspace_id=?"),
            "assets_by_type": await grp("SELECT asset_type AS k, COUNT(*) AS c FROM ic_assets WHERE workspace_id=? GROUP BY asset_type"),
            "assets_by_lifecycle": await grp("SELECT lifecycle_status AS k, COUNT(*) AS c FROM ic_assets WHERE workspace_id=? GROUP BY lifecycle_status"),
            "findings_total": await one("SELECT COUNT(*) AS c FROM ic_findings WHERE workspace_id=?"),
            "findings_active": sum(v for k, v in fstatus.items() if k not in inactive),
            "findings_by_status": fstatus,
            "findings_by_severity": await grp("SELECT severity AS k, COUNT(*) AS c FROM ic_findings WHERE workspace_id=? GROUP BY severity"),
            "findings_verified": await one("SELECT COUNT(*) AS c FROM ic_findings WHERE workspace_id=? AND verification_status='confirmed'"),
            "findings_unverified": await one("SELECT COUNT(*) AS c FROM ic_findings WHERE workspace_id=? AND verification_status!='confirmed'"),
            "relationships_total": await one("SELECT COUNT(*) AS c FROM ic_relationships WHERE workspace_id=?"),
            "relationships_by_status": await grp("SELECT status AS k, COUNT(*) AS c FROM ic_relationships WHERE workspace_id=? GROUP BY status"),
            "evidence_total": await one("SELECT COUNT(*) AS c FROM ic_evidence WHERE workspace_id=?"),
            "evidence_integrity_failures": await one("SELECT COUNT(*) AS c FROM ic_evidence WHERE workspace_id=? AND integrity_status='failed'"),
            "ingestion_batches": batches,
            "ingestion_success_rate": (round(batches.get("completed", 0) / finished, 4) if finished else None),   # None = nothing ingested yet (not 0%)
            "ingestion_failed": batches.get("failed", 0) + batches.get("partial", 0),
            "events_by_status": await grp("SELECT status AS k, COUNT(*) AS c FROM ic_events WHERE workspace_id=? GROUP BY status"),
            "data_quality_issues": sum(c["count"] for c in dq if c["count"] and c["severity"] != "info"),
            "correlation_groups": await one("SELECT COUNT(*) AS c FROM ic_correlation_groups WHERE workspace_id=? AND status<>'rejected'"),
            # assets whose CURRENT assessment is high/critical; 0 here means "assessed and none", while an unassessed workspace reports null
            "high_risk_assets": (await one("SELECT COUNT(*) AS c FROM ic_risk_assessments WHERE workspace_id=? AND entity_kind='asset' AND is_current=1 AND level IN ('critical','high')")
                                 if await one("SELECT COUNT(*) AS c FROM ic_risk_assessments WHERE workspace_id=? AND entity_kind='asset' AND is_current=1") else None),
        }

    async def data_quality(self, ws: str) -> List[Dict[str, Any]]:
        """Computed checks. Inconsistent data is reported, never deleted."""
        await self.ensure_schema()
        checks = self._dq_checks(ws, (await self.get_settings(ws))["stale_asset_days"])
        out = []
        for cid, sev, why, action, sql, extra in checks:
            rows = await self.db.fetchall(sql + " LIMIT 1000", (ws,) + extra)
            out.append({"check": cid, "severity": sev, "count": len(rows), "capped": len(rows) == 1000, "sample_ids": [r["id"] for r in rows[:5]], "description": why, "recommended_action": action})
        return out

    def _dq_checks(self, ws: str, stale_days: int = 30) -> List[Tuple[str, str, str, str, str, tuple]]:
        """Check definitions: (id, severity, description, action, SQL selecting `id` for workspace_id=?, extra params)."""
        stale_before = time.time() - stale_days * 86400
        return [
            ("assets_without_identifiers", "medium", "Assets with no identifier cannot be matched on re-ingestion.", "Re-run the producing adapter or add identifiers.",
             "SELECT asset_id AS id FROM ic_assets a WHERE workspace_id=? AND NOT EXISTS (SELECT 1 FROM ic_asset_identifiers i WHERE i.asset_id=a.asset_id)", ()),
            ("findings_unknown_severity", "medium", "Findings whose source gave no recognisable severity (shown as 'unknown', not low).", "Fix the source finding or triage manually.",
             "SELECT finding_id AS id FROM ic_findings WHERE workspace_id=? AND severity='unknown'", ()),
            ("findings_without_occurrence", "high", "Findings with no source occurrence have lost provenance.", "Investigate; re-ingest the source.",
             "SELECT finding_id AS id FROM ic_findings f WHERE workspace_id=? AND NOT EXISTS (SELECT 1 FROM ic_finding_occurrences o WHERE o.finding_id=f.finding_id)", ()),
            ("evidence_orphaned", "medium", "Evidence linked to nothing.", "Link or retire it.",
             "SELECT evidence_id AS id FROM ic_evidence e WHERE workspace_id=? AND NOT EXISTS (SELECT 1 FROM ic_evidence_links l WHERE l.evidence_id=e.evidence_id)", ()),
            ("evidence_integrity_failed", "critical", "Stored evidence no longer matches its recorded hash.", "Treat as tampering/corruption; restore from the source record.",
             "SELECT evidence_id AS id FROM ic_evidence WHERE workspace_id=? AND integrity_status='failed'", ()),
            ("relationships_dangling", "high", "Relationships whose endpoint no longer exists.", "Remove or re-ingest; the relationship cannot be traversed.",
             "SELECT rel_id AS id FROM ic_relationships r WHERE workspace_id=? AND ((source_kind='asset' AND NOT EXISTS (SELECT 1 FROM ic_assets a WHERE a.asset_id=r.source_id)) "
             "OR (target_kind='asset' AND NOT EXISTS (SELECT 1 FROM ic_assets a WHERE a.asset_id=r.target_id)) OR (target_kind='finding' AND NOT EXISTS (SELECT 1 FROM ic_findings f WHERE f.finding_id=r.target_id)))", ()),
            ("assets_stale_active", "low", "Active assets not observed for 30 days (absence does NOT imply deletion).", "Re-scan, or mark inactive after review.",
             "SELECT asset_id AS id FROM ic_assets WHERE workspace_id=? AND lifecycle_status='active' AND last_seen<?", (stale_before,)),
            ("ingestion_batches_with_errors", "medium", "Batches that finished failed or partial.", "Review the batch errors and retry (safe: ingestion is idempotent).",
             "SELECT batch_id AS id FROM ic_batches WHERE workspace_id=? AND status IN ('failed','partial')", ()),
            ("events_dead_lettered", "medium", "Events that exhausted their retries.", "Inspect last_error, fix the consumer, replay.",
             "SELECT event_id AS id FROM ic_events WHERE workspace_id=? AND status='dead'", ()),
        ]

"""Evidence storage (encryption at rest, retention, authorised download) and the operations/health snapshot."""
from __future__ import annotations

import os
import time
from typing import Any, Dict, Optional, Tuple

from siorf.intelligence import normalize as nz
from siorf.intelligence import schema as sc
from siorf.intelligence.errors import IntelligenceError
from siorf.intelligence.telemetry import TELEMETRY

KEY_ENV = "INTELLIGENCE_EVIDENCE_KEY"
RETENTION_BATCH = 5000


def _fernet() -> Optional[Any]:
    key = os.getenv(KEY_ENV, "").strip()
    if not key:
        return None
    try:
        from cryptography.fernet import Fernet
        return Fernet(key.encode())
    except Exception as exc:                          # a configured-but-invalid key must fail loudly, never fall back to plaintext
        raise IntelligenceError(f"{KEY_ENV} is set but unusable ({type(exc).__name__}); refusing to store evidence unencrypted", 500)


class OpsMixin:
    # ------------------------------------------------------------ evidence codec
    def _encode_content(self, text: str) -> Tuple[str, str]:
        f = _fernet()
        if f is None:
            return "inline", text
        return "encrypted", f.encrypt(text.encode("utf-8")).decode("ascii")

    def _decode_content(self, row: Dict[str, Any]) -> Optional[str]:
        if row.get("integrity_status") == "expired" or row.get("content") is None:
            return None
        if row["storage_kind"] != "encrypted":
            return row["content"]
        f = _fernet()
        if f is None:
            raise IntelligenceError(f"Evidence is encrypted but {KEY_ENV} is not configured on this server", 503)
        return f.decrypt(row["content"].encode("ascii")).decode("utf-8")

    @staticmethod
    def encryption_status() -> Dict[str, Any]:
        configured = bool(os.getenv(KEY_ENV, "").strip())
        usable = True
        if configured:
            try:
                _fernet()
            except IntelligenceError:
                usable = False
        return {"configured": configured, "usable": usable, "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)" if configured else None,
                "note": f"Set {KEY_ENV} to a Fernet key to encrypt NEW evidence at rest; existing inline evidence is not rewritten. Key rotation is not implemented."}

    # ------------------------------------------------------------ authorised download
    async def download_evidence(self, ws: str, evidence_id: str, actor: str) -> Dict[str, Any]:
        """Returns the stored (already redacted) bytes plus hash. Every download is audited. Expired evidence has nothing to download."""
        await self.ensure_schema()
        e = await self.db.fetchone("SELECT * FROM ic_evidence WHERE workspace_id=? AND evidence_id=?", (ws, evidence_id))
        if not e:
            raise IntelligenceError("Evidence not found", 404)
        if e["integrity_status"] == "expired":
            raise IntelligenceError("Evidence content was removed by the retention policy; only its hash and metadata remain", 410)
        text = self._decode_content(e) or ""
        ok = nz.content_hash(text) == e["content_hash"]
        await self._audit_log(actor, "intelligence.evidence.download", {"workspace_id": ws, "evidence_id": evidence_id, "classification": e["classification"], "integrity_ok": ok})
        TELEMETRY.incr("evidence.downloads")
        if not ok:
            raise IntelligenceError("Evidence failed its integrity check and will not be served", 409)
        return {"filename": f"evidence-{evidence_id}.txt", "content": text.encode("utf-8"), "sha256": e["content_hash"], "classification": e["classification"]}

    # ------------------------------------------------------------ retention
    async def apply_retention(self, ws: str, actor: str, dry_run: bool = True) -> Dict[str, Any]:
        """Remove CONTENT (never the row, hash or links) of evidence older than the workspace's retention window that is linked only to
        resolved findings or to nothing. Evidence of any active finding is always kept. Dry-run by default."""
        await self.ensure_schema()
        days = (await self.get_settings(ws))["evidence_retention_days"]
        cutoff = time.time() - days * 86400
        resolved = ("closed", "false_positive", "remediated")     # accepted_risk keeps its evidence: it documents a standing decision
        marks = ",".join("?" * len(resolved))
        rows = await self.db.fetchall(
            "SELECT e.evidence_id FROM ic_evidence e WHERE e.workspace_id=? AND e.integrity_status<>'expired' AND e.collected_at<? AND NOT EXISTS ("
            "SELECT 1 FROM ic_evidence_links l JOIN ic_findings f ON f.finding_id=l.entity_id WHERE l.evidence_id=e.evidence_id AND l.entity_kind='finding' "
            f"AND f.lifecycle_status NOT IN ({marks})) ORDER BY e.collected_at LIMIT ?", (ws, cutoff, *resolved, RETENTION_BATCH))
        if not dry_run:
            for r in rows:
                await self.db.execute("UPDATE ic_evidence SET content=NULL, integrity_status='expired', verified_at=? WHERE evidence_id=?", (time.time(), r["evidence_id"]))
            await self._audit_log(actor, "intelligence.evidence.retention", {"workspace_id": ws, "expired": len(rows), "retention_days": days})
            TELEMETRY.incr("evidence.expired", len(rows))
        return {"retention_days": days, "cutoff": cutoff, "dry_run": dry_run, "evidence_affected": len(rows), "capped": len(rows) == RETENTION_BATCH,
                "kept_because": "evidence linked to any active finding is never expired; rows, hashes and links are always kept"}

    # ------------------------------------------------------------ identity explorer summary
    async def identity_overview(self, ws: str) -> Dict[str, Any]:
        """Counts over `identity` assets only (as ingested; nothing is inferred). Identities holding findings are listed explicitly."""
        await self.ensure_schema()
        rows = await self.db.fetchall("SELECT asset_id, display_name, lifecycle_status, attributes, last_seen FROM ic_assets WHERE workspace_id=? AND asset_type='identity' ORDER BY display_name LIMIT 2000", (ws,))
        import json
        by_ws: Dict[str, int] = {}
        by_plat: Dict[str, int] = {}
        for r in rows:
            a = json.loads(r["attributes"] or "{}")
            by_ws[str(a.get("workspace_role"))] = by_ws.get(str(a.get("workspace_role")), 0) + 1
            by_plat[str(a.get("platform_role"))] = by_plat.get(str(a.get("platform_role")), 0) + 1
        inactive = [r for r in rows if r["lifecycle_status"] != "active"]
        with_findings = await self.db.fetchall("SELECT DISTINCT f.asset_id FROM ic_findings f JOIN ic_assets a ON a.asset_id=f.asset_id WHERE a.workspace_id=? AND a.asset_type='identity'", (ws,))
        return {"total": len(rows), "by_workspace_role": by_ws, "by_platform_role": by_plat, "inactive": len(inactive),
                "inactive_identities": [{"asset_id": r["asset_id"], "name": r["display_name"]} for r in inactive[:25]],
                "identities_with_findings": len(with_findings), "capped": len(rows) == 2000,
                "note": "Derived solely from workspace membership; no credentials, sessions or permissions-in-use are read, so over-privilege cannot be assessed here."}

    # ------------------------------------------------------------ operations snapshot
    async def operations(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        from siorf.intelligence.worker import get_loop

        async def grp(sql: str, *p: Any) -> Dict[str, int]:
            return {str(r["k"]): r["c"] for r in await self.db.fetchall(sql, (ws,) + p)}
        now = time.time()
        oldest = await self.db.fetchone("SELECT MIN(occurred_at) AS t FROM ic_events WHERE workspace_id=? AND status='pending'", (ws,))
        last_batches = await self.db.fetchall("SELECT batch_id, adapter_id, status, started_at, completed_at FROM ic_batches WHERE workspace_id=? ORDER BY started_at DESC LIMIT 10", (ws,))
        loop = get_loop()
        ev = await grp("SELECT status AS k, COUNT(*) AS c FROM ic_events WHERE workspace_id=? GROUP BY status")
        dq = await grp("SELECT status AS k, COUNT(*) AS c FROM ic_dq_issues WHERE workspace_id=? GROUP BY status")
        evid = await grp("SELECT storage_kind AS k, COUNT(*) AS c FROM ic_evidence WHERE workspace_id=? GROUP BY storage_kind")
        expired = (await self.db.fetchone("SELECT COUNT(*) AS c FROM ic_evidence WHERE workspace_id=? AND integrity_status='expired'", (ws,)))["c"]
        stuck = (await self.db.fetchone("SELECT COUNT(*) AS c FROM ic_batches WHERE workspace_id=? AND status='running' AND started_at<?", (ws, now - 3600)))["c"]
        problems = []
        if ev.get("dead"):
            problems.append(f"{ev['dead']} dead-lettered event(s): inspect last_error and replay")
        if stuck:
            problems.append(f"{stuck} ingestion batch(es) 'running' for over an hour (the process that started them probably died); retry them")
        if loop is None or not loop.state["running"]:
            problems.append("event loop is not running in this process: events are only delivered by dispatching manually")
        elif loop.state["last_error"]:
            problems.append(f"event loop last error: {loop.state['last_error']}")
        return {
            "workspace_id": ws, "generated_at": now, "healthy": not problems, "problems": problems,
            "events": {"by_status": ev, "oldest_pending_age_s": int(now - oldest["t"]) if oldest and oldest["t"] else None},
            "event_loop": ({**loop.state, "interval_s": loop.interval} if loop else {"running": False, "note": "not started in this process"}),
            "ingestion": {"recent": last_batches, "stuck_running": stuck, "checkpoints": await self.list_checkpoints(ws)},
            "data_quality": dq, "evidence": {"by_storage": evid, "expired": expired, "encryption": self.encryption_status()},
            "backend": type(self.db).__name__, "schema_version": sc.SCHEMA_VERSION, "telemetry": TELEMETRY.snapshot(),
        }

"""Shared plumbing for Phase 4E: schema bootstrap, signing-key registry, tenant/campaign visibility. Custody-relevant actions are recorded in the existing hash-chained custody
ledger (`cg_custody`) so there is ONE ledger, not a second one."""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Set, Tuple

from siorf.campaigns.governance import Actor, _err, _j, _l
from siorf.campaigns.store import verify_signature
from siorf.evidence_intel import schema as sch

try:
    from prometheus_client import Counter, Gauge
    _PROM = True
except Exception:                                        # pragma: no cover
    _PROM = False


class EMetrics:
    def __init__(self) -> None:
        self.ok = _PROM
        if _PROM:
            self.verifications = Counter("anaveshak_evidence_verifications_total", "Evidence integrity verifications by status", ["status"])
            self.checkpoints = Counter("anaveshak_evidence_checkpoints_total", "Custody checkpoints by anchor status", ["anchor"])
            self.exports = Counter("anaveshak_evidence_exports_total", "Evidence export jobs by outcome", ["outcome"])
            self.unverified = Gauge("anaveshak_evidence_unverified_artifacts", "Artifacts whose latest verification is not VERIFIED")

    def inc(self, name: str, *labels: str) -> None:
        if self.ok:
            getattr(self, name).labels(*labels).inc()

    def set(self, name: str, v: float) -> None:
        if self.ok:
            getattr(self, name).set(v)


EMET = EMetrics()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class EBase:
    def __init__(self, cg: Any, anchor: Any = None):
        self.cg, self.db = cg, cg.db
        self._anchor = anchor
        self._ready = False

    @property
    def anchor(self):
        if self._anchor is None:
            from siorf.evidence_intel.anchor import default_anchor
            self._anchor = default_anchor()
        return self._anchor

    def _now(self) -> float:
        return self.cg._now()

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await self.cg.ensure_schema()
        for stmt in sch.TABLES:
            await self.db.execute(stmt)
        postgres = type(self.db).__name__ == "PostgreSQLDatabase"
        for stmt in sch.trigger_ddl(postgres):
            await self.db.execute(stmt)
        hooks = self.cg.__dict__.setdefault("_ingest_hooks", {})                    # sign a manifest at ingestion for every evidence path (4A uploads, 4C results, 4E ingest)
        hooks["evidence_intel"] = self._on_ingest
        self._ready = True

    async def _on_ingest(self, ws: str, actor: Actor, aid: str, version: int) -> None:
        await self.ensure_manifest(ws, actor, aid, version, at_ingestion=True)      # type: ignore[attr-defined]

    # ------------------------------------------------------------------ signing keys (rotation-compatible)
    async def ensure_key(self) -> str:
        """Register the current signing key in the key registry (idempotent) and return its id. Older keys stay in the registry (`retired`) so earlier signatures still verify."""
        await self.ensure_schema()
        s = self.cg.signer
        row = await self.db.fetchone("SELECT key_id FROM ei_keys WHERE key_id=?", (s.key_id,))
        if not row:
            await self.db.execute("UPDATE ei_keys SET status='retired', retired_at=? WHERE status='active'", (self._now(),))
            await self.db.execute("INSERT INTO ei_keys (key_id,public_pem,status,added_at,note) VALUES (?,?,?,?,?)", (s.key_id, s.public_pem, "active", self._now(), "registered from the application signer"))
        return s.key_id

    async def revoke_key(self, key_id: str, reason: str) -> Dict[str, Any]:
        await self.ensure_schema()
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        if not await self.db.fetchone("SELECT 1 AS x FROM ei_keys WHERE key_id=?", (key_id,)):
            raise _err("key not found", 404)
        await self.db.execute("UPDATE ei_keys SET status='revoked', retired_at=?, note=? WHERE key_id=?", (self._now(), reason[:300], key_id))
        return {"key_id": key_id, "status": "revoked"}

    async def list_keys(self) -> List[Dict[str, Any]]:
        await self.ensure_key()
        return await self.db.fetchall("SELECT key_id,status,added_at,retired_at,note FROM ei_keys ORDER BY added_at")

    async def verify_with_registry(self, key_id: str, data: bytes, signature: str) -> Tuple[bool, str]:
        """(valid, reason). A signature is valid only if the key is in the registry, is not revoked and the Ed25519 signature checks out."""
        row = await self.db.fetchone("SELECT public_pem, status FROM ei_keys WHERE key_id=?", (key_id,))
        if not row:
            return False, "signing key is not in the key registry"
        if row["status"] == "revoked":
            return False, "signing key has been revoked"
        return (verify_signature(row["public_pem"], data, signature), "ok" if verify_signature(row["public_pem"], data, signature) else "signature does not verify")

    # ------------------------------------------------------------------ visibility (same rules as the evidence/validation services)
    async def visibility(self, ws: str, actor: Actor) -> Optional[Set[str]]:
        if actor.admin or "audits:read" in actor.perms:
            return None
        rows = await self.db.fetchall("SELECT campaign_id FROM cg_members WHERE workspace_id=? AND user_id=? AND removed_at IS NULL", (ws, actor.user_id))
        return {r["campaign_id"] for r in rows}

    @staticmethod
    def page(limit: int, offset: int) -> Tuple[int, int]:
        return max(1, min(int(limit or 50), 500)), max(0, int(offset or 0))

    @staticmethod
    def jl(s: Optional[str], d: Any = None) -> Any:
        return _l(s, d)

    @staticmethod
    def js(o: Any) -> str:
        return _j(o)

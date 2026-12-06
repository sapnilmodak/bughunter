"""Immutable evidence + chain of custody.

Artifacts are logical records with immutable numbered versions; each version points at a content-addressed blob (SHA-256). Metadata rows for versions, manifests and custody
events are append-only (DB triggers + hash chain). Every custody event carries actor, timestamp, action, evidence reference, integrity metadata (sha256 + chain hashes) and a
correlation id. See siorf.campaigns.store for exactly what the storage layer does and does not enforce."""
from __future__ import annotations

import hashlib
import io
import json
import re
import time
import uuid
import zipfile
from typing import Any, Dict, List, Optional

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err, _j, _l
from siorf.campaigns.store import StoreError, canonical, sha256_hex, verify_signature

MAX_BYTES = 50 * 1024 * 1024
KINDS = ("http_capture", "screenshot", "log", "scan_output", "document", "report", "other")
VALIDATION_FIXTURE_KIND = "validation_fixture"
CUSTODY_ACTIONS = ("created", "collected", "ingested", "verified", "verification_failed", "accessed", "exported", "transferred", "retention_changed", "legal_hold_placed",
                   "legal_hold_released", "deletion_requested", "deletion_denied", "deletion_completed", "version_added", "retention_change_failed",
                   "integrity_verified", "checkpoint_anchored", "reconciled", "linked")


class EvidenceMixin:
    # ------------------------------------------------------------------ custody
    async def _custody(self, ws: str, actor: Actor, action: str, corr: str, artifact_id: Optional[str] = None, version: Optional[int] = None, sha: Optional[str] = None,
                       detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        assert action in CUSTODY_ACTIONS, action
        d = {**(detail or {}), "_actor": await self._attribution(actor)}
        row = {"event_id": str(uuid.uuid4()), "artifact_id": artifact_id, "version": version, "action": action, "actor": actor.user_id, "occurred_at": self._now(), "correlation_id": corr,
               "sha256": sha, "detail": _j(d)}
        return await chain.append(self.db, "cg_custody", "workspace_id", ws, row, chain.CUSTODY_HASHED)

    def _retain_until(self, retain_days: Optional[float]) -> float:
        import os
        days = float(retain_days if retain_days is not None else os.getenv("EVIDENCE_RETENTION_DAYS", "365"))
        if days <= 0 or days > 36500:
            raise _err("retention days must be between 0 and 36500", 422)
        return self._now() + days * 86400

    async def _artifact(self, ws: str, aid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT * FROM cg_artifacts WHERE workspace_id=? AND artifact_id=?", (ws, aid))
        if not a:
            raise _err("evidence artifact not found", 404)
        return a

    async def _acl(self, ws: str, actor: Optional[Actor]) -> Optional[set]:
        """Campaign ids whose evidence `actor` may read; None = unrestricted. Evidence attached to a campaign is readable by its members, platform admins and holders of
        audits:read (auditors). Evidence that belongs to no campaign is readable by any evidence:read holder in the workspace (router-enforced)."""
        if actor is None or actor.admin or "audits:read" in actor.perms:
            return None
        return {r["campaign_id"] for r in await self.db.fetchall("SELECT campaign_id FROM cg_members WHERE workspace_id=? AND user_id=? AND removed_at IS NULL", (ws, actor.user_id))}

    async def _check_read(self, ws: str, actor: Optional[Actor], art: Dict[str, Any]) -> None:
        allowed = await self._acl(ws, actor)
        if allowed is not None and art["campaign_id"] and art["campaign_id"] not in allowed:
            raise _err("this evidence belongs to a campaign you are not a member of", 403)

    async def _version(self, ws: str, aid: str, version: Optional[int]) -> Dict[str, Any]:
        if version is None:
            v = await self.db.fetchone("SELECT * FROM cg_artifact_versions WHERE workspace_id=? AND artifact_id=? ORDER BY version DESC LIMIT 1", (ws, aid))
        else:
            v = await self.db.fetchone("SELECT * FROM cg_artifact_versions WHERE workspace_id=? AND artifact_id=? AND version=?", (ws, aid, version))
        if not v:
            raise _err("evidence version not found", 404)
        return v

    # ------------------------------------------------------------------ ingest
    async def store_artifact(self, ws: str, actor: Actor, name: str, kind: str, data: bytes, media_type: str = "application/octet-stream", campaign_id: Optional[str] = None,
                             finding_ids: Optional[List[str]] = None, collection: Optional[Dict[str, Any]] = None, artifact_id: Optional[str] = None, retain_days: Optional[float] = None,
                             corr: Optional[str] = None) -> Dict[str, Any]:
        """Create an artifact (or add an immutable new version of an existing one). The blob is written first, read back and re-hashed, and only then are metadata and the
        custody trail (created -> collected -> ingested -> verified) written. Existing versions are never modified."""
        await self.ensure_schema()
        corr = corr or str(uuid.uuid4())
        name = (name or "").strip()
        if not name or len(name) > 255:
            raise _err("name must be 1-255 characters", 422)
        if kind not in KINDS and kind != VALIDATION_FIXTURE_KIND:
            raise _err(f"kind must be one of {list(KINDS)}", 422)
        if not data:
            raise _err("empty evidence is not accepted", 422)
        if len(data) > int(__import__("os").getenv("EVIDENCE_MAX_BYTES", MAX_BYTES)):
            raise _err("evidence exceeds the maximum size", 413)
        if not re.fullmatch(r"[\w.+-]+/[\w.+-]+", media_type or ""):
            raise _err("invalid media_type", 422)
        if campaign_id:
            await self.require_operational(ws, campaign_id, actor, "write")
        elif not actor.admin and "evidence:write" not in actor.perms:
            raise _err("evidence:write required", 403)
        fids = list(dict.fromkeys(finding_ids or []))
        for fid in fids:
            if not await self.db.fetchone("SELECT 1 AS x FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, fid)):
                raise _err(f"finding {fid} not found in this workspace", 404)
        new = artifact_id is None
        if new:
            artifact_id = str(uuid.uuid4())
            version = 1
        else:
            art = await self._artifact(ws, artifact_id)
            st = await self.db.fetchone("SELECT status FROM cg_artifact_state WHERE artifact_id=?", (artifact_id,))
            if st and st["status"] == "deleted":
                raise _err("artifact has been deleted; create a new artifact", 409)
            if campaign_id and art["campaign_id"] != campaign_id:
                raise _err("artifact belongs to a different campaign", 409)
            campaign_id = art["campaign_id"] or campaign_id
            version = int((await self.db.fetchone("SELECT MAX(version) AS m FROM cg_artifact_versions WHERE artifact_id=?", (artifact_id,)))["m"]) + 1
        sha = sha256_hex(data)
        retain_until = self._retain_until(retain_days)
        try:
            put = self.store.put(sha, data, retain_until, scope=ws)       # tenant-scoped key: no cross-tenant dedup, retention and deletion stay per tenant
            if sha256_hex(self.store.get(put["key"])) != sha:
                raise StoreError("read-back verification failed after write")
        except StoreError as exc:
            raise _err(f"evidence storage failed: {exc}", 500)
        coll = {"source": (collection or {}).get("source"), "method": (collection or {}).get("method"), "collected_at": (collection or {}).get("collected_at"),
                "collected_by": (collection or {}).get("collected_by") or actor.user_id}
        if new:
            await self.db.execute("INSERT INTO cg_artifacts (artifact_id,workspace_id,name,kind,campaign_id,created_by,created_at) VALUES (?,?,?,?,?,?,?)",
                                  (artifact_id, ws, name, kind, campaign_id, actor.user_id, self._now()))
            await self.db.execute("INSERT INTO cg_artifact_state (artifact_id,workspace_id,status,retain_until,updated_at) VALUES (?,?,?,?,?)", (artifact_id, ws, "active", retain_until, self._now()))
            await self._custody(ws, actor, "created", corr, artifact_id, version, sha, {"name": name, "kind": kind, "campaign_id": campaign_id})
        else:
            await self.db.execute("UPDATE cg_artifact_state SET retain_until=CASE WHEN retain_until IS NULL OR retain_until<? THEN ? ELSE retain_until END, updated_at=? WHERE artifact_id=?",
                                  (retain_until, retain_until, self._now(), artifact_id))
            await self._custody(ws, actor, "version_added", corr, artifact_id, version, sha, {"previous_version": version - 1})
        await self.db.execute("INSERT INTO cg_artifact_versions (artifact_id,version,workspace_id,sha256,size_bytes,media_type,storage_backend,storage_key,lock_mode,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                              (artifact_id, version, ws, sha, len(data), media_type, self.store.kind, put["key"], put.get("lock_mode"), actor.user_id, self._now()))
        await self._custody(ws, actor, "collected", corr, artifact_id, version, sha, coll)
        ingested = {"backend": self.store.kind, "size_bytes": len(data), "deduplicated": put.get("deduplicated"), "lock_mode": put.get("lock_mode"),
                    "immutability_enforced": bool(self.store.immutability_enforced), "retention_extended_versions": put.get("retention_extended")}
        if await self.db.fetchone("SELECT 1 AS x FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL AND (artifact_id=? OR (campaign_id IS NOT NULL AND campaign_id=?))",
                                  (ws, artifact_id, campaign_id or "-")):       # an open hold covers new objects at once, not only after reconciliation
            storage = self._storage_hold([put["key"]], True)
            ingested.update({"storage_legal_hold": storage["supported"] and not storage["errors"], "storage_errors": storage["errors"]})
        await self._custody(ws, actor, "ingested", corr, artifact_id, version, sha, ingested)
        await self._custody(ws, actor, "verified", corr, artifact_id, version, sha, {"method": "read-back sha256 after write", "result": "match"})
        if campaign_id:
            await self._link(ws, actor, artifact_id, "campaign", campaign_id, corr)
            await self._emit(ws, campaign_id, actor, "evidence.attached", {"artifact_id": artifact_id, "version": version, "sha256": sha, "name": name}, corr)
        for fid in fids:
            await self._link(ws, actor, artifact_id, "finding", fid, corr)
        for name, hook in list(getattr(self, "_ingest_hooks", {}).items()):         # e.g. Phase 4E signs a per-evidence manifest the moment ANY ingestion path stores evidence
            try:
                await hook(ws, actor, artifact_id, version)
            except Exception as exc:                                                 # a hook failure never loses evidence; the integrity verifier reports a missing at-ingestion manifest
                import logging
                logging.getLogger(__name__).warning("ingest hook %s failed for %s: %s", name, artifact_id, exc)
        return await self.get_artifact(ws, artifact_id)

    async def _link(self, ws: str, actor: Actor, aid: str, kind: str, eid: str, corr: str) -> bool:
        """True if a new link row was written, False if it already existed."""
        if await self.db.fetchone("SELECT 1 AS x FROM cg_artifact_links WHERE artifact_id=? AND entity_kind=? AND entity_id=?", (aid, kind, eid)):
            return False
        await self.db.execute("INSERT INTO cg_artifact_links (link_id,workspace_id,artifact_id,entity_kind,entity_id,linked_by,created_at) VALUES (?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, aid, kind, eid, actor.user_id, self._now()))
        return True

    async def link_artifact(self, ws: str, actor: Actor, aid: str, entity_kind: str, entity_id: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self._check_read(ws, actor, await self._artifact(ws, aid))
        if entity_kind == "finding":
            if not await self.db.fetchone("SELECT 1 AS x FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, entity_id)):
                raise _err("finding not found in this workspace", 404)
        elif entity_kind == "campaign":
            await self.require_operational(ws, entity_id, actor, "write")
        else:
            raise _err("entity_kind must be finding or campaign", 422)
        corr = corr or str(uuid.uuid4())
        if await self._link(ws, actor, aid, entity_kind, entity_id, corr):
            await self._custody(ws, actor, "linked", corr, aid, None, None, {"entity_kind": entity_kind, "entity_id": entity_id})
        return await self.get_artifact(ws, aid)

    # ------------------------------------------------------------------ read
    async def get_artifact(self, ws: str, aid: str, actor: Optional[Actor] = None) -> Dict[str, Any]:
        a = await self._artifact(ws, aid)
        await self._check_read(ws, actor, a)
        vs = await self.db.fetchall("SELECT version,sha256,size_bytes,media_type,storage_backend,lock_mode,created_by,created_at FROM cg_artifact_versions WHERE artifact_id=? ORDER BY version", (aid,))
        st = await self.db.fetchone("SELECT status,retain_until,deletion_requested_at,deleted_at FROM cg_artifact_state WHERE artifact_id=?", (aid,))
        links = await self.db.fetchall("SELECT entity_kind,entity_id FROM cg_artifact_links WHERE artifact_id=? ORDER BY created_at", (aid,))
        holds = await self.db.fetchall("SELECT hold_id,reason,placed_by,placed_at FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL AND (artifact_id=? OR (campaign_id IS NOT NULL AND campaign_id=?))",
                                       (ws, aid, a["campaign_id"] or "-"))
        return {"artifact_id": aid, "name": a["name"], "kind": a["kind"], "campaign_id": a["campaign_id"], "created_by": a["created_by"], "created_at": a["created_at"], "versions": vs,
                "state": st, "links": links, "legal_holds": holds}

    async def list_artifacts(self, ws: str, campaign_id: Optional[str] = None, finding_id: Optional[str] = None, limit: int = 200, actor: Optional[Actor] = None) -> List[Dict[str, Any]]:
        rows = await self._list_artifacts(ws, campaign_id, finding_id, limit)
        allowed = await self._acl(ws, actor)
        return rows if allowed is None else [r for r in rows if not r["campaign_id"] or r["campaign_id"] in allowed]

    async def list_validation_fixtures(self, ws: str, actor: Actor, limit: int, offset: int) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        unrestricted = actor.admin or "audits:read" in actor.perms
        return await self.db.fetchall(
            """SELECT a.artifact_id, a.name, a.campaign_id, a.created_at, v.sha256, v.size_bytes, v.media_type
               FROM cg_artifacts a
               JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id AND s.workspace_id=a.workspace_id
               JOIN cg_artifact_versions v ON v.artifact_id=a.artifact_id AND v.workspace_id=a.workspace_id AND v.version=1
               WHERE a.workspace_id=? AND a.kind=? AND s.status='active'
                 AND (? OR a.campaign_id IS NULL OR EXISTS (
                     SELECT 1 FROM cg_members m WHERE m.workspace_id=a.workspace_id
                       AND m.campaign_id=a.campaign_id AND m.user_id=? AND m.removed_at IS NULL
                 ))
               ORDER BY a.created_at DESC, a.artifact_id
               LIMIT ? OFFSET ?""",
            (ws, VALIDATION_FIXTURE_KIND, unrestricted, actor.user_id, limit, offset),
        )

    async def _list_artifacts(self, ws: str, campaign_id: Optional[str], finding_id: Optional[str], limit: int) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        q, p = "SELECT a.artifact_id,a.name,a.kind,a.campaign_id,a.created_at,s.status,s.retain_until FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=?", [ws]
        if campaign_id:
            q, p = q + " AND a.campaign_id=?", p + [campaign_id]
        if finding_id:
            q, p = q + " AND EXISTS (SELECT 1 FROM cg_artifact_links l WHERE l.artifact_id=a.artifact_id AND l.entity_kind='finding' AND l.entity_id=?)", p + [finding_id]
        return await self.db.fetchall(q + " ORDER BY a.created_at DESC LIMIT ?", tuple(p + [max(1, min(limit, 5000))]))

    async def _check_blob(self, v: Dict[str, Any]) -> Dict[str, Any]:
        try:
            data = self.store.get(v["storage_key"])
        except StoreError as exc:
            return {"ok": False, "reason": str(exc), "data": None}
        got = sha256_hex(data)
        if got != v["sha256"] or len(data) != v["size_bytes"]:
            return {"ok": False, "reason": f"digest mismatch (expected {v['sha256'][:12]}..., got {got[:12]}...)", "data": None}
        return {"ok": True, "reason": None, "data": data}

    async def read_artifact(self, ws: str, actor: Actor, aid: str, version: Optional[int] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        """Return the bytes ONLY after re-hashing them. Every read - successful or not - is a custody event."""
        corr = corr or str(uuid.uuid4())
        a = await self._artifact(ws, aid)
        await self._check_read(ws, actor, a)
        st = await self.db.fetchone("SELECT status FROM cg_artifact_state WHERE artifact_id=?", (aid,))
        if st and st["status"] == "deleted":
            raise _err("evidence content has been deleted", 410)
        v = await self._version(ws, aid, version)
        chk = await self._check_blob(v)
        if not chk["ok"]:
            await self._custody(ws, actor, "verification_failed", corr, aid, v["version"], v["sha256"], {"trigger": "access", "reason": chk["reason"]})
            raise _err(f"evidence integrity check failed: {chk['reason']}", 409)
        await self._custody(ws, actor, "accessed", corr, aid, v["version"], v["sha256"], {"integrity": "verified"})
        return {"name": a["name"], "media_type": v["media_type"], "sha256": v["sha256"], "version": v["version"], "data": chk["data"]}

    async def verify_artifact(self, ws: str, actor: Actor, aid: str, corr: Optional[str] = None, trigger: str = "manual") -> Dict[str, Any]:
        corr = corr or str(uuid.uuid4())
        await self._check_read(ws, actor, await self._artifact(ws, aid))
        st = await self.db.fetchone("SELECT status FROM cg_artifact_state WHERE artifact_id=?", (aid,))
        if st and st["status"] == "deleted":
            return {"artifact_id": aid, "status": "deleted", "versions": []}
        out = []
        for v in await self.db.fetchall("SELECT * FROM cg_artifact_versions WHERE workspace_id=? AND artifact_id=? ORDER BY version", (ws, aid)):
            chk = await self._check_blob(v)
            await self._custody(ws, actor, "verified" if chk["ok"] else "verification_failed", corr, aid, v["version"], v["sha256"], {"trigger": trigger, "reason": chk["reason"]})
            out.append({"version": v["version"], "ok": chk["ok"], "reason": chk["reason"]})
        return {"artifact_id": aid, "status": "ok" if all(x["ok"] for x in out) else "FAILED", "versions": out}

    async def run_integrity_job(self, ws: str, actor: Actor, corr: Optional[str] = None) -> Dict[str, Any]:
        """Re-hash every live blob in the workspace and verify the custody chain and every campaign event chain. Intended to be scheduled; the result is stored."""
        await self.ensure_schema()
        corr = corr or str(uuid.uuid4())
        rid, t0 = str(uuid.uuid4()), self._now()
        checked = failed = 0
        problems: List[Dict[str, Any]] = []
        for a in await self.db.fetchall("SELECT a.artifact_id FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=? AND s.status='active'", (ws,)):
            r = await self.verify_artifact(ws, actor, a["artifact_id"], corr, trigger="integrity_job")
            for v in r["versions"]:
                checked += 1
                if not v["ok"]:
                    failed += 1
                    problems.append({"artifact_id": a["artifact_id"], "version": v["version"], "reason": v["reason"]})
        cc = chain.verify(await self.db.fetchall("SELECT * FROM cg_custody WHERE workspace_id=? ORDER BY seq", (ws,)), "workspace_id", ws, chain.CUSTODY_HASHED)
        if not cc["ok"]:
            failed += 1
            problems.append({"chain": "custody", **cc})
        for c in await self.db.fetchall("SELECT campaign_id FROM cg_campaigns WHERE workspace_id=?", (ws,)):
            ec = chain.verify(await self.db.fetchall("SELECT * FROM cg_events WHERE workspace_id=? AND campaign_id=? ORDER BY seq", (ws, c["campaign_id"])), "campaign_id", c["campaign_id"], chain.EVENT_HASHED)
            if not ec["ok"]:
                failed += 1
                problems.append({"chain": "campaign_events", "campaign_id": c["campaign_id"], **ec})
        status = "passed" if failed == 0 else "FAILED"
        await self.db.execute("INSERT INTO cg_integrity_runs (run_id,workspace_id,status,checked,failed,detail,started_at,finished_at,created_by) VALUES (?,?,?,?,?,?,?,?,?)",
                              (rid, ws, status, checked, failed, _j(problems), t0, self._now(), actor.user_id))
        if failed:
            await self._audit_log(actor.user_id, "evidence.integrity_failed", {"workspace_id": ws, "run_id": rid, "failed": failed})
        return {"run_id": rid, "status": status, "checked": checked, "failed": failed, "problems": problems, "custody_chain": cc}

    async def list_integrity_runs(self, ws: str, limit: int = 50) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return [{**r, "detail": _l(r["detail"], [])} for r in await self.db.fetchall("SELECT * FROM cg_integrity_runs WHERE workspace_id=? ORDER BY started_at DESC LIMIT ?", (ws, max(1, min(limit, 200))))]

    # ------------------------------------------------------------------ retention / holds / deletion / transfer
    async def set_retention(self, ws: str, actor: Actor, aid: str, retain_until: float, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """Retention can only be EXTENDED (never shortened), mirroring S3 COMPLIANCE-mode semantics."""
        corr = corr or str(uuid.uuid4())
        await self._artifact(ws, aid)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        st = await self.db.fetchone("SELECT retain_until FROM cg_artifact_state WHERE artifact_id=?", (aid,))
        old = st["retain_until"] or 0
        if retain_until <= old:
            raise _err("retention can only be extended", 409)
        # The storage is told FIRST: if the provider refuses, the recorded retention must not be longer than what is actually enforced.
        storage = {"supported": False, "extended": 0}
        keys = [r["storage_key"] for r in await self.db.fetchall("SELECT DISTINCT storage_key FROM cg_artifact_versions WHERE workspace_id=? AND artifact_id=?", (ws, aid))]
        try:
            for k in keys:
                res = self.store.extend_retention(k, retain_until) if hasattr(self.store, "extend_retention") else {"supported": False, "extended": 0}
                storage = {"supported": res.get("supported", False), "extended": storage["extended"] + res.get("extended", 0)}
        except StoreError as exc:
            await self._custody(ws, actor, "retention_change_failed", corr, aid, None, None, {"to": retain_until, "reason": str(exc)})
            raise _err(f"retention not changed: {exc}", 502)
        await self.db.execute("UPDATE cg_artifact_state SET retain_until=?, updated_at=? WHERE artifact_id=?", (retain_until, self._now(), aid))
        await self._custody(ws, actor, "retention_changed", corr, aid, None, None, {"from": old, "to": retain_until, "reason": reason[:1000], "storage_lock_extended": bool(storage["supported"]),
                                                                                   "storage_versions_extended": storage["extended"],
                                                                                   "note": "object-store lock extended" if storage["supported"] else "metadata retention only: this backend has no storage-level retention"})
        return await self.get_artifact(ws, aid)

    async def _hold_keys(self, ws: str, artifact_id: Optional[str], campaign_id: Optional[str]) -> List[str]:
        if artifact_id:
            rows = await self.db.fetchall("SELECT DISTINCT storage_key FROM cg_artifact_versions WHERE workspace_id=? AND artifact_id=?", (ws, artifact_id))
        else:
            rows = await self.db.fetchall("SELECT DISTINCT v.storage_key FROM cg_artifact_versions v JOIN cg_artifacts a ON a.artifact_id=v.artifact_id WHERE v.workspace_id=? AND a.campaign_id=?", (ws, campaign_id))
        return [r["storage_key"] for r in rows]

    def _storage_hold(self, keys: List[str], on: bool) -> Dict[str, Any]:
        """Apply the provider's legal hold to the blobs. Never raises: the database hold is authoritative and the reconciliation job retries a failed storage change."""
        if not keys or not getattr(self.store, "supports_legal_hold", False):
            return {"supported": bool(getattr(self.store, "supports_legal_hold", False)), "applied": 0, "errors": []}
        applied, errors = 0, []
        for k in keys:
            try:
                applied += self.store.set_legal_hold(k, on).get("applied", 0)
            except StoreError as exc:
                errors.append(str(exc))
        return {"supported": True, "applied": applied, "errors": errors[:5]}

    async def place_hold(self, ws: str, actor: Actor, reason: str, artifact_id: Optional[str] = None, campaign_id: Optional[str] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        if bool(artifact_id) == bool(campaign_id):
            raise _err("specify exactly one of artifact_id or campaign_id", 422)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        corr = corr or str(uuid.uuid4())
        if artifact_id:
            await self._artifact(ws, artifact_id)
        else:
            await self._load(ws, campaign_id, refresh=False)
        hid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO cg_legal_holds (hold_id,workspace_id,artifact_id,campaign_id,reason,placed_by,placed_at) VALUES (?,?,?,?,?,?,?)", (hid, ws, artifact_id, campaign_id, reason[:1000], actor.user_id, self._now()))
        targets = [artifact_id] if artifact_id else [r["artifact_id"] for r in await self.db.fetchall("SELECT artifact_id FROM cg_artifacts WHERE workspace_id=? AND campaign_id=?", (ws, campaign_id))]
        storage = self._storage_hold(await self._hold_keys(ws, artifact_id, campaign_id), True)
        for t in targets or [None]:
            await self._custody(ws, actor, "legal_hold_placed", corr, t, None, None, {"hold_id": hid, "reason": reason[:1000], "campaign_id": campaign_id,
                                                                                      "storage_legal_hold": storage["supported"] and not storage["errors"], "storage_errors": storage["errors"]})
        return {"hold_id": hid, "artifacts_covered": len(targets), "storage": storage}

    async def release_holds(self, ws: str, actor: Actor, hold_ids: List[str], corr: Optional[str] = None, reason: Optional[str] = None) -> List[Dict[str, Any]]:
        """All or nothing: every hold is checked before the first one is released, so a refusal never leaves the set partly released."""
        for hid in hold_ids:
            await self._releasable_hold(ws, actor, hid)
        return [await self.release_hold(ws, actor, hid, corr, reason) for hid in hold_ids]

    async def _releasable_hold(self, ws: str, actor: Actor, hold_id: str) -> Dict[str, Any]:
        h = await self.db.fetchone("SELECT * FROM cg_legal_holds WHERE workspace_id=? AND hold_id=?", (ws, hold_id))
        if not h:
            raise _err("legal hold not found", 404)
        if h["released_at"]:
            raise _err("legal hold already released", 409)
        if h["placed_by"] == actor.user_id:                      # no admin exemption: evidence:admin is admin-only, so an exemption would void the rule
            raise _err("a hold must be released by someone other than the person who placed it", 403)
        return h

    async def release_hold(self, ws: str, actor: Actor, hold_id: str, corr: Optional[str] = None, reason: Optional[str] = None) -> Dict[str, Any]:
        h = await self._releasable_hold(ws, actor, hold_id)
        await self.db.execute("UPDATE cg_legal_holds SET released_by=?, released_at=? WHERE hold_id=?", (actor.user_id, self._now(), hold_id))
        # Clear the storage hold only on blobs that no OTHER open hold still covers.
        still = set()
        for o in await self.db.fetchall("SELECT artifact_id, campaign_id FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL", (ws,)):
            still.update(await self._hold_keys(ws, o["artifact_id"], None if o["artifact_id"] else o["campaign_id"]))
        free = [k for k in await self._hold_keys(ws, h["artifact_id"], h["campaign_id"]) if k not in still]
        storage = self._storage_hold(free, False)
        await self._custody(ws, actor, "legal_hold_released", corr or str(uuid.uuid4()), h["artifact_id"], None, None, {"hold_id": hold_id, "campaign_id": h["campaign_id"], **({"reason": reason.strip()[:1000]} if (reason or "").strip() else {}),
                                                                                                                      "storage_legal_hold_cleared": storage["supported"] and not storage["errors"], "storage_errors": storage["errors"]})
        return {"released": hold_id, "storage": storage}

    async def request_deletion(self, ws: str, actor: Actor, aid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """Deletion is a request that is evaluated, and both the request and its outcome are custody events. Denied while retention runs or any legal hold is open."""
        corr = corr or str(uuid.uuid4())
        a = await self._artifact(ws, aid)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        st = await self.db.fetchone("SELECT * FROM cg_artifact_state WHERE artifact_id=?", (aid,))
        await self._custody(ws, actor, "deletion_requested", corr, aid, None, None, {"reason": reason[:1000]})
        holds = await self.db.fetchall("SELECT hold_id FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL AND (artifact_id=? OR (campaign_id IS NOT NULL AND campaign_id=?))", (ws, aid, a["campaign_id"] or "-"))
        deny = None
        if st["status"] == "deleted":
            deny = "already deleted"
        elif holds:
            deny = f"legal hold in effect ({len(holds)})"
        elif st["retain_until"] and st["retain_until"] > self._now():
            deny = "retention period has not elapsed"
        if deny:
            await self._custody(ws, actor, "deletion_denied", corr, aid, None, None, {"reason": deny})
            return {"artifact_id": aid, "outcome": "denied", "reason": deny}
        removed, kept = 0, 0
        for v in await self.db.fetchall("SELECT * FROM cg_artifact_versions WHERE artifact_id=?", (aid,)):
            # Shared means: another ACTIVE artifact points at the very same stored object, in ANY workspace (legacy un-scoped keys can be shared across tenants; the
            # blob must never be removed from under another tenant). Scoped keys are per tenant, so this only matches the same tenant's other artifacts.
            others = await self.db.fetchone("SELECT COUNT(*) AS c FROM cg_artifact_versions v JOIN cg_artifact_state s ON s.artifact_id=v.artifact_id WHERE v.storage_key=? AND s.status='active' AND v.artifact_id<>?", (v["storage_key"], aid))
            if others["c"]:
                kept += 1
                continue
            try:
                self.store.delete(v["storage_key"])
                removed += 1
            except Exception as exc:
                await self._custody(ws, actor, "deletion_denied", corr, aid, v["version"], v["sha256"], {"reason": f"storage refused deletion: {type(exc).__name__}"})
                return {"artifact_id": aid, "outcome": "denied", "reason": "storage layer refused deletion (object lock still active)"}
        await self.db.execute("UPDATE cg_artifact_state SET status='deleted', deleted_at=?, deletion_requested_at=?, deletion_requested_by=?, updated_at=? WHERE artifact_id=?",
                              (self._now(), self._now(), actor.user_id, self._now(), aid))
        await self._custody(ws, actor, "deletion_completed", corr, aid, None, None, {"blobs_removed": removed, "blobs_retained_shared": kept, "metadata_and_custody_retained": True})
        return {"artifact_id": aid, "outcome": "deleted", "blobs_removed": removed, "blobs_retained_shared": kept}

    async def transfer(self, ws: str, actor: Actor, aid: str, to_party: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self._check_read(ws, actor, await self._artifact(ws, aid))
        if not (to_party or "").strip() or not (reason or "").strip():
            raise _err("to_party and reason are required", 422)
        v = await self._version(ws, aid, None)
        chk = await self._check_blob(v)
        if not chk["ok"]:
            raise _err(f"cannot transfer: integrity check failed ({chk['reason']})", 409)
        e = await self._custody(ws, actor, "transferred", corr or str(uuid.uuid4()), aid, v["version"], v["sha256"], {"from": actor.user_id, "to": to_party[:200], "reason": reason[:1000]})
        return {"seq": e["seq"], "entry_hash": e["entry_hash"]}

    # ------------------------------------------------------------------ custody viewer / export
    async def custody_trail(self, ws: str, artifact_id: Optional[str] = None, limit: int = 1000, actor: Optional[Actor] = None, artifact_ids: Optional[set] = None) -> Dict[str, Any]:
        """The newest `limit` events the actor may see. With `artifact_ids`: the COMPLETE history of those artifacts (no limit), as an export needs."""
        await self.ensure_schema()
        if artifact_id:
            await self._check_read(ws, actor, await self._artifact(ws, artifact_id))
        allrows = await self.db.fetchall("SELECT * FROM cg_custody WHERE workspace_id=? ORDER BY seq", (ws,))
        integrity = chain.verify(allrows, "workspace_id", ws, chain.CUSTODY_HASHED)     # always over the FULL chain, whatever the viewer may see
        allowed = await self._acl(ws, actor)
        visible = allrows
        if allowed is not None:
            camp = {r["artifact_id"]: r["campaign_id"] for r in await self.db.fetchall("SELECT artifact_id, campaign_id FROM cg_artifacts WHERE workspace_id=?", (ws,))}
            visible = [r for r in allrows if not r["artifact_id"] or not camp.get(r["artifact_id"]) or camp[r["artifact_id"]] in allowed]
        if artifact_ids is not None:
            rows = [r for r in visible if r["artifact_id"] in artifact_ids]
        else:
            rows = [r for r in visible if not artifact_id or r["artifact_id"] == artifact_id][-max(1, min(limit, 5000)):]
        return {"integrity": integrity, "count": len(rows), "events": [{**{k: r[k] for k in ("seq", "event_id", "artifact_id", "version", "action", "actor", "occurred_at", "correlation_id", "sha256", "prev_hash", "entry_hash")},
                                                                         "detail": _l(r["detail"], {})} for r in rows]}

    async def export_bundle(self, ws: str, actor: Actor, campaign_id: Optional[str] = None, artifact_ids: Optional[List[str]] = None, include_content: bool = True,
                            corr: Optional[str] = None, zip_path: Optional[str] = None) -> Dict[str, Any]:
        """Signed manifest (Ed25519) over artifact metadata + digests + the custody events of those artifacts + the custody/campaign chain heads at export time. With
        include_content the result also has a ZIP: manifest.json, manifest.sig, public_key.pem, custody.json, blobs/<sha256>. Verify offline with verify_bundle().
        With `zip_path` the ZIP is STREAMED to that file blob by blob (never all in memory; written to `<path>.part` and renamed only after every check passed) and the result
        carries `zip_path` instead of `zip` bytes."""
        import os as _os
        zf = None
        part = (zip_path + ".part") if (zip_path and include_content) else None
        try:
            if part:
                _os.makedirs(_os.path.dirname(zip_path) or ".", exist_ok=True)
                zf = zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED)
            out = await self._export_bundle(ws, actor, campaign_id, artifact_ids, include_content, corr, zf)
            if zf is not None:
                zf.close()
                zf = None
                _os.replace(part, zip_path)
                out["zip_path"] = zip_path
            return out
        finally:
            if zf is not None:
                zf.close()
            if part and _os.path.exists(part):
                _os.remove(part)

    async def _export_bundle(self, ws: str, actor: Actor, campaign_id: Optional[str], artifact_ids: Optional[List[str]], include_content: bool, corr: Optional[str], zf: Any) -> Dict[str, Any]:
        await self.ensure_schema()
        corr = corr or str(uuid.uuid4())
        if bool(campaign_id) == bool(artifact_ids):
            raise _err("specify exactly one of campaign_id or artifact_ids", 422)
        allowed = await self._acl(ws, actor)
        if campaign_id:
            await self._load(ws, campaign_id, refresh=False)
            if allowed is not None and campaign_id not in allowed:
                raise _err("you are not a member of this campaign", 403)
            ids = [r["artifact_id"] for r in await self.db.fetchall("SELECT artifact_id FROM cg_artifacts WHERE workspace_id=? AND campaign_id=? ORDER BY created_at", (ws, campaign_id))]
        else:
            ids = list(dict.fromkeys(artifact_ids or []))
            for i in ids:
                await self._check_read(ws, actor, await self._artifact(ws, i))
        if not ids:
            raise _err("nothing to export", 404)
        if len(ids) > 500:
            raise _err("at most 500 artifacts per export", 422)
        arts, blobs, problems = [], {}, []
        for i in ids:
            a = await self.get_artifact(ws, i)
            if a["state"]["status"] == "deleted":
                arts.append({**a, "content_available": False})
                continue
            for v in await self.db.fetchall("SELECT * FROM cg_artifact_versions WHERE artifact_id=? ORDER BY version", (i,)):
                chk = await self._check_blob(v)
                if not chk["ok"]:
                    problems.append({"artifact_id": i, "version": v["version"], "reason": chk["reason"]})
                elif include_content:
                    if zf is not None:
                        if v["sha256"] not in blobs:
                            zf.writestr(f"blobs/{v['sha256']}", chk["data"])       # streamed straight to the file; only the digest is remembered
                            blobs[v["sha256"]] = None
                    else:
                        blobs[v["sha256"]] = chk["data"]
            arts.append({**a, "content_available": True})
        if problems:
            await self._custody(ws, actor, "verification_failed", corr, None, None, None, {"trigger": "export", "problems": problems})
            raise _err(f"export refused: {len(problems)} artifact(s) failed integrity verification", 409)
        cust = await self.custody_trail(ws, artifact_ids=set(ids))
        mine = cust["events"]
        ev_head = None
        if campaign_id:
            ev_head = (await self.db.fetchone("SELECT seq,entry_hash FROM cg_events WHERE campaign_id=? ORDER BY seq DESC LIMIT 1", (campaign_id,)))
        manifest = {"manifest_id": str(uuid.uuid4()), "format": "anaveshak-evidence-manifest/1", "workspace_id": ws, "campaign_id": campaign_id, "generated_at": self._now(),
                    "generated_by": actor.user_id, "correlation_id": corr, "storage": self.store.verify_bucket(), "artifacts": arts, "custody_event_count": len(mine),
                    "custody_events_sha256": hashlib.sha256(canonical(mine)).hexdigest(), "custody_chain_head": cust["integrity"]["head"], "custody_chain_ok": cust["integrity"]["ok"],
                    "campaign_event_chain_head": ev_head}
        body = canonical(manifest)
        sig = self.signer.sign(body)
        await self.db.execute("INSERT INTO cg_manifests (manifest_id,workspace_id,campaign_id,body,body_sha256,signature,key_id,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (manifest["manifest_id"], ws, campaign_id, body.decode(), hashlib.sha256(body).hexdigest(), sig, self.signer.key_id, actor.user_id, self._now()))
        for a in arts:
            last = a["versions"][-1]
            await self._custody(ws, actor, "exported", corr, a["artifact_id"], last["version"], last["sha256"],
                                {"manifest_id": manifest["manifest_id"], "include_content": include_content, "key_id": self.signer.key_id, "versions_exported": len(a["versions"])})
        out: Dict[str, Any] = {"manifest": manifest, "signature": sig, "key_id": self.signer.key_id, "public_key_pem": self.signer.public_pem, "algorithm": "Ed25519 over canonical JSON"}
        if include_content and zf is not None:
            zf.writestr("manifest.json", body)
            zf.writestr("manifest.sig", sig)
            zf.writestr("public_key.pem", self.signer.public_pem)
            zf.writestr("custody.json", json.dumps(mine, sort_keys=True, default=str))
        elif include_content:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("manifest.json", body)
                z.writestr("manifest.sig", sig)
                z.writestr("public_key.pem", self.signer.public_pem)
                z.writestr("custody.json", json.dumps(mine, sort_keys=True, default=str))
                for sha, data in blobs.items():
                    z.writestr(f"blobs/{sha}", data)
            out["zip"] = buf.getvalue()
        return out

    async def manifests(self, ws: str, campaign_id: Optional[str] = None) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        q, p = "SELECT manifest_id,campaign_id,body_sha256,key_id,created_by,created_at FROM cg_manifests WHERE workspace_id=?", [ws]
        if campaign_id:
            q, p = q + " AND campaign_id=?", p + [campaign_id]
        return await self.db.fetchall(q + " ORDER BY created_at DESC LIMIT 200", tuple(p))


def verify_bundle(zip_bytes: Any, trusted_public_pem: Optional[str] = None) -> Dict[str, Any]:
    """Offline verification of an exported ZIP: signature, every blob digest, and that the custody events match the signed digest. Pass `trusted_public_pem` obtained out-of-band;
    otherwise the key embedded in the bundle is used, which only proves internal consistency, not who signed. `zip_bytes` may be the bytes or a file path."""
    res: Dict[str, Any] = {"signature_valid": False, "blobs_ok": True, "custody_ok": False, "problems": [], "key_source": "trusted" if trusted_public_pem else "embedded-in-bundle (not independent)"}
    with zipfile.ZipFile(io.BytesIO(zip_bytes) if isinstance(zip_bytes, (bytes, bytearray)) else zip_bytes) as z:
        body, sig, pub = z.read("manifest.json"), z.read("manifest.sig").decode(), trusted_public_pem or z.read("public_key.pem").decode()
        res["signature_valid"] = verify_signature(pub, body, sig)
        m = json.loads(body)
        for a in m["artifacts"]:
            for v in a["versions"]:
                if not a.get("content_available"):
                    continue
                name = f"blobs/{v['sha256']}"
                if name not in z.namelist() or hashlib.sha256(z.read(name)).hexdigest() != v["sha256"]:
                    res["blobs_ok"] = False
                    res["problems"].append(f"blob {v['sha256'][:12]} missing or altered")
        res["custody_ok"] = hashlib.sha256(canonical(json.loads(z.read("custody.json")))).hexdigest() == m["custody_events_sha256"]
    res["valid"] = bool(res["signature_valid"] and res["blobs_ok"] and res["custody_ok"])
    return res

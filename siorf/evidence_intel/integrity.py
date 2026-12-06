"""Per-evidence signed manifests and the integrity verifier.

Status vocabulary: VERIFIED, TAMPER_DETECTED, MISSING, SIGNATURE_INVALID, CUSTODY_CHAIN_BROKEN, STORAGE_POLICY_UNVERIFIED, VERIFICATION_FAILED, plus ANCHOR_UNVERIFIED (the custody
chain checks out but is not pinned by a verified external anchor, so a mandatory check could not be completed). VERIFIED means EVERY mandatory check ran and passed."""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.store import StoreError, canonical
from siorf.evidence_intel.base import EBase, EMET, sha256

STATUSES = ("VERIFIED", "TAMPER_DETECTED", "MISSING", "SIGNATURE_INVALID", "CUSTODY_CHAIN_BROKEN", "STORAGE_POLICY_UNVERIFIED", "VERIFICATION_FAILED", "ANCHOR_UNVERIFIED")
MANIFEST_FORMAT = "anaveshak-evidence-manifest/2"
RETENTION_SLACK_S = 2.0


class IntegrityMixin(EBase):
    # ------------------------------------------------------------------ manifests
    async def ensure_manifest(self, ws: str, actor: Actor, aid: str, version: Optional[int] = None, at_ingestion: bool = False) -> Dict[str, Any]:
        """Signed manifest for ONE artifact version (created once, never changed). `at_ingestion` records whether it was produced when the evidence was ingested or later."""
        await self.ensure_schema()
        art = await self.cg._artifact(ws, aid)
        v = await self.cg._version(ws, aid, version)
        row = await self.db.fetchone("SELECT * FROM ei_manifests WHERE artifact_id=? AND version=?", (aid, v["version"]))
        if row:
            return row
        key_id = await self.ensure_key()
        st = await self.db.fetchone("SELECT retain_until FROM cg_artifact_state WHERE artifact_id=?", (aid,))
        coll = await self.db.fetchone("SELECT detail FROM cg_custody WHERE workspace_id=? AND artifact_id=? AND version=? AND action='collected' ORDER BY seq LIMIT 1", (ws, aid, v["version"]))
        ing = await self.db.fetchone("SELECT seq, entry_hash FROM cg_custody WHERE workspace_id=? AND artifact_id=? AND version=? AND action='ingested' ORDER BY seq LIMIT 1", (ws, aid, v["version"]))
        links = await self.db.fetchall("SELECT entity_kind, entity_id FROM cg_artifact_links WHERE workspace_id=? AND artifact_id=? ORDER BY entity_kind, entity_id", (ws, aid))
        cd = self.jl(coll["detail"], {}) if coll else {}
        rs = None
        if hasattr(self.cg.store, "retention_state"):
            rs = self.cg.store.retention_state(v["storage_key"])
        body = {"format": MANIFEST_FORMAT, "schema_version": "2.0", "workspace_id": ws, "evidence_id": aid, "version": v["version"], "name": art["name"], "kind": art["kind"], "media_type": v["media_type"],
                "sha256": v["sha256"], "size_bytes": v["size_bytes"], "ingested_at": v["created_at"], "source_system": cd.get("source"), "collection_method": cd.get("method"), "collected_by": cd.get("collected_by"),
                "campaign_id": art["campaign_id"], "finding_ids": [l["entity_id"] for l in links if l["entity_kind"] == "finding"],
                "validation_result_ids": [l["entity_id"] for l in links if l["entity_kind"] == "validation_result"],
                "storage": {"backend": v["storage_backend"], "key_sha256": sha256(v["storage_key"].encode()), "lock_mode": v["lock_mode"], "object_version": (rs or {}).get("version_id")},
                "retention": {"retain_until": st["retain_until"] if st else None}, "custody_ref": {"seq": ing["seq"], "entry_hash": ing["entry_hash"]} if ing else None,
                "at_ingestion": bool(at_ingestion), "key_id": key_id}
        raw = canonical(body)
        sig = self.cg.signer.sign(raw)
        mid = str(uuid.uuid4())
        try:
            await self.db.execute("INSERT INTO ei_manifests (manifest_id,workspace_id,artifact_id,version,body,body_sha256,signature,key_id,at_ingestion,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                  (mid, ws, aid, v["version"], raw.decode(), sha256(raw), sig, key_id, 1 if at_ingestion else 0, actor.user_id, self._now()))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                return await self.db.fetchone("SELECT * FROM ei_manifests WHERE artifact_id=? AND version=?", (aid, v["version"]))
            raise
        return await self.db.fetchone("SELECT * FROM ei_manifests WHERE manifest_id=?", (mid,))

    async def get_manifest(self, ws: str, actor: Actor, aid: str, version: Optional[int] = None) -> Dict[str, Any]:
        art = await self.cg._artifact(ws, aid)
        await self.cg._check_read(ws, actor, art)
        m = await self.ensure_manifest(ws, actor, aid, version)
        ok, why = await self.verify_with_registry(m["key_id"], m["body"].encode(), m["signature"])
        return {"manifest": self.jl(m["body"], {}), "body_sha256": m["body_sha256"], "signature": m["signature"], "key_id": m["key_id"], "signature_valid": ok, "signature_note": why,
                "created_at": m["created_at"], "at_ingestion": bool(m["at_ingestion"])}

    # ------------------------------------------------------------------ ingestion service (cg.store_artifact + manifest at ingestion)
    async def ingest(self, ws: str, actor: Actor, name: str, kind: str, data: bytes, **kw: Any) -> Dict[str, Any]:
        """Evidence ingestion for 4E sources: original bytes stored untouched (server-side SHA-256, tenant-scoped content-addressed key, read-back verified, custody events), then a
        signed manifest. Redacted/derived copies must be ingested as SEPARATE artifacts linked to the original (`derived_from`)."""
        await self.ensure_schema()
        derived = kw.pop("derived_from", None)
        if derived:                                                     # checked BEFORE anything is stored: a bad reference must not leave an orphan artifact behind
            await self.cg._check_read(ws, actor, await self.cg._artifact(ws, derived))
        art = await self.cg.store_artifact(ws, actor, name, kind, data, **kw)
        v = art["versions"][-1]["version"]
        await self.ensure_manifest(ws, actor, art["artifact_id"], v, at_ingestion=True)
        if derived:
            await self.cg._link(ws, actor, art["artifact_id"], "derived_from", derived, str(uuid.uuid4()))
        return await self.cg.get_artifact(ws, art["artifact_id"])

    # ------------------------------------------------------------------ verification
    async def _shared_checks(self, ws: str) -> Dict[str, Any]:
        cc = chain.verify(await self.db.fetchall("SELECT * FROM cg_custody WHERE workspace_id=? ORDER BY seq", (ws,)), "workspace_id", ws, chain.CUSTODY_HASHED)
        cp = await self.verify_checkpoints(ws)
        return {"custody_chain": cc, "checkpoints": cp}

    async def verify_integrity(self, ws: str, actor: Actor, aid: str, corr: Optional[str] = None, shared: Optional[Dict[str, Any]] = None, trigger: str = "manual") -> Dict[str, Any]:
        await self.ensure_schema()
        corr = corr or str(uuid.uuid4())
        art = await self.cg._artifact(ws, aid)
        await self.cg._check_read(ws, actor, art)
        checks: Dict[str, Any] = {}
        status = "VERIFICATION_FAILED"
        sha_for_event = None
        try:
            state = await self.db.fetchone("SELECT * FROM cg_artifact_state WHERE artifact_id=?", (aid,))
            if state and state["status"] == "deleted":
                return await self._persist_verification(ws, actor, aid, "MISSING", {"deleted": {"ok": False, "detail": "evidence content was deleted under the retention policy"}}, corr, None, trigger)
            versions = await self.db.fetchall("SELECT * FROM cg_artifact_versions WHERE workspace_id=? AND artifact_id=? ORDER BY version", (ws, aid))
            if not versions:
                raise _err("artifact has no versions", 409)
            sha_for_event = versions[-1]["sha256"]
            codes: List[str] = []
            # 1-2 availability + byte digest
            avail, digest = [], []
            for v in versions:
                chk = await self.cg._check_blob(v)
                if chk["ok"]:
                    avail.append({"version": v["version"], "ok": True}); digest.append({"version": v["version"], "ok": True})
                elif "digest mismatch" in (chk["reason"] or ""):
                    avail.append({"version": v["version"], "ok": True}); digest.append({"version": v["version"], "ok": False, "detail": chk["reason"]})
                else:
                    avail.append({"version": v["version"], "ok": False, "detail": chk["reason"]}); digest.append({"version": v["version"], "ok": None, "detail": "not checked: blob unavailable"})
            checks["availability"] = {"ok": all(a["ok"] for a in avail), "versions": avail}
            vals = [d["ok"] for d in digest]
            checks["digest"] = {"ok": False if any(v is False for v in vals) else (None if any(v is None for v in vals) else True), "versions": digest}    # None = skipped, never a pass
            if not checks["availability"]["ok"]:
                codes.append("MISSING")
            if any(d["ok"] is False for d in digest):
                codes.append("TAMPER_DETECTED")
            # 3-4 manifest integrity + signature
            man_ok, sig_ok, man_detail = True, True, []
            for v in versions:
                m = await self.ensure_manifest(ws, actor, aid, v["version"], at_ingestion=False)
                body = m["body"].encode()
                if sha256(body) != m["body_sha256"]:
                    man_ok = False; man_detail.append({"version": v["version"], "detail": "stored manifest does not match its recorded hash"})
                mb = self.jl(m["body"], {})
                if mb.get("sha256") != v["sha256"] or mb.get("size_bytes") != v["size_bytes"] or mb.get("evidence_id") != aid or mb.get("workspace_id") != ws:
                    man_ok = False; man_detail.append({"version": v["version"], "detail": "manifest does not describe this version's digest/size/owner"})
                ok, why = await self.verify_with_registry(m["key_id"], body, m["signature"])
                if not ok:
                    sig_ok = False; man_detail.append({"version": v["version"], "detail": why})
                if not m["at_ingestion"]:
                    man_detail.append({"version": v["version"], "note": "manifest was produced at verification time, not at ingestion"})
            checks["manifest"] = {"ok": man_ok, "detail": man_detail}
            checks["manifest_signature"] = {"ok": sig_ok}
            if not man_ok:
                codes.append("TAMPER_DETECTED")
            if not sig_ok:
                codes.append("SIGNATURE_INVALID")
            # 5-6 storage object version + retention/hold, as reported by the STORAGE
            store = self.cg.store
            pol_problems: List[str] = []
            if not getattr(store, "immutability_enforced", False):
                pol_problems.append(f"storage backend '{store.kind}' does not enforce write-once retention")
            else:
                holds = await self.db.fetchall("SELECT artifact_id, campaign_id FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL", (ws,))
                held = any(h["artifact_id"] == aid or (h["campaign_id"] and h["campaign_id"] == art["campaign_id"]) for h in holds)
                for v in versions:
                    rs = store.retention_state(v["storage_key"]) if hasattr(store, "retention_state") else None
                    if not rs or not rs.get("present"):
                        pol_problems.append(f"v{v['version']}: storage reports no object ({(rs or {}).get('error')})")
                        continue
                    if not rs.get("mode"):
                        pol_problems.append(f"v{v['version']}: object has no Object Lock retention")
                    elif state and state["retain_until"] and (rs.get("retain_until") or 0) < state["retain_until"] - RETENTION_SLACK_S:
                        pol_problems.append(f"v{v['version']}: database claims retention until {state['retain_until']:.0f} but storage enforces only {(rs.get('retain_until') or 0):.0f}")
                    if held and rs.get("legal_hold") != "ON":
                        pol_problems.append(f"v{v['version']}: a legal hold is open but the storage object has no legal hold")
            checks["storage_policy"] = {"ok": not pol_problems, "problems": pol_problems}
            if pol_problems:
                codes.append("STORAGE_POLICY_UNVERIFIED")
            # 7-8 custody chain continuity + signed checkpoints
            sh = shared or await self._shared_checks(ws)
            cc, cp = sh["custody_chain"], sh["checkpoints"]
            events = await self.db.fetchall("SELECT action FROM cg_custody WHERE workspace_id=? AND artifact_id=? ORDER BY seq", (ws, aid))
            acts = [e["action"] for e in events]
            has_origin = "created" in acts and "ingested" in acts
            checks["custody_chain"] = {"ok": bool(cc["ok"]) and has_origin, "chain": {k: cc[k] for k in ("ok", "checked", "first_bad_seq", "reason")}, "artifact_events": len(events), "has_creation_and_ingestion": has_origin}
            if not checks["custody_chain"]["ok"]:
                codes.append("CUSTODY_CHAIN_BROKEN")
            cps = cp["status"]
            checks["checkpoint"] = {"ok": cps == "VERIFIED", "status": cps, "anchor": cp.get("anchor", {}).get("kind"), "detail": cp.get("limitation") or cp.get("problems")[:5] if cp.get("problems") else cp.get("limitation")}
            if cps == "SIGNATURE_INVALID":
                codes.append("SIGNATURE_INVALID")
            elif cps in ("CHECKPOINT_MISMATCH", "CUSTODY_CHAIN_BROKEN", "CHECKPOINT_TAMPERED", "CHECKPOINT_MISSING", "ANCHOR_MISMATCH"):
                codes.append("CUSTODY_CHAIN_BROKEN")
            elif cps in ("UNANCHORED", "NO_CHECKPOINTS"):
                codes.append("ANCHOR_UNVERIFIED")
            # 9-10 ownership + relationship consistency
            rel_problems: List[str] = []
            if art["workspace_id"] != ws:
                rel_problems.append("artifact belongs to a different workspace")
            for l in await self.db.fetchall("SELECT entity_kind, entity_id FROM cg_artifact_links WHERE workspace_id=? AND artifact_id=?", (ws, aid)):
                if l["entity_kind"] == "finding" and not await self.db.fetchone("SELECT 1 AS x FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, l["entity_id"])):
                    rel_problems.append(f"linked finding {l['entity_id']} does not exist in this workspace")
                if l["entity_kind"] == "campaign" and not await self.db.fetchone("SELECT 1 AS x FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (ws, l["entity_id"])):
                    rel_problems.append(f"linked campaign {l['entity_id']} does not exist in this workspace")
            checks["relationships"] = {"ok": not rel_problems, "problems": rel_problems}
            if rel_problems:
                codes.append("TAMPER_DETECTED")
            order = ["MISSING", "TAMPER_DETECTED", "SIGNATURE_INVALID", "CUSTODY_CHAIN_BROKEN", "STORAGE_POLICY_UNVERIFIED", "ANCHOR_UNVERIFIED"]
            status = next((c for c in order if c in codes), "VERIFIED")
            if status == "VERIFIED" and not all(c.get("ok") is True for c in checks.values()):
                status = "VERIFICATION_FAILED"                              # a mandatory check did not pass or did not run: never VERIFIED
        except Exception as exc:
            if getattr(exc, "status_code", None) in (403, 404):
                raise
            checks["error"] = {"ok": False, "detail": type(exc).__name__}
            status = "VERIFICATION_FAILED"
        return await self._persist_verification(ws, actor, aid, status, checks, corr, sha_for_event, trigger)

    async def _persist_verification(self, ws: str, actor: Actor, aid: str, status: str, checks: Dict[str, Any], corr: str, sha: Optional[str], trigger: str) -> Dict[str, Any]:
        vid = str(uuid.uuid4())
        now = self._now()
        await self.db.execute("INSERT INTO ei_verifications (verification_id,workspace_id,artifact_id,status,checks,verified_by,correlation_id,created_at) VALUES (?,?,?,?,?,?,?,?)",
                              (vid, ws, aid, status, self.js(checks), actor.user_id, corr, now))
        await self.cg._custody(ws, actor, "verified" if status == "VERIFIED" else "verification_failed", corr, aid, None, sha, {"trigger": trigger, "method": "integrity-verifier/1", "status": status, "verification_id": vid})
        EMET.inc("verifications", status)
        return {"verification_id": vid, "artifact_id": aid, "status": status, "checks": checks, "verified_at": now, "correlation_id": corr}

    async def integrity_history(self, ws: str, actor: Actor, aid: str, limit: int = 50) -> Dict[str, Any]:
        await self.cg._check_read(ws, actor, await self.cg._artifact(ws, aid))
        rows = await self.db.fetchall("SELECT * FROM ei_verifications WHERE workspace_id=? AND artifact_id=? ORDER BY created_at DESC LIMIT ?", (ws, aid, max(1, min(limit, 200))))
        return {"artifact_id": aid, "items": [{**r, "checks": self.jl(r["checks"], {})} for r in rows]}

    async def verify_all(self, ws: str, actor: Actor, limit: int = 500, corr: Optional[str] = None, max_age: Optional[float] = None) -> Dict[str, Any]:
        """Verify live artifacts (chain and checkpoint checks are computed once and shared). Every verification is a custody event, so scheduled runs pass `max_age` and only
        re-verify artifacts never verified or verified longer ago than that: the ledger grows with real change, not with the schedule."""
        await self.ensure_schema()
        corr = corr or str(uuid.uuid4())
        shared = await self._shared_checks(ws)
        counts: Dict[str, int] = {}
        failed: List[Dict[str, Any]] = []
        rows = await self.db.fetchall("SELECT a.artifact_id FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=? AND s.status='active' ORDER BY a.created_at LIMIT ?", (ws, max(1, min(limit, 5000))))
        if max_age is not None:
            recent = {x["artifact_id"] for x in await self.db.fetchall("SELECT DISTINCT artifact_id FROM ei_verifications WHERE workspace_id=? AND created_at>=?", (ws, self._now() - max_age))}
            rows = [r for r in rows if r["artifact_id"] not in recent]
        for r in rows:
            res = await self.verify_integrity(ws, actor, r["artifact_id"], corr, shared, trigger="verify_all")
            counts[res["status"]] = counts.get(res["status"], 0) + 1
            if res["status"] != "VERIFIED":
                failed.append({"artifact_id": r["artifact_id"], "status": res["status"]})
        EMET.set("unverified", len(failed))
        return {"correlation_id": corr, "checked": len(rows), "by_status": counts, "not_verified": failed[:100], "checkpoint_status": shared["checkpoints"]["status"], "custody_chain_ok": shared["custody_chain"]["ok"]}

    async def integrity_summary(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        rows = await self.db.fetchall("SELECT v.artifact_id, v.status, v.created_at FROM ei_verifications v JOIN (SELECT artifact_id, MAX(created_at) AS m FROM ei_verifications WHERE workspace_id=? GROUP BY artifact_id) x "
                                      "ON x.artifact_id=v.artifact_id AND x.m=v.created_at WHERE v.workspace_id=?", (ws, ws))
        by: Dict[str, int] = {}
        for r in rows:
            by[r["status"]] = by.get(r["status"], 0) + 1
        live = (await self.db.fetchone("SELECT COUNT(*) AS n FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=? AND s.status='active'", (ws,)))["n"]
        return {"live_artifacts": live, "ever_verified": len(rows), "never_verified": max(0, live - len(rows)), "latest_by_status": by, "failed": sum(v for k, v in by.items() if k != "VERIFIED")}

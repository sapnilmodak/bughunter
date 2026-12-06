"""Evidence export packages: background jobs, streamed ZIP, signed package manifest, offline verification.

Package = the Phase 4A signed bundle (manifest.json/.sig, public_key.pem, custody.json, blobs/<sha256>) PLUS integrity_report.json, relationships.json, campaign.json (when a campaign
export), VERIFY.txt, and package_manifest.json/.sig: a second Ed25519 signature over the SHA-256 of EVERY other file, so the added reports are covered too. Verify with
`verify_package()` (no platform needed, only the public key obtained out-of-band) or by following VERIFY.txt by hand.
No secrets are written: the files contain ids, hashes, statuses and the same redacted fields the API returns."""
from __future__ import annotations

import hashlib
import io
import json
import os
import time
import uuid
import zipfile
from typing import Any, Dict, List, Optional

from siorf.campaigns.evidence import verify_bundle
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.store import canonical, scope_tag, verify_signature
from siorf.evidence_intel.base import EBase, EMET

MAX_ATTEMPTS = 3
MAX_TTL = 7 * 86400
VERIFY_TXT = """ANAVESHAK EVIDENCE PACKAGE - OFFLINE VERIFICATION

You need: this ZIP, any SHA-256 tool, and the platform's PUBLIC signing key obtained out-of-band (not from this ZIP if you want independence from whoever produced it).

1. package_manifest.json lists the SHA-256 of every other file in the ZIP. Recompute each file's SHA-256 and compare. Any difference means that file was changed after export.
2. package_manifest.sig is a base64 Ed25519 signature over the canonical JSON (sorted keys, no whitespace) of package_manifest.json. Verify it with the trusted public key.
3. manifest.json (Phase 4A bundle manifest) is signed by manifest.sig the same way. Its `artifacts[].versions[].sha256` give the SHA-256 of each blobs/<sha256> file: recompute them.
4. custody.json is the custody history of these artifacts; its canonical-JSON SHA-256 must equal manifest.json `custody_events_sha256`.
5. integrity_report.json is the platform's verification at export time. Treat statuses other than VERIFIED as open questions, not as passes.
6. The platform provides `verify_package()` (siorf.evidence_intel.exports) that performs steps 1-4 automatically.

Limits: a valid signature proves these files were produced with that key and not altered since; it does not prove the evidence was truthfully collected.
"""


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class ExportMixin(EBase):
    def _export_dir(self) -> str:
        return os.getenv("EVIDENCE_EXPORT_DIR", os.path.join("storage", "evidence_exports"))

    async def request_export(self, ws: str, actor: Actor, campaign_id: Optional[str] = None, artifact_ids: Optional[List[str]] = None, include_content: bool = True, ttl_seconds: int = 86400) -> Dict[str, Any]:
        await self.ensure_schema()
        if bool(campaign_id) == bool(artifact_ids):
            raise _err("specify exactly one of campaign_id or artifact_ids", 422)
        ttl = max(60, min(int(ttl_seconds), MAX_TTL))
        allowed = await self.cg._acl(ws, actor)
        if campaign_id:
            await self.cg._load(ws, campaign_id, refresh=False)
            if allowed is not None and campaign_id not in allowed:
                raise _err("you are not a member of this campaign", 403)
        else:
            if len(set(artifact_ids)) > 500:
                raise _err("at most 500 artifacts per export", 422)
            for i in dict.fromkeys(artifact_ids):
                await self.cg._check_read(ws, actor, await self.cg._artifact(ws, i))
        eid = str(uuid.uuid4())
        now = self._now()
        await self.db.execute("INSERT INTO ei_exports (export_id,workspace_id,campaign_id,artifact_ids,include_content,status,requested_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (eid, ws, campaign_id, self.js(list(dict.fromkeys(artifact_ids))) if artifact_ids else None, 1 if include_content else 0, "queued", actor.user_id, now, now + ttl))
        return await self.get_export(ws, actor, eid)

    async def _export_row(self, ws: str, actor: Actor, eid: str) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT * FROM ei_exports WHERE workspace_id=? AND export_id=?", (ws, eid))
        if not r or (r["requested_by"] != actor.user_id and not actor.admin and "audits:read" not in actor.perms):
            raise _err("export not found", 404)
        return r

    @staticmethod
    def _export_out(r: Dict[str, Any]) -> Dict[str, Any]:
        return {"export_id": r["export_id"], "campaign_id": r["campaign_id"], "artifact_ids": json.loads(r["artifact_ids"]) if r["artifact_ids"] else None, "include_content": bool(r["include_content"]),
                "status": r["status"], "requested_by": r["requested_by"], "size_bytes": r["size_bytes"], "file_sha256": r["file_sha256"], "manifest_id": r["manifest_id"], "error": r["error"], "attempts": r["attempts"],
                "verification": json.loads(r["verification"]) if r["verification"] else None, "created_at": r["created_at"], "started_at": r["started_at"], "completed_at": r["completed_at"], "expires_at": r["expires_at"]}

    async def get_export(self, ws: str, actor: Actor, eid: str) -> Dict[str, Any]:
        return self._export_out(await self._export_row(ws, actor, eid))

    async def list_exports(self, ws: str, actor: Actor, status: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self.page(limit, offset)
        where, params = "workspace_id=?", [ws]
        if not (actor.admin or "audits:read" in actor.perms):
            where += " AND requested_by=?"; params.append(actor.user_id)
        if status:
            where += " AND status=?"; params.append(status)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ei_exports WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ei_exports WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._export_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    # ------------------------------------------------------------------ the job
    async def _claim(self, r: Dict[str, Any]) -> bool:
        """Compare-and-swap with a unique claim token: only the worker whose token is stored owns the job (a bare row_version check cannot tell two claimants apart)."""
        token = str(uuid.uuid4())
        await self.db.execute("UPDATE ei_exports SET status='running', started_at=?, attempts=attempts+1, claim_token=?, row_version=row_version+1 WHERE export_id=? AND status='queued' AND row_version=?",
                              (self._now(), token, r["export_id"], r["row_version"]))
        cur = await self.db.fetchone("SELECT status, claim_token FROM ei_exports WHERE export_id=?", (r["export_id"],))
        return cur["status"] == "running" and cur["claim_token"] == token

    async def _requester(self, ws: str, user_id: str) -> Actor:
        """The requester's rights AS THEY ARE NOW (account, role, workspace membership), read from the database. Fails closed: an unknown or disabled account, a role that no
        longer holds evidence:export, or a lost workspace membership refuses the job."""
        from siorf.api.auth.rbac import get_permissions_for_role             # lazy: importing siorf.api here would be circular (its routers import this package)
        u = await self.db.fetchone("SELECT username, role, active FROM users WHERE user_id=?", (user_id,))
        if not u or not u["active"]:
            raise _err("the requester has no active account", 403)
        role = str(u["role"]).lower()
        perms = frozenset(p.value for p in get_permissions_for_role(role))
        if "evidence:export" not in perms:
            raise _err("the requester no longer holds evidence:export", 403)
        if role != "admin" and not await self.db.fetchone("SELECT 1 AS x FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, user_id)):
            raise _err("the requester is no longer a member of this workspace", 403)
        return Actor(user_id, role == "admin", perms, u["username"])

    async def run_export(self, ws: str, export_id: str) -> Dict[str, Any]:
        """Build one queued export. Idempotent and crash-safe: a claim is a compare-and-swap on row_version, the ZIP is written to a .part file and renamed, and a failed build is
        retried (bounded) unless the failure is a refusal (e.g. an artifact failed integrity verification), which is final and recorded."""
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM ei_exports WHERE workspace_id=? AND export_id=?", (ws, export_id))
        if not r or r["status"] != "queued":
            return {"export_id": export_id, "skipped": True, "status": r["status"] if r else None}
        if r["expires_at"] <= self._now():
            await self.db.execute("UPDATE ei_exports SET status='expired', row_version=row_version+1 WHERE export_id=?", (export_id,))
            return {"export_id": export_id, "status": "expired"}
        if not await self._claim(r):
            return {"export_id": export_id, "skipped": True, "status": "claimed elsewhere"}
        who = Actor(r["requested_by"])                                  # no rights until looked up below
        path = os.path.join(self._export_dir(), scope_tag(ws), f"{export_id}.zip")
        corr = str(uuid.uuid4())
        try:
            # the export is built with the REQUESTER's permissions so a job can never widen access
            who = await self._requester(ws, r["requested_by"])
            ids = json.loads(r["artifact_ids"]) if r["artifact_ids"] else None
            out = await self.cg.export_bundle(ws, who, r["campaign_id"], ids, bool(r["include_content"]), corr, zip_path=path if r["include_content"] else None)
            summary: Dict[str, Any] = {}
            if r["include_content"]:
                summary = await self._finish_package(ws, who, r, out, path, corr)
            else:                                                             # manifest-only export: the signed manifest as one JSON document
                path = path[:-4] + ".json"
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:
                    f.write(canonical({"manifest": out["manifest"], "signature": out["signature"], "key_id": out["key_id"], "public_key_pem": out["public_key_pem"], "algorithm": out["algorithm"]}))
                summary = {"manifest_only": True, "artifacts": len(out["manifest"]["artifacts"])}
            size = os.path.getsize(path)
            fsha = self._file_sha(path)
            await self.db.execute("UPDATE ei_exports SET status='done', file_path=?, file_sha256=?, size_bytes=?, manifest_id=?, verification=?, completed_at=?, error=NULL, row_version=row_version+1 WHERE export_id=?",
                                  (path, fsha, size, out["manifest"]["manifest_id"], self.js(summary), self._now(), export_id))
            EMET.inc("exports", "done")
        except Exception as exc:
            code = getattr(exc, "status_code", None)
            final = (code is not None and code < 500) or r["attempts"] + 1 >= MAX_ATTEMPTS
            msg = f"{type(exc).__name__}: {str(exc)[:200]}"
            await self.db.execute("UPDATE ei_exports SET status=?, error=?, row_version=row_version+1 WHERE export_id=?", ("failed" if final else "queued", msg, export_id))
            EMET.inc("exports", "failed" if final else "retry")
            if os.path.exists(path):
                os.remove(path)
        return await self.get_export(ws, who, export_id)

    @staticmethod
    def _file_sha(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    async def _finish_package(self, ws: str, actor: Actor, r: Dict[str, Any], out: Dict[str, Any], path: str, corr: str) -> Dict[str, Any]:
        m = out["manifest"]
        ids = [a["artifact_id"] for a in m["artifacts"]]
        shared = await self._shared_checks(ws)
        report: List[Dict[str, Any]] = []
        for aid in ids:
            res = await self.verify_integrity(ws, actor, aid, corr, shared, trigger="export")
            report.append({"artifact_id": aid, "status": res["status"], "checks": {k: {"ok": v.get("ok")} for k, v in res["checks"].items()}})
        by: Dict[str, int] = {}
        for x in report:
            by[x["status"]] = by.get(x["status"], 0) + 1
        integrity = {"generated_at": self._now(), "by_status": by, "artifacts": report, "custody_chain_ok": shared["custody_chain"]["ok"], "checkpoint_status": shared["checkpoints"]["status"],
                     "note": "statuses other than VERIFIED are open questions; STORAGE_POLICY_UNVERIFIED means the backend did not prove write-once retention, ANCHOR_UNVERIFIED that no verified external checkpoint pins the custody chain"}
        rel = await self._relationships(ws, ids)
        extra: Dict[str, bytes] = {"integrity_report.json": canonical(integrity), "relationships.json": canonical(rel), "VERIFY.txt": VERIFY_TXT.encode()}
        if r["campaign_id"]:
            extra["campaign.json"] = canonical(await self._campaign_context(ws, actor, r["campaign_id"]))
        with zipfile.ZipFile(path, "a", zipfile.ZIP_DEFLATED) as z:
            names = [n for n in z.namelist()]
            files = {n: sha(z.read(n)) for n in names}
            for n, data in extra.items():
                z.writestr(n, data)
                files[n] = sha(data)
            pm = {"format": "anaveshak-evidence-package/1", "export_id": r["export_id"], "workspace_id": ws, "generated_at": self._now(), "key_id": self.cg.signer.key_id, "bundle_manifest_id": m["manifest_id"], "files": dict(sorted(files.items()))}
            body = canonical(pm)
            z.writestr("package_manifest.json", body)
            z.writestr("package_manifest.sig", self.cg.signer.sign(body))
        v = verify_package(path, self.cg.signer.public_pem)
        return {"offline_verification": {k: v[k] for k in ("package_signature_valid", "files_ok", "bundle_signature_valid", "blobs_ok", "custody_ok")}, "ok": v["ok"], "integrity_by_status": by, "artifacts": len(ids)}

    async def _relationships(self, ws: str, ids: List[str]) -> Dict[str, Any]:
        out: Dict[str, Any] = {"links": [], "validation_results": [], "graph_links": []}
        for aid in ids:
            for l in await self.db.fetchall("SELECT entity_kind, entity_id FROM cg_artifact_links WHERE workspace_id=? AND artifact_id=? ORDER BY entity_kind, entity_id", (ws, aid)):
                out["links"].append({"artifact_id": aid, **l})
            try:
                for v in await self.db.fetchall("SELECT result_id,module_id,module_version,status,verification_level,confidence,finding_id,asset_id,ended_at FROM vm_results WHERE workspace_id=? AND evidence_artifact_id=?", (ws, aid)):
                    out["validation_results"].append({"artifact_id": aid, **v})
                for g in await self.db.fetchall("SELECT analysis_id,path_id,element_kind,element_id,state,confidence,methodology FROM ei_graph_links WHERE workspace_id=? AND artifact_id=?", (ws, aid)):
                    out["graph_links"].append({"artifact_id": aid, **g})
            except Exception:
                pass
        return out

    async def _campaign_context(self, ws: str, actor: Actor, cid: str) -> Dict[str, Any]:
        try:
            cons = await self.journal_consistency(ws, actor, cid)
            j = await self.journal(ws, actor, cid)
            st = await self.state_at(ws, actor, cid, len(j["entries"]), j)
            c = await self.db.fetchone("SELECT campaign_id,name,status,starts_at,expires_at FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (ws, cid))
            return {"campaign": c, "journal_events": len(j["entries"]), "journal_consistent": cons["ok"], "problems": cons["problems"], "state_digest": st["state_digest"], "chain_heads": {k: v.get("head") if isinstance(v, dict) else None for k, v in j["integrity"].items()}}
        except Exception as exc:
            return {"campaign_id": cid, "error": type(exc).__name__}

    async def run_queued_exports(self, limit: int = 5) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall("SELECT workspace_id, export_id FROM ei_exports WHERE status='queued' ORDER BY created_at LIMIT ?", (limit,))
        return [await self.run_export(r["workspace_id"], r["export_id"]) for r in rows]

    async def requeue_stuck_exports(self, stuck_after: float = 900.0) -> int:
        """A worker that died mid-build leaves a 'running' row: put it back in the queue (bounded by MAX_ATTEMPTS, then it fails)."""
        n = 0
        for r in await self.db.fetchall("SELECT export_id, attempts FROM ei_exports WHERE status='running' AND started_at < ?", (self._now() - stuck_after,)):
            await self.db.execute("UPDATE ei_exports SET status=?, error=?, row_version=row_version+1 WHERE export_id=?", ("failed" if r["attempts"] >= MAX_ATTEMPTS else "queued", "worker stopped while building", r["export_id"]))
            n += 1
        return n

    async def expire_exports(self) -> int:
        n = 0
        for r in await self.db.fetchall("SELECT export_id, file_path FROM ei_exports WHERE status='done' AND expires_at <= ?", (self._now(),)):
            if r["file_path"] and os.path.exists(r["file_path"]):
                os.remove(r["file_path"])
            await self.db.execute("UPDATE ei_exports SET status='expired', row_version=row_version+1 WHERE export_id=?", (r["export_id"],))
            n += 1
        return n

    async def export_download(self, ws: str, actor: Actor, eid: str) -> Dict[str, Any]:
        r = await self._export_row(ws, actor, eid)
        allowed = await self.cg._acl(ws, actor)                   # access is checked again NOW: membership may have been removed since the export was requested
        if allowed is not None:
            if r["campaign_id"] and r["campaign_id"] not in allowed:
                raise _err("you are not a member of this campaign", 403)
            for aid in json.loads(r["artifact_ids"]) if r["artifact_ids"] else []:
                await self.cg._check_read(ws, actor, await self.cg._artifact(ws, aid))
        if r["expires_at"] <= self._now():
            if r["status"] == "done":
                await self.expire_exports()
            raise _err("the export authorization has expired; request a new export", 410)
        if r["status"] != "done" or not r["file_path"]:
            raise _err(f"export is '{r['status']}', not ready", 409)
        if not os.path.exists(r["file_path"]) or self._file_sha(r["file_path"]) != r["file_sha256"]:
            raise _err("the export file is missing or does not match its recorded hash", 409)
        try:
            await self.cg._audit_log(actor.user_id, "evidence.export_downloaded", {"workspace_id": ws, "export_id": eid, "sha256": r["file_sha256"]})
        except Exception:
            pass
        ext = "zip" if r["file_path"].endswith(".zip") else "json"
        return {"path": r["file_path"], "sha256": r["file_sha256"], "size_bytes": r["size_bytes"], "filename": f"evidence-export-{eid[:8]}.{ext}"}


def verify_package(path_or_bytes: Any, trusted_public_pem: Optional[str] = None) -> Dict[str, Any]:
    """Offline verification of an export package (no database, no platform). Returns ok only if the package signature, every listed file hash and the inner bundle all verify."""
    res: Dict[str, Any] = {"package_signature_valid": False, "files_ok": True, "bundle_signature_valid": False, "blobs_ok": False, "custody_ok": False, "problems": [], "ok": False,
                           "key_source": "trusted" if trusted_public_pem else "embedded-in-package (not independent)"}
    src = io.BytesIO(path_or_bytes) if isinstance(path_or_bytes, (bytes, bytearray)) else path_or_bytes
    with zipfile.ZipFile(src) as z:
        names = set(z.namelist())
        if "package_manifest.json" not in names or "package_manifest.sig" not in names:
            res["problems"].append("package_manifest.json/.sig are missing")
            return res
        body, sig = z.read("package_manifest.json"), z.read("package_manifest.sig").decode()
        pub = trusted_public_pem or z.read("public_key.pem").decode()
        res["package_signature_valid"] = verify_signature(pub, body, sig)
        if not res["package_signature_valid"]:
            res["problems"].append("package manifest signature is invalid")
        pm = json.loads(body)
        listed = pm.get("files", {})
        for n, h in listed.items():
            if n not in names:
                res["files_ok"] = False; res["problems"].append(f"{n} is listed but missing")
            elif sha(z.read(n)) != h:
                res["files_ok"] = False; res["problems"].append(f"{n} was altered")
        for n in names - set(listed) - {"package_manifest.json", "package_manifest.sig"}:
            res["files_ok"] = False; res["problems"].append(f"{n} is in the ZIP but not covered by the package manifest")
    inner = verify_bundle(path_or_bytes if not isinstance(path_or_bytes, (bytes, bytearray)) else bytes(path_or_bytes), trusted_public_pem)
    res.update(bundle_signature_valid=inner["signature_valid"], blobs_ok=inner["blobs_ok"], custody_ok=inner["custody_ok"])
    res["problems"] += inner["problems"]
    res["ok"] = bool(res["package_signature_valid"] and res["files_ok"] and inner["signature_valid"] and inner["blobs_ok"] and inner["custody_ok"])
    return res

"""Module registry: trusted publishers, signed module versions, review/approval lifecycle, revocation, integrity.

Registration is a gate, not a form: a version is stored only if (1) the manifest validates against the contract, (2) its publisher is a TRUSTED, unrevoked publisher of this workspace,
(3) the submitted artifact digest equals the one the manifest pins (and the artifact is exactly the manifest's adapter specification), (4) the Ed25519 signature verifies over the canonical
manifest, (5) the named adapter exists, supports the category and accepts the config. Anything else is refused and the refusal is audited. Published content is immutable (DB triggers);
only the lifecycle status moves. Only `active` versions can ever run."""
from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.validation import manifest as mf, states as st
from siorf.validation.adapters import REGISTRY
from siorf.validation.base import VBase, VMETRICS


def semver_key(v: str):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-(.*))?$", v or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 1 if m.group(4) is None else 0, m.group(4) or "") if m else (0, 0, 0, 0, v)


class RegistryMixin(VBase):
    # ------------------------------------------------------------------ publishers
    async def add_publisher(self, ws: str, actor: Actor, name: str, public_key_pem: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,98}", name):
            raise _err("publisher name must be 1-100 characters (letters, digits, space . _ -)", 422)
        try:
            fp = mf.key_fingerprint(public_key_pem)
        except ValueError as exc:
            raise _err(str(exc), 422)
        if await self.db.fetchone("SELECT 1 AS x FROM vm_publishers WHERE workspace_id=? AND (name=? OR key_fingerprint=?)", (ws, name, fp)):
            raise _err("a publisher with this name or key already exists", 409)
        pid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO vm_publishers (publisher_id,workspace_id,name,public_key_pem,key_fingerprint,status,added_by,added_at) VALUES (?,?,?,?,?,?,?,?)",
                              (pid, ws, name, public_key_pem.strip(), fp, "trusted", actor.user_id, self._now()))
        await self._event(ws, None, actor.user_id, "publisher.added", "publisher", pid, "success", {"name": name, "key_fingerprint": fp}, corr)
        return {"publisher_id": pid, "name": name, "key_fingerprint": fp, "status": "trusted"}

    async def list_publishers(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT publisher_id,name,key_fingerprint,status,added_by,added_at,revoked_at,revoke_reason FROM vm_publishers WHERE workspace_id=? ORDER BY added_at", (ws,))

    async def revoke_publisher(self, ws: str, actor: Actor, publisher_id: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """Revoking a publisher revokes every non-terminal version it signed (revocation propagates: they can no longer run)."""
        await self.ensure_schema()
        p = await self.db.fetchone("SELECT * FROM vm_publishers WHERE workspace_id=? AND publisher_id=?", (ws, publisher_id))
        if not p:
            raise _err("publisher not found", 404)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        if p["status"] == "revoked":
            raise _err("publisher already revoked", 409)
        await self.db.execute("UPDATE vm_publishers SET status='revoked', revoked_at=?, revoke_reason=? WHERE publisher_id=?", (self._now(), reason[:500], publisher_id))
        n = 0
        for v in await self.db.fetchall("SELECT module_id, version FROM vm_versions WHERE workspace_id=? AND publisher_id=? AND status NOT IN ('revoked','rejected')", (ws, publisher_id)):
            await self._set_status(ws, actor.user_id, v["module_id"], v["version"], "revoked", f"publisher revoked: {reason[:200]}", corr, action="revoke")
            n += 1
        await self._event(ws, None, actor.user_id, "publisher.revoked", "publisher", publisher_id, "success", {"reason": reason[:500], "versions_revoked": n}, corr)
        return {"publisher_id": publisher_id, "status": "revoked", "versions_revoked": n}

    # ------------------------------------------------------------------ registration
    async def _reject(self, ws: str, actor: str, reason: str, klass: str, module_id: Optional[str], corr: Optional[str]) -> None:
        VMETRICS.inc("rejected", klass)
        await self._event(ws, None, actor, "module.rejected", "module", module_id, "denied", {"reason": reason, "class": klass}, corr)
        raise _err(f"module rejected: {reason}", 422)

    async def register_module(self, ws: str, actor: Actor, manifest: Dict[str, Any], signature: str, artifact: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        mid = manifest.get("module_id") if isinstance(manifest, dict) else None
        problems = mf.validate_manifest(manifest)
        if problems:
            await self._reject(ws, actor.user_id, "; ".join(problems[:5]), "manifest_invalid", mid, corr)
        pub = await self.db.fetchone("SELECT * FROM vm_publishers WHERE workspace_id=? AND name=?", (ws, manifest["publisher"]))
        if not pub or pub["status"] != "trusted":
            await self._reject(ws, actor.user_id, f"publisher '{manifest['publisher']}' is not a trusted publisher of this workspace", "untrusted_publisher", mid, corr)
        if not isinstance(artifact, str) or not mf.verify_digest(manifest, artifact):
            await self._reject(ws, actor.user_id, "artifact digest does not match the manifest (or the artifact is not the manifest's adapter specification)", "digest_mismatch", mid, corr)
        if not signature or not mf.verify_signature(pub["public_key_pem"], manifest, signature):
            await self._reject(ws, actor.user_id, "signature verification failed (unsigned, tampered or signed by a different key)", "bad_signature", mid, corr)
        ad = REGISTRY.get(manifest["adapter"]["id"])
        if not ad:
            await self._reject(ws, actor.user_id, f"unknown adapter '{manifest['adapter']['id']}': modules can only select reviewed platform adapters", "unknown_adapter", mid, corr)
        if manifest["category"] not in ad.categories:
            await self._reject(ws, actor.user_id, f"adapter '{ad.adapter_id}' does not support category '{manifest['category']}'", "adapter_category", mid, corr)
        cfg_err = ad.validate_config(manifest["adapter"].get("config", {}))
        if cfg_err:
            await self._reject(ws, actor.user_id, "adapter config invalid: " + "; ".join(cfg_err), "adapter_config", mid, corr)
        mod = await self.db.fetchone("SELECT * FROM vm_modules WHERE workspace_id=? AND module_id=?", (ws, mid))
        if mod:
            if mod["revoked_at"]:
                await self._reject(ws, actor.user_id, "module is revoked; publish under a new module id", "module_revoked", mid, corr)
            if mod["publisher_id"] != pub["publisher_id"] or mod["category"] != manifest["category"]:
                await self._reject(ws, actor.user_id, "a module id belongs to one publisher and one category", "module_owner", mid, corr)
        if await self.db.fetchone("SELECT 1 AS x FROM vm_versions WHERE workspace_id=? AND module_id=? AND version=?", (ws, mid, manifest["version"])):
            raise _err("this module version is already published; published versions are immutable, publish a new version", 409)
        now = self._now()
        if not mod:
            await self.db.execute("INSERT INTO vm_modules (module_id,workspace_id,name,description,category,publisher_id,created_by,created_at) VALUES (?,?,?,?,?,?,?,?)",
                                  (mid, ws, manifest["name"], manifest.get("description"), manifest["category"], pub["publisher_id"], actor.user_id, now))
        await self.db.execute("INSERT INTO vm_versions (workspace_id,module_id,version,manifest,manifest_sha256,artifact,artifact_sha256,signature,publisher_id,signature_status,signature_checked_at,status,risk,category,"
                              "adapter_id,registered_by,registered_at,updated_at,integrity_checked_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (ws, mid, manifest["version"], mf.canonical(manifest).decode(), mf.sha256_hex(mf.canonical(manifest)), artifact, manifest["artifact_sha256"], signature, pub["publisher_id"], "verified", now,
                               "registered", manifest["risk"], manifest["category"], manifest["adapter"]["id"], actor.user_id, now, now, now))
        await self.db.execute("INSERT INTO vm_reviews (review_id,workspace_id,module_id,version,action,from_status,to_status,actor,comment,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, mid, manifest["version"], "register", "-", "registered", actor.user_id, "signature and digest verified", now))
        await self._event(ws, None, actor.user_id, "module.registered", "module", mid, "success", {"version": manifest["version"], "publisher": pub["name"], "risk": manifest["risk"], "category": manifest["category"],
                                                                                              "manifest_sha256": mf.sha256_hex(mf.canonical(manifest))}, corr)
        return await self.get_version(ws, mid, manifest["version"])

    # ------------------------------------------------------------------ lifecycle
    async def _version(self, ws: str, mid: str, version: str) -> Dict[str, Any]:
        await self.ensure_schema()
        v = await self.db.fetchone("SELECT * FROM vm_versions WHERE workspace_id=? AND module_id=? AND version=?", (ws, mid, version))
        if not v:
            raise _err("module version not found", 404)
        return v

    async def _set_status(self, ws: str, actor: str, mid: str, version: str, to: str, comment: str, corr: Optional[str], action: str) -> Dict[str, Any]:
        v = await self._version(ws, mid, version)
        st.check(st.VERSION_TRANSITIONS, "module version", v["status"], to)
        now = self._now()
        extra, params = "", []
        if to == "revoked":
            extra, params = ", revoked_at=?, revoke_reason=?", [now, comment[:500]]
        await self.db.execute(f"UPDATE vm_versions SET status=?, updated_at=?, row_version=row_version+1{extra} WHERE workspace_id=? AND module_id=? AND version=? AND row_version=?",
                              (to, now, *params, ws, mid, version, v["row_version"]))
        cur = await self._version(ws, mid, version)
        if cur["status"] != to:
            raise _err("module version was modified concurrently; reload and retry", 409)
        await self.db.execute("INSERT INTO vm_reviews (review_id,workspace_id,module_id,version,action,from_status,to_status,actor,comment,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, mid, version, action, v["status"], to, actor, (comment or "")[:1000], now))
        await self._event(ws, None, actor, f"module.{action}", "module", mid, "success", {"version": version, "from": v["status"], "to": to, "comment": (comment or "")[:300]}, corr)
        return cur

    async def review(self, ws: str, actor: Actor, mid: str, version: str, verdict: str, comment: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        v = await self._version(ws, mid, version)
        if verdict not in ("approve", "reject"):
            raise _err("verdict must be 'approve' or 'reject'", 422)
        if v["registered_by"] == actor.user_id:
            raise _err("segregation of duties: the registrant cannot review their own module", 403)
        if verdict == "reject" and not (comment or "").strip():
            raise _err("a reason is required to reject", 422)
        await self._set_status(ws, actor.user_id, mid, version, "reviewed" if verdict == "approve" else "rejected", comment, corr, "review" if verdict == "approve" else "reject")
        return await self.get_version(ws, mid, version)

    async def approve(self, ws: str, actor: Actor, mid: str, version: str, comment: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        v = await self._version(ws, mid, version)
        if v["status"] != "reviewed":
            raise _err(f"module version is '{v['status']}'; it must be 'reviewed' first", 409)
        reviewers = {r["actor"] for r in await self.db.fetchall("SELECT actor FROM vm_reviews WHERE workspace_id=? AND module_id=? AND version=? AND action='review'", (ws, mid, version))}
        if actor.user_id == v["registered_by"] or actor.user_id in reviewers:
            raise _err("segregation of duties: approval needs a person who neither registered nor reviewed this version", 403)
        if v["risk"] in st.ISOLATED_ONLY_RISKS and not (comment or "").strip():
            raise _err("high/critical risk modules need a written justification to approve", 422)
        # re-verify at the moment of approval: what is approved is exactly what was signed
        ok = await self.verify_version(ws, mid, version, actor.user_id, corr)
        if not ok["ok"]:
            raise _err("approval refused: integrity/signature verification failed: " + "; ".join(ok["problems"]), 409)
        await self._set_status(ws, actor.user_id, mid, version, "approved", comment, corr, "approve")
        return await self.get_version(ws, mid, version)

    async def activate(self, ws: str, actor: Actor, mid: str, version: str, corr: Optional[str] = None) -> Dict[str, Any]:
        v = await self._version(ws, mid, version)
        ok = await self.verify_version(ws, mid, version, actor.user_id, corr)
        if not ok["ok"]:
            raise _err("activation refused: " + "; ".join(ok["problems"]), 409)
        await self._set_status(ws, actor.user_id, mid, version, "active", "", corr, "activate")
        return await self.get_version(ws, mid, version)

    async def deactivate(self, ws: str, actor: Actor, mid: str, version: str, reason: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        await self._set_status(ws, actor.user_id, mid, version, "inactive", reason, corr, "deactivate")
        return await self.get_version(ws, mid, version)

    async def deprecate(self, ws: str, actor: Actor, mid: str, version: str, reason: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        await self._set_status(ws, actor.user_id, mid, version, "deprecated", reason, corr, "deprecate")
        return await self.get_version(ws, mid, version)

    async def revoke(self, ws: str, actor: Actor, mid: str, reason: str, version: Optional[str] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        """Revoke one version, or (no version) the whole module. Terminal. Plans that reference a revoked version are invalidated by `propagate_revocations`; the runner refuses it regardless."""
        await self.ensure_schema()
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        if not await self.db.fetchone("SELECT 1 AS x FROM vm_modules WHERE workspace_id=? AND module_id=?", (ws, mid)):
            raise _err("module not found", 404)
        versions = [version] if version else [r["version"] for r in await self.db.fetchall("SELECT version FROM vm_versions WHERE workspace_id=? AND module_id=? AND status NOT IN ('revoked','rejected')", (ws, mid))]
        if version:
            await self._version(ws, mid, version)
        for ver in versions:
            await self._set_status(ws, actor.user_id, mid, ver, "revoked", reason, corr, "revoke")
        if not version:
            await self.db.execute("UPDATE vm_modules SET revoked_at=?, revoke_reason=? WHERE workspace_id=? AND module_id=?", (self._now(), reason[:500], ws, mid))
        invalidated = await self.propagate_revocations(ws, corr)
        return {"module_id": mid, "versions_revoked": versions, "plans_invalidated": invalidated}

    # ------------------------------------------------------------------ integrity
    async def verify_version(self, ws: str, mid: str, version: str, actor: str = "system:validation", corr: Optional[str] = None, record: bool = True) -> Dict[str, Any]:
        """Re-verify EVERYTHING about a stored version now: manifest hash, artifact digest, signature against the publisher's current key, publisher still trusted, adapter still registered."""
        v = await self._version(ws, mid, version)
        problems: List[str] = []
        manifest = self.jl(v["manifest"], {})
        if mf.sha256_hex(mf.canonical(manifest)) != v["manifest_sha256"]:
            problems.append("stored manifest does not match its recorded hash")
        if not mf.verify_digest(manifest, v["artifact"]) or mf.sha256_hex(v["artifact"].encode()) != v["artifact_sha256"]:
            problems.append("artifact digest mismatch")
        pub = await self.db.fetchone("SELECT * FROM vm_publishers WHERE workspace_id=? AND publisher_id=?", (ws, v["publisher_id"]))
        if not pub:
            problems.append("publisher missing")
        else:
            if pub["status"] != "trusted":
                problems.append("publisher is no longer trusted")
            if not mf.verify_signature(pub["public_key_pem"], manifest, v["signature"]):
                problems.append("signature does not verify")
        if v["adapter_id"] not in REGISTRY:
            problems.append(f"adapter '{v['adapter_id']}' is not available")
        ok = not problems
        if record:
            await self.db.execute("UPDATE vm_versions SET signature_status=?, signature_checked_at=?, integrity_status=?, integrity_checked_at=? WHERE workspace_id=? AND module_id=? AND version=?",
                                  ("verified" if ok else "failed", self._now(), "ok" if ok else "failed", self._now(), ws, mid, version))
            if not ok:
                await self._event(ws, None, actor, "module.integrity_failed", "module", mid, "failure", {"version": version, "problems": problems}, corr)
        return {"ok": ok, "problems": problems, "manifest_sha256": v["manifest_sha256"], "artifact_sha256": v["artifact_sha256"]}

    # ------------------------------------------------------------------ read side
    def _ver_out(self, v: Dict[str, Any], full: bool = False) -> Dict[str, Any]:
        m = self.jl(v["manifest"], {})
        out = {k: v[k] for k in ("module_id", "version", "status", "risk", "category", "adapter_id", "signature_status", "signature_checked_at", "integrity_status", "integrity_checked_at", "publisher_id", "registered_by",
                                 "registered_at", "updated_at", "revoked_at", "revoke_reason", "manifest_sha256", "artifact_sha256")}
        out.update({"name": m.get("name"), "description": m.get("description"), "supported_platforms": m.get("supported_platforms", []), "supported_asset_types": m.get("supported_asset_types", []),
                    "capabilities": m.get("capabilities", []), "environments": m.get("environments") or list(mf.ENVIRONMENTS)})
        if full:
            out.update({"manifest": m, "methodology": m.get("methodology"), "input_schema": m.get("input_schema"), "preconditions": m.get("preconditions", []), "expected_observations": m.get("expected_observations", []),
                        "evidence_requirements": m.get("evidence_requirements", {}), "required_permissions": m.get("required_permissions", []), "execution": m.get("execution", {}), "cleanup": m.get("cleanup", {})})
        return out

    async def get_version(self, ws: str, mid: str, version: str) -> Dict[str, Any]:
        v = await self._version(ws, mid, version)
        out = self._ver_out(v, full=True)
        out["history"] = await self.db.fetchall("SELECT action,from_status,to_status,actor,comment,created_at FROM vm_reviews WHERE workspace_id=? AND module_id=? AND version=? ORDER BY created_at", (ws, mid, version))
        return out

    async def list_versions(self, ws: str, mid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        if not await self.db.fetchone("SELECT 1 AS x FROM vm_modules WHERE workspace_id=? AND module_id=?", (ws, mid)):
            raise _err("module not found", 404)
        rows = await self.db.fetchall("SELECT * FROM vm_versions WHERE workspace_id=? AND module_id=?", (ws, mid))
        rows.sort(key=lambda r: semver_key(r["version"]), reverse=True)
        return {"module_id": mid, "items": [self._ver_out(r) for r in rows]}

    async def get_module(self, ws: str, mid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        m = await self.db.fetchone("SELECT * FROM vm_modules WHERE workspace_id=? AND module_id=?", (ws, mid))
        if not m:
            raise _err("module not found", 404)
        vers = (await self.list_versions(ws, mid))["items"]
        pub = await self.db.fetchone("SELECT name, status, key_fingerprint FROM vm_publishers WHERE publisher_id=?", (m["publisher_id"],))
        latest = next((v for v in vers if v["status"] == "active"), vers[0] if vers else None)
        detail = await self.get_version(ws, mid, latest["version"]) if latest else None
        return {**{k: m[k] for k in ("module_id", "workspace_id", "name", "description", "category", "created_by", "created_at", "revoked_at", "revoke_reason")}, "publisher": pub, "versions": vers, "detail": detail}

    async def list_modules(self, ws: str, q: Optional[str] = None, category: Optional[str] = None, status: Optional[str] = None, risk: Optional[str] = None, platform: Optional[str] = None,
                           asset_type: Optional[str] = None, publisher: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        rows = await self.db.fetchall("SELECT v.*, m.name AS mname, p.name AS pname FROM vm_versions v JOIN vm_modules m ON m.workspace_id=v.workspace_id AND m.module_id=v.module_id "
                                      "JOIN vm_publishers p ON p.publisher_id=v.publisher_id WHERE v.workspace_id=?", (ws,))
        by: Dict[str, List[Dict[str, Any]]] = {}
        for r in rows:
            by.setdefault(r["module_id"], []).append(r)
        items = []
        for mid, vs in by.items():
            vs.sort(key=lambda r: semver_key(r["version"]), reverse=True)
            head = next((v for v in vs if v["status"] == "active"), vs[0])
            o = self._ver_out(head)
            o.update({"name": head["mname"], "publisher": head["pname"], "version_count": len(vs), "status_counts": {s: sum(1 for v in vs if v["status"] == s) for s in {v["status"] for v in vs}}})
            items.append(o)
        def keep(o: Dict[str, Any]) -> bool:
            if category and o["category"] != category: return False
            if risk and o["risk"] != risk: return False
            if publisher and o["publisher"] != publisher: return False
            if status and status not in o["status_counts"]: return False
            if platform and o["supported_platforms"] and platform.lower() not in [p.lower() for p in o["supported_platforms"]]: return False
            if asset_type and asset_type not in o["supported_asset_types"]: return False
            if q and q.lower() not in f"{o['module_id']} {o['name']} {o['description'] or ''} {' '.join(o['capabilities'])}".lower(): return False
            return True
        items = sorted((o for o in items if keep(o)), key=lambda o: o["module_id"])
        total = len(items)
        limit, offset = self.page(limit, offset)
        return {"items": items[offset:offset + limit], "total": total, "limit": limit, "offset": offset}

    async def resolve_executable(self, ws: str, mid: str, version: Optional[str] = None) -> Dict[str, Any]:
        """The version a plan may use: the pinned one if given, else the highest ACTIVE one. Raises unless it is active."""
        await self.ensure_schema()
        if version:
            v = await self._version(ws, mid, version)
        else:
            rows = [r for r in await self.db.fetchall("SELECT * FROM vm_versions WHERE workspace_id=? AND module_id=? AND status='active'", (ws, mid))]
            if not rows:
                raise _err(f"module '{mid}' has no active version", 409)
            v = sorted(rows, key=lambda r: semver_key(r["version"]), reverse=True)[0]
        if v["status"] not in st.EXECUTABLE_STATES:
            raise _err(f"module {mid} {v['version']} is '{v['status']}', only active modules can be used", 409)
        return v

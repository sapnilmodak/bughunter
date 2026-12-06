"""Signed diagnostic capability registry.

A capability is a MANIFEST (id, version, category, platforms, input schema, permissions, limits, expected outputs, audit rule) signed by a trusted publisher key (Ed25519 over canonical
JSON). The registry only accepts capabilities that the agent software actually implements (the built-in catalog) with the catalog's own input schema; it can authorise or revoke them but
can never introduce new behaviour, and no capability accepts a command, script or path. Unknown, unsigned, revoked or mis-signed capabilities are rejected; publisher revocation revokes
what that publisher signed."""
from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List, Optional

from siorf.agentfleet.base import FBase, FMET, load_catalog
from siorf.agentfleet.signing import canonical, key_fingerprint, sha256_hex
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.store import verify_signature
from siorf.validation.manifest import FORBIDDEN_PARAM_NAMES

CATEGORIES = ("agent_self_test", "os_inventory", "software_inventory", "configuration_posture", "certificate_health", "network_reachability", "service_health", "security_control_check")
PLATFORMS = ("linux", "windows", "container")
SEMVER = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
MAX_TIMEOUT, MAX_OUTPUT = 120, 1_048_576


def _walk_names(schema: Any, out: List[str]) -> None:
    if isinstance(schema, dict):
        for k, v in (schema.get("properties") or {}).items():
            out.append(k)
            _walk_names(v, out)
        for v in schema.values():
            if isinstance(v, (dict, list)):
                _walk_names(v, out)
    elif isinstance(schema, list):
        for v in schema:
            _walk_names(v, out)


class CapabilityMixin(FBase):
    # ------------------------------------------------------------------ trusted publishers (capability and release signing keys)
    async def add_publisher(self, ws: str, actor: Actor, name: str, purpose: str, public_key_pem: str) -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,100}", name):
            raise _err("name must be 1-100 characters (letters, digits, space . _ -)", 422)
        if purpose not in ("capability", "release"):
            raise _err("purpose must be capability or release", 422)
        try:
            fp = key_fingerprint(public_key_pem)
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            assert isinstance(serialization.load_pem_public_key(public_key_pem.encode()), Ed25519PublicKey)
        except Exception:
            raise _err("public_key_pem must be an Ed25519 public key in PEM format", 422)
        pid = str(uuid.uuid4())
        try:
            await self.db.execute("INSERT INTO af_publishers (publisher_id,workspace_id,name,purpose,public_key_pem,key_fingerprint,status,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (pid, ws, name, purpose, public_key_pem.strip() + "\n", fp, "trusted", actor.user_id, self._now()))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a publisher with this name already exists", 409)
            raise
        await self._audit(ws, None, actor.user_id, "publisher.added", "publisher", pid, "success", {"name": name, "purpose": purpose, "fingerprint": fp})
        return await self._publisher_out(ws, pid)

    async def _publisher_out(self, ws: str, pid: str) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT publisher_id,name,purpose,key_fingerprint,status,created_by,created_at,revoked_at,revoke_reason FROM af_publishers WHERE workspace_id=? AND publisher_id=?", (ws, pid))
        if not r:
            raise _err("publisher not found", 404)
        return r

    async def list_publishers(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT publisher_id,name,purpose,key_fingerprint,status,created_by,created_at,revoked_at,revoke_reason FROM af_publishers WHERE workspace_id=? ORDER BY name", (ws,))

    async def revoke_publisher(self, ws: str, actor: Actor, pid: str, reason: str) -> Dict[str, Any]:
        await self.ensure_schema()
        p = await self._publisher_out(ws, pid)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        if p["status"] == "revoked":
            raise _err("publisher is already revoked", 409)
        now = self._now()
        await self.db.execute("UPDATE af_publishers SET status='revoked', revoked_at=?, revoke_reason=? WHERE publisher_id=?", (now, reason[:500], pid))
        n = 0
        for c in await self.db.fetchall("SELECT row_id FROM af_capabilities WHERE workspace_id=? AND publisher_id=? AND status='active'", (ws, pid)):
            await self.db.execute("UPDATE af_capabilities SET status='revoked', revoked_at=?, revoke_reason=? WHERE row_id=?", (now, f"publisher revoked: {reason[:200]}", c["row_id"]))
            n += 1
        await self.db.execute("UPDATE af_releases SET status='revoked', revoked_at=?, revoke_reason=? WHERE workspace_id=? AND publisher_id=? AND status='active'", (now, "publisher revoked", ws, pid))
        await self._audit(ws, None, actor.user_id, "publisher.revoked", "publisher", pid, "success", {"reason": reason[:300], "capabilities_revoked": n})
        return await self._publisher_out(ws, pid)

    # ------------------------------------------------------------------ capabilities
    def validate_manifest(self, m: Any) -> List[str]:
        errs: List[str] = []
        if not isinstance(m, dict):
            return ["manifest must be an object"]
        cat = {c["capability_id"]: c for c in load_catalog()["capabilities"]}
        cid = m.get("capability_id")
        base = cat.get(cid)
        if base is None:
            return [f"capability '{cid}' is not implemented by the agent software (known: {sorted(cat)}); the registry cannot add new behaviour"]
        extra = set(m) - set(base) - {"publisher"}
        if extra:
            errs.append(f"unknown manifest fields: {sorted(extra)}")
        if not isinstance(m.get("version"), str) or not SEMVER.match(m["version"]):
            errs.append("version must be MAJOR.MINOR.PATCH")
        if m.get("category") != base["category"] or m.get("category") not in CATEGORIES:
            errs.append(f"category must be '{base['category']}'")
        if not isinstance(m.get("platforms"), list) or not m["platforms"] or not set(m["platforms"]) <= set(base["platforms"]):
            errs.append(f"platforms must be a non-empty subset of {base['platforms']}")
        if m.get("input_schema") != base["input_schema"]:
            errs.append("input_schema must equal the implemented capability's schema (additionalProperties false)")
        names: List[str] = []
        _walk_names(m.get("input_schema"), names)
        bad = [n for n in names if FORBIDDEN_PARAM_NAMES.search(n)]
        if bad:
            errs.append(f"input_schema declares dangerous parameter names: {bad}")
        lim = m.get("limits") or {}
        if not isinstance(lim, dict) or not (1 <= int(lim.get("timeout_seconds", 0) or 0) <= min(MAX_TIMEOUT, base["limits"]["timeout_seconds"])) \
                or not (1 <= int(lim.get("max_output_bytes", 0) or 0) <= min(MAX_OUTPUT, base["limits"]["max_output_bytes"])):
            errs.append(f"limits must be within timeout_seconds <= {base['limits']['timeout_seconds']} and max_output_bytes <= {base['limits']['max_output_bytes']}")
        if m.get("required_permissions") != base["required_permissions"]:
            errs.append("required_permissions must match the implemented capability")
        if not isinstance(m.get("audit"), dict) or m["audit"].get("record_params") is not True:
            errs.append("audit.record_params must be true: every execution is audited with its parameters")
        return errs

    async def register_capability(self, ws: str, actor: Actor, manifest: Dict[str, Any], signature: str, publisher: str) -> Dict[str, Any]:
        await self.ensure_schema()

        async def refuse(klass: str, msg: str, code: int = 422) -> None:
            FMET.inc("refusals", klass)
            await self._audit(ws, None, actor.user_id, "capability.rejected", "capability", str((manifest or {}).get("capability_id")), "denied", {"reason": klass, "detail": msg[:200]})
            raise _err(msg, code)

        errs = self.validate_manifest(manifest)
        if errs:
            await refuse("manifest_invalid", "capability rejected: " + "; ".join(errs[:5]))
        pub = await self.db.fetchone("SELECT * FROM af_publishers WHERE workspace_id=? AND name=?", (ws, publisher))
        if not pub or pub["purpose"] != "capability":
            await refuse("untrusted_publisher", "capability rejected: publisher is not a trusted capability publisher in this workspace", 403)
        if pub["status"] != "trusted":
            await refuse("publisher_revoked", "capability rejected: publisher is revoked", 403)
        raw = canonical(manifest)
        if not signature or not verify_signature(pub["public_key_pem"], raw, signature):
            await refuse("bad_signature", "capability rejected: signature does not verify against the publisher key", 403)
        if await self.db.fetchone("SELECT 1 AS x FROM af_capabilities WHERE workspace_id=? AND capability_id=? AND version=?", (ws, manifest["capability_id"], manifest["version"])):
            raise _err("this capability version is already registered (published versions are immutable)", 409)
        rid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO af_capabilities (row_id,workspace_id,capability_id,version,publisher_id,category,manifest,manifest_sha256,signature,status,registered_by,registered_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                              (rid, ws, manifest["capability_id"], manifest["version"], pub["publisher_id"], manifest["category"], raw.decode(), sha256_hex(raw), signature, "active", actor.user_id, self._now()))
        await self._audit(ws, None, actor.user_id, "capability.registered", "capability", rid, "success", {"capability_id": manifest["capability_id"], "version": manifest["version"], "publisher": publisher, "sha256": sha256_hex(raw)})
        return await self.get_capability(ws, manifest["capability_id"], manifest["version"])

    async def _cap_row(self, ws: str, capability_id: str, version: str) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT * FROM af_capabilities WHERE workspace_id=? AND capability_id=? AND version=?", (ws, capability_id, version))
        if not r:
            raise _err("capability not found", 404)
        return r

    async def verify_capability_row(self, r: Dict[str, Any]) -> Dict[str, Any]:
        """Re-verify NOW: the signature against the publisher's current key and that neither is revoked."""
        pub = await self.db.fetchone("SELECT * FROM af_publishers WHERE publisher_id=?", (r["publisher_id"],))
        problems = []
        if r["status"] != "active":
            problems.append(f"capability is {r['status']}")
        if not pub or pub["status"] != "trusted":
            problems.append("publisher is not trusted")
        elif not verify_signature(pub["public_key_pem"], r["manifest"].encode(), r["signature"]):
            problems.append("signature does not verify")
        if sha256_hex(r["manifest"].encode()) != r["manifest_sha256"]:
            problems.append("manifest does not match its recorded digest")
        return {"ok": not problems, "problems": problems}

    def _cap_out(self, r: Dict[str, Any], v: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        m = self.jl(r["manifest"], {})
        out = {"capability_id": r["capability_id"], "version": r["version"], "name": m.get("name"), "description": m.get("description"), "category": r["category"], "platforms": m.get("platforms"),
               "limits": m.get("limits"), "required_permissions": m.get("required_permissions"), "expected_outputs": m.get("expected_outputs"), "input_schema": m.get("input_schema"), "status": r["status"],
               "publisher_id": r["publisher_id"], "manifest_sha256": r["manifest_sha256"], "registered_at": r["registered_at"], "revoked_at": r["revoked_at"], "revoke_reason": r["revoke_reason"]}
        if v is not None:
            out["verification"] = v
        return out

    async def get_capability(self, ws: str, capability_id: str, version: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self._cap_row(ws, capability_id, version)
        return self._cap_out(r, await self.verify_capability_row(r))

    async def list_capabilities(self, ws: str, status: Optional[str] = None, category: Optional[str] = None, platform: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        rows = await self.db.fetchall("SELECT * FROM af_capabilities WHERE workspace_id=? ORDER BY capability_id, registered_at", (ws,))
        out = []
        for r in rows:
            if status and r["status"] != status:
                continue
            if category and r["category"] != category:
                continue
            if platform and platform not in (self.jl(r["manifest"], {}).get("platforms") or []):
                continue
            out.append(self._cap_out(r, await self.verify_capability_row(r)))
        return {"items": out, "total": len(out), "catalog": [c["capability_id"] for c in load_catalog()["capabilities"]]}

    async def revoke_capability(self, ws: str, actor: Actor, capability_id: str, version: Optional[str], reason: str) -> Dict[str, Any]:
        await self.ensure_schema()
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        rows = [r for r in await self.db.fetchall("SELECT * FROM af_capabilities WHERE workspace_id=? AND capability_id=? AND status='active'", (ws, capability_id)) if version in (None, r["version"])]
        if not rows:
            raise _err("no active capability matches", 404)
        for r in rows:
            await self.db.execute("UPDATE af_capabilities SET status='revoked', revoked_at=?, revoke_reason=? WHERE row_id=?", (self._now(), reason[:500], r["row_id"]))
        await self._audit(ws, None, actor.user_id, "capability.revoked", "capability", capability_id, "success", {"versions": [r["version"] for r in rows], "reason": reason[:300]})
        FMET.inc("refusals", "capability_revoked_by_admin")
        return {"capability_id": capability_id, "revoked_versions": [r["version"] for r in rows]}

    async def active_capability(self, ws: str, capability_id: str, version: str) -> Optional[Dict[str, Any]]:
        """The capability row only if it is active AND verifies right now (signature + publisher trust)."""
        r = await self.db.fetchone("SELECT * FROM af_capabilities WHERE workspace_id=? AND capability_id=? AND version=?", (ws, capability_id, version))
        if not r:
            return None
        return r if (await self.verify_capability_row(r))["ok"] else None

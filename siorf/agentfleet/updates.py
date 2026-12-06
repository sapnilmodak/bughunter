"""Agent update management: signed releases, compatibility, staged/canary rollout, status, rollback.

A release is a manifest {format, version, channel, platform, artifact_sha256, artifact_size, min_agent_version} signed (Ed25519) by a trusted RELEASE publisher. The offer sent to an agent is
an envelope signed by the control plane that carries that publisher signature; the agent verifies BOTH against keys it pinned (control-plane key at enrollment, release keys from its signed
policy), checks the artifact digest, refuses a downgrade unless its own signed policy allows it, and keeps the previous version so it can roll back. Nothing here self-modifies silently:
every step is a status the agent reports and the control plane audits. Target status "applied" means verified and staged on the agent; the agent runs it from its next service start (if its
administrator pinned the release key locally), reports the running version in `release_version`, and reports "failed" later if the activation fails."""
from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any, Dict, List, Optional

from siorf.agentfleet.base import FBase, FMET
from siorf.agentfleet.signing import canonical, sha256_hex, sign_envelope
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.store import verify_signature

SEMVER = re.compile(r"^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
MAX_ARTIFACT = 50 * 1024 * 1024
PLATFORMS = ("linux", "windows", "container")


def vkey(v: str) -> tuple:
    m = SEMVER.match(v or "")
    if not m:
        raise _err("version must be MAJOR.MINOR.PATCH", 422)
    return tuple(int(x) for x in m.groups())


def bucket(deployment_id: str, agent_id: str) -> int:
    return int(hashlib.sha256(f"{deployment_id}|{agent_id}".encode()).hexdigest()[:8], 16) % 100


class UpdateMixin(FBase):
    def release_manifest(self, version: str, channel: str, platform: str, sha: str, size: int, min_agent: Optional[str]) -> Dict[str, Any]:
        return {"format": "anaveshak-agent-release/1", "version": version, "channel": channel, "platform": platform, "artifact_sha256": sha, "artifact_size": size, "min_agent_version": min_agent}

    async def register_release(self, ws: str, actor: Actor, version: str, channel: str, platform: str, artifact: bytes, signature: str, publisher: str, min_agent_version: Optional[str] = None,
                               corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()

        async def refuse(klass: str, msg: str, code: int = 422) -> None:
            FMET.inc("updates", "release_refused_" + klass)
            await self._audit(ws, None, actor.user_id, "update.release_refused", "release", version, "denied", {"reason": klass, "detail": msg[:200]}, corr)
            raise _err(msg, code)

        vkey(version)
        if min_agent_version:
            vkey(min_agent_version)
        if channel not in ("stable", "canary"):
            raise _err("channel must be stable or canary", 422)
        if platform not in PLATFORMS:
            raise _err(f"platform must be one of {list(PLATFORMS)}", 422)
        if not artifact or len(artifact) > MAX_ARTIFACT:
            raise _err(f"artifact must be 1 byte to {MAX_ARTIFACT // 1048576} MB", 422)
        pub = await self.db.fetchone("SELECT * FROM af_publishers WHERE workspace_id=? AND name=?", (ws, publisher))
        if not pub or pub["purpose"] != "release":
            await refuse("untrusted_publisher", "release rejected: publisher is not a trusted release publisher in this workspace", 403)
        if pub["status"] != "trusted":
            await refuse("publisher_revoked", "release rejected: publisher is revoked", 403)
        sha = sha256_hex(artifact)
        man = self.release_manifest(version, channel, platform, sha, len(artifact), min_agent_version)
        if not signature or not verify_signature(pub["public_key_pem"], canonical(man), signature):
            await refuse("bad_signature", "release rejected: signature does not verify over the manifest and artifact digest (unsigned or altered artifact)", 403)
        if await self.db.fetchone("SELECT 1 AS x FROM af_releases WHERE workspace_id=? AND version=? AND platform=? AND channel=?", (ws, version, platform, channel)):
            raise _err("this release version already exists (published releases are immutable)", 409)
        key = self.cg.store.put(sha, artifact, None, scope=ws)["key"]
        rid = str(uuid.uuid4())
        raw = canonical(man)
        await self.db.execute("INSERT INTO af_releases (release_id,workspace_id,version,channel,platform,artifact_sha256,artifact_size,artifact_key,manifest,manifest_sha256,signature,publisher_id,min_agent_version,status,created_by,created_at) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (rid, ws, version, channel, platform, sha, len(artifact), key, raw.decode(), sha256_hex(raw), signature, pub["publisher_id"], min_agent_version, "active", actor.user_id, self._now()))
        await self._audit(ws, None, actor.user_id, "update.release_registered", "release", rid, "success", {"version": version, "channel": channel, "platform": platform, "sha256": sha}, corr)
        FMET.inc("updates", "release_registered")
        return await self.get_release(ws, rid)

    def _rel_out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        return {"release_id": r["release_id"], "version": r["version"], "channel": r["channel"], "platform": r["platform"], "artifact_sha256": r["artifact_sha256"], "artifact_size": r["artifact_size"],
                "min_agent_version": r["min_agent_version"], "status": r["status"], "publisher_id": r["publisher_id"], "created_by": r["created_by"], "created_at": r["created_at"], "revoked_at": r["revoked_at"],
                "revoke_reason": r["revoke_reason"]}

    async def _release_row(self, ws: str, rid: str) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT * FROM af_releases WHERE workspace_id=? AND release_id=?", (ws, rid))
        if not r:
            raise _err("release not found", 404)
        return r

    async def verify_release_row(self, r: Dict[str, Any]) -> Dict[str, Any]:
        pub = await self.db.fetchone("SELECT * FROM af_publishers WHERE publisher_id=?", (r["publisher_id"],))
        problems = []
        if r["status"] != "active":
            problems.append(f"release is {r['status']}")
        if not pub or pub["status"] != "trusted":
            problems.append("publisher is not trusted")
        elif not verify_signature(pub["public_key_pem"], r["manifest"].encode(), r["signature"]):
            problems.append("signature does not verify")
        return {"ok": not problems, "problems": problems}

    async def get_release(self, ws: str, rid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self._release_row(ws, rid)
        return {**self._rel_out(r), "verification": await self.verify_release_row(r)}

    async def revoke_release(self, ws: str, actor: Actor, rid: str, reason: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self._release_row(ws, rid)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        if r["status"] == "revoked":
            raise _err("release is already revoked", 409)
        await self.db.execute("UPDATE af_releases SET status='revoked', revoked_at=?, revoke_reason=? WHERE release_id=?", (self._now(), reason[:500], rid))
        await self.db.execute("UPDATE af_deployments SET status='paused', updated_at=?, row_version=row_version+1 WHERE release_id=? AND status='running'", (self._now(), rid))
        await self._audit(ws, None, actor.user_id, "update.release_revoked", "release", rid, "success", {"version": r["version"], "reason": reason[:300]})
        return await self.get_release(ws, rid)

    async def list_releases(self, ws: str, status: Optional[str] = None, platform: Optional[str] = None, channel: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, params = "workspace_id=?", [ws]
        for col, val in (("status", status), ("platform", platform), ("channel", channel)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM af_releases WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM af_releases WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [{**self._rel_out(r), "verification": await self.verify_release_row(r)} for r in rows], "total": total, "limit": limit, "offset": offset}

    # ------------------------------------------------------------------ deployments (canary / staged)
    async def create_deployment(self, ws: str, actor: Actor, release_id: str, campaign_id: str, name: str, stages: Optional[List[int]] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.ops._campaign(ws, campaign_id, actor, "write", operational=True)
        r = await self._release_row(ws, release_id)
        v = await self.verify_release_row(r)
        if not v["ok"]:
            raise _err("release cannot be deployed: " + "; ".join(v["problems"]), 409)
        st = stages or [10, 50, 100]
        if not isinstance(st, list) or not 1 <= len(st) <= 5 or any(not isinstance(x, int) or not 1 <= x <= 100 for x in st) or sorted(set(st)) != st or st[-1] != 100:
            raise _err("stages must be increasing percentages ending at 100 (for example [10, 50, 100]); the first stage is the canary", 422)
        did, now = str(uuid.uuid4()), self._now()
        n_targets = 0
        await self.db.execute("INSERT INTO af_deployments (deployment_id,workspace_id,release_id,campaign_id,name,strategy,status,stage,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                              (did, ws, release_id, campaign_id, (name or r["version"])[:100], self.js({"stages": st}), "running", 0, actor.user_id, now, now))
        for a in await self.db.fetchall("SELECT a.agent_id, s.platform, s.release_version FROM ro_agents a LEFT JOIN af_agent_state s ON s.agent_id=a.agent_id WHERE a.workspace_id=? AND a.campaign_id=? AND a.enrollment_status='enrolled'", (ws, campaign_id)):
            tags = [t for t in re.split(r"[+,/ ]+", (a["platform"] or "").lower()) if t]
            if r["platform"] not in tags and not (r["platform"] == "linux" and "container" in tags):
                continue
            if a["release_version"] and vkey(a["release_version"]) >= vkey(r["version"]):
                continue
            b = bucket(did, a["agent_id"])
            stage = next(i for i, pct in enumerate(st) if b < pct)
            await self.db.execute("INSERT INTO af_deployment_targets (deployment_id,agent_id,workspace_id,stage,status,updated_at) VALUES (?,?,?,?,?,?)", (did, a["agent_id"], ws, stage, "pending", now))
            n_targets += 1
        await self._audit(ws, campaign_id, actor.user_id, "update.deployment_created", "deployment", did, "success", {"release": r["version"], "stages": st, "targets": n_targets}, corr)
        FMET.inc("updates", "deployment_created")
        return await self.get_deployment(ws, actor, did)

    async def _dep_row(self, ws: str, did: str, vis: Any = None) -> Dict[str, Any]:
        d = await self.db.fetchone("SELECT * FROM af_deployments WHERE workspace_id=? AND deployment_id=?", (ws, did))
        if not d:
            raise _err("deployment not found", 404)
        self.need_visible(vis, d["campaign_id"], "deployment")
        return d

    async def get_deployment(self, ws: str, actor: Actor, did: str) -> Dict[str, Any]:
        await self.ensure_schema()
        d = await self._dep_row(ws, did, await self.visibility(ws, actor))
        rel = await self._release_row(ws, d["release_id"])
        ts = await self.db.fetchall("SELECT agent_id, stage, status, detail, updated_at FROM af_deployment_targets WHERE deployment_id=? ORDER BY stage, agent_id", (did,))
        by: Dict[str, int] = {}
        for t in ts:
            by[t["status"]] = by.get(t["status"], 0) + 1
        return {"deployment_id": did, "name": d["name"], "release": self._rel_out(rel), "campaign_id": d["campaign_id"], "status": d["status"], "stage": d["stage"], "strategy": self.jl(d["strategy"], {}),
                "created_by": d["created_by"], "created_at": d["created_at"], "updated_at": d["updated_at"], "targets": ts, "counts": by}

    async def list_deployments(self, ws: str, actor: Actor, status: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        if status:
            where += " AND status=?"; params.append(status)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM af_deployments WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM af_deployments WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        items = []
        for d in rows:
            c = {r["status"]: r["n"] for r in await self.db.fetchall("SELECT status, COUNT(*) AS n FROM af_deployment_targets WHERE deployment_id=? GROUP BY status", (d["deployment_id"],))}
            rel = await self._release_row(ws, d["release_id"])
            items.append({"deployment_id": d["deployment_id"], "name": d["name"], "version": rel["version"], "channel": rel["channel"], "status": d["status"], "stage": d["stage"], "strategy": self.jl(d["strategy"], {}), "counts": c,
                          "campaign_id": d["campaign_id"], "created_at": d["created_at"]})
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    async def deployment_action(self, ws: str, actor: Actor, did: str, action: str, reason: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        """promote (only when every target of the current stage applied), pause, resume, rollback."""
        await self.ensure_schema()
        d = await self._dep_row(ws, did, await self.visibility(ws, actor))
        await self.ops._campaign(ws, d["campaign_id"], actor, "write", operational=action != "rollback")
        now = self._now()
        strat = self.jl(d["strategy"], {})
        if action == "pause" and d["status"] == "running":
            new, stage = "paused", d["stage"]
        elif action == "resume" and d["status"] == "paused":
            new, stage = "running", d["stage"]
        elif action == "promote" and d["status"] == "running":
            cur = await self.db.fetchall("SELECT status FROM af_deployment_targets WHERE deployment_id=? AND stage=?", (did, d["stage"]))
            if any(t["status"] not in ("applied", "skipped") for t in cur):
                raise _err("the current stage is not fully applied: promotion is refused until every target reports applied", 409)
            if d["stage"] + 1 >= len(strat["stages"]):
                new, stage = "completed", d["stage"]
            else:
                new, stage = "running", d["stage"] + 1
        elif action == "rollback" and d["status"] in ("running", "paused", "completed"):
            if not (reason or "").strip():
                raise _err("a reason is required for rollback", 422)
            new, stage = "rolled_back", d["stage"]
            await self.db.execute("UPDATE af_deployment_targets SET status='rollback_pending', updated_at=? WHERE deployment_id=? AND status='applied'", (now, did))
            await self.db.execute("UPDATE af_deployment_targets SET status='skipped', detail='deployment rolled back', updated_at=? WHERE deployment_id=? AND status IN ('pending','offered')", (now, did))
        else:
            raise _err(f"cannot {action} a deployment that is '{d['status']}'", 409)
        await self.db.execute("UPDATE af_deployments SET status=?, stage=?, updated_at=?, row_version=row_version+1 WHERE deployment_id=?", (new, stage, now, did))
        await self._audit(ws, d["campaign_id"], actor.user_id, f"update.deployment_{action}", "deployment", did, "success", {"status": new, "stage": stage, "reason": reason[:200]}, corr)
        FMET.inc("updates", "deployment_" + action)
        return await self.get_deployment(ws, actor, did)

    # ------------------------------------------------------------------ agent side of the protocol
    async def update_offer(self, ws: str, a: Dict[str, Any], state: Dict[str, Any], policy_body: Optional[Dict[str, Any]], pol_digest: Optional[str]) -> Optional[Dict[str, Any]]:
        if not policy_body or not pol_digest:
            return None                                              # no trusted policy on the agent yet: no update is offered
        for t in await self.db.fetchall("SELECT t.*, d.release_id, d.status AS dep_status, d.stage AS dep_stage FROM af_deployment_targets t JOIN af_deployments d ON d.deployment_id=t.deployment_id "
                                        "WHERE t.workspace_id=? AND t.agent_id=? AND t.status IN ('pending','offered','rollback_pending') ORDER BY t.updated_at", (ws, a["agent_id"])):
            rel = await self._release_row(ws, t["release_id"])
            if t["status"] == "rollback_pending":
                payload = {"agent_id": a["agent_id"], "deployment_id": t["deployment_id"], "action": "rollback", "from_version": rel["version"], "issued_at": self._now(), "not_after": self._now() + 3600}
                return sign_envelope(self.signer, "update", payload)
            if t["dep_status"] != "running" or t["stage"] > t["dep_stage"]:
                continue
            v = await self.verify_release_row(rel)
            if not v["ok"]:
                continue
            if rel["channel"] != policy_body["config"]["update_channel"]:
                continue
            cur = state.get("release_version")
            if cur and vkey(cur) >= vkey(rel["version"]) and not policy_body["config"]["allow_downgrade"]:
                await self.db.execute("UPDATE af_deployment_targets SET status='skipped', detail='agent is already at or above this version', updated_at=? WHERE deployment_id=? AND agent_id=?", (self._now(), t["deployment_id"], a["agent_id"]))
                continue
            pub = await self.db.fetchone("SELECT public_key_pem FROM af_publishers WHERE publisher_id=?", (rel["publisher_id"],))
            payload = {"agent_id": a["agent_id"], "deployment_id": t["deployment_id"], "action": "update", "release": {"manifest": self.jl(rel["manifest"], {}), "publisher_signature": rel["signature"], "publisher_public_key": pub["public_key_pem"]},
                       "release_id": rel["release_id"], "artifact_path": f"/api/v1/agent-fleet/gateway/releases/{rel['release_id']}/artifact", "allow_downgrade": bool(policy_body["config"]["allow_downgrade"]),
                       "issued_at": self._now(), "not_after": self._now() + 3600}
            if t["status"] == "pending":
                await self.db.execute("UPDATE af_deployment_targets SET status='offered', updated_at=? WHERE deployment_id=? AND agent_id=?", (self._now(), t["deployment_id"], a["agent_id"]))
                await self._audit(ws, a["campaign_id"], "system:fleet", "update.offered", "agent", a["agent_id"], "success", {"deployment_id": t["deployment_id"], "version": rel["version"]})
            return sign_envelope(self.signer, "update", payload)
        return None

    async def record_update_status(self, ws: str, a: Dict[str, Any], upd: Dict[str, Any]) -> None:
        did, status = upd.get("deployment_id"), upd.get("status")
        if status not in ("downloading", "applied", "failed", "rolled_back", "rejected"):
            return
        t = await self.db.fetchone("SELECT * FROM af_deployment_targets WHERE deployment_id=? AND agent_id=? AND workspace_id=?", (did, a["agent_id"], ws))
        if not t:
            return
        mapped = {"downloading": "offered", "applied": "applied", "failed": "failed", "rolled_back": "rolled_back", "rejected": "failed"}[status]
        if t["status"] == "rollback_pending" and status not in ("rolled_back", "failed"):
            return
        detail = str(upd.get("detail") or "")[:300]
        await self.db.execute("UPDATE af_deployment_targets SET status=?, detail=?, updated_at=? WHERE deployment_id=? AND agent_id=?", (mapped, detail, self._now(), did, a["agent_id"]))
        # release_version is NOT taken from this report: "applied"/"rolled_back" mean the agent staged/selected a version for its next start. The running version comes only from the sync state.
        await self.db.execute("UPDATE af_agent_state SET update_status=?, update_detail=? WHERE agent_id=?", (status, detail, a["agent_id"]))
        if status in ("applied", "failed", "rolled_back", "rejected"):
            await self._audit(ws, a["campaign_id"], f"agent:{a['agent_id']}", f"update.{'applied' if status == 'applied' else 'rolled_back' if status == 'rolled_back' else 'failed'}", "agent", a["agent_id"],
                              "success" if status in ("applied", "rolled_back") else "failure", {"deployment_id": did, "version": upd.get("version"), "detail": detail})
            FMET.inc("updates", status)
        if status in ("failed", "rejected"):                          # a failed canary stops the rollout until a human decides
            await self.db.execute("UPDATE af_deployments SET status='paused', updated_at=?, row_version=row_version+1 WHERE deployment_id=? AND status='running'", (self._now(), did))

    async def release_artifact_for(self, ws: str, a: Dict[str, Any], release_id: str) -> Dict[str, Any]:
        """The artifact is only served to an agent that has an active offer for that release (not to any authenticated agent)."""
        t = await self.db.fetchone("SELECT t.status FROM af_deployment_targets t JOIN af_deployments d ON d.deployment_id=t.deployment_id WHERE t.workspace_id=? AND t.agent_id=? AND d.release_id=? AND t.status='offered'", (ws, a["agent_id"], release_id))
        if not t:
            raise _err("no active update offer for this release", 403)
        r = await self._release_row(ws, release_id)
        if not (await self.verify_release_row(r))["ok"]:
            raise _err("release is no longer valid", 409)
        data = self.cg.store.get(r["artifact_key"])
        if sha256_hex(data) != r["artifact_sha256"]:
            raise _err("stored artifact does not match its digest", 500)
        return {"data": data, "sha256": r["artifact_sha256"]}

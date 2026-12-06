"""Identity integration layered on the EXISTING OIDC login (siorf/api/auth/oidc.py + routers/auth.py - not duplicated):
  * IdP group -> platform role / workspace role mapping,
  * MFA enforcement by checking what the IdP asserts (amr/acr claims) - the platform never performs MFA itself,
  * operator attribution (IdP subject, groups and amr stored on the user and copied into every campaign/custody event),
  * session revocation (refresh tokens + user_sessions deleted AND access tokens invalidated through cg_user_revocations, checked by get_current_user_dependency).
SAML 2.0 sign-in (siorf/api/auth/saml.py + routers/auth_saml.py, signatures verified by python3-saml/xmlsec only) applies the same policy and group mappings."""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err, _j, _l

HIERARCHY = {"viewer": 1, "auditor": 2, "operator": 3, "admin": 4}
DEFAULT_AMR = ["mfa", "otp", "hwk", "swk", "fpt", "face", "iris", "retina", "vbm"]
DEFAULT_POLICY = {"policy_id": "default", "require_mfa": False, "mfa_amr": DEFAULT_AMR, "mfa_acr": [], "groups_claim": "groups", "allow_admin_mapping": False}


def _as_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [x for x in v.replace(",", " ").split() if x]
    return [str(x) for x in v] if isinstance(v, (list, tuple, set)) else []


def evaluate_login(claims: Dict[str, Any], policy: Dict[str, Any], maps: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Pure decision. Never trusts a group/role the IdP did not assert; unmapped groups grant nothing; 'admin' is only assignable if the policy explicitly allows it."""
    groups = _as_list(claims.get(policy.get("groups_claim") or "groups"))
    amr, acr = _as_list(claims.get("amr")), str(claims.get("acr") or "")
    via = [a for a in amr if a in policy.get("mfa_amr", DEFAULT_AMR)] or ([acr] if acr and acr in policy.get("mfa_acr", []) else [])
    mfa_ok = bool(via)
    out: Dict[str, Any] = {"allowed": True, "reason": None, "groups": groups, "mfa": {"required": bool(policy.get("require_mfa")), "satisfied": mfa_ok, "via": via, "amr": amr, "acr": acr or None},
                           "platform_role": None, "memberships": [], "ignored_admin_mapping": False}
    if policy.get("require_mfa") and not mfa_ok:
        out.update(allowed=False, reason="MFA required by policy but the identity provider did not assert a qualifying authentication method (amr/acr)")
        return out
    best = None
    for m in maps:
        if m["idp_group"] not in groups:
            continue
        role = m["platform_role"]
        if role == "admin" and not policy.get("allow_admin_mapping"):
            out["ignored_admin_mapping"] = True
        elif role in HIERARCHY and (best is None or HIERARCHY[role] > HIERARCHY[best]):
            best = role
        if m.get("workspace_id") and m.get("workspace_role") in ("viewer", "analyst", "admin", "owner", "member", "operator", "auditor"):
            out["memberships"].append({"workspace_id": m["workspace_id"], "role": m["workspace_role"], "via_group": m["idp_group"]})
    out["platform_role"] = best
    return out


class IdentityMixin:
    @staticmethod
    def capabilities() -> Dict[str, Any]:
        from siorf.api.auth import oidc, saml
        try:
            saml._library()
            installed = True
        except saml.SamlError:
            installed = False
        configured, detail = saml.availability()
        return {"oidc": {"supported": True, "configured": oidc.oidc_configured(), "note": "authorization-code flow; set SIORF_OIDC_* variables"},
                "saml": {"supported": installed, "configured": configured, "single_logout": configured and saml.slo_enabled(),
                         "note": detail if installed else "the SAML library (python3-saml, xmlsec) is not installed in this deployment; rebuild the API image",
                         "tested_with": "Keycloak (self-hosted); Okta and Microsoft Entra ID are untested"},
                "sso": {"supported": True, "via": "oidc, saml"},"mfa": {"mode": "enforced by identity provider; platform checks amr/acr claims", "supported": True},
                "group_mapping": True, "session_revocation": True}

    async def get_policy(self) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM cg_idp_policy WHERE policy_id='default'")
        if not r:
            return dict(DEFAULT_POLICY)
        return {"policy_id": "default", "require_mfa": bool(r["require_mfa"]), "mfa_amr": _l(r["mfa_amr"], DEFAULT_AMR), "mfa_acr": _l(r["mfa_acr"], []), "groups_claim": r["groups_claim"],
                "allow_admin_mapping": bool(r["allow_admin_mapping"]), "updated_by": r["updated_by"], "updated_at": r["updated_at"]}

    async def set_policy(self, actor: Actor, require_mfa: bool, mfa_amr: Optional[List[str]], mfa_acr: Optional[List[str]], groups_claim: str, allow_admin_mapping: bool) -> Dict[str, Any]:
        await self.ensure_schema()
        if not groups_claim or len(groups_claim) > 64:
            raise _err("groups_claim must be 1-64 characters", 422)
        amr = mfa_amr if mfa_amr is not None else DEFAULT_AMR
        if require_mfa and not (amr or mfa_acr):
            raise _err("require_mfa needs at least one accepted amr or acr value", 422)
        vals = (1 if require_mfa else 0, _j(amr), _j(mfa_acr or []), groups_claim, 1 if allow_admin_mapping else 0, actor.user_id, time.time())
        if await self.db.fetchone("SELECT 1 AS x FROM cg_idp_policy WHERE policy_id='default'"):
            await self.db.execute("UPDATE cg_idp_policy SET require_mfa=?, mfa_amr=?, mfa_acr=?, groups_claim=?, allow_admin_mapping=?, updated_by=?, updated_at=? WHERE policy_id='default'", vals)
        else:
            await self.db.execute("INSERT INTO cg_idp_policy (policy_id,require_mfa,mfa_amr,mfa_acr,groups_claim,allow_admin_mapping,updated_by,updated_at) VALUES ('default',?,?,?,?,?,?,?)", vals)
        await self._audit_log(actor.user_id, "identity.policy_changed", {"require_mfa": require_mfa, "allow_admin_mapping": allow_admin_mapping})
        return await self.get_policy()

    async def list_group_maps(self) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT map_id,idp_group,platform_role,workspace_id,workspace_role,updated_by,updated_at FROM cg_idp_group_map ORDER BY idp_group")

    async def set_group_map(self, actor: Actor, idp_group: str, platform_role: str, workspace_id: Optional[str], workspace_role: Optional[str]) -> Dict[str, Any]:
        await self.ensure_schema()
        if not idp_group or len(idp_group) > 256:
            raise _err("idp_group must be 1-256 characters", 422)
        if platform_role not in HIERARCHY:
            raise _err(f"platform_role must be one of {list(HIERARCHY)}", 422)
        if platform_role == "admin" and not (await self.get_policy())["allow_admin_mapping"]:
            raise _err("mapping a group to admin requires allow_admin_mapping in the identity policy", 409)
        if workspace_id and not await self.workspace_exists(workspace_id):
            raise _err("workspace not found", 404)
        if await self.db.fetchone("SELECT 1 AS x FROM cg_idp_group_map WHERE idp_group=?", (idp_group,)):
            await self.db.execute("UPDATE cg_idp_group_map SET platform_role=?, workspace_id=?, workspace_role=?, updated_by=?, updated_at=? WHERE idp_group=?",
                                  (platform_role, workspace_id, workspace_role, actor.user_id, time.time(), idp_group))
        else:
            await self.db.execute("INSERT INTO cg_idp_group_map (map_id,idp_group,platform_role,workspace_id,workspace_role,updated_by,updated_at) VALUES (?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), idp_group, platform_role, workspace_id, workspace_role, actor.user_id, time.time()))
        await self._audit_log(actor.user_id, "identity.group_mapped", {"idp_group": idp_group, "platform_role": platform_role, "workspace_id": workspace_id})
        return {"idp_group": idp_group, "platform_role": platform_role, "workspace_id": workspace_id, "workspace_role": workspace_role}

    async def delete_group_map(self, actor: Actor, idp_group: str) -> Dict[str, Any]:
        await self.ensure_schema()
        if not await self.db.fetchone("SELECT 1 AS x FROM cg_idp_group_map WHERE idp_group=?", (idp_group,)):
            raise _err("mapping not found", 404)
        await self.db.execute("DELETE FROM cg_idp_group_map WHERE idp_group=?", (idp_group,))
        await self._audit_log(actor.user_id, "identity.group_unmapped", {"idp_group": idp_group})
        return {"deleted": idp_group}

    async def evaluate_oidc_login(self, claims: Dict[str, Any]) -> Dict[str, Any]:
        await self.ensure_schema()
        return evaluate_login(claims, await self.get_policy(), await self.list_group_maps())

    async def apply_oidc_login(self, user: Dict[str, Any], decision: Dict[str, Any], claims: Dict[str, Any], provider: str = "oidc") -> Dict[str, Any]:
        """Persist attribution + mapped access for an allowed login (``provider`` "oidc" or "saml"). Roles are only re-derived for accounts that were provisioned BY that IdP
        integration; a local-password account that merely shares a username keeps its role (an IdP asserting a username must not be able to rewrite a local account's privileges)."""
        md = _l(user.get("metadata"), {}) or {}
        idp_owned = md.get("auth_provider") == provider
        md.update({"idp_groups": decision["groups"], "last_idp_login": time.time(), "last_amr": decision["mfa"]["amr"], "mfa_satisfied": decision["mfa"]["satisfied"]})
        if provider == "oidc":
            md["oidc_sub"] = md.get("oidc_sub") or claims.get("sub")
        applied, role = None, decision["platform_role"]
        if idp_owned:
            if role:
                md["idp_role"] = role                          # remember which role came from a group mapping
            elif md.get("idp_role") and md.pop("idp_role") == user.get("role"):
                role = "viewer"                                # the group that granted it is gone; a role assigned by hand since then is left alone
        if idp_owned and role and role != user.get("role"):
            await self.db.execute("UPDATE users SET role=? WHERE user_id=?", (role, user["user_id"]))
            applied = role
        from fastapi import HTTPException
        from siorf.billing.entitlements import add_member
        granted, over_quota = [], []
        if idp_owned:
            for m in decision["memberships"]:
                if await self.workspace_exists(m["workspace_id"]) and not await self.db.fetchone("SELECT 1 AS x FROM workspace_members WHERE workspace_id=? AND user_id=?", (m["workspace_id"], user["user_id"])):
                    try:                                    # max_users applies to the IdP too; the sign-in itself still succeeds
                        await add_member(self.db, {**user, "role": role or user.get("role")}, m["workspace_id"], user["user_id"], m["role"])
                    except HTTPException as exc:
                        if exc.status_code != 402:
                            raise
                        over_quota.append(m["workspace_id"])
                        await self._audit_log(user["user_id"], "identity.membership_refused_quota", {"workspace_id": m["workspace_id"], "reason": str(exc.detail)})
                        continue
                    granted.append(m["workspace_id"])
            prev = set(md.get("idp_memberships", []))
            now_ws = {m["workspace_id"] for m in decision["memberships"]}
            for ws in prev - now_ws:                        # a group was removed at the IdP -> the access it granted is removed
                await self.db.execute("DELETE FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, user["user_id"]))
            md["idp_memberships"] = sorted((prev & now_ws) | set(granted))     # only memberships this integration created; manual ones are never taken over
        await self.db.execute("UPDATE users SET metadata=? WHERE user_id=?", (json.dumps(md), user["user_id"]))
        await self._audit_log(user["user_id"], f"identity.{provider}_login", {"groups": decision["groups"], "mfa": decision["mfa"]["satisfied"], "role_applied": applied, "workspaces_granted": granted,
                                                                      "role_not_applied_local_account": (not idp_owned and bool(decision["platform_role"]))})
        return {"role_applied": applied, "workspaces_granted": granted, "workspaces_over_quota": over_quota}

    async def revoke_user_sessions(self, actor: Actor, user_id: str, reason: str) -> Dict[str, Any]:
        """Kill every session of a user: refresh tokens and user_sessions rows are deleted (no new access tokens) and cg_user_revocations makes already-issued access JWTs
        (issued at or before now) fail on their next request."""
        await self.ensure_schema()
        if not await self.db.fetchone("SELECT user_id FROM users WHERE user_id=?", (user_id,)):
            raise _err("user not found", 404)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        n_ref = (await self.db.fetchone("SELECT COUNT(*) AS c FROM refresh_tokens WHERE user_id=?", (user_id,)) or {"c": 0})["c"]
        await self.db.execute("DELETE FROM refresh_tokens WHERE user_id=?", (user_id,))
        try:
            await self.db.execute("DELETE FROM user_sessions WHERE user_id=?", (user_id,))
        except Exception:
            pass
        now = time.time()
        if await self.db.fetchone("SELECT 1 AS x FROM cg_user_revocations WHERE user_id=?", (user_id,)):
            await self.db.execute("UPDATE cg_user_revocations SET revoked_at=?, revoked_by=?, reason=? WHERE user_id=?", (now, actor.user_id, reason[:500], user_id))
        else:
            await self.db.execute("INSERT INTO cg_user_revocations (user_id,revoked_at,revoked_by,reason) VALUES (?,?,?,?)", (user_id, now, actor.user_id, reason[:500]))
        await self._audit_log(actor.user_id, "identity.sessions_revoked", {"user_id": user_id, "refresh_tokens_deleted": n_ref, "reason": reason[:500]})
        return {"user_id": user_id, "revoked_at": now, "refresh_tokens_deleted": n_ref, "access_tokens": "rejected on next request (issued at or before revoked_at)"}


async def is_revoked(db: Any, user_id: str, iat: Optional[float]) -> bool:
    """Used by the auth dependency. A missing table means the feature was never initialised -> not revoked. Any other database error propagates (fail closed)."""
    try:
        r = await db.fetchone("SELECT revoked_at FROM cg_user_revocations WHERE user_id=?", (user_id,))
    except Exception as exc:
        m = str(exc).lower()
        if "no such table" in m or "does not exist" in m or "undefinedtable" in m:
            return False
        raise
    return bool(r) and (iat is None or float(iat) <= float(r["revoked_at"]))

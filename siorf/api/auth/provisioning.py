"""Account changes driven by an identity provider (SCIM, SAML, OIDC): session
revocation and IdP-group -> platform-role mapping (the same mapping table and
admin-protection policy the OIDC login uses, see campaigns/identity.py)."""

import asyncio
import json
import math
import time
from typing import Any, Dict, List, Optional


def account_metadata(user: Dict[str, Any]) -> Dict[str, Any]:
    raw = user.get("metadata")
    if isinstance(raw, dict):
        return dict(raw)
    try:
        value = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


async def revoke_sessions(db: Any, actor: str, user_id: str, reason: str, *, relogin: bool = False) -> None:
    """Void every session and issued token of a user. With ``relogin`` the call returns
    only once a newly issued token would be newer than the revocation (JWT ``iat`` has
    one-second resolution)."""
    from siorf.campaigns.governance import Actor
    from siorf.campaigns.service import service_for

    result = await service_for(db).revoke_user_sessions(Actor(actor, True, frozenset()), user_id, reason)
    if relogin:
        await asyncio.sleep(max(0.0, math.floor(result["revoked_at"]) + 1.01 - time.time()))


async def mapped_role(db: Any, groups: List[str]) -> Optional[str]:
    """Highest platform role the group mappings grant, or None. "admin" only if the policy allows it."""
    from siorf.campaigns.identity import evaluate_login
    from siorf.campaigns.service import service_for

    service = service_for(db)
    policy = {**await service.get_policy(), "require_mfa": False, "groups_claim": "groups"}
    return evaluate_login({"groups": groups}, policy, await service.list_group_maps())["platform_role"]


async def apply_mapped_role(db: Any, user: Dict[str, Any], role: Optional[str], actor: str,
                            *, relogin: bool = False) -> str:
    """Give an IdP-managed account the mapped role; a role granted by a group falls back to
    viewer when the group is gone. A change revokes the account's sessions. Returns the role."""
    md = account_metadata(user)
    current = user.get("role") or "viewer"
    if role:
        md["idp_role"] = role
    elif md.get("idp_role") and md.pop("idp_role") == current:
        role = "viewer"
    new_role = role or current
    await db.execute(
        "UPDATE users SET role = ?, metadata = ?, updated_at = ? WHERE user_id = ?",
        (new_role, json.dumps(md), time.time(), user["user_id"]),
    )
    if new_role != current:
        await db.add_audit(actor, "users.role_changed",
                           {"user_id": user["user_id"], "old_role": current, "new_role": new_role})
        await revoke_sessions(db, actor, user["user_id"], "role changed by identity provider", relogin=relogin)
    return new_role

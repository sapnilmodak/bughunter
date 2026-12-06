"""Authorization applied again when a queued job is executed.

A job can wait, be recovered after a crash or be resumed long after the request that created
it, so the account, workspace membership, Authorized Targets allow-list and campaign are
checked against their state at execution time. Refusals raise ``Refused``.
"""

from typing import Any, Dict, Iterable, Optional

from .handlers import Refused


def actor(
    user: Dict[str, Any], permission: Optional[str] = None, *, workspace_id: Optional[str] = None,
    campaign_id: Optional[str] = None,
) -> Dict[str, Any]:
    """What a job stores about who asked for it (no secrets, JSON serialisable)."""
    return {
        "user_id": str(user["user_id"]) if user.get("user_id") else None,
        "permissions": [str(getattr(p, "value", p)) for p in user.get("permissions") or []],
        "permission": permission,
        "workspace_id": workspace_id if isinstance(workspace_id, str) and workspace_id.strip() else None,
        "campaign_id": campaign_id or None,
    }


async def load_user(db: Any, user_id: str, requested: Iterable[str] = ()) -> Dict[str, Any]:
    """The account as it stands now. Permissions never exceed those the request had."""
    from siorf.api.auth import dependencies as auth
    from siorf.api.auth.rbac import Role, get_permissions_for_role

    row = await db.fetchone("SELECT role, active FROM users WHERE user_id = ?", (user_id,))
    role = str(row["role"]) if row and row["active"] else None
    if not row and auth.IS_DEVELOPMENT:
        # The configured development user has no users row (see get_current_user_dependency).
        from siorf.config import get_config

        config = get_config()
        if config.get("api.dev_user_enabled", False) and user_id == config.get("api.dev_user_id"):
            role = Role.ADMIN.value
    if role is None:
        raise Refused("Not run: the account that requested it no longer exists or is disabled")
    permissions = [p.value for p in get_permissions_for_role(role)]
    requested = set(requested)
    if requested and "system:admin" not in requested:
        permissions = [p for p in permissions if p in requested]
    return {"user_id": user_id, "role": role, "permissions": permissions}


async def recheck(
    db: Any, who: Dict[str, Any], *, targets: Iterable[str] = (),
    networks: Iterable[str] = (), engine: str = "scan",
) -> Optional[Dict[str, Any]]:
    """Return the current user (None for platform-launched jobs) or raise ``Refused``."""
    from fastapi import HTTPException

    from siorf.api.auth.rbac import Permission, check_permission, enforce_workspace
    from siorf.campaigns.gate import campaign_required, enforce_campaign_gate
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    targets, networks = list(targets), list(networks)
    user = None
    if who.get("user_id"):
        user = await load_user(db, who["user_id"], who.get("permissions") or ())
        needed = who.get("permission")
        if needed and not check_permission(user["permissions"], Permission(needed)):
            raise Refused(f"Not run: the requester no longer has the {needed} permission")
    repository = AuthorizedTargetsRepository(db)
    # Host targets re-validate through the full service at DEQUEUE time, so a
    # queued job picks up the fail-closed IP/DNS-rebinding policy (and current
    # governance state) just before it runs - not only at launch. soft_resolution
    # keeps a still-authorized host runnable through a transient DNS blip, while
    # a name that now resolves to an internal address is still refused.
    from siorf.core.target_authorization import authorize_target
    for target in targets:
        decision = await authorize_target(repository, target, soft_resolution=True)
        if not decision.allowed:
            if decision.code == "not_authorized":
                raise Refused(f"Not run: {target} is not an authorized target (removed, revoked or expired)")
            raise Refused(f"Not run: {target} refused by target authorization: {decision.reason}")
    for network in networks:
        if not (await repository.is_network_authorized(network))[0]:
            raise Refused(f"Not run: {network} is no longer inside an authorized IP/CIDR range")
    if user is None:
        return None
    try:
        if who.get("workspace_id"):
            await enforce_workspace(user, who["workspace_id"], db=db)
        if who.get("campaign_id") or (campaign_required() and (targets or networks)):
            checked = targets + networks
            for target in checked or [""]:
                await enforce_campaign_gate(
                    db, user, who.get("workspace_id"), who.get("campaign_id"), target, engine, recheck=True)
    except HTTPException as exc:
        raise Refused(f"Not run: {exc.detail}") from exc
    return user

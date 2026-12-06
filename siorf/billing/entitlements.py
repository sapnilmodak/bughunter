"""Server-side plan entitlements: module packs and scan / member quotas per workspace.

Off unless ``billing.enforcement_enabled`` (``SIORF_BILLING_ENFORCEMENT_ENABLED``) is set, so a
self-hosted install is not affected. When on:

* a scan-creating request acts in one workspace (``X-Workspace-Id`` header, ``workspace_id`` query
  or JSON body field; the caller's only membership when none is named);
* the module's pack must be granted, by a platform administrator or by an active subscription;
* the workspace needs a ``workspace_quotas`` row, and each accepted request takes one scan of
  ``max_scans`` (counted in ``billing_usage``, so deleting records does not give it back); every
  further scan a request fans out into takes one more, and a request answered with an existing
  scan gives its unit back;
* operations that reach out to another system without creating a scan need the pack only
  (``charge=False``);
* anything missing or unreadable refuses the request;
* platform administrators are exempt and use no quota.
"""

from __future__ import annotations

import json
import time
import uuid
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from fastapi import Depends, Header, HTTPException, Query, Request

# Nothing under ``siorf.api`` is imported here: that package loads the whole application, which imports
# this module, so services outside the API (identity sign-in, queue workers) could not import it first.
from siorf.billing.schema import DDL
from siorf.billing.stripe_billing import MODULE_PACKS
from siorf.config import Config
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Scan module -> the pack that includes it.
MODULE_PACK: Dict[str, str] = {
    "web_scan": "core_scans", "mobile": "core_scans", "binary": "core_scans",
    "sast": "sast", "code_audit": "sast", "cspm": "sast",
    "sca": "sca", "container": "sca",
    "secrets": "secrets",
    "recon": "asm", "asm": "asm", "network_discovery": "asm",
    "scanner_module": "advanced_dast", "authz_diff": "advanced_dast", "purple_team": "advanced_dast",
    "platform_audit": "sast", "repo_review": "sast", "finding_import": "sast",
    "identity_collect": "asm",
    "redteam": "advanced_dast", "validation": "advanced_dast", "poc_execution": "advanced_dast",
    "manual_tools": "advanced_dast", "agent_task": "advanced_dast",
    "mobile_dynamic": "core_scans", "finding_verify": "core_scans",
}
# A true JSON body field that makes a request launch a second module as well.
_BODY_EXTRAS = {"recon": ("deep_scan", "web_scan")}

def _settings() -> Dict[str, Any]:
    return Config().config.get("billing", {})


def enforcement_enabled() -> bool:
    return bool(_settings().get("enforcement_enabled", False))


def default_max_scans() -> Optional[int]:
    """Quota given to a subscribed workspace that has none yet; ``None`` means unlimited."""
    return _settings().get("default_max_scans", 100)


def is_exempt(user: Dict[str, Any]) -> bool:
    return str(user.get("role", "")).lower() == "admin"


async def ensure_schema(db: Any) -> None:
    for statement in DDL:
        await db.execute(statement)


def _json_object(raw: Any) -> Dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


async def _packs(db: Any, workspace_id: str) -> Dict[str, Any]:
    """Packs granted by an administrator and by an active subscription."""
    grant = await db.fetchone(
        "SELECT module_packs_json FROM workspace_entitlements WHERE workspace_id = ?", (workspace_id,)
    )
    subscription = await db.fetchone(
        "SELECT status, module_packs_json FROM subscriptions WHERE workspace_id = ?", (workspace_id,)
    )
    granted = _json_object((grant or {}).get("module_packs_json"))
    paid = (
        _json_object(subscription.get("module_packs_json"))
        if subscription and subscription.get("status") == "active" else {}
    )
    return {
        "granted": {pack for pack in MODULE_PACKS if granted.get(pack) is True},
        "subscribed": {pack for pack in MODULE_PACKS if paid.get(pack) is True},
        "subscription_status": subscription.get("status") if subscription else None,
    }


async def _quota(db: Any, workspace_id: str) -> Optional[Dict[str, Any]]:
    return await db.fetchone(
        "SELECT max_scans, max_users FROM workspace_quotas WHERE workspace_id = ?", (workspace_id,)
    )


async def _count(db: Any, table: str, workspace_id: str) -> int:
    """``table`` is a literal from code."""
    row = await db.fetchone(f"SELECT COUNT(*) AS c FROM {table} WHERE workspace_id = ?", (workspace_id,))
    return int((row or {}).get("c") or 0)


async def _ensure_quota_row(db: Any, workspace_id: str, packs: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The workspace's quota row, created with the default limit for an active subscription."""
    row = await _quota(db, workspace_id)
    if row is None and packs["subscription_status"] == "active":
        await db.execute(
            "INSERT INTO workspace_quotas (workspace_id, max_scans, max_users, updated_at) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(workspace_id) DO NOTHING",
            (workspace_id, default_max_scans(), None, time.time()),
        )
        row = await _quota(db, workspace_id)
    return row


@asynccontextmanager
async def _locked_quota(db: Any, workspace_id: str):
    """(fetchone, execute) in a transaction that serialises reservations of one workspace."""
    if isinstance(db, PostgreSQLDatabase):
        async with db.transaction() as conn:
            async def fetchone(query: str, params: tuple = ()):
                row = await conn.fetchrow(db._convert_query(query), *params)
                return dict(row) if row else None

            async def execute(query: str, params: tuple = ()):
                await conn.execute(db._convert_query(query), *params)

            await fetchone(
                "SELECT workspace_id FROM workspace_quotas WHERE workspace_id = ? FOR UPDATE", (workspace_id,)
            )
            yield fetchone, execute
    else:
        async with db.transaction(immediate=True):
            yield db.fetchone, db.execute


def _refuse(status_code: int, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail=message)


async def resolve_workspace(db: Any, user: Dict[str, Any], named: Iterable[Any]) -> str:
    """The one workspace a request is charged to (403 for a non-member)."""
    # Non-strings are the untouched Header()/Query() defaults of a direct call.
    values = {v.strip() for v in named if isinstance(v, str) and v.strip()}
    if len(values) > 1:
        raise _refuse(400, "The request names more than one workspace")
    if not values:
        rows = await db.fetchall(
            "SELECT workspace_id FROM workspace_members WHERE user_id = ?", (str(user.get("user_id") or ""),)
        )
        if len(rows) != 1:
            raise _refuse(422, "Plan limits are enforced: name the workspace with the X-Workspace-Id header "
                               "or the workspace_id parameter")
        return rows[0]["workspace_id"]
    from siorf.api.auth.rbac import enforce_workspace

    return await enforce_workspace(user, values.pop(), db=db)


@dataclass
class Charge:
    """What the running operation took from a quota. ``open`` only while that operation runs, so a
    background task that inherited it cannot give the units back later."""

    db: Any
    user: Dict[str, Any]
    workspace_id: str
    module: str
    usage_ids: List[str] = field(default_factory=list)
    open: bool = True


_current: ContextVar[Optional[Charge]] = ContextVar("billing_charge", default=None)


async def _check(
    db: Any, user: Dict[str, Any], named: Iterable[Any], module: str, also: Iterable[str], charge: bool
) -> Tuple[str, Optional[str]]:
    """(workspace id, usage id); the usage id is ``None`` when only the pack was required."""
    try:
        await ensure_schema(db)
        workspace_id = await resolve_workspace(db, user, named)
        packs = await _packs(db, workspace_id)
        available = packs["granted"] | packs["subscribed"]
        for wanted in (module, *also):
            pack = MODULE_PACK[wanted]
            if pack not in available:
                raise _refuse(402, f"The plan of workspace {workspace_id} does not include the '{pack}' module "
                                   f"pack needed for {wanted}. Upgrade the subscription or ask a platform "
                                   "administrator to grant it.")
        if not charge:
            return workspace_id, None
        if await _ensure_quota_row(db, workspace_id, packs) is None:
            raise _refuse(402, f"Workspace {workspace_id} has no quota. Ask a platform administrator to set one.")
        usage_id, refusal = str(uuid.uuid4()), None
        async with _locked_quota(db, workspace_id) as (fetchone, execute):
            quota = await fetchone(
                "SELECT max_scans FROM workspace_quotas WHERE workspace_id = ?", (workspace_id,)
            )
            used = await fetchone(
                "SELECT COUNT(*) AS c FROM billing_usage WHERE workspace_id = ?", (workspace_id,)
            )
            limit, count = (quota or {}).get("max_scans"), int(used["c"])
            if quota is None:
                refusal = f"Workspace {workspace_id} has no quota."
            elif limit is not None and count >= int(limit):
                refusal = (f"Scan quota of workspace {workspace_id} is used up ({count} of {int(limit)}). "
                           "Ask a platform administrator to raise it.")
            else:
                await execute(
                    "INSERT INTO billing_usage (usage_id, workspace_id, module, user_id, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (usage_id, workspace_id, module, str(user.get("user_id") or ""), time.time()),
                )
        if refusal:
            raise _refuse(402, refusal)
        return workspace_id, usage_id
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - enforcement must not fail open
        logger.error("Plan limits could not be checked: %s", exc, exc_info=True)
        raise _refuse(503, "Plan limits could not be checked; the scan was not started") from exc


async def reserve(
    db: Any, user: Dict[str, Any], named: Iterable[Any], module: str, also: Iterable[str] = ()
) -> Optional[str]:
    """Check the plan and take one scan from the quota. Returns the usage id to ``release`` if the
    scan is not created, or ``None`` when nothing is enforced. Raises HTTPException (fail closed)."""
    if not enforcement_enabled() or is_exempt(user):
        return None
    return (await _check(db, user, named, module, also, True))[1]


async def release(db: Any, usage_id: Optional[str]) -> None:
    if not usage_id:
        return
    try:
        await db.execute("DELETE FROM billing_usage WHERE usage_id = ?", (usage_id,))
    except Exception as exc:  # noqa: BLE001 - the original failure is what the caller must see
        logger.warning("Could not release billing usage %s: %s", usage_id, exc)


async def _release_charge(charge: Charge) -> None:
    while charge.usage_ids:
        await release(charge.db, charge.usage_ids.pop())


async def release_current() -> None:
    """The running operation turned out to start nothing new (an existing scan or job was returned)."""
    charge = _current.get()
    if charge is not None and charge.open:
        await _release_charge(charge)


async def charge_additional(count: int) -> None:
    """Take ``count`` further units for a running operation that launches several scans. Refuses
    (and the operation's failure then returns every unit) when the quota cannot cover them."""
    charge = _current.get()
    if charge is None or not charge.open or not charge.usage_ids:
        return  # nothing is enforced for this operation
    for _ in range(count):
        charge.usage_ids.append(await reserve(charge.db, charge.user, (charge.workspace_id,), charge.module))


def current_billing() -> Optional[Dict[str, str]]:
    """Who pays for the running operation, as plain data a background job can carry; ``None``
    when it is not charged."""
    charge = _current.get()
    if charge is None or not charge.usage_ids:
        return None
    return {"workspace_id": charge.workspace_id, "user_id": str(charge.user.get("user_id") or ""),
            "role": str(charge.user.get("role") or "")}


@asynccontextmanager
async def entitled(
    db: Any, user: Dict[str, Any], named: Iterable[Any], module: str,
    also: Iterable[str] = (), charge: bool = True,
):
    """Check the plan, take the unit (unless ``charge`` is false) and return it if the block raises."""
    if not enforcement_enabled() or is_exempt(user):
        yield
        return
    workspace_id, usage_id = await _check(db, user, named, module, also, charge)
    taken = Charge(db, user, workspace_id, module, [usage_id] if usage_id else [])
    token = _current.set(taken)
    try:
        yield
    except BaseException:  # refused or failed: it created no scan
        await _release_charge(taken)
        raise
    finally:
        taken.open = False
        try:
            _current.reset(token)
        except ValueError:  # finalised from another context
            pass


@asynccontextmanager
async def child_scan(db: Any, billing: Optional[Dict[str, str]], module: str):
    """One further scan launched in the background on behalf of ``current_billing()``."""
    if not billing:
        yield
        return
    async with entitled(db, dict(billing), (billing["workspace_id"],), module):
        yield


def require_entitlement(
    module: str, charge: bool = True, when: Optional[Callable[[Dict[str, Any]], bool]] = None
):
    """The one dependency of routes that launch work:
    ``dependencies=[Depends(require_entitlement(m))]``. ``charge=False`` requires the pack without
    taking a scan from the quota; ``when(json_body)`` limits it to the requests that launch work."""
    if module not in MODULE_PACK:
        raise ValueError(f"unknown billing module {module!r}")
    from siorf.api.auth.dependencies import get_current_user_dependency
    from siorf.api.dependencies import get_database

    async def dependency(
        request: Request,
        x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
        workspace_id: Optional[str] = Query(None, max_length=128, description="Workspace charged when plan limits are enforced"),
        current_user: Dict[str, Any] = Depends(get_current_user_dependency),
        db: Any = Depends(get_database),
    ):
        if not enforcement_enabled() or is_exempt(current_user):
            yield
            return
        body: Any = None
        if "json" in request.headers.get("content-type", "").lower():
            try:
                body = await request.json()
            except ValueError:
                body = None  # the route reports the malformed body
        body = body if isinstance(body, dict) else {}
        if when is not None and not when(body):
            yield
            return
        extra = _BODY_EXTRAS.get(module)
        also = (extra[1],) if extra and body.get(extra[0]) else ()
        named = (x_workspace_id, workspace_id, body.get("workspace_id"))
        async with entitled(db, current_user, named, module, also, charge):
            yield

    dependency.billing = (module, charge)
    return dependency


# ---------------------------------------------------------------------- limits and administration

async def get_limits(db: Any, workspace_id: str) -> Dict[str, Any]:
    await ensure_schema(db)
    packs = await _packs(db, workspace_id)
    quota = await _quota(db, workspace_id)
    available = packs["granted"] | packs["subscribed"]
    return {
        "workspace_id": workspace_id,
        "enforcement_enabled": enforcement_enabled(),
        "subscription_status": packs["subscription_status"],
        "module_packs": [
            {
                "pack": pack,
                "included": pack in available,
                "granted_by_admin": pack in packs["granted"],
                "modules": sorted(m for m, p in MODULE_PACK.items() if p == pack),
            }
            for pack in MODULE_PACKS
        ],
        "quota": None if quota is None else {"max_scans": quota["max_scans"], "max_users": quota["max_users"]},
        "usage": {
            "scans": await _count(db, "billing_usage", workspace_id),
            "users": await _count(db, "workspace_members", workspace_id),
        },
    }


async def set_entitlement(
    db: Any, workspace_id: str, module_packs: List[str], max_scans: Optional[int],
    max_users: Optional[int], actor: str,
) -> None:
    """Replace the administrator's grant and the quota row (``None`` limits are unlimited)."""
    await ensure_schema(db)
    now = time.time()
    packs = json.dumps({pack: pack in module_packs for pack in MODULE_PACKS})
    await db.execute(
        "INSERT INTO workspace_entitlements (workspace_id, module_packs_json, updated_by, updated_at) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(workspace_id) DO UPDATE SET "
        "module_packs_json = excluded.module_packs_json, updated_by = excluded.updated_by, "
        "updated_at = excluded.updated_at",
        (workspace_id, packs, actor, now),
    )
    await db.execute(
        "INSERT INTO workspace_quotas (workspace_id, max_scans, max_users, updated_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(workspace_id) DO UPDATE SET max_scans = excluded.max_scans, "
        "max_users = excluded.max_users, updated_at = excluded.updated_at",
        (workspace_id, max_scans, max_users, now),
    )


async def add_member(db: Any, user: Dict[str, Any], workspace_id: str, new_user_id: str, role: str) -> None:
    """Add a member, or change a member's role, within ``max_users`` while limits are enforced for
    ``user`` (the person inviting, or the account signing in through the identity provider)."""
    upsert = ("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?) "
              "ON CONFLICT(workspace_id, user_id) DO UPDATE SET role = excluded.role")
    values = (workspace_id, new_user_id, role, time.time())
    if not enforcement_enabled() or is_exempt(user):
        await db.execute(upsert, values)
        return
    try:
        if await db.fetchone(
            "SELECT user_id FROM workspace_members WHERE workspace_id = ? AND user_id = ?",
            (workspace_id, new_user_id),
        ):
            await db.execute(upsert, values)  # a role change adds nobody
            return
        await ensure_schema(db)
        if await _ensure_quota_row(db, workspace_id, await _packs(db, workspace_id)) is None:
            raise _refuse(402, f"Workspace {workspace_id} has no quota. Ask a platform administrator to set one.")
        refusal = None
        # The count and the insert share the quota lock, so concurrent adds cannot pass the limit.
        async with _locked_quota(db, workspace_id) as (fetchone, execute):
            quota = await fetchone(
                "SELECT max_users FROM workspace_quotas WHERE workspace_id = ?", (workspace_id,)
            )
            counted = await fetchone(
                "SELECT COUNT(*) AS c FROM workspace_members WHERE workspace_id = ?", (workspace_id,)
            )
            limit, count = (quota or {}).get("max_users"), int(counted["c"])
            if quota is None:
                refusal = f"Workspace {workspace_id} has no quota."
            elif limit is not None and count >= int(limit):
                refusal = f"Member quota of workspace {workspace_id} is used up ({count} of {int(limit)})."
            else:
                await execute(upsert, values)
        if refusal:
            raise _refuse(402, refusal)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - enforcement must not fail open
        logger.error("Member limit could not be checked: %s", exc, exc_info=True)
        raise _refuse(503, "Plan limits could not be checked; nobody was added") from exc

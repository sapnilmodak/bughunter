"""
Billing router — Stripe Checkout + webhook.

No fake paid status: entitlements are written only after a verified webhook
with confirmed payment/subscription.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import enforce_workspace
from siorf.api.dependencies import get_database
from siorf.billing import entitlements
from siorf.billing.stripe_billing import (
    allowed_price_ids,
    apply_webhook_event,
    construct_webhook_event,
    create_checkout_session,
    stripe_configured,
    stripe_unavailable_detail,
)
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/billing", tags=["billing"])
logger = Logger.get_logger(__name__)

# Workspace roles that may start a paid subscription.
BILLING_ROLES = {"owner", "admin"}
# Stored statuses meaning a Stripe subscription still exists for the workspace.
EXISTING_SUBSCRIPTION_STATUSES = {"active", "past_due", "unpaid", "paused", "incomplete"}
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


class CheckoutRequest(BaseModel):
    workspace_id: str = Field(..., min_length=1)
    price_id: Optional[str] = None
    success_url: Optional[str] = None
    cancel_url: Optional[str] = None
    customer_email: Optional[str] = None

    @field_validator("workspace_id")
    @classmethod
    def _workspace_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("workspace_id must not be blank")
        return value


def _valid_email(*candidates: Optional[str]) -> Optional[str]:
    for candidate in candidates:
        value = str(candidate or "").strip()
        if len(value) <= 254 and _EMAIL.match(value):
            return value
    return None


@router.get("/status")
async def billing_status(
    # Any signed-in user: a workspace owner without platform settings access
    # must be able to open the billing page.
    current_user: Dict = Depends(get_current_user_dependency),
) -> Dict[str, Any]:
    return {"stripe_configured": stripe_configured(), "enforcement_enabled": entitlements.enforcement_enabled()}


class EntitlementUpdate(BaseModel):
    """The administrator's grant for a workspace. Omitted or null limits are unlimited."""

    module_packs: List[Literal["core_scans", "sca", "secrets", "sast", "advanced_dast", "asm"]] = Field(
        default_factory=list
    )
    max_scans: Optional[int] = Field(None, ge=0, le=2_000_000_000)
    max_users: Optional[int] = Field(None, ge=0, le=2_000_000_000)


@router.get("/entitlements/{workspace_id}")
async def get_entitlements(
    workspace_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database),
) -> Dict[str, Any]:
    """The workspace's module packs, quota and usage (members and platform admins)."""
    workspace_id = await enforce_workspace(current_user, workspace_id, db=db) or ""
    if not workspace_id:
        raise HTTPException(status_code=422, detail="A workspace is required")
    return await entitlements.get_limits(db, workspace_id)


@router.put("/entitlements/{workspace_id}")
async def put_entitlements(
    workspace_id: str,
    body: EntitlementUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database),
) -> Dict[str, Any]:
    """Grant module packs and set the quota of a workspace (platform admins only)."""
    if str(current_user.get("role", "")).lower() != "admin" or current_user.get("api_key_id"):
        raise HTTPException(status_code=403, detail="Only a platform administrator can set plan limits")
    if not await db.fetchone("SELECT workspace_id FROM workspaces WHERE workspace_id = ?", (workspace_id,)):
        raise HTTPException(status_code=404, detail="Workspace not found")
    actor = str(current_user.get("user_id") or "")
    # Audited first: a change that cannot be recorded is not made.
    await db.add_audit(actor, "billing.entitlement.set", {"workspace_id": workspace_id, **body.model_dump()})
    await entitlements.set_entitlement(
        db, workspace_id, list(body.module_packs), body.max_scans, body.max_users, actor
    )
    return await entitlements.get_limits(db, workspace_id)


@router.post("/checkout")
async def billing_checkout(
    body: CheckoutRequest,
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database),
):
    """Create a Stripe Checkout session for a workspace subscription."""
    if not stripe_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=stripe_unavailable_detail(),
        )

    workspace_id = await enforce_workspace(current_user, body.workspace_id, db=db)
    if str(current_user.get("role", "")).lower() != "admin":
        membership = await db.fetchone(
            "SELECT role FROM workspace_members WHERE workspace_id = ? AND user_id = ?",
            (workspace_id, str(current_user.get("user_id") or "")),
        )
        if str((membership or {}).get("role", "")).lower() not in BILLING_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only a workspace owner or admin can start a subscription",
            )

    price_id = (body.price_id or "").strip()
    if price_id and price_id not in allowed_price_ids():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="That price is not offered by this server",
        )

    existing = await db.fetchone(
        "SELECT status FROM subscriptions WHERE workspace_id = ?", (workspace_id,)
    )
    if existing and existing.get("status") in EXISTING_SUBSCRIPTION_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"This workspace already has a subscription (status: {existing['status']})",
        )

    # The Stripe call is blocking network I/O.
    result = await asyncio.to_thread(
        create_checkout_session,
        price_id=price_id,
        success_url=body.success_url or "",
        cancel_url=body.cancel_url or "",
        customer_email=_valid_email(body.customer_email, current_user.get("email"), current_user.get("username")),
        client_reference_id=workspace_id,
        metadata={"workspace_id": workspace_id or "", "user_id": str(current_user.get("user_id") or "")},
        workspace_id=workspace_id,
    )
    if not result.get("available"):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=result.get("reason") or stripe_unavailable_detail(),
        )
    if not result.get("ok"):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=result.get("reason") or "checkout_failed",
        )
    return {
        "checkout_url": result.get("url") or result.get("checkout_url"),
        "session_id": result.get("session_id"),
        "workspace_id": workspace_id,
        "status": "pending",  # never paid until webhook confirms
    }


@router.post("/webhook")
async def billing_webhook(
    request: Request,
    stripe_signature: Optional[str] = Header(None, alias="Stripe-Signature"),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database),
):
    """Stripe webhook — verifies signature; activates only when paid, and records
    later cancellations and payment failures."""
    if not stripe_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=stripe_unavailable_detail(),
        )

    payload = await request.body()
    result = construct_webhook_event(payload, stripe_signature or "")
    if not result.get("available"):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=result.get("reason") or stripe_unavailable_detail(),
        )
    if not result.get("ok"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result.get("reason") or "invalid_signature",
        )

    updated = await apply_webhook_event(db, result["event"])
    return {"received": True, "entitlement_updated": updated}

"""
Stripe billing skeleton for Anaveshak SaaS.

Creates Checkout sessions when STRIPE_SECRET_KEY is set (httpx; optional
``stripe`` package also supported). Webhook verification uses Stripe-Signature
HMAC. Never marks paid without confirmed payment/subscription.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, List, Optional, Set

import httpx

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

STRIPE_API_BASE = "https://api.stripe.com/v1"

MODULE_PACKS = ("core_scans", "sca", "secrets", "sast", "advanced_dast", "asm")
DEFAULT_PACKS = ("core_scans", "sca", "secrets", "sast")

# Reserved key in module_packs_json recording the last applied Stripe event.
_EVENT_KEY = "_stripe_event"

# Monkeypatchable mirror of the env var (tests + local overrides).
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "").strip()


def stripe_configured() -> bool:
    return bool((STRIPE_SECRET_KEY or os.getenv("STRIPE_SECRET_KEY", "")).strip())


def stripe_unavailable_detail() -> str:
    return (
        "Stripe billing is not configured. Set STRIPE_SECRET_KEY "
        "(and optionally STRIPE_PRICE_ID, STRIPE_PRICE_PACKS, STRIPE_WEBHOOK_SECRET)."
    )


def create_checkout_session(
    *,
    price_id: str = "",
    success_url: str = "",
    cancel_url: str = "",
    customer_email: Optional[str] = None,
    client_reference_id: Optional[str] = None,
    metadata: Optional[Dict[str, str]] = None,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Create a Stripe Checkout Session.

    Returns ``{"available": False, "reason": ...}`` when not configured —
    never a fake paid session.
    """
    if not stripe_configured():
        return {"available": False, "reason": stripe_unavailable_detail()}

    resolved_price = (price_id or os.getenv("STRIPE_PRICE_ID", "")).strip()
    if not resolved_price:
        return {"available": False, "reason": "STRIPE_PRICE_ID (or price_id) is required"}
    if resolved_price not in allowed_price_ids():
        return {"available": True, "ok": False, "reason": "price_not_allowed"}

    success = success_url or os.getenv("STRIPE_SUCCESS_URL") or "http://localhost:3000/settings?billing=success"
    cancel = cancel_url or os.getenv("STRIPE_CANCEL_URL") or "http://localhost:3000/settings?billing=cancel"
    ws = workspace_id or client_reference_id or (metadata or {}).get("workspace_id")

    # Prefer official stripe package when installed; fall back to httpx.
    try:
        import stripe  # type: ignore

        stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
        params: Dict[str, Any] = {
            "mode": "subscription",
            "line_items": [{"price": resolved_price, "quantity": 1}],
            "success_url": success,
            "cancel_url": cancel,
        }
        if customer_email:
            params["customer_email"] = customer_email
        if ws:
            params["client_reference_id"] = ws
        meta = dict(metadata or {})
        if ws:
            meta.setdefault("workspace_id", ws)
        meta["price_id"] = resolved_price
        params["metadata"] = meta
        # Copied onto the subscription so its later events name the workspace.
        params["subscription_data"] = {"metadata": dict(meta)}
        session = stripe.checkout.Session.create(**params)
        return {
            "available": True,
            "ok": True,
            "session_id": session.id,
            "url": session.url,
            "checkout_url": session.url,
            "status": "pending",  # never "paid" until webhook confirms
        }
    except ImportError:
        pass
    except Exception as exc:  # noqa: BLE001
        logger.warning("Stripe SDK checkout failed, trying httpx: %s", exc)

    data: Dict[str, str] = {
        "mode": "subscription",
        "success_url": success,
        "cancel_url": cancel,
        "line_items[0][price]": resolved_price,
        "line_items[0][quantity]": "1",
    }
    if customer_email:
        data["customer_email"] = customer_email
    if ws:
        data["client_reference_id"] = str(ws)
        data["metadata[workspace_id]"] = str(ws)
    if metadata:
        for k, v in metadata.items():
            data[f"metadata[{k}]"] = str(v)
    data["metadata[price_id]"] = resolved_price
    for key in [k for k in data if k.startswith("metadata[")]:
        data[f"subscription_data[{key[:8]}]{key[8:]}"] = data[key]

    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.post(
                f"{STRIPE_API_BASE}/checkout/sessions",
                data=data,
                auth=(os.environ["STRIPE_SECRET_KEY"], ""),
            )
            if resp.status_code >= 400:
                logger.warning("Stripe checkout create failed: %s %s", resp.status_code, resp.text[:400])
                return {
                    "available": True,
                    "ok": False,
                    "reason": f"stripe_http_{resp.status_code}",
                }
            session = resp.json()
            return {
                "available": True,
                "ok": True,
                "session_id": session.get("id"),
                "url": session.get("url"),
                "checkout_url": session.get("url"),
                "status": "pending",
            }
    except Exception as exc:  # noqa: BLE001
        logger.error("Stripe checkout httpx failed: %s", exc, exc_info=True)
        return {"available": True, "ok": False, "reason": "checkout_failed"}


def verify_webhook_signature(
    payload: bytes,
    signature_header: str,
    *,
    secret: Optional[str] = None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify Stripe-Signature header (t=, v1= HMAC-SHA256)."""
    webhook_secret = secret if secret is not None else os.getenv("STRIPE_WEBHOOK_SECRET", "")
    if not webhook_secret or not signature_header:
        return False

    parts: Dict[str, list] = {}
    for item in signature_header.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            parts.setdefault(k.strip(), []).append(v.strip())

    timestamps = parts.get("t") or []
    signatures = parts.get("v1") or []
    if not timestamps or not signatures:
        return False
    try:
        ts = int(timestamps[0])
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > tolerance_seconds:
        return False

    signed_payload = f"{ts}.".encode("utf-8") + payload
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
    # Compare bytes: compare_digest raises TypeError on non-ASCII str.
    return any(
        hmac.compare_digest(expected.encode("ascii"), sig.encode("utf-8", "replace"))
        for sig in signatures
    )


def construct_webhook_event(payload: bytes, signature: str) -> Dict[str, Any]:
    """
    Verify signature and parse event JSON.

    Compatible with the billing router. Uses official stripe package when
    available; otherwise HMAC verify + json.loads.
    """
    if not stripe_configured():
        return {"available": False, "reason": stripe_unavailable_detail()}

    secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
    if not secret:
        return {"available": False, "reason": "webhook_secret_missing"}

    try:
        import stripe  # type: ignore

        stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
        try:
            stripe.Webhook.construct_event(payload, signature, secret)
            # Parse ourselves: StripeObject is not a dict in every SDK version.
            return {"available": True, "ok": True, "event": json.loads(payload)}
        except Exception as exc:  # noqa: BLE001
            logger.warning("Stripe webhook verification failed: %s", exc)
            return {"available": True, "ok": False, "reason": "invalid_signature", "error": str(exc)}
    except ImportError:
        pass

    if not verify_webhook_signature(payload, signature, secret=secret):
        return {"available": True, "ok": False, "reason": "invalid_signature"}
    try:
        event = json.loads(payload)
    except Exception as exc:  # noqa: BLE001
        return {"available": True, "ok": False, "reason": "invalid_json", "error": str(exc)}
    return {"available": True, "ok": True, "event": event}


def parse_checkout_completed(event: Any) -> Optional[Dict[str, Any]]:
    """
    Extract entitlement only when Stripe confirms payment/subscription.

    Accepts stripe Event objects or plain dicts.
    """
    if hasattr(event, "type"):
        event_type = event.type
        obj = getattr(getattr(event, "data", None), "object", None)
        if obj is not None and not isinstance(obj, dict):
            obj = {
                "id": getattr(obj, "id", None),
                "payment_status": getattr(obj, "payment_status", None),
                "status": getattr(obj, "status", None),
                "customer": getattr(obj, "customer", None),
                "subscription": getattr(obj, "subscription", None),
                "client_reference_id": getattr(obj, "client_reference_id", None),
                "metadata": dict(getattr(obj, "metadata", None) or {}),
            }
    else:
        event_type = _event_type(event)
        obj = _event_object(event)

    # async_payment_succeeded follows a completed-but-unpaid session (bank debits etc).
    if event_type not in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        return None
    if not isinstance(obj, dict):
        return None

    payment_status = str(obj.get("payment_status") or "").lower()
    status = str(obj.get("status") or "").lower()
    if payment_status not in ("paid", "no_payment_required"):
        return None
    if status and status not in ("complete", "completed"):
        # allow missing status if payment_status is paid
        if status not in ("", "complete", "completed"):
            return None

    metadata = obj.get("metadata") or {}
    workspace_id = metadata.get("workspace_id") or obj.get("client_reference_id")
    if not workspace_id:
        return None

    return {
        "workspace_id": str(workspace_id),
        "stripe_customer_id": obj.get("customer"),
        "stripe_subscription_id": obj.get("subscription"),
        "stripe_session_id": obj.get("id"),
        "status": "active",
        "module_packs": packs_for_price(metadata.get("price_id")),
        **_event_stamp(event),
    }


def allowed_price_ids() -> Set[str]:
    """Prices a checkout may use: STRIPE_PRICE_ID plus the keys of STRIPE_PRICE_PACKS."""
    allowed = set(_price_packs())
    default = os.getenv("STRIPE_PRICE_ID", "").strip()
    if default:
        allowed.add(default)
    return allowed


def _price_packs() -> Dict[str, List[str]]:
    """STRIPE_PRICE_PACKS: JSON object ``{"price_x": ["core_scans", "asm"], ...}``."""
    raw = os.getenv("STRIPE_PRICE_PACKS", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict) or not all(isinstance(v, list) for v in parsed.values()):
            raise ValueError("expected an object of price id -> list of pack names")
    except ValueError as exc:
        logger.error("Ignoring invalid STRIPE_PRICE_PACKS: %s", exc)
        return {}
    return {str(k).strip(): [str(p) for p in v] for k, v in parsed.items() if str(k).strip()}


def packs_for_price(price_id: Optional[str]) -> Dict[str, bool]:
    """Module-pack flags for a price. No price recorded means the default plan;
    a price the server does not know grants nothing."""
    mapping = _price_packs()
    default = os.getenv("STRIPE_PRICE_ID", "").strip()
    if price_id in mapping:
        granted = set(mapping[price_id])
    elif not price_id or price_id == default:
        granted = set(DEFAULT_PACKS)
    else:
        logger.warning("Stripe price %r is not configured; granting no module packs", price_id)
        granted = set()
    return {pack: pack in granted for pack in MODULE_PACKS}


def _event_type(event: Any) -> str:
    return str(event.get("type") or "") if isinstance(event, dict) else ""


def _event_object(event: Any) -> Dict[str, Any]:
    data = event.get("data") if isinstance(event, dict) else None
    obj = data.get("object") if isinstance(data, dict) else None
    return obj if isinstance(obj, dict) else {}


def _event_stamp(event: Any) -> Dict[str, Any]:
    get = event.get if isinstance(event, dict) else lambda key: getattr(event, key, None)
    created = get("created")
    return {
        "event_created": float(created) if isinstance(created, (int, float)) else 0.0,
        "event_id": str(get("id") or ""),
    }


def _stored_packs(row: Dict[str, Any]) -> Dict[str, Any]:
    try:
        value = json.loads(row.get("module_packs_json") or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _supersedes(row: Dict[str, Any], change: Dict[str, Any]) -> bool:
    """Whether an event may replace the stored subscription row (ordering and replays)."""
    last = _stored_packs(row).get(_EVENT_KEY) or {}
    last_created = float(last.get("created") or 0)
    created = float(change.get("event_created") or 0)
    status = change["status"]
    if change.get("event_id") and change["event_id"] == last.get("id"):
        return False
    if row.get("stripe_subscription_id") != change.get("stripe_subscription_id"):
        # Another subscription: only a newer paid checkout replaces it, or a newer
        # cancellation replaces an already cancelled one.
        if created < last_created:
            return False
        return status == "active" or (status == "canceled" and row.get("status") == "canceled")
    if row.get("status") == "canceled":
        return False  # Stripe never revives a cancelled subscription.
    if status == "canceled":
        return True
    if created < last_created:
        return False
    # Same second, order unknown: do not turn access back on.
    if status == "active" and row.get("status") != "active" and created == last_created:
        return False
    # "incomplete" only precedes the first payment.
    return not (status == "incomplete" and row.get("status") == "active")


async def upsert_subscription_entitlement(db: Any, change: Dict[str, Any]) -> bool:
    """Persist a Stripe-confirmed subscription state. False when the event is
    stale, replayed or does not apply to the stored subscription.

    The time of the last applied event is kept inside module_packs_json: the
    updated_at column is single precision on some PostgreSQL installations.
    """
    workspace_id = change["workspace_id"]
    for _ in range(5):  # compare-and-swap against concurrent deliveries
        row = await db.fetchone(
            "SELECT * FROM subscriptions WHERE workspace_id = ?", (workspace_id,)
        )
        if row and not _supersedes(row, change):
            return False
        packs = change.get("module_packs")
        if packs is None:
            same = row and row.get("stripe_subscription_id") == change.get("stripe_subscription_id")
            packs = _stored_packs(row) if same else {}
        packs_json = json.dumps({
            **packs,
            _EVENT_KEY: {"created": change.get("event_created") or 0, "id": change.get("event_id") or ""},
        })
        now = time.time()
        if not row:
            written = await db.execute(
                """
                INSERT INTO subscriptions (
                    workspace_id, stripe_customer_id, stripe_subscription_id,
                    stripe_session_id, status, module_packs_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id) DO NOTHING
                """,
                (
                    workspace_id,
                    change.get("stripe_customer_id"),
                    change.get("stripe_subscription_id"),
                    change.get("stripe_session_id"),
                    change["status"],
                    packs_json,
                    now,
                    now,
                ),
            )
        else:
            written = await db.execute(
                """
                UPDATE subscriptions SET
                    stripe_customer_id = COALESCE(?, stripe_customer_id),
                    stripe_subscription_id = ?,
                    stripe_session_id = COALESCE(?, stripe_session_id),
                    status = ?, module_packs_json = ?, updated_at = ?
                WHERE workspace_id = ? AND status = ? AND COALESCE(module_packs_json, '') = ?
                """,
                (
                    change.get("stripe_customer_id"),
                    change.get("stripe_subscription_id"),
                    change.get("stripe_session_id"),
                    change["status"],
                    packs_json,
                    now,
                    workspace_id,
                    row.get("status"),
                    row.get("module_packs_json") or "",
                ),
            )
        if written.rowcount != 0:
            return True
    raise RuntimeError(f"Could not update subscription for workspace {workspace_id}")


# Stripe subscription status -> stored status.
_SUBSCRIPTION_STATUS = {
    "active": "active",
    "trialing": "active",
    "past_due": "past_due",
    "unpaid": "unpaid",
    "paused": "paused",
    "incomplete": "incomplete",
    "incomplete_expired": "canceled",
    "canceled": "canceled",
}


def _subscription_price(subscription: Dict[str, Any]) -> Optional[str]:
    items = (subscription.get("items") or {}).get("data") or []
    for item in items:
        price = (item or {}).get("price") or {}
        if price.get("id"):
            return str(price["id"])
    return None


def _invoice_subscription(invoice: Dict[str, Any]) -> Optional[str]:
    """``invoice.subscription``, or its newer API location under ``parent``."""
    details = (invoice.get("parent") or {}).get("subscription_details") or {}
    value = invoice.get("subscription") or details.get("subscription")
    if isinstance(value, dict):
        value = value.get("id")
    return str(value) if value else None


async def _row_for_subscription(db: Any, subscription_id: str) -> Optional[Dict[str, Any]]:
    return await db.fetchone(
        "SELECT * FROM subscriptions WHERE stripe_subscription_id = ?", (subscription_id,)
    )


async def _subscription_change(db: Any, event: Any) -> Optional[Dict[str, Any]]:
    """The state change a non-activating event asks for, or None."""
    event_type = _event_type(event)
    obj = _event_object(event)
    stamp = _event_stamp(event)

    if event_type in ("customer.subscription.updated", "customer.subscription.deleted"):
        subscription_id = obj.get("id")
        status = (
            "canceled" if event_type.endswith(".deleted")
            else _SUBSCRIPTION_STATUS.get(str(obj.get("status") or ""))
        )
        if not subscription_id or not status:
            return None
        row = await _row_for_subscription(db, str(subscription_id))
        workspace_id = (row or {}).get("workspace_id")
        if not workspace_id and status == "canceled":
            # Cancelled before its checkout event arrived: record it, so that the
            # late checkout event cannot activate it.
            workspace_id = (obj.get("metadata") or {}).get("workspace_id")
        if not workspace_id:
            return None
        price = _subscription_price(obj)
        return {
            "workspace_id": str(workspace_id),
            "stripe_customer_id": obj.get("customer"),
            "stripe_subscription_id": str(subscription_id),
            "status": status,
            "module_packs": packs_for_price(price) if price else None,
            **stamp,
        }

    if event_type == "invoice.payment_failed":
        subscription_id = _invoice_subscription(obj)
        row = await _row_for_subscription(db, subscription_id) if subscription_id else None
        if not row:
            return None
        return {
            "workspace_id": row["workspace_id"],
            "stripe_subscription_id": subscription_id,
            "status": "past_due",
            **stamp,
        }

    if event_type == "checkout.session.async_payment_failed":
        metadata = obj.get("metadata") or {}
        workspace_id = metadata.get("workspace_id") or obj.get("client_reference_id")
        if not workspace_id or not obj.get("subscription"):
            return None
        row = await _row_for_subscription(db, str(obj["subscription"]))
        if not row or row["workspace_id"] != str(workspace_id):
            return None
        return {
            "workspace_id": str(workspace_id),
            "stripe_subscription_id": str(obj["subscription"]),
            "status": "payment_failed",
            **stamp,
        }

    return None


async def apply_webhook_event(db: Any, event: Any) -> bool:
    """Apply a signature-verified Stripe event. True when the stored state changed."""
    change = parse_checkout_completed(event) or await _subscription_change(db, event)
    if not change:
        return False
    applied = await upsert_subscription_entitlement(db, change)
    if applied:
        logger.info(
            "Subscription for workspace %s is now %s (Stripe event %s)",
            change["workspace_id"], change["status"], change.get("event_id") or "?",
        )
    return applied

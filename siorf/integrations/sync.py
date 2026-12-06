"""Helpers for bidirectional integration sync (Jira / Slack)."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
import uuid
from typing import Any, Dict, Optional, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Map inbound Jira status names → Anaveshak finding lifecycle statuses
JIRA_STATUS_TO_LIFECYCLE = {
    "to do": "open",
    "open": "open",
    "backlog": "open",
    "in progress": "in-progress",
    "in review": "triaged",
    "triaged": "triaged",
    "done": "fixed",
    "closed": "fixed",
    "resolved": "fixed",
    "won't fix": "accepted-risk",
    "wontfix": "accepted-risk",
    "accepted risk": "accepted-risk",
    "false positive": "false-positive",
}

LIFECYCLE_TO_JIRA_STATUS = {
    "open": "To Do",
    "in-progress": "In Progress",
    "triaged": "In Progress",
    "retest-needed": "In Progress",
    "fixed": "Done",
    "verified": "Done",
    "accepted-risk": "Done",
    "false-positive": "Done",
}


def normalize_jira_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Map UI field names onto JIRAIntegration constructor keys."""
    return {
        "jira_url": (config.get("jira_url") or config.get("url") or "").rstrip("/"),
        "jira_email": config.get("jira_email") or config.get("username") or "",
        "jira_api_token": config.get("jira_api_token") or config.get("api_token") or "",
        "jira_project_key": config.get("jira_project_key") or config.get("project_key") or "",
    }


def normalize_slack_config(config: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "webhook_url": config.get("webhook_url") or config.get("url") or "",
        "channel": config.get("channel"),
        "signing_secret": config.get("signing_secret") or "",
    }


def finding_fingerprint(finding: Dict[str, Any], scan_id: Optional[str] = None, finding_index: Optional[int] = None) -> str:
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    existing = finding.get("fingerprint") or lifecycle.get("fingerprint")
    if existing:
        return str(existing)
    parts = [
        str(scan_id or finding.get("scan_id") or ""),
        str(finding_index if finding_index is not None else finding.get("finding_index") or ""),
        str(finding.get("vulnerability") or finding.get("type") or finding.get("title") or ""),
        str(finding.get("endpoint") or finding.get("location") or ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


async def find_integration_link(
    db: Any, *, provider: str, external_id: str, integration_id: Optional[str]
) -> Optional[Any]:
    """The link row owned by this integration, or None."""
    scope = "integration_id = ?" if integration_id is not None else "integration_id IS NULL"
    params = (provider, external_id) + ((integration_id,) if integration_id is not None else ())
    return await db.fetchone(
        f"SELECT * FROM integration_links WHERE provider = ? AND external_id = ? AND {scope} LIMIT 1",
        params,
    )


async def upsert_integration_link(
    db: Any,
    *,
    provider: str,
    external_id: str,
    integration_id: Optional[str] = None,
    finding_fingerprint: Optional[str] = None,
    scan_id: Optional[str] = None,
    finding_index: Optional[int] = None,
    external_url: Optional[str] = None,
    external_status: Optional[str] = None,
    sync_direction: str = "outbound",
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """Create or refresh the link for one external id *of one integration*.

    Ticket keys and thread ids are only unique per remote instance, and each
    workspace has its own integration, so they must never match across them.
    """
    now = time.time()
    existing = await find_integration_link(db, provider=provider, external_id=external_id, integration_id=integration_id)
    meta_json = json.dumps(metadata or {})
    if existing:
        link_id = existing["link_id"]
        await db.execute(
            """
            UPDATE integration_links
            SET integration_id = COALESCE(?, integration_id),
                finding_fingerprint = COALESCE(?, finding_fingerprint),
                scan_id = COALESCE(?, scan_id),
                finding_index = COALESCE(?, finding_index),
                external_url = COALESCE(?, external_url),
                external_status = COALESCE(?, external_status),
                sync_direction = ?,
                last_synced_at = ?,
                metadata_json = ?,
                updated_at = ?
            WHERE link_id = ?
            """,
            (
                integration_id,
                finding_fingerprint,
                scan_id,
                finding_index,
                external_url,
                external_status,
                sync_direction,
                now,
                meta_json,
                now,
                link_id,
            ),
        )
        return link_id

    link_id = str(uuid.uuid4())
    await db.execute(
        """
        INSERT INTO integration_links (
            link_id, integration_id, provider, finding_fingerprint, scan_id, finding_index,
            external_id, external_url, external_status, sync_direction, last_synced_at,
            metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            link_id,
            integration_id,
            provider,
            finding_fingerprint,
            scan_id,
            finding_index,
            external_id,
            external_url,
            external_status,
            sync_direction,
            now,
            meta_json,
            now,
            now,
        ),
    )
    return link_id


def map_jira_status_to_lifecycle(status_name: str) -> Optional[str]:
    if not status_name:
        return None
    return JIRA_STATUS_TO_LIFECYCLE.get(status_name.strip().lower())


def verify_slack_signature(
    signing_secret: str,
    timestamp: str,
    body: bytes,
    signature: str,
    max_age_seconds: int = 60 * 5,
) -> bool:
    if not signing_secret or not timestamp or not signature:
        return False
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if abs(time.time() - ts) > max_age_seconds:
        return False
    base = f"v0:{timestamp}:{body.decode('utf-8')}"
    digest = "v0=" + hmac.new(
        signing_secret.encode("utf-8"),
        base.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(digest, signature)


def verify_jira_webhook_secret(configured_secret: str, provided: Optional[str]) -> bool:
    """Verify the inbound Jira webhook shared secret. Fails closed.

    An unconfigured secret is rejected: an inbound webhook that mutates finding
    status must never be callable anonymously.
    """
    if not configured_secret or not provided:
        return False
    return hmac.compare_digest(configured_secret.encode("utf-8"), provided.encode("utf-8"))


# Config keys that hold secrets. The edit form never receives stored values (list/PUT round-trip),
# so a blank value on update means "keep what is stored", not "erase it".
SECRET_CONFIG_KEYS = frozenset({"api_token", "webhook_secret", "signing_secret", "password", "token", "secret"})
# Per-type key that authenticates INBOUND webhooks.
INBOUND_SECRET_KEY = {"jira": "webhook_secret", "slack": "signing_secret"}


def new_webhook_secret() -> str:
    return secrets.token_urlsafe(32)


SECRET_MASK = "********"
# Connector configurations are free-form, so secrets are recognised by key name (at any depth), not only by the fixed list above. `*_url` / `*_uri` keys are endpoints, except webhook URLs,
# which carry their token in the path.
_SECRET_NAME = re.compile(r"((^|_)pass(wd|phrase)?$|password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|authorization|auth[_-]?header|bearer|cookie|credential|"
                          r"connection[_-]?string|^dsn$|signing[_-]?key|client[_-]?key|webhook[_-]?(url|uri)|integration[_-]?key|routing[_-]?key|^key$|^pat$)", re.I)
_URL_USERINFO = re.compile(r"^([a-z][a-z0-9+.-]*://)[^/@\s]+:[^/@\s]*@", re.I)


def is_secret_key(key: Any) -> bool:
    k = str(key)
    if k in SECRET_CONFIG_KEYS:
        return True
    if re.search(r"_(url|uri|endpoint)$", k, re.I) and not re.search(r"webhook", k, re.I):
        return False
    return bool(_SECRET_NAME.search(k))


def mask_secrets(value: Any, secret: bool = False) -> Any:
    """A copy of a configuration safe to return to a client: every value under a secret key is replaced; credentials embedded in URLs are removed."""
    if isinstance(value, dict):
        return {k: mask_secrets(v, secret or is_secret_key(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_secrets(v, secret) for v in value]
    if secret:
        return SECRET_MASK if value not in (None, "", False) else value
    if isinstance(value, str):
        return _URL_USERINFO.sub(lambda m: m.group(1) + SECRET_MASK + "@", value)
    return value


def secret_values(value: Any, secret: bool = False) -> list:
    """The secret strings inside a configuration (to scrub them out of messages and logs)."""
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in secret_values(v, secret or is_secret_key(k))]
    if isinstance(value, list):
        return [s for v in value for s in secret_values(v, secret)]
    return [value] if secret and isinstance(value, str) and len(value) >= 4 else []


def redact_text(text: str, cfg: Dict[str, Any]) -> str:
    for s in sorted(secret_values(cfg), key=len, reverse=True):
        text = text.replace(s, SECRET_MASK)
    return text


def preserve_secrets(new_cfg: Dict[str, Any], old_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Blank, missing or still-masked secret fields keep the stored value (a client never receives the real one, so sending the mask back must not overwrite it)."""
    return _drop_masks(_restore(dict(new_cfg), old_cfg, False))


def _restore(new: Any, old: Any, secret: bool) -> Any:
    if secret:
        unchanged = new in (None, "", SECRET_MASK) or (isinstance(new, (dict, list)) and new == mask_secrets(old, True))
        return old if unchanged and old else new
    if isinstance(new, dict) and isinstance(old, dict):
        out = {k: _restore(v, old.get(k), is_secret_key(k)) for k, v in new.items()}
        for k, v in old.items():
            if k not in out and is_secret_key(k) and v:
                out[k] = v                                         # a secret the client left out is kept
        return out
    if isinstance(new, list) and isinstance(old, list):
        if new == mask_secrets(old):
            return old
        if len(new) == len(old):
            return [_restore(n, o, False) for n, o in zip(new, old)]
        return new
    if isinstance(old, str) and isinstance(new, str) and new != old and new == mask_secrets(old):
        return old                                                 # an unchanged URL whose embedded credentials were masked
    return new


def _drop_masks(value: Any) -> Any:
    """A mask for which nothing is stored is never saved as if it were a value."""
    if isinstance(value, dict):
        return {k: _drop_masks(v) for k, v in value.items() if v != SECRET_MASK}
    if isinstance(value, list):
        return [_drop_masks(v) for v in value if v != SECRET_MASK]
    return value


ENCRYPTED = "enc:"


def _can_encrypt() -> bool:
    """Only with a real, stable key: the development fallback key changes at every restart and would make stored secrets unreadable."""
    return os.getenv("CREDENTIAL_ENCRYPTION_KEY") not in (None, "", "default-placeholder")


def encrypt_config(value: Any, secret: bool = False) -> Any:
    """A copy of a configuration for STORAGE: secret strings (and URLs with embedded credentials) are Fernet-encrypted. Idempotent."""
    if isinstance(value, dict):
        return {k: encrypt_config(v, secret or is_secret_key(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [encrypt_config(v, secret) for v in value]
    if isinstance(value, str) and value and not value.startswith(ENCRYPTED) and (secret or _URL_USERINFO.search(value)) and _can_encrypt():
        from siorf.utils.credential_crypto import encrypt_credential
        return ENCRYPTED + encrypt_credential(value)
    return value


def decrypt_config(value: Any) -> Any:
    """The usable configuration. Plain values stored before encryption pass through. A value that cannot be decrypted (key changed) is left as stored, so saving the
    integration again never destroys it; the integration then fails to authenticate, and the reason is logged."""
    if isinstance(value, dict):
        return {k: decrypt_config(v) for k, v in value.items()}
    if isinstance(value, list):
        return [decrypt_config(v) for v in value]
    if isinstance(value, str) and value.startswith(ENCRYPTED):
        from siorf.utils.credential_crypto import CredentialEncryptionError, decrypt_credential
        try:
            return decrypt_credential(value[len(ENCRYPTED):])
        except CredentialEncryptionError as exc:
            logging.getLogger(__name__).error("stored integration secret cannot be decrypted: %s", exc)
    return value


def load_config(raw: Optional[str]) -> Dict[str, Any]:
    return decrypt_config(json.loads(raw)) if raw else {}


def dump_config(cfg: Dict[str, Any]) -> str:
    return json.dumps(encrypt_config(cfg))


async def encrypt_stored_integrations(db: Any) -> int:
    """Encrypts secrets of integrations saved before encryption existed. Safe to run at every start."""
    changed = 0
    for row in await db.fetchall("SELECT integration_id, config FROM integrations"):
        if not row["config"]:
            continue
        new = dump_config(json.loads(row["config"]))
        if json.loads(new) != json.loads(row["config"]):
            await db.execute("UPDATE integrations SET config = ? WHERE integration_id = ?", (new, row["integration_id"]))
            changed += 1
    return changed


def inbound_ready(itype: str, cfg: Dict[str, Any]) -> Optional[bool]:
    """True/False for types with an inbound webhook; None when the type has none."""
    key = INBOUND_SECRET_KEY.get(itype)
    return bool(cfg.get(key)) if key else None


def inbound_warnings(itype: str, cfg: Dict[str, Any]) -> list:
    if itype == "slack" and not cfg.get("signing_secret"):
        return ["Inbound Slack events are rejected (401) until the app's Signing Secret is saved. "
                "Copy it from your Slack app: Basic Information > App Credentials > Signing Secret."]
    if itype == "jira" and not cfg.get("webhook_secret"):
        return ["Inbound Jira webhooks are rejected (401) until a webhook secret exists. "
                "Use POST /integrations/{id}/webhook-secret/rotate to generate one."]
    return []


def verify_slack_inbound(
    signing_secret: str,
    timestamp: Optional[str],
    body: bytes,
    signature: Optional[str],
    legacy_token: Optional[str] = None,
) -> bool:
    """Authenticate an inbound Slack event. Fails closed when no secret is configured.

    Accepts Slack's HMAC ``X-Slack-Signature`` (preferred). The legacy body-token
    scheme is still honoured for existing setups, but only against a configured
    secret and with a constant-time compare.
    """
    if not signing_secret:
        return False
    try:
        if verify_slack_signature(signing_secret, timestamp or "", body, signature or ""):
            return True
    except UnicodeDecodeError:
        return False
    if legacy_token:
        return hmac.compare_digest(signing_secret.encode("utf-8"), str(legacy_token).encode("utf-8"))
    return False

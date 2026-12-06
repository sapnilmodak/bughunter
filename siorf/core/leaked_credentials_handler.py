"""
Leaked-credential incident register (defensive, evidence only).

Rules this module enforces by construction:
- A submitted secret is redacted on arrival. Only a masked form and keyed (HMAC) fingerprints are
  stored; the raw value is never persisted, logged, returned or echoed in an error.
- Nothing here validates, replays or signs in with a credential. The module has no network code.
- Every record belongs to one workspace, has a source, a status workflow and a retention period.

Free text (source, service, notes) is scrubbed of the submitted secrets and of recognisable
credential patterns. Pattern redaction is best effort: it cannot recognise an arbitrary password
typed into a note later, except when it matches a secret already registered in the workspace.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import quote, quote_plus, urlsplit, urlunsplit

from siorf.purpleops.telemetry.redact import redact_string
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

CREDENTIAL_TYPES = ("password", "api_key", "access_token", "session_cookie", "private_key",
                    "connection_string", "other")
SEVERITIES = ("critical", "high", "medium", "low")
TRANSITIONS: Dict[str, tuple] = {
    "new": ("triaging", "false_positive"),
    "triaging": ("owner_notified", "false_positive"),
    "owner_notified": ("rotated", "triaging", "false_positive"),
    "rotated": ("closed", "owner_notified"),
    "closed": ("triaging",),
    "false_positive": ("triaging",),
}
STATUSES = tuple(TRANSITIONS)
NOTE_REQUIRED = ("rotated", "closed", "false_positive")

MAX_CREDENTIALS = 50
MIN_SECRET = 4
MAX_SECRET = 16384
MAX_PER_WORKSPACE = 10000
DEFAULT_RETENTION_DAYS = 90
MAX_RETENTION_DAYS = 730
_DAY = 86400

_PUBLIC_PREFIXES = ("github_pat_", "sk_live_", "sk_test_", "glpat-", "xoxb-", "xoxp-", "ghp_", "gho_",
                    "ghs_", "AKIA", "ASIA", "AIza")
_TOKENS = re.compile(
    r"\bA[KS]IA[0-9A-Z]{16}\b|\b(?:gh[pousr]_|github_pat_|glpat-)[A-Za-z0-9_-]{20,}|"
    r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{30,}|"
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
)
# Long unbroken mixed-alphanumeric runs in free text are treated as possible secrets.
_HIGH_ENTROPY = re.compile(r"(?<![A-Za-z0-9+_-])(?=[A-Za-z0-9+_-]*[0-9])(?=[A-Za-z0-9+_-]*[a-z])(?=[A-Za-z0-9+_-]*[A-Z])[A-Za-z0-9+_-]{24,}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MARK = "[REDACTED]"

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS leaked_credential_incidents (
        incident_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        secret_fingerprint TEXT NOT NULL,
        key_id TEXT NOT NULL,
        credential_type TEXT NOT NULL,
        masked_secret TEXT NOT NULL,
        masked_identifier TEXT,
        service TEXT,
        source TEXT NOT NULL,
        source_url TEXT,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        occurrence_count INTEGER NOT NULL,
        retention_days INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL,
        last_seen_at DOUBLE PRECISION NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_lci_dedupe ON leaked_credential_incidents(workspace_id, fingerprint)",
    """
    CREATE TABLE IF NOT EXISTS leaked_credential_events (
        event_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT,
        created_at DOUBLE PRECISION NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_lce_incident ON leaked_credential_events(workspace_id, incident_id, created_at)",
)

_PUBLIC_COLUMNS = ("incident_id", "workspace_id", "credential_type", "masked_secret", "masked_identifier",
                   "service", "source", "source_url", "severity", "status", "occurrence_count",
                   "retention_days", "created_by", "created_at", "updated_at", "last_seen_at", "expires_at")
_SELECT = f"SELECT {', '.join(_PUBLIC_COLUMNS)} FROM leaked_credential_incidents"


class RegisterError(Exception):
    """A refusal whose message is safe to show: it never contains submitted data."""

    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


async def ensure_schema(db: Any) -> None:
    for statement in SCHEMA:
        await db.execute(statement)


def _fingerprint_key() -> bytes:
    secret = os.getenv("CREDENTIAL_ENCRYPTION_KEY", "")
    if not secret or secret == "default-placeholder":
        raise RegisterError(
            "CREDENTIAL_ENCRYPTION_KEY is not configured, so credentials cannot be fingerprinted. "
            "Set it on the server before submitting.", 503)
    return hmac.new(secret.encode("utf-8"), b"siorf.leaked-credentials.fingerprint.v1", hashlib.sha256).digest()


def fingerprinting_available() -> bool:
    try:
        _fingerprint_key()
        return True
    except RegisterError:
        return False


def _hmac(key: bytes, *parts: str) -> str:
    message = b"".join(len(p_bytes).to_bytes(4, "big") + p_bytes
                       for p_bytes in (p.encode("utf-8", "surrogatepass") for p in parts))
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def mask_secret(secret: str, credential_type: str) -> str:
    """Masked display form. Passwords reveal no characters and no exact length."""
    if credential_type == "private_key" or "PRIVATE KEY-----" in secret:
        return "[private key redacted]"
    if credential_type in ("api_key", "access_token") and len(secret) >= 20:
        prefix = next((p for p in _PUBLIC_PREFIXES if secret.startswith(p)), "")
        tail = secret[-4:]
        if tail.isascii() and tail.isprintable() and not any(c.isspace() for c in tail):
            return f"{prefix}********{tail}"
    return "********"


def mask_identifier(identifier: str) -> str:
    if not identifier:
        return ""
    local, at, domain = identifier.rpartition("@")
    if at and local and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", domain):
        return f"{local[0]}***@{domain}"
    return f"{identifier[:2]}***" if len(identifier) > 4 else "***"


def scrub(text: str, secrets: List[str]) -> str:
    """Remove known secrets (plain and URL-encoded) and recognisable credential patterns."""
    forms = set()
    for s in secrets:
        forms.update((s, s.strip(), quote(s, safe=""), quote_plus(s), json.dumps(s)[1:-1]))
        forms.update(line.strip() for line in s.splitlines())
    for form in sorted((f for f in forms if len(f) >= MIN_SECRET), key=len, reverse=True):
        text = re.sub(re.escape(form), MARK, text, flags=re.IGNORECASE)
    text = redact_string(text)[0]
    return _HIGH_ENTROPY.sub(MARK, _TOKENS.sub(MARK, text))


def _field(data: Dict[str, Any], name: str, limit: int, required: bool = False) -> str:
    value = data.get(name)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise RegisterError(f"{name} must be text")
    value = value.strip()
    if required and not value:
        raise RegisterError(f"{name} is required")
    if len(value) > limit:
        raise RegisterError(f"{name} is longer than {limit} characters")
    return value


def _clean(value: str, secrets: List[str]) -> str:
    return scrub(_CONTROL.sub(" ", value), secrets)


def _clean_url(value: str, secrets: List[str]) -> str:
    """Keep scheme, host and path; credentials, query string and fragment are never stored."""
    if not value:
        return ""
    try:
        parts = urlsplit(value)
        scheme_ok = parts.scheme.lower() in ("http", "https") and bool(parts.netloc)
    except ValueError:
        scheme_ok = False
    if not scheme_ok:
        raise RegisterError("source_url must be an http(s) URL")
    netloc = parts.netloc.rsplit("@", 1)[-1]
    url = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    suffix = ("?" + MARK if parts.query else "") + ("#" + MARK if parts.fragment else "")
    return _clean(url, secrets) + suffix


def _retention(value: Any) -> int:
    if value is None:
        return DEFAULT_RETENTION_DAYS
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_RETENTION_DAYS:
        raise RegisterError(f"retention_days must be a whole number from 1 to {MAX_RETENTION_DAYS}")
    return value


def redact_submission(workspace_id: str, payload: Any) -> List[Dict[str, Any]]:
    """Turn a raw submission into storable records. Nothing returned from here contains a raw secret."""
    if not isinstance(payload, dict):
        raise RegisterError("The request body must be a JSON object")
    credentials = payload.get("credentials")
    if not isinstance(credentials, list) or not 1 <= len(credentials) <= MAX_CREDENTIALS:
        raise RegisterError(f"credentials must be a list of 1 to {MAX_CREDENTIALS} entries")
    secrets: List[str] = []
    for n, item in enumerate(credentials, 1):
        secret = item.get("secret") if isinstance(item, dict) else None
        if not isinstance(secret, str) or not MIN_SECRET <= len(secret.strip()) or len(secret) > MAX_SECRET:
            raise RegisterError(f"Entry {n}: secret must be text of {MIN_SECRET} to {MAX_SECRET} characters")
        secrets.append(secret.strip())

    source = _field(payload, "source", 500, required=True)
    source_url = _field(payload, "source_url", 2000)
    severity = _field(payload, "severity", 16) or "high"
    if severity not in SEVERITIES:
        raise RegisterError(f"severity must be one of {', '.join(SEVERITIES)}")
    service = _field(payload, "service", 300)
    retention_days = _retention(payload.get("retention_days"))
    clean_source = _clean(source, secrets)
    clean_url = _clean_url(source_url, secrets)
    clean_service = _clean(service, secrets)

    key = _fingerprint_key()
    key_id = _hmac(key, "key-id")[:12]
    records = []
    for n, (item, secret) in enumerate(zip(credentials, secrets), 1):
        credential_type = _field(item, "type", 32) or "other"
        if credential_type not in CREDENTIAL_TYPES:
            raise RegisterError(f"Entry {n}: type must be one of {', '.join(CREDENTIAL_TYPES)}")
        identifier = _field(item, "identifier", 320)
        masked_identifier = mask_identifier(_clean(identifier, secrets))
        records.append({
            "fingerprint": _hmac(key, "incident", workspace_id, identifier.lower(), clean_service.lower(), secret),
            "secret_fingerprint": _hmac(key, "secret", workspace_id, secret),
            "key_id": key_id,
            "credential_type": credential_type,
            "masked_secret": mask_secret(secret, credential_type),
            "masked_identifier": masked_identifier,
            "service": clean_service,
            "source": clean_source,
            "source_url": clean_url,
            "severity": severity,
            "retention_days": retention_days,
        })
    return records


class LeakedCredentialRegister:
    """Workspace-scoped persistence. Callers must already have authorised the workspace."""

    def __init__(self, db: Any):
        self.db = db

    async def _audit(self, actor: str, action: str, detail: Dict[str, Any]) -> None:
        try:
            await self.db.add_audit(actor, f"leaked_credentials.{action}", detail)
        except Exception as exc:  # noqa: BLE001
            logger.error("Audit write failed for leaked_credentials.%s: %s", action, type(exc).__name__)

    async def _event(self, ws: str, incident_id: str, actor: str, action: str, detail: Dict[str, Any]) -> None:
        await self.db.execute(
            "INSERT INTO leaked_credential_events (event_id, incident_id, workspace_id, actor, action, detail, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (uuid.uuid4().hex, incident_id, ws, actor, action, json.dumps(detail), time.time()))

    async def _delete_rows(self, ws: str, incident_id: str) -> None:
        for table in ("leaked_credential_events", "leaked_credential_incidents"):
            await self.db.execute(f"DELETE FROM {table} WHERE workspace_id = ? AND incident_id = ?", (ws, incident_id))

    async def purge_expired(self, ws: str, now: Optional[float] = None) -> int:
        """Delete records past their retention date. Runs on every register access."""
        await ensure_schema(self.db)
        rows = await self.db.fetchall(
            "SELECT incident_id FROM leaked_credential_incidents WHERE workspace_id = ? AND expires_at <= ?",
            (ws, now if now is not None else time.time()))
        for row in rows:
            await self._delete_rows(ws, row["incident_id"])
        if rows:
            await self._audit("system:retention", "purge",
                              {"workspace_id": ws, "incident_ids": [r["incident_id"] for r in rows]})
        return len(rows)

    async def submit(self, ws: str, actor: str, payload: Any) -> Dict[str, Any]:
        records = redact_submission(ws, payload)
        await self.purge_expired(ws)
        count = await self.db.fetchone(
            "SELECT COUNT(*) AS c FROM leaked_credential_incidents WHERE workspace_id = ?", (ws,))
        if int(count["c"]) + len(records) > MAX_PER_WORKSPACE:
            raise RegisterError(f"The register for this workspace is limited to {MAX_PER_WORKSPACE} incidents", 409)
        results = []
        for record in records:
            now = time.time()
            incident_id = uuid.uuid4().hex
            row = {**record, "incident_id": incident_id, "workspace_id": ws, "status": "new",
                   "occurrence_count": 1, "created_by": actor, "created_at": now, "updated_at": now,
                   "last_seen_at": now, "expires_at": now + record["retention_days"] * _DAY}
            columns = list(row)
            inserted = await self.db.execute(
                f"INSERT INTO leaked_credential_incidents ({', '.join(columns)}) "
                f"VALUES ({', '.join('?' for _ in columns)}) ON CONFLICT (workspace_id, fingerprint) DO NOTHING",
                tuple(row[c] for c in columns))
            duplicate = inserted.rowcount == 0
            if duplicate:
                await self.db.execute(
                    "UPDATE leaked_credential_incidents SET occurrence_count = occurrence_count + 1, "
                    "last_seen_at = ?, updated_at = ? WHERE workspace_id = ? AND fingerprint = ?",
                    (now, now, ws, record["fingerprint"]))
            stored = await self.db.fetchone(
                f"{_SELECT} WHERE workspace_id = ? AND fingerprint = ?", (ws, record["fingerprint"]))
            await self._event(ws, stored["incident_id"], actor, "sighting" if duplicate else "submitted",
                              {"source": record["source"], "source_url": record["source_url"]})
            results.append({"incident_id": stored["incident_id"], "masked_secret": stored["masked_secret"],
                            "masked_identifier": stored["masked_identifier"], "status": stored["status"],
                            "duplicate": duplicate})
        await self._audit(actor, "submit", {"workspace_id": ws, "incident_ids": [r["incident_id"] for r in results],
                                           "duplicates": sum(r["duplicate"] for r in results)})
        duplicates = sum(r["duplicate"] for r in results)
        return {"results": results, "created": len(results) - duplicates, "duplicates": duplicates}

    async def list(self, ws: str, status: Optional[str] = None, q: Optional[str] = None,
                   limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.purge_expired(ws)
        where, params = ["workspace_id = ?"], [ws]
        if status:
            if status not in STATUSES:
                raise RegisterError("Unknown status filter")
            where.append("status = ?")
            params.append(status)
        if q:
            like = "%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(" + " OR ".join(
                f"LOWER(COALESCE({c}, '')) LIKE ? ESCAPE '\\'" for c in ("source", "service", "masked_identifier")) + ")")
            params += [like] * 3
        clause = " WHERE " + " AND ".join(where)
        total = await self.db.fetchone(f"SELECT COUNT(*) AS c FROM leaked_credential_incidents{clause}", tuple(params))
        rows = await self.db.fetchall(
            f"{_SELECT}{clause} ORDER BY created_at DESC, incident_id LIMIT ? OFFSET ?",
            tuple(params) + (limit, offset))
        counts = await self.db.fetchall(
            "SELECT status, COUNT(*) AS c FROM leaked_credential_incidents WHERE workspace_id = ? GROUP BY status", (ws,))
        return {"items": rows, "total": int(total["c"]),
                "counts_by_status": {r["status"]: int(r["c"]) for r in counts}}

    async def _row(self, ws: str, incident_id: str) -> Dict[str, Any]:
        await self.purge_expired(ws)
        row = await self.db.fetchone(f"{_SELECT} WHERE workspace_id = ? AND incident_id = ?", (ws, incident_id))
        if not row:
            raise RegisterError("Incident not found", 404)
        return row

    async def get(self, ws: str, incident_id: str) -> Dict[str, Any]:
        row = await self._row(ws, incident_id)
        events = await self.db.fetchall(
            "SELECT actor, action, detail, created_at FROM leaked_credential_events "
            "WHERE workspace_id = ? AND incident_id = ? ORDER BY created_at DESC LIMIT 200", (ws, incident_id))
        for event in events:
            event["detail"] = json.loads(event["detail"] or "{}")
        events.reverse()
        related = await self.db.fetchone(
            "SELECT COUNT(*) AS c FROM leaked_credential_incidents WHERE workspace_id = ? AND incident_id <> ? "
            "AND secret_fingerprint = (SELECT secret_fingerprint FROM leaked_credential_incidents "
            "WHERE workspace_id = ? AND incident_id = ?)", (ws, incident_id, ws, incident_id))
        return {"incident": row, "events": events, "allowed_transitions": list(TRANSITIONS.get(row["status"], ())),
                "same_secret_incidents": int(related["c"])}

    async def _clean_note(self, ws: str, note: str) -> str:
        """Scrub patterns, then any word that matches a secret already registered in this workspace."""
        note = _clean(note, [])
        try:
            key = _fingerprint_key()
        except RegisterError:
            if note:
                raise
            return note
        known = {r["secret_fingerprint"] for r in await self.db.fetchall(
            "SELECT secret_fingerprint FROM leaked_credential_incidents WHERE workspace_id = ?", (ws,))}
        words = set()
        for word in note.split():
            words.update((word, word.strip("\"'`.,;:()[]{}<>"), word.split("=", 1)[-1], word.split(":", 1)[-1]))
        for word in sorted(words, key=len, reverse=True):
            if len(word) >= MIN_SECRET and _hmac(key, "secret", ws, word) in known:
                note = note.replace(word, MARK)
        return note

    async def set_status(self, ws: str, incident_id: str, actor: str, status: Any, note: Any) -> Dict[str, Any]:
        row = await self._row(ws, incident_id)
        if status not in TRANSITIONS.get(row["status"], ()):
            raise RegisterError(f"Status cannot change from {row['status']} to the requested status", 409)
        note = _field({"note": note}, "note", 2000, required=status in NOTE_REQUIRED)
        note = await self._clean_note(ws, note) if note else ""
        result = await self.db.execute(
            "UPDATE leaked_credential_incidents SET status = ?, updated_at = ? "
            "WHERE workspace_id = ? AND incident_id = ? AND status = ?",
            (status, time.time(), ws, incident_id, row["status"]))
        if result.rowcount == 0:
            raise RegisterError("The incident changed while you were editing it; reload and retry", 409)
        await self._event(ws, incident_id, actor, "status", {"from": row["status"], "to": status, "note": note})
        await self._audit(actor, "status", {"workspace_id": ws, "incident_id": incident_id,
                                           "from": row["status"], "to": status})
        return await self.get(ws, incident_id)

    async def set_retention(self, ws: str, incident_id: str, actor: str, retention_days: Any) -> Dict[str, Any]:
        if retention_days is None:
            raise RegisterError("retention_days is required")
        days = _retention(retention_days)
        row = await self._row(ws, incident_id)
        expires_at = row["created_at"] + days * _DAY
        if expires_at <= time.time():
            raise RegisterError("That retention period has already elapsed; delete the incident instead", 409)
        await self.db.execute(
            "UPDATE leaked_credential_incidents SET retention_days = ?, expires_at = ?, updated_at = ? "
            "WHERE workspace_id = ? AND incident_id = ?", (days, expires_at, time.time(), ws, incident_id))
        await self._event(ws, incident_id, actor, "retention", {"from_days": row["retention_days"], "to_days": days})
        await self._audit(actor, "retention", {"workspace_id": ws, "incident_id": incident_id, "days": days})
        return await self.get(ws, incident_id)

    async def delete(self, ws: str, incident_id: str, actor: str) -> None:
        await self._row(ws, incident_id)
        await self._delete_rows(ws, incident_id)
        await self._audit(actor, "delete", {"workspace_id": ws, "incident_id": incident_id})

    async def report(self, ws: str, incident_id: str, actor: str) -> Dict[str, Any]:
        data = await self.get(ws, incident_id)
        await self._audit(actor, "report", {"workspace_id": ws, "incident_id": incident_id})
        return {"incident_id": incident_id, "markdown": report_markdown(data["incident"], data["events"])}


def _md(value: Any) -> str:
    """One line of inert Markdown."""
    return re.sub(r"([\\`*_\[\]<>#|])", r"\\\1", " ".join(str(value or "").split())) or "Not recorded"


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


def report_markdown(incident: Dict[str, Any], events: List[Dict[str, Any]]) -> str:
    lines = [
        "# Exposed credential report (draft)", "",
        "_Draft only - nothing has been sent to anyone._", "",
        f"- **Reference:** {incident['incident_id']}",
        f"- **Severity:** {_md(incident['severity'])}",
        f"- **Status:** {_md(incident['status'])}",
        f"- **Credential type:** {_md(incident['credential_type'])}",
        f"- **Masked value:** {_md(incident['masked_secret'])}",
        f"- **Account (masked):** {_md(incident['masked_identifier'])}",
        f"- **Affected service:** {_md(incident['service'])}",
        f"- **Source:** {_md(incident['source'])}",
        f"- **Source link:** {_md(incident['source_url'])}",
        f"- **First recorded:** {_when(incident['created_at'])}",
        f"- **Last seen:** {_when(incident['last_seen_at'])} ({incident['occurrence_count']} sighting(s))",
        "", "## Handling",
        "The credential was not validated: no sign-in, API call, data access or MFA test was performed with it. "
        "The raw value is not retained in this register.",
        "", "## Requested actions",
        "1. Revoke or rotate the credential and end active sessions.",
        "2. Review access logs for use since the exposure date.",
        "3. Remove the credential from the source where possible.",
        "", "## Timeline",
    ]
    for event in events:
        detail = event.get("detail") or {}
        if event["action"] == "status":
            text = f"status {detail.get('from')} to {detail.get('to')}"
            if detail.get("note"):
                text += f" - {detail['note']}"
        elif event["action"] == "retention":
            text = f"retention changed to {detail.get('to_days')} days"
        else:
            text = f"{event['action']} from {detail.get('source')}"
        lines.append(f"- {_when(event['created_at'])}: {_md(text)}")
    return "\n".join(lines) + "\n"

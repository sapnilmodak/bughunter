"""
Authorized targets repository - the DB-backed allow-list gating PoC execution.

Nothing in siorf/exploitation/poc_runner.py executes against a target unless
is_authorized() returns True for it. Matching reuses the same domain wildcard
syntax as siorf.utils.scope_validator.ScopeValidator (e.g. "*.example.com")
so operators only need to learn one scope syntax across the codebase.

As of migration 073 a target record also carries governance context (human
name, asset owner + ownership verification, environment, authorization
reference, approved testing scope and assessment categories) and an explicit
approval workflow: register_target() creates a 'pending' record; an Admin/CISO
must approve_target() it before it authorizes anything. Every lifecycle change
is written to the append-only authorized_target_audit table.

Backward compatibility: add_target() keeps its original behaviour and creates an
immediately-approved record (existing callers/tests are unchanged), and
is_authorized()/is_network_authorized() treat a legacy NULL approval_status as
approved, so rows created before 073 keep working.
"""

import ipaddress
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from siorf.utils.scope_validator import ScopeValidator

# Lifecycle states for approval_status.
STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"

ENVIRONMENTS = ("production", "staging", "development", "lab")

# Canonical assessment-category vocabulary. A target record's
# approved_categories is a subset of these slugs; the enforcement service maps
# its operation= value onto this same vocabulary, and the dashboard offers only
# these as choices, so all three layers agree on one set.
ASSESSMENT_CATEGORIES = (
    "recon",          # passive/active discovery, ASM, subdomain/vhost enumeration
    "web_scan",       # web application scanning (non-invasive)
    "network_scan",   # host/port/service network scanning
    "dast",           # authenticated dynamic analysis / crawling
    "exploit",        # active exploitation / PoC execution
    "fuzz",           # fuzzing / input mutation
    "secrets",        # secret probing / credential checks
    "mobile",         # mobile app (APK/IPA) assessment
    "api",            # API security testing
    "cloud",          # cloud posture / CSPM
)


def validate_categories(categories):
    """Return a clean list of valid category slugs, or raise ValueError.

    None/empty means 'no category restriction' and is allowed. Any slug outside
    ASSESSMENT_CATEGORIES is rejected (fail closed) so a scope record can never
    name a category the enforcement layer does not understand."""
    if not categories:
        return []
    out = []
    for c in categories:
        c = str(c).strip()
        if c not in ASSESSMENT_CATEGORIES:
            raise ValueError(
                f"unknown assessment category {c!r}; valid: {', '.join(ASSESSMENT_CATEGORIES)}")
        if c not in out:
            out.append(c)
    return out


def validate_windows(windows):
    """Return a clean list of per-target maintenance windows, or raise ValueError.

    None/empty means 'no per-target window restriction' (the enforcement layer
    then falls back to its global configured freeze window). Each entry must be
    a {start_epoch, end_epoch[, tz]} object with end_epoch > start_epoch. Fails
    closed on malformed input so a scope record can never carry a window the
    enforcement layer cannot evaluate."""
    if not windows:
        return []
    out = []
    for w in windows:
        if not isinstance(w, dict):
            raise ValueError(f"maintenance window must be an object, got {type(w).__name__}")
        try:
            start = float(w["start_epoch"])
            end = float(w["end_epoch"])
        except (KeyError, TypeError, ValueError):
            raise ValueError("maintenance window requires numeric start_epoch and end_epoch")
        if end <= start:
            raise ValueError("maintenance window end_epoch must be after start_epoch")
        entry = {"start_epoch": start, "end_epoch": end}
        tz = w.get("tz")
        if tz is not None:
            entry["tz"] = str(tz)
        out.append(entry)
    return out


class AuthorizedTargetsRepository:
    """Read/write access to authorized_targets."""

    def __init__(self, db):
        self.db = db

    # ------------------------------------------------------------------ audit
    async def _audit(self, target_id: str, event: str, actor: str,
                     detail: Optional[Dict[str, Any]] = None) -> None:
        """Append one row to the governance audit trail. Never raises into the
        caller: the registry write is the authoritative action, the audit is
        best-effort and its failure must not roll back an approval/revocation."""
        try:
            await self.db.execute(
                """
                INSERT INTO authorized_target_audit (target_id, event, actor, at, detail)
                VALUES (?, ?, ?, ?, ?)
                """,
                (target_id, event, actor or "unknown", time.time(),
                 json.dumps(detail or {})),
            )
        except Exception:
            pass

    async def list_audit(self, target_id: str) -> List[Dict[str, Any]]:
        try:
            rows = await self.db.fetchall(
                "SELECT * FROM authorized_target_audit WHERE target_id = ? ORDER BY at DESC",
                (target_id,),
            )
        except Exception:
            return []
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["detail"] = json.loads(d.get("detail") or "{}")
            except Exception:
                d["detail"] = {}
            out.append(d)
        return out

    # --------------------------------------------------------------- creation
    async def add_target(
        self,
        target: str,
        engagement_name: str,
        added_by: str,
        expires_at: Optional[float] = None,
        notes: Optional[str] = None,
        **governance: Any,
    ) -> Dict[str, Any]:
        """Create a target. Backward-compatible: defaults to an APPROVED record
        so existing callers get an immediately-usable target. Extra governance
        fields may be passed through (name, environment, approved_categories,
        etc.). To require the approval workflow instead, use register_target()."""
        return await self._insert(
            target=target, engagement_name=engagement_name, added_by=added_by,
            expires_at=expires_at, notes=notes,
            approval_status=governance.pop("approval_status", STATUS_APPROVED),
            approved_by=governance.pop("approved_by", added_by),
            approved_at=governance.pop("approved_at", time.time()),
            authorized_from=governance.pop("authorized_from", time.time()),
            audit_event="registered_approved",
            **governance,
        )

    async def register_target(
        self,
        target: str,
        engagement_name: str,
        added_by: str,
        *,
        name: Optional[str] = None,
        asset_owner: Optional[str] = None,
        ownership_verified: bool = False,
        ownership_reference: Optional[str] = None,
        environment: Optional[str] = None,
        authorization_reference: Optional[str] = None,
        approved_scope: Optional[str] = None,
        approved_categories: Optional[List[str]] = None,
        workspace_id: Optional[str] = None,
        maintenance_windows: Optional[List[Dict[str, Any]]] = None,
        expires_at: Optional[float] = None,
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Register a target in the PENDING state. It authorizes nothing until an
        Admin/CISO approves it. Validates the environment classification."""
        if environment is not None and environment not in ENVIRONMENTS:
            raise ValueError(f"environment must be one of {ENVIRONMENTS}, got {environment!r}")
        approved_categories = validate_categories(approved_categories)
        maintenance_windows = validate_windows(maintenance_windows)
        return await self._insert(
            target=target, engagement_name=engagement_name, added_by=added_by,
            expires_at=expires_at, notes=notes, name=name or engagement_name,
            asset_owner=asset_owner, ownership_verified=ownership_verified,
            ownership_reference=ownership_reference, environment=environment,
            authorization_reference=authorization_reference,
            approved_scope=approved_scope, approved_categories=approved_categories,
            workspace_id=workspace_id, maintenance_windows=maintenance_windows,
            approval_status=STATUS_PENDING, approved_by=None, approved_at=None,
            authorized_from=None, audit_event="registered",
        )

    async def _insert(self, *, target, engagement_name, added_by, expires_at, notes,
                      approval_status, approved_by=None, approved_at=None,
                      authorized_from=None, audit_event="registered",
                      name=None, asset_owner=None, ownership_verified=False,
                      ownership_reference=None, environment=None,
                      authorization_reference=None, approved_scope=None,
                      approved_categories=None, workspace_id=None,
                      maintenance_windows=None) -> Dict[str, Any]:
        target_id = uuid.uuid4().hex
        added_at = time.time()
        cats_json = json.dumps(list(approved_categories)) if approved_categories else None
        windows_json = json.dumps(validate_windows(maintenance_windows)) if maintenance_windows else None
        await self.db.execute(
            """
            INSERT INTO authorized_targets (
                target_id, target, engagement_name, added_by, added_at,
                expires_at, revoked, notes, name, asset_owner, ownership_verified,
                ownership_reference, environment, authorization_reference,
                approved_scope, approved_categories, approval_status, approved_by,
                approved_at, authorized_from, updated_at, workspace_id,
                maintenance_windows
            ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (target_id, target, engagement_name, added_by, added_at, expires_at,
             notes, name or engagement_name, asset_owner, 1 if ownership_verified else 0,
             ownership_reference, environment, authorization_reference, approved_scope,
             cats_json, approval_status, approved_by, approved_at, authorized_from, added_at,
             workspace_id, windows_json),
        )
        await self._audit(target_id, audit_event, added_by, {
            "target": target, "engagement_name": engagement_name,
            "environment": environment, "approval_status": approval_status,
        })
        return await self.get_target(target_id)

    # ---------------------------------------------------------------- reads
    async def get_target(self, target_id: str) -> Optional[Dict[str, Any]]:
        row = await self.db.fetchone(
            "SELECT * FROM authorized_targets WHERE target_id = ?", (target_id,))
        return self._decode(row) if row else None

    async def list_targets(self, active_only: bool = True,
                           status: Optional[str] = None) -> List[Dict[str, Any]]:
        """active_only=True returns only targets usable for authorization right
        now: non-revoked, non-expired AND approved (or legacy NULL status).
        `status` filters the full list by approval_status for the dashboard."""
        now = time.time()
        if active_only:
            rows = await self.db.fetchall(
                """
                SELECT * FROM authorized_targets
                WHERE revoked = 0
                  AND (expires_at IS NULL OR expires_at > ?)
                  AND (approval_status = 'approved' OR approval_status IS NULL)
                ORDER BY added_at DESC
                """,
                (now,),
            )
        elif status is not None:
            rows = await self.db.fetchall(
                "SELECT * FROM authorized_targets WHERE approval_status = ? ORDER BY added_at DESC",
                (status,),
            )
        else:
            rows = await self.db.fetchall("SELECT * FROM authorized_targets ORDER BY added_at DESC")
        return [self._decode(r) for r in rows]

    # ------------------------------------------------------------- workflow
    async def approve_target(self, target_id: str, approved_by: str,
                             *, authorized_from: Optional[float] = None) -> bool:
        row = await self.db.fetchone(
            "SELECT target_id FROM authorized_targets WHERE target_id = ?", (target_id,))
        if not row:
            return False
        now = time.time()
        await self.db.execute(
            """
            UPDATE authorized_targets
            SET approval_status = 'approved', approved_by = ?, approved_at = ?,
                authorized_from = ?, rejected_reason = NULL, updated_at = ?
            WHERE target_id = ?
            """,
            (approved_by, now, authorized_from if authorized_from is not None else now, now, target_id),
        )
        await self._audit(target_id, "approved", approved_by, {"authorized_from": authorized_from or now})
        return True

    async def reject_target(self, target_id: str, rejected_by: str, reason: str = "") -> bool:
        row = await self.db.fetchone(
            "SELECT target_id FROM authorized_targets WHERE target_id = ?", (target_id,))
        if not row:
            return False
        now = time.time()
        await self.db.execute(
            """
            UPDATE authorized_targets
            SET approval_status = 'rejected', rejected_reason = ?, updated_at = ?
            WHERE target_id = ?
            """,
            (reason, now, target_id),
        )
        await self._audit(target_id, "rejected", rejected_by, {"reason": reason})
        return True

    async def update_target(self, target_id: str, actor: str,
                            fields: Dict[str, Any]) -> bool:
        """Modify governance fields of an existing record (not target/target_id).
        Re-registering scope re-enters the approval workflow if it was approved."""
        allowed = {
            "name", "asset_owner", "ownership_verified", "ownership_reference",
            "environment", "authorization_reference", "approved_scope",
            "approved_categories", "expires_at", "notes", "engagement_name",
            "workspace_id", "maintenance_windows",
        }
        sets, params = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k == "environment" and v is not None and v not in ENVIRONMENTS:
                raise ValueError(f"environment must be one of {ENVIRONMENTS}")
            if k == "approved_categories":
                v = json.dumps(validate_categories(v)) if v else None
            if k == "maintenance_windows":
                v = json.dumps(validate_windows(v)) if v else None
            if k == "ownership_verified":
                v = 1 if v else 0
            sets.append(f"{k} = ?")
            params.append(v)
        if not sets:
            return False
        sets.append("updated_at = ?")
        params.append(time.time())
        params.append(target_id)
        row = await self.db.fetchone(
            "SELECT target_id FROM authorized_targets WHERE target_id = ?", (target_id,))
        if not row:
            return False
        await self.db.execute(
            f"UPDATE authorized_targets SET {', '.join(sets)} WHERE target_id = ?",
            tuple(params),
        )
        await self._audit(target_id, "modified", actor, {"fields": list(fields.keys())})
        return True

    async def set_ownership_verified(self, target_id: str, actor: str,
                                     verified: bool, reference: Optional[str] = None) -> bool:
        return await self.update_target(target_id, actor, {
            "ownership_verified": verified,
            **({"ownership_reference": reference} if reference is not None else {}),
        })

    async def revoke_target(self, target_id: str, revoked_by: str) -> bool:
        row = await self.db.fetchone("SELECT target_id FROM authorized_targets WHERE target_id = ?", (target_id,))
        if not row:
            return False
        await self.db.execute(
            """
            UPDATE authorized_targets
            SET revoked = 1, revoked_at = ?, revoked_by = ?
            WHERE target_id = ?
            """,
            (time.time(), revoked_by, target_id),
        )
        await self._audit(target_id, "revoked", revoked_by, {})
        return True

    # ---------------------------------------------------------- authorization
    async def is_authorized(self, url_or_domain: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Check whether url_or_domain matches an active (non-revoked, non-expired,
        approved) authorized_targets row. This is the sole authority PoCRunner
        consults before any subprocess is spawned.
        """
        domain = self._extract_domain(url_or_domain)
        if not domain:
            return False, None

        active = await self.list_targets(active_only=True)
        if not active:
            return False, None

        validator = ScopeValidator(config={"hackerone_mode": False, "allow_subdomains": True})
        for row in active:
            validator.add_domain(row["target"])
            allowed, _ = validator.validate_domain(domain)
            if allowed:
                return True, row
            # add_domain accumulates across the loop; reset for the next row
            # so each authorized_targets entry is checked independently.
            validator.allowed_domains = []
            validator._compile_patterns()

        return False, None

    async def is_network_authorized(self, cidr_or_ip: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Check whether every address in cidr_or_ip (a bare IP or a CIDR
        range) falls inside an active, approved authorized_targets row whose
        `target` value is itself an IP/CIDR (e.g. "10.0.0.0/24"). Hostname rows
        are never matched here - this is the network-scanning counterpart to
        is_authorized(), used exclusively by siorf/network_discovery.
        """
        try:
            requested = ipaddress.ip_network(str(cidr_or_ip).strip(), strict=False)
        except ValueError:
            return False, None

        active = await self.list_targets(active_only=True)
        for row in active:
            try:
                allowed_network = ipaddress.ip_network(str(row["target"]).strip(), strict=False)
            except ValueError:
                continue
            if requested.version == allowed_network.version and requested.subnet_of(allowed_network):
                return True, row

        return False, None

    @staticmethod
    def is_category_approved(record: Optional[Dict[str, Any]], category: Optional[str]) -> bool:
        """Whether a given assessment category is permitted by a target record.

        Default-allow when the record lists no categories (unconfigured scope)
        or no category is requested, so this does not retroactively block
        existing targets; once a record names categories, only those pass."""
        if not category or not record:
            return True
        cats = record.get("approved_categories")
        if not cats:
            return True
        return category in cats

    # ------------------------------------------------------------------ util
    @staticmethod
    def _extract_domain(url_or_domain: str) -> str:
        """Host a client would connect to, or "" (never authorized) if that is ambiguous."""
        value = (url_or_domain or "").strip()
        # URL parsers disagree about backslashes and embedded whitespace.
        if not value or "\\" in value or any(c.isspace() or ord(c) < 32 for c in value):
            return ""
        try:
            parsed = urlparse(value if "://" in value else f"//{value}")
            # `http://authorized.example:x@other.example/` connects to other.example.
            if "@" in parsed.netloc:
                return ""
            return (parsed.hostname or "").lower()
        except ValueError:
            return ""

    def _decode(self, row: Dict[str, Any]) -> Dict[str, Any]:
        cats = row.get("approved_categories")
        if cats:
            try:
                cats = json.loads(cats)
            except Exception:
                cats = []
        else:
            cats = []
        windows = row.get("maintenance_windows")
        if windows:
            try:
                windows = json.loads(windows)
            except Exception:
                windows = []
        else:
            windows = []
        return {
            "target_id": row["target_id"],
            "target": row["target"],
            "name": row.get("name") or row.get("engagement_name"),
            "engagement_name": row["engagement_name"],
            "added_by": row["added_by"],
            "added_at": row["added_at"],
            "expires_at": row.get("expires_at"),
            "revoked": bool(row.get("revoked")),
            "revoked_at": row.get("revoked_at"),
            "revoked_by": row.get("revoked_by"),
            "notes": row.get("notes"),
            "asset_owner": row.get("asset_owner"),
            "ownership_verified": bool(row.get("ownership_verified")),
            "ownership_reference": row.get("ownership_reference"),
            "environment": row.get("environment"),
            "authorization_reference": row.get("authorization_reference"),
            "approved_scope": row.get("approved_scope"),
            "approved_categories": cats,
            "approval_status": row.get("approval_status") or "approved",
            "approved_by": row.get("approved_by"),
            "approved_at": row.get("approved_at"),
            "authorized_from": row.get("authorized_from"),
            "rejected_reason": row.get("rejected_reason"),
            "updated_at": row.get("updated_at"),
            "workspace_id": row.get("workspace_id"),
            "maintenance_windows": windows,
        }

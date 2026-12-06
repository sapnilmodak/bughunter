"""
Report Service - report templates, ownership and the scheduled-report executor.

Schedules are driven by ScheduleService.execute_due_schedules() (the existing schedule
loop), so they only run while that loop is enabled. Each run re-evaluates the owner's
account, permissions and scan visibility; nothing is run on behalf of a schedule
without a recorded owner. Output is stored for download - it is not emailed.
"""

import base64
import math
import time
import uuid
import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from siorf.api.auth.rbac import Permission, check_permission, get_permissions_for_role
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

REPORT_FORMATS = ("html", "pdf", "json", "markdown")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
TEMPLATE_KEYS = ("severities", "vulnerability_types", "min_confidence", "max_findings", "include_pocs")
RUNS_KEPT_PER_SCHEDULE = 20

# Side tables (portable between SQLite and PostgreSQL). Ownership lives here so the
# existing report_templates / report_schedules tables need no new columns.
SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS report_object_owners (
        object_type TEXT NOT NULL,
        object_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        PRIMARY KEY (object_type, object_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS report_schedule_state (
        schedule_id TEXT PRIMARY KEY,
        next_run DOUBLE PRECISION NOT NULL,
        last_run DOUBLE PRECISION,
        last_status TEXT,
        last_error TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS report_runs (
        run_id TEXT PRIMARY KEY,
        schedule_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        template_id TEXT,
        format TEXT NOT NULL,
        status TEXT NOT NULL,
        error TEXT,
        content TEXT,
        created_at DOUBLE PRECISION NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_report_runs_schedule ON report_runs(schedule_id, created_at)",
)


async def ensure_schema(db: Any) -> None:
    for statement in SCHEMA:
        await db.execute(statement)


def normalize_format(value: Any) -> str:
    fmt = str(value or "").strip().lower()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in REPORT_FORMATS:
        raise ValueError(f"Unsupported report format '{value}'. Supported: {', '.join(REPORT_FORMATS)}")
    return fmt


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

def validate_template_config(config: Any) -> Dict[str, Any]:
    """Return the config if every key is one report generation actually applies; raise ValueError otherwise."""
    if not isinstance(config, dict):
        raise ValueError("template_config must be an object")
    unknown = sorted(set(config) - set(TEMPLATE_KEYS))
    if unknown:
        raise ValueError(
            f"Unsupported template_config key(s): {', '.join(unknown)}. Supported: {', '.join(TEMPLATE_KEYS)}"
        )
    for key in ("severities", "vulnerability_types"):
        if key in config:
            value = config[key]
            if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
                raise ValueError(f"{key} must be a non-empty list of strings")
    if "severities" in config and any(v.lower() not in _SEVERITIES for v in config["severities"]):
        raise ValueError(f"severities must be chosen from {', '.join(_SEVERITIES)}")
    if "min_confidence" in config:
        value = config["min_confidence"]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            raise ValueError("min_confidence must be a number between 0 and 1")
    if "max_findings" in config:
        value = config["max_findings"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("max_findings must be a positive integer")
    if "include_pocs" in config and not isinstance(config["include_pocs"], bool):
        raise ValueError("include_pocs must be true or false")
    return config


def apply_template(findings: List[Dict[str, Any]], config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Select the findings a template asks for (severity order when truncated)."""
    selected = list(findings)
    if "severities" in config:
        wanted = {v.lower() for v in config["severities"]}
        selected = [f for f in selected if str(f.get("severity") or "").lower() in wanted]
    if "vulnerability_types" in config:
        wanted = {v.lower() for v in config["vulnerability_types"]}
        selected = [f for f in selected if str(f.get("vulnerability") or f.get("type") or "").lower() in wanted]
    if "min_confidence" in config:
        floor = float(config["min_confidence"])

        def _passes(finding: Dict[str, Any]) -> bool:
            try:
                value = float(finding.get("confidence"))
            except (TypeError, ValueError):
                return False
            return math.isfinite(value) and value >= floor

        selected = [f for f in selected if _passes(f)]
    if "max_findings" in config:
        rank = {name: i for i, name in enumerate(_SEVERITIES)}
        selected.sort(key=lambda f: rank.get(str(f.get("severity") or "").lower(), len(rank)))
        selected = selected[: config["max_findings"]]
    return selected


async def load_template(db: Any, template_id: str) -> Optional[Dict[str, Any]]:
    """Template with its validated config. Raises ValueError if the stored config cannot be applied."""
    row = await db.fetchone("SELECT * FROM report_templates WHERE template_id = ?", (template_id,))
    if not row:
        return None
    config = json.loads(row["template_config"]) if row["template_config"] else {}
    return {"template_id": template_id, "format": row["format"], "config": validate_template_config(config)}


# ---------------------------------------------------------------------------
# Ownership
# ---------------------------------------------------------------------------

async def set_owner(db: Any, object_type: str, object_id: str, owner_id: str) -> None:
    await db.execute(
        "INSERT INTO report_object_owners (object_type, object_id, owner_id) VALUES (?, ?, ?)",
        (object_type, object_id, str(owner_id)),
    )


async def owners_of(db: Any, object_type: str) -> Dict[str, str]:
    rows = await db.fetchall(
        "SELECT object_id, owner_id FROM report_object_owners WHERE object_type = ?", (object_type,)
    )
    return {r["object_id"]: r["owner_id"] for r in rows}


async def owner_of(db: Any, object_type: str, object_id: str) -> Optional[str]:
    row = await db.fetchone(
        "SELECT owner_id FROM report_object_owners WHERE object_type = ? AND object_id = ?",
        (object_type, object_id),
    )
    return row["owner_id"] if row else None


def is_system_admin(user: Dict[str, Any]) -> bool:
    return Permission.SYSTEM_ADMIN.value in [str(p) for p in user.get("permissions", [])]


def can_manage(owner_id: Optional[str], user: Dict[str, Any]) -> bool:
    """Owner or system:admin. Objects without a recorded owner are admin-only."""
    return is_system_admin(user) or (owner_id is not None and owner_id == str(user.get("user_id")))


async def delete_object(db: Any, object_type: str, object_id: str) -> None:
    await db.execute(
        "DELETE FROM report_object_owners WHERE object_type = ? AND object_id = ?", (object_type, object_id)
    )
    if object_type == "schedule":
        await db.execute("DELETE FROM report_schedule_state WHERE schedule_id = ?", (object_id,))
        await db.execute("DELETE FROM report_runs WHERE schedule_id = ?", (object_id,))


# ---------------------------------------------------------------------------
# Schedules
# ---------------------------------------------------------------------------

def next_run_after(cron_expression: str, timestamp: float) -> float:
    """Next fire time for a 5-field cron expression. Raises ValueError if invalid or unavailable."""
    try:
        from croniter import croniter
    except ImportError:
        raise ValueError("croniter not available")
    if len(str(cron_expression).split()) != 5:
        raise ValueError("Invalid cron expression: expected 5 fields")
    try:
        return croniter(cron_expression, datetime.fromtimestamp(timestamp)).get_next(datetime).timestamp()
    except Exception as exc:
        raise ValueError(f"Invalid cron expression: {exc}")


class ReportRunDenied(PermissionError):
    """A scheduled report may not be produced for its owner."""


async def _runner(db: Any, owner_id: Optional[str]) -> Dict[str, Any]:
    """The owner as they are NOW: must exist, be active and still hold reports:generate."""
    if not owner_id:
        raise ReportRunDenied("the schedule has no recorded owner")
    row = await db.fetchone("SELECT username, role, active FROM users WHERE user_id = ?", (owner_id,))
    if not row or not row["active"]:
        raise ReportRunDenied("the schedule owner no longer exists or is disabled")
    role = str(row["role"]).lower()
    permissions = [p.value for p in get_permissions_for_role(role)]
    if not check_permission(permissions, Permission.REPORTS_GENERATE):
        raise ReportRunDenied("the schedule owner no longer has reports:generate")
    return {"user_id": owner_id, "username": row["username"], "role": role, "permissions": permissions}


async def _produce(db: Any, scan_service: Any, schedule: Dict[str, Any], owner_id: Optional[str]) -> bytes:
    user = await _runner(db, owner_id)
    scan_id = schedule.get("scan_id")
    if not scan_id or not await scan_service.get_scan(scan_id, requesting_user=user):
        raise ReportRunDenied("the scan no longer exists or is not visible to the schedule owner")
    template = None
    if schedule.get("template_id"):
        template = await load_template(db, schedule["template_id"])
        if template is None:
            raise ReportRunDenied("the schedule's template no longer exists")
    content, _media_type, _ext = await scan_service.generate_report_download(
        scan_id,
        normalize_format(schedule["format"]),
        requesting_user=user,
        template=template["config"] if template else None,
    )
    return content


async def execute_due_report_schedules(db: Any, scan_service: Any, now: Optional[float] = None) -> List[Dict[str, Any]]:
    """Run every enabled, owned report schedule that is due. Returns one entry per run attempted."""
    await ensure_schema(db)
    now = time.time() if now is None else now
    due = await db.fetchall(
        """
        SELECT s.schedule_id, s.scan_id, s.template_id, s.schedule, s.format, st.next_run AS next_run
        FROM report_schedules s JOIN report_schedule_state st ON st.schedule_id = s.schedule_id
        WHERE s.enabled = 1 AND st.next_run <= ?
        """,
        (now,),
    )
    executed: List[Dict[str, Any]] = []
    for schedule in due:
        schedule_id = schedule["schedule_id"]
        try:
            following = next_run_after(schedule["schedule"], now)
            # Claim the slot first so concurrent workers cannot run it twice.
            claim = await db.execute(
                "UPDATE report_schedule_state SET next_run = ?, last_run = ? WHERE schedule_id = ? AND next_run = ?",
                (following, now, schedule_id, schedule["next_run"]),
            )
            if claim.rowcount == 0:
                continue
            owner_id = await owner_of(db, "schedule", schedule_id)
            status, error, content = "completed", None, None
            try:
                content = base64.b64encode(await _produce(db, scan_service, schedule, owner_id)).decode("ascii")
            except ReportRunDenied as exc:
                status, error = "denied", str(exc)
                logger.warning(f"Report schedule {schedule_id} not run: {exc}")
            except Exception as exc:  # noqa: BLE001
                status, error = "failed", "Report generation failed. Please check logs."
                logger.error(f"Report schedule {schedule_id} failed: {exc}", exc_info=True)

            run_id = str(uuid.uuid4())
            await db.execute(
                """
                INSERT INTO report_runs (
                    run_id, schedule_id, owner_id, scan_id, template_id, format, status, error, content, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, schedule_id, owner_id or "", schedule["scan_id"] or "", schedule["template_id"],
                    schedule["format"], status, error, content, now,
                ),
            )
            await db.execute(
                "UPDATE report_schedule_state SET last_status = ?, last_error = ? WHERE schedule_id = ?",
                (status, error, schedule_id),
            )
            await db.execute(
                """
                DELETE FROM report_runs WHERE schedule_id = ? AND run_id NOT IN (
                    SELECT run_id FROM report_runs WHERE schedule_id = ? ORDER BY created_at DESC LIMIT ?
                )
                """,
                (schedule_id, schedule_id, RUNS_KEPT_PER_SCHEDULE),
            )
            executed.append({
                "schedule_id": schedule_id, "schedule_type": "report",
                "run_id": run_id if status == "completed" else None, "status": status,
            })
        except Exception as exc:  # noqa: BLE001
            logger.error(f"Failed to execute report schedule {schedule_id}: {exc}", exc_info=True)
    return executed

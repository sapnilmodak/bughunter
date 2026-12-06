"""
Change monitoring over recorded Attack Surface Management data.

A monitor belongs to one workspace and watches one ASM root target. Each run reads what recon has
already recorded (through ASMService), stores a snapshot, diffs it against the monitor's previous
snapshot, checks the new figures against the monitor's own history and raises alerts. Nothing here
contacts a target: if recon has recorded nothing new, a run records nothing new.

Runs happen on demand, or on an interval driven by the existing schedule loop
(ScheduleService.execute_due_schedules -> execute_due_monitors). Tables are created on demand and
work on SQLite and PostgreSQL.
"""

import hashlib
import json
import statistics
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.api.auth.rbac import Permission, check_permission, get_permissions_for_role
from siorf.api.services.asm_service import ASMService
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

SOURCE_TABLE = "asm_assets"
MAX_ASSETS = 5000
MAX_MONITORS_PER_WORKSPACE = 50
MIN_INTERVAL_SECONDS = 300
MAX_INTERVAL_SECONDS = 30 * 86400
SNAPSHOTS_KEPT = 100
ALERTS_KEPT = 1000
MAX_DIFF_ENTRIES = 500
MAX_ALERTS_PER_RUN = 50
MAX_DUE_PER_TICK = 20
ANOMALY_MIN_HISTORY = 5
ANOMALY_WINDOW = 30
ANOMALY_Z = 3.0
# metric -> smallest absolute change from the historical mean that can count as an anomaly
ANOMALY_METRICS = {"total_assets": 3, "services": 3, "high_risk_assets": 2, "max_risk": 15}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TRACKED_FIELDS = ("severity", "risk_score", "status_code", "service_guess")

_TS = "DOUBLE PRECISION"
SCHEMA = (
    f"""CREATE TABLE IF NOT EXISTS ri_monitors (
        monitor_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, root_target TEXT NOT NULL,
        interval_seconds INTEGER, next_run {_TS}, created_by TEXT NOT NULL, created_at {_TS} NOT NULL,
        updated_at {_TS} NOT NULL, last_run {_TS}, last_status TEXT, last_detail TEXT,
        UNIQUE (workspace_id, root_target))""",
    f"""CREATE TABLE IF NOT EXISTS ri_snapshots (
        snapshot_id TEXT PRIMARY KEY, monitor_id TEXT NOT NULL, workspace_id TEXT NOT NULL, seq INTEGER NOT NULL,
        source_snapshot_id TEXT NOT NULL, source_recorded_at {_TS} NOT NULL, state_hash TEXT NOT NULL,
        asset_count INTEGER NOT NULL, metrics TEXT NOT NULL, state TEXT, diff TEXT, added_count INTEGER NOT NULL,
        removed_count INTEGER NOT NULL, changed_count INTEGER NOT NULL, anomalies TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at {_TS} NOT NULL, UNIQUE (monitor_id, seq))""",
    f"""CREATE TABLE IF NOT EXISTS ri_alerts (
        alert_id TEXT PRIMARY KEY, monitor_id TEXT NOT NULL, workspace_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
        alert_type TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT, status TEXT NOT NULL,
        created_at {_TS} NOT NULL, acknowledged_by TEXT, acknowledged_at {_TS})""",
    "CREATE INDEX IF NOT EXISTS idx_ri_monitors_due ON ri_monitors(next_run)",
    "CREATE INDEX IF NOT EXISTS idx_ri_alerts_ws ON ri_alerts(workspace_id, status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_ri_alerts_monitor ON ri_alerts(monitor_id, created_at)",
)


class MonitorError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------

def build_state(assets: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Reduce ASM assets to the fields that count as a change. Timestamps and scan ids are ignored."""
    state: Dict[str, Dict[str, Any]] = {}
    for asset in assets:
        evidence = asset.get("evidence") or {}
        metadata = asset.get("metadata") or {}
        entry = {
            "asset_type": asset["asset_type"],
            "value": asset["value"],
            "severity": asset.get("severity"),
            "risk_score": asset.get("risk_score"),
            "status_code": evidence.get("status_code"),
            "service_guess": evidence.get("service_guess") or metadata.get("service_guess"),
        }
        state[f"{entry['asset_type']}|{entry['value']}"] = entry
    return state


def state_hash(state: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def diff_states(previous: Dict[str, Dict[str, Any]], current: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    def order(entry):
        return (-SEVERITY_RANK.get(entry.get("severity"), 0), entry["asset_type"], entry["value"])

    added = sorted((current[k] for k in current.keys() - previous.keys()), key=order)
    removed = sorted((previous[k] for k in previous.keys() - current.keys()), key=order)
    changed = []
    for key in current.keys() & previous.keys():
        fields = {
            name: {"previous": previous[key].get(name), "current": current[key].get(name)}
            for name in TRACKED_FIELDS
            if previous[key].get(name) != current[key].get(name)
        }
        if fields:
            changed.append({**current[key], "changes": fields})
    changed.sort(key=order)
    return {"added": added, "removed": removed, "changed": changed}


def compute_metrics(state: Dict[str, Dict[str, Any]]) -> Dict[str, int]:
    entries = list(state.values())
    return {
        "total_assets": len(entries),
        "services": sum(1 for e in entries if e["asset_type"] == "service"),
        "high_risk_assets": sum(1 for e in entries if SEVERITY_RANK.get(e.get("severity"), 0) >= 3),
        "max_risk": max((int(e.get("risk_score") or 0) for e in entries), default=0),
    }


def detect_anomalies(current: Dict[str, float], history: List[Dict[str, float]]) -> Dict[str, Any]:
    """Compare the current metrics with earlier snapshots of the same monitor (current one excluded).

    A metric is anomalous when it differs from the historical mean by at least its minimum delta
    and either the history never varied or the difference is ANOMALY_Z standard deviations or more.
    """
    history = history[-ANOMALY_WINDOW:]
    result = {
        "status": "evaluated" if len(history) >= ANOMALY_MIN_HISTORY else "insufficient_history",
        "history_points": len(history),
        "required_points": ANOMALY_MIN_HISTORY,
        "findings": [],
    }
    if result["status"] != "evaluated":
        return result
    for metric, minimum_delta in ANOMALY_METRICS.items():
        values = [float(point[metric]) for point in history if metric in point]
        if metric not in current or len(values) < ANOMALY_MIN_HISTORY:
            continue
        mean = statistics.fmean(values)
        deviation = statistics.pstdev(values)
        delta = float(current[metric]) - mean
        if abs(delta) < minimum_delta:
            continue
        z_score = delta / deviation if deviation > 0 else None
        if z_score is None or abs(z_score) >= ANOMALY_Z:
            result["findings"].append({
                "metric": metric,
                "current": current[metric],
                "mean": round(mean, 2),
                "stddev": round(deviation, 2),
                "z_score": None if z_score is None else round(z_score, 2),
            })
    return result


def build_alerts(diff: Dict[str, Any], anomalies: Dict[str, Any]) -> List[Dict[str, str]]:
    individual: List[Dict[str, str]] = []
    for entry in diff["added"]:
        if SEVERITY_RANK.get(entry.get("severity"), 0) >= 3:
            individual.append({
                "alert_type": "new_exposure", "severity": entry["severity"],
                "title": f"New {entry['severity']} {entry['asset_type']}",
                "detail": f"{entry['value']} (risk {entry['risk_score']}) appeared since the previous snapshot.",
            })
    for entry in diff["changed"]:
        severity = entry["changes"].get("severity")
        if not severity:
            continue
        before, after = SEVERITY_RANK.get(severity["previous"], 0), SEVERITY_RANK.get(severity["current"], 0)
        if after > before and after >= 3:
            individual.append({
                "alert_type": "severity_escalation", "severity": severity["current"],
                "title": f"Severity raised to {severity['current']}",
                "detail": f"{entry['asset_type']} {entry['value']}: {severity['previous']} -> {severity['current']}.",
            })
    for finding in anomalies.get("findings", []):
        spread = "history was constant" if finding["z_score"] is None else f"z-score {finding['z_score']}"
        individual.append({
            "alert_type": "anomaly", "severity": "medium",
            "title": f"Unusual {finding['metric'].replace('_', ' ')}",
            "detail": f"Now {finding['current']}, historical mean {finding['mean']} ({spread}).",
        })
    individual.sort(key=lambda a: -SEVERITY_RANK.get(a["severity"], 0))

    counts = {name: len(diff[name]) for name in ("added", "removed", "changed")}
    if not any(counts.values()):
        return individual[:MAX_ALERTS_PER_RUN]
    omitted = max(0, len(individual) - (MAX_ALERTS_PER_RUN - 1))
    detail = f"{counts['added']} added, {counts['removed']} removed, {counts['changed']} changed."
    if omitted:
        detail += f" {omitted} further alerts were not listed individually; see the snapshot diff."
    summary = {"alert_type": "surface_changed", "severity": "info", "title": "Attack surface changed", "detail": detail}
    return [summary] + individual[: MAX_ALERTS_PER_RUN - 1]


# ---------------------------------------------------------------------------
# Persistence and runs
# ---------------------------------------------------------------------------

class _MonitorView:
    """The ASM rows a monitor of ``workspace_id`` run by ``actor`` may compare: the workspace's and
    the actor's own. Rows recorded before ASM data had an owner are never read here; a platform
    administrator assigns them to a workspace first (POST /api/v1/asm/legacy/assign)."""

    def __init__(self, workspace_id: str, actor: str):
        self.workspace_id, self.actor = workspace_id, actor

    def sql(self, owner_column: str = "owner_user_id"):
        return (
            [f"(tenant_workspace_id = ? OR (tenant_workspace_id IS NULL AND {owner_column} = ?))"],
            [self.workspace_id, self.actor],
        )


class RealTimeIntelligence:
    """Workspace-scoped monitors. Callers must already have checked workspace membership."""

    def __init__(self, db: Any, asm_service: Optional[ASMService] = None):
        self.db = db
        self.asm = asm_service or ASMService(db)
        self._ready = False

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for statement in SCHEMA:
            await self.db.execute(statement)
        self._ready = True

    async def require_source_access(self, workspace_id: str) -> None:
        """ASM tables carry no workspace. Honour the recorded tenancy policy (intelligence governance): once
        asm_assets is assigned to a workspace, no other workspace may read it."""
        try:
            row = await self.db.fetchone(
                "SELECT workspace_id FROM ic_source_assignments WHERE source_table = ?", (SOURCE_TABLE,)
            )
        except Exception as exc:
            message = str(exc).lower()
            if "no such table" in message or "does not exist" in message:
                return  # no assignment has ever been possible on this installation
            raise
        if row and row["workspace_id"] != workspace_id:
            raise MonitorError(403, "ASM data is assigned to another workspace")

    async def require_workspace(self, workspace_id: str) -> None:
        if not await self.db.fetchone("SELECT 1 AS x FROM workspaces WHERE workspace_id = ?", (workspace_id,)):
            raise MonitorError(404, "Workspace not found")

    async def list_roots(self, workspace_id: str, actor: str) -> List[Dict[str, Any]]:
        """Root targets that have at least one recorded ASM ingest."""
        await self.require_source_access(workspace_id)
        await self.asm.list_snapshots(limit=1)  # creates the ASM tables on a fresh installation
        rows = await self.db.fetchall(
            "SELECT root_target, MAX(created_at) AS last_recorded_at FROM asm_snapshots "
            "WHERE tenant_workspace_id = ? OR (tenant_workspace_id IS NULL AND owner_user_id = ?) "
            "GROUP BY root_target ORDER BY root_target LIMIT 1000",
            (workspace_id, actor),
        )
        return [dict(row) for row in rows]

    async def read_observation(self, root_target: str, workspace_id: str, actor: str) -> Dict[str, Any]:
        """The current recorded ASM picture of a root target."""
        view = _MonitorView(workspace_id, actor)
        latest = await self.asm.list_snapshots(root_target=root_target, limit=1, access=view)
        if not latest:
            raise MonitorError(409, "ASM has no recorded data for this root target; run or ingest a recon scan first")
        page = await self.asm.list_assets(
            root_target=root_target, status="active", limit=MAX_ASSETS, offset=0, access=view
        )
        if page["total"] > MAX_ASSETS:
            raise MonitorError(
                409, f"This root target has {page['total']} active assets; monitoring compares at most {MAX_ASSETS}"
            )
        recorded_at = float(latest[0]["created_at"])
        if any(float(a.get("updated_at") or 0) > recorded_at for a in page["items"]):
            raise MonitorError(409, "An ASM ingest for this root target is in progress or did not finish")
        return {
            "state": build_state(page["items"]),
            "source_snapshot_id": latest[0]["snapshot_id"],
            "source_recorded_at": recorded_at,
        }

    # ------------------------------------------------------------------ monitors
    @staticmethod
    def _interval(value: Optional[int]) -> Optional[int]:
        if value is None:
            return None
        if not MIN_INTERVAL_SECONDS <= int(value) <= MAX_INTERVAL_SECONDS:
            raise MonitorError(
                422, f"interval_seconds must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS}"
            )
        return int(value)

    async def get_monitor(self, workspace_id: str, monitor_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        row = await self.db.fetchone(
            "SELECT * FROM ri_monitors WHERE monitor_id = ? AND workspace_id = ?", (monitor_id, workspace_id)
        )
        if not row:
            raise MonitorError(404, "Monitor not found")
        return dict(row)

    async def create_monitor(
        self, workspace_id: str, root_target: str, interval_seconds: Optional[int], actor: str
    ) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.require_workspace(workspace_id)
        await self.require_source_access(workspace_id)
        interval = self._interval(interval_seconds)
        root = self.asm._normalize_root(root_target or "")
        if not root or len(root) > 253 or any(c.isspace() for c in root):
            raise MonitorError(422, "root_target is not a valid host or domain")
        view = _MonitorView(workspace_id, actor)
        if not await self.asm.list_snapshots(root_target=root, limit=1, access=view):
            raise MonitorError(409, "ASM has no recorded data for this root target; run or ingest a recon scan first")
        count = await self.db.fetchone("SELECT COUNT(*) AS c FROM ri_monitors WHERE workspace_id = ?", (workspace_id,))
        if int(count["c"]) >= MAX_MONITORS_PER_WORKSPACE:
            raise MonitorError(409, f"A workspace can have at most {MAX_MONITORS_PER_WORKSPACE} monitors")
        monitor_id, now = str(uuid.uuid4()), time.time()
        result = await self.db.execute(
            "INSERT INTO ri_monitors (monitor_id, workspace_id, root_target, interval_seconds, next_run, created_by, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (workspace_id, root_target) DO NOTHING",
            (monitor_id, workspace_id, root, interval, now if interval else None, actor, now, now),
        )
        if result.rowcount == 0:
            raise MonitorError(409, "This workspace already monitors that root target")
        return await self.get_monitor(workspace_id, monitor_id)

    async def list_monitors(self, workspace_id: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        monitors = [dict(r) for r in await self.db.fetchall(
            "SELECT * FROM ri_monitors WHERE workspace_id = ? ORDER BY root_target", (workspace_id,)
        )]
        open_rows = await self.db.fetchall(
            "SELECT monitor_id, COUNT(*) AS c FROM ri_alerts WHERE workspace_id = ? AND status = 'open' "
            "GROUP BY monitor_id", (workspace_id,)
        )
        open_alerts = {r["monitor_id"]: int(r["c"]) for r in open_rows}
        return [{**m, "open_alerts": open_alerts.get(m["monitor_id"], 0)} for m in monitors]

    async def set_schedule(
        self, workspace_id: str, monitor_id: str, interval_seconds: Optional[int], actor: str
    ) -> Dict[str, Any]:
        """Set or clear the interval. The person who sets a schedule becomes the account it runs as."""
        await self.get_monitor(workspace_id, monitor_id)
        interval = self._interval(interval_seconds)
        now = time.time()
        await self.db.execute(
            "UPDATE ri_monitors SET interval_seconds = ?, next_run = ?, created_by = ?, updated_at = ? "
            "WHERE monitor_id = ? AND workspace_id = ?",
            (interval, now + interval if interval else None, actor, now, monitor_id, workspace_id),
        )
        return await self.get_monitor(workspace_id, monitor_id)

    async def delete_monitor(self, workspace_id: str, monitor_id: str) -> None:
        await self.get_monitor(workspace_id, monitor_id)
        for table in ("ri_alerts", "ri_snapshots", "ri_monitors"):
            await self.db.execute(
                f"DELETE FROM {table} WHERE monitor_id = ? AND workspace_id = ?", (monitor_id, workspace_id)
            )

    async def _mark(self, monitor_id: str, at: float, status: str, detail: Optional[str]) -> None:
        await self.db.execute(
            "UPDATE ri_monitors SET last_run = ?, last_status = ?, last_detail = ? WHERE monitor_id = ?",
            (at, status, detail, monitor_id),
        )

    # ------------------------------------------------------------------ run
    async def run(self, workspace_id: str, monitor_id: str, actor: str, now: Optional[float] = None) -> Dict[str, Any]:
        monitor = await self.get_monitor(workspace_id, monitor_id)
        await self.require_source_access(workspace_id)
        now = time.time() if now is None else now
        observation = await self.read_observation(monitor["root_target"], workspace_id, actor)
        state = observation["state"]
        digest = state_hash(state)
        previous = await self.db.fetchone(
            "SELECT * FROM ri_snapshots WHERE monitor_id = ? ORDER BY seq DESC LIMIT 1", (monitor_id,)
        )
        if (previous and previous["state_hash"] == digest
                and previous["source_snapshot_id"] == observation["source_snapshot_id"]):
            await self._mark(monitor_id, now, "no_new_data", "ASM has recorded nothing since the previous snapshot")
            return {"outcome": "no_new_data", "snapshot_id": previous["snapshot_id"], "alerts_created": 0}

        metrics = compute_metrics(state)
        if previous:
            diff = diff_states(json.loads(previous["state"]), state)
            earlier = await self.db.fetchall(
                "SELECT metrics FROM ri_snapshots WHERE monitor_id = ? ORDER BY seq DESC LIMIT ?",
                (monitor_id, ANOMALY_WINDOW),
            )
            anomalies = detect_anomalies(metrics, [json.loads(r["metrics"]) for r in reversed(earlier)])
            alerts = build_alerts(diff, anomalies)
            outcome, seq = "compared", int(previous["seq"]) + 1
        else:
            diff = {"added": [], "removed": [], "changed": []}
            anomalies, alerts = detect_anomalies(metrics, []), []
            outcome, seq = "baseline", 1

        counts = {name: len(diff[name]) for name in ("added", "removed", "changed")}
        stored_diff = {name: diff[name][:MAX_DIFF_ENTRIES] for name in counts}
        stored_diff["truncated"] = any(n > MAX_DIFF_ENTRIES for n in counts.values())
        snapshot_id = str(uuid.uuid4())
        # UNIQUE(monitor_id, seq): of two concurrent runs only one can follow the same predecessor.
        inserted = await self.db.execute(
            "INSERT INTO ri_snapshots (snapshot_id, monitor_id, workspace_id, seq, source_snapshot_id, "
            "source_recorded_at, state_hash, asset_count, metrics, state, diff, added_count, removed_count, "
            "changed_count, anomalies, created_by, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (monitor_id, seq) DO NOTHING",
            (snapshot_id, monitor_id, workspace_id, seq, observation["source_snapshot_id"],
             observation["source_recorded_at"], digest, len(state), json.dumps(metrics),
             json.dumps(state, default=str), json.dumps(stored_diff, default=str), counts["added"],
             counts["removed"], counts["changed"], json.dumps(anomalies), actor, now),
        )
        if inserted.rowcount == 0:
            raise MonitorError(409, "Another run of this monitor finished first")
        for alert in alerts:
            await self.db.execute(
                "INSERT INTO ri_alerts (alert_id, monitor_id, workspace_id, snapshot_id, alert_type, severity, "
                "title, detail, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)",
                (str(uuid.uuid4()), monitor_id, workspace_id, snapshot_id, alert["alert_type"], alert["severity"],
                 alert["title"], alert["detail"], now),
            )
        # Only the newest snapshot needs its full state; older ones keep metrics and diff.
        await self.db.execute(
            "UPDATE ri_snapshots SET state = NULL WHERE monitor_id = ? AND seq < ?", (monitor_id, seq)
        )
        await self.db.execute(
            "DELETE FROM ri_snapshots WHERE monitor_id = ? AND seq <= ?", (monitor_id, seq - SNAPSHOTS_KEPT)
        )
        await self.db.execute(
            "DELETE FROM ri_alerts WHERE monitor_id = ? AND alert_id NOT IN "
            "(SELECT alert_id FROM ri_alerts WHERE monitor_id = ? ORDER BY created_at DESC, alert_id LIMIT ?)",
            (monitor_id, monitor_id, ALERTS_KEPT),
        )
        await self._mark(monitor_id, now, outcome, None)
        return {"outcome": outcome, "snapshot_id": snapshot_id, "alerts_created": len(alerts),
                "counts": counts, "metrics": metrics, "anomalies": anomalies}

    # ------------------------------------------------------------------ reads
    @staticmethod
    def _decode_snapshot(row: Dict[str, Any], with_diff: bool) -> Dict[str, Any]:
        snapshot = {k: v for k, v in dict(row).items() if k not in ("state", "diff")}
        snapshot["metrics"] = json.loads(snapshot["metrics"])
        snapshot["anomalies"] = json.loads(snapshot["anomalies"])
        if with_diff:
            snapshot["diff"] = json.loads(row["diff"])
        return snapshot

    async def list_snapshots(self, workspace_id: str, monitor_id: str, limit: int = 30) -> List[Dict[str, Any]]:
        await self.get_monitor(workspace_id, monitor_id)
        rows = await self.db.fetchall(
            "SELECT * FROM ri_snapshots WHERE monitor_id = ? AND workspace_id = ? ORDER BY seq DESC LIMIT ?",
            (monitor_id, workspace_id, max(1, min(int(limit), SNAPSHOTS_KEPT))),
        )
        return [self._decode_snapshot(r, with_diff=False) for r in rows]

    async def get_snapshot(self, workspace_id: str, monitor_id: str, snapshot_id: str) -> Dict[str, Any]:
        await self.get_monitor(workspace_id, monitor_id)
        row = await self.db.fetchone(
            "SELECT * FROM ri_snapshots WHERE snapshot_id = ? AND monitor_id = ? AND workspace_id = ?",
            (snapshot_id, monitor_id, workspace_id),
        )
        if not row:
            raise MonitorError(404, "Snapshot not found")
        return self._decode_snapshot(row, with_diff=True)

    async def list_alerts(
        self, workspace_id: str, monitor_id: Optional[str] = None, status: Optional[str] = "open",
        limit: int = 50, offset: int = 0,
    ) -> Dict[str, Any]:
        await self.ensure_schema()
        where, params = "a.workspace_id = ?", [workspace_id]
        for column, value in (("a.monitor_id", monitor_id), ("a.status", status)):
            if value:
                where += f" AND {column} = ?"
                params.append(value)
        total = await self.db.fetchone(f"SELECT COUNT(*) AS c FROM ri_alerts a WHERE {where}", tuple(params))
        rows = await self.db.fetchall(
            f"SELECT a.*, m.root_target FROM ri_alerts a JOIN ri_monitors m ON m.monitor_id = a.monitor_id "
            f"WHERE {where} ORDER BY a.created_at DESC, a.alert_id LIMIT ? OFFSET ?",
            tuple(params + [max(1, min(int(limit), 200)), max(0, int(offset))]),
        )
        return {"items": [dict(r) for r in rows], "total": int(total["c"])}

    async def acknowledge_alert(self, workspace_id: str, alert_id: str, actor: str) -> None:
        await self.ensure_schema()
        result = await self.db.execute(
            "UPDATE ri_alerts SET status = 'acknowledged', acknowledged_by = ?, acknowledged_at = ? "
            "WHERE alert_id = ? AND workspace_id = ? AND status = 'open'",
            (actor, time.time(), alert_id, workspace_id),
        )
        if result.rowcount == 0:
            raise MonitorError(404, "No open alert with that id")


async def _scheduled_owner_problem(db: Any, workspace_id: str, user_id: str) -> Optional[str]:
    """Why the account a schedule runs as may no longer run it, or None."""
    user = await db.fetchone("SELECT role, active FROM users WHERE user_id = ?", (user_id,))
    if not user or not user["active"]:
        return "the schedule owner no longer exists or is disabled"
    role = str(user["role"]).lower()
    permissions = [p.value for p in get_permissions_for_role(role)]
    if not check_permission(permissions, Permission.ASM_MANAGE):
        return "the schedule owner no longer has asm:manage"
    if role != "admin" and not await db.fetchone(
        "SELECT 1 AS x FROM workspace_members WHERE workspace_id = ? AND user_id = ?", (workspace_id, user_id)
    ):
        return "the schedule owner is no longer a member of this workspace"
    return None


async def execute_due_monitors(db: Any, now: Optional[float] = None) -> List[Dict[str, Any]]:
    """Run monitors whose interval has elapsed. Called from the existing schedule loop tick."""
    service = RealTimeIntelligence(db)
    await service.ensure_schema()
    now = time.time() if now is None else now
    due = await db.fetchall(
        "SELECT * FROM ri_monitors WHERE next_run IS NOT NULL AND next_run <= ? ORDER BY next_run LIMIT ?",
        (now, MAX_DUE_PER_TICK),
    )
    executed: List[Dict[str, Any]] = []
    for monitor in due:
        monitor_id = monitor["monitor_id"]
        try:
            # Claim the slot first so concurrent workers cannot run it twice.
            claim = await db.execute(
                "UPDATE ri_monitors SET next_run = ? WHERE monitor_id = ? AND next_run = ?",
                (now + int(monitor["interval_seconds"]), monitor_id, monitor["next_run"]),
            )
            if claim.rowcount == 0:
                continue
            snapshot_id = None
            problem = await _scheduled_owner_problem(db, monitor["workspace_id"], monitor["created_by"])
            if problem:
                status = "denied"
                await service._mark(monitor_id, now, status, problem)
            else:
                try:
                    result = await service.run(monitor["workspace_id"], monitor_id, monitor["created_by"], now=now)
                    status, snapshot_id = result["outcome"], result["snapshot_id"]
                except MonitorError as exc:
                    status = "skipped"
                    await service._mark(monitor_id, now, status, str(exc))
                except Exception as exc:  # noqa: BLE001
                    status = "failed"
                    logger.error(f"ASM monitor {monitor_id} failed: {exc}", exc_info=True)
                    await service._mark(monitor_id, now, status, "Run failed. Check the server logs.")
            executed.append({"schedule_id": monitor_id, "schedule_type": "asm_monitor",
                             "run_id": snapshot_id, "status": status})
        except Exception as exc:  # noqa: BLE001
            logger.error(f"Failed to execute ASM monitor {monitor_id}: {exc}", exc_info=True)
    return executed

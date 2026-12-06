"""
Purple-team scenario runs — persistence and lifecycle.

Scenarios define MITRE-aligned phases; runs track per-phase binary analysis IDs
and optional exploit PoC IDs (stored via BinaryAnalysisService).
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.purple_team.phase_executors import PhaseExecutionResult
from siorf.purple_team.templates import get_builtin_scenario, list_builtin_scenarios
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class PurpleTeamService:
    """Storage for purple-team scenarios and exercise runs."""

    def __init__(self, db: Database | PostgreSQLDatabase) -> None:
        self.db = db
        self.logger = Logger.get_logger(__name__)

    async def _ensure_connected(self) -> None:
        if hasattr(self.db, "__await__"):
            self.db = await self.db  # type: ignore[assignment]
        if hasattr(self.db, "connect"):
            try:
                if hasattr(self.db, "_conn") and getattr(self.db, "_conn", None) is None:
                    await self.db.connect()
                elif hasattr(self.db, "_pool") and getattr(self.db, "_pool", None) is None:
                    await self.db.connect()
                elif not hasattr(self.db, "_conn") and not hasattr(self.db, "_pool"):
                    await self.db.connect()
            except Exception:
                pass

    async def _ensure_tables(self) -> None:
        await self._ensure_connected()
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS purple_team_scenarios (
                scenario_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                phases_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS purple_team_runs (
                run_id TEXT PRIMARY KEY,
                scenario_id TEXT NOT NULL,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                phases_state_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS purple_team_lab_settings (
                id INTEGER PRIMARY KEY,
                red_team_lab_root TEXT NOT NULL DEFAULT '',
                updated_at REAL NOT NULL
            )
            """
        )
        # tenancy columns (added to existing installations in place). Rows created before them have neither and are visible to platform administrators only.
        for column in ("workspace_id TEXT", "created_by TEXT"):
            try:
                await self.db.fetchall(f"SELECT {column.split()[0]} FROM purple_team_runs LIMIT 1")
            except Exception:
                await self.db.execute(f"ALTER TABLE purple_team_runs ADD COLUMN {column}")
        row_lab = await self.db.fetchone(
            "SELECT id FROM purple_team_lab_settings WHERE id = 1",
            (),
        )
        if not row_lab:
            await self.db.execute(
                """
                INSERT INTO purple_team_lab_settings (id, red_team_lab_root, updated_at)
                VALUES (1, ?, ?)
                """,
                ("", time.time()),
            )
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS purple_team_phase_execution_log (
                log_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                phase_id TEXT NOT NULL,
                execution_kind TEXT NOT NULL,
                target TEXT NOT NULL,
                executed_by TEXT NOT NULL,
                started_at REAL NOT NULL,
                finished_at REAL,
                success INTEGER,
                summary TEXT,
                engine_output_json TEXT,
                error TEXT
            )
            """
        )

    async def get_lab_status(self) -> Dict[str, Any]:
        """Lab path from database (or env default) + existence check (no code execution)."""
        from siorf.purple_team.lab_integration import resolve_effective_lab_status

        await self._ensure_tables()
        row = await self.db.fetchone(
            "SELECT red_team_lab_root, updated_at FROM purple_team_lab_settings WHERE id = 1",
            (),
        )
        if not row:
            return resolve_effective_lab_status("", None).to_dict()
        stored = row.get("red_team_lab_root") or ""
        ut = row.get("updated_at")
        try:
            ut_f = float(ut) if ut is not None else None
        except (TypeError, ValueError):
            ut_f = None
        return resolve_effective_lab_status(str(stored), ut_f).to_dict()

    async def set_red_team_lab_root(
        self,
        path: str,
        current_password: str,
        user_id: str,
    ) -> Dict[str, Any]:
        """Persist authorized lab checkout path after re-verifying the user's password."""
        from siorf.api.auth.password import verify_password

        await self._ensure_tables()
        if not (current_password or "").strip():
            raise ValueError("Password is required to save the lab path")

        user_row = await self.db.fetchone(
            "SELECT password_hash FROM users WHERE user_id = ?",
            (user_id,),
        )
        if not user_row:
            raise ValueError("User record not found")
        pw_hash = user_row.get("password_hash")
        if not pw_hash:
            raise ValueError(
                "This account has no password set; set a password before configuring the lab path"
            )
        if not verify_password(current_password, pw_hash):
            raise ValueError("Invalid password")

        normalized = (path or "").strip()
        if len(normalized) > 4096:
            raise ValueError("Path is too long")

        now = time.time()
        await self.db.execute(
            """
            UPDATE purple_team_lab_settings
            SET red_team_lab_root = ?, updated_at = ?
            WHERE id = 1
            """,
            (normalized, now),
        )

        try:
            await self.db.add_audit(
                user_id,
                "purple_team.lab_path_update",
                {"configured": bool(normalized)},
            )
        except Exception as e:
            self.logger.warning("Audit log failed for lab path update: %s", e)

        return await self.get_lab_status()

    async def seed_builtin_scenarios(self) -> None:
        """Insert built-in templates if missing."""
        await self._ensure_tables()
        now = time.time()
        for scenario in list_builtin_scenarios():
            sid = scenario["scenario_id"]
            row = await self.db.fetchone(
                "SELECT scenario_id FROM purple_team_scenarios WHERE scenario_id = ?",
                (sid,),
            )
            if row:
                continue
            await self.db.execute(
                """
                INSERT INTO purple_team_scenarios
                (scenario_id, name, description, is_builtin, phases_json, created_at, updated_at)
                VALUES (?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    sid,
                    scenario["name"],
                    scenario["description"],
                    json.dumps(scenario["phases"]),
                    now,
                    now,
                ),
            )

    async def create_custom_scenario(
        self,
        name: str,
        description: str,
        phases: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Persist a user-defined scenario."""
        await self._ensure_tables()
        if not phases:
            raise ValueError("phases must contain at least one phase")
        for p in phases:
            if not p.get("phase_id") or not p.get("title"):
                raise ValueError("each phase requires phase_id and title")
        scenario_id = str(uuid.uuid4())
        now = time.time()
        await self.db.execute(
            """
            INSERT INTO purple_team_scenarios
            (scenario_id, name, description, is_builtin, phases_json, created_at, updated_at)
            VALUES (?, ?, ?, 0, ?, ?, ?)
            """,
            (scenario_id, name, description, json.dumps(phases), now, now),
        )
        return await self.get_scenario(scenario_id)

    async def get_scenario(self, scenario_id: str) -> Optional[Dict[str, Any]]:
        await self._ensure_tables()
        row = await self.db.fetchone(
            """
            SELECT scenario_id, name, description, is_builtin, phases_json, created_at, updated_at
            FROM purple_team_scenarios WHERE scenario_id = ?
            """,
            (scenario_id,),
        )
        if not row:
            builtin = get_builtin_scenario(scenario_id)
            if not builtin:
                return None
            return {
                "scenario_id": builtin["scenario_id"],
                "name": builtin["name"],
                "description": builtin["description"],
                "is_builtin": True,
                "phases": builtin["phases"],
                "created_at": None,
                "updated_at": None,
            }
        phases = json.loads(row["phases_json"]) if row["phases_json"] else []
        return {
            "scenario_id": row["scenario_id"],
            "name": row["name"],
            "description": row["description"],
            "is_builtin": bool(row["is_builtin"]),
            "phases": phases,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def list_scenarios(self) -> List[Dict[str, Any]]:
        await self._ensure_tables()
        await self.seed_builtin_scenarios()
        rows = await self.db.fetchall(
            """
            SELECT scenario_id, name, description, is_builtin, phases_json, created_at, updated_at
            FROM purple_team_scenarios ORDER BY is_builtin DESC, name ASC
            """
        )
        out: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for row in rows:
            phases = json.loads(row["phases_json"]) if row["phases_json"] else []
            sid = row["scenario_id"]
            seen.add(sid)
            out.append(
                {
                    "scenario_id": sid,
                    "name": row["name"],
                    "description": row["description"],
                    "is_builtin": bool(row["is_builtin"]),
                    "phase_count": len(phases),
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                }
            )
        # Merge JSON scenario library (repeatable exercise packs).
        try:
            from siorf.purple_team.scenarios import list_library_scenarios

            for item in list_library_scenarios():
                sid = str(item.get("scenario_id") or "")
                if not sid or sid in seen:
                    continue
                phases = item.get("phases") or []
                out.append(
                    {
                        "scenario_id": sid,
                        "name": item.get("name"),
                        "description": item.get("description") or "",
                        "is_builtin": True,
                        "phase_count": len(phases) if isinstance(phases, list) else 0,
                        "maturity": item.get("maturity"),
                        "phases": phases if isinstance(phases, list) else [],
                        "source": item.get("source") or "library",
                    }
                )
        except Exception:  # noqa: BLE001
            pass
        return out

    def _initial_phases_state(self, phases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [
            {
                "phase_id": p["phase_id"],
                "status": "pending",
                "analysis_id": None,
                "exploit_ids": [],
                "last_error": None,
                "execution_kind": p.get("execution_kind", "manual"),
                "execution_status": "not_started",
                "execution_target": None,
                "execution_result_ref": None,
            }
            for p in phases
        ]

    async def workspaces_of(self, user_id: str) -> set:
        await self._ensure_tables()
        try:
            rows = await self.db.fetchall("SELECT workspace_id FROM workspace_members WHERE user_id = ?", (user_id,))
        except Exception:  # noqa: BLE001 - no membership table means no memberships
            return set()
        return {r["workspace_id"] for r in rows}

    async def create_run(self, scenario_id: str, title: Optional[str] = None, owner: Optional[str] = None, workspace_id: Optional[str] = None) -> Dict[str, Any]:
        await self._ensure_tables()
        scenario = await self.get_scenario(scenario_id)
        if not scenario or "phases" not in scenario:
            raise ValueError(f"Unknown scenario: {scenario_id}")
        phases = scenario["phases"]
        if not phases:
            raise ValueError("scenario has no phases")
        run_id = str(uuid.uuid4())
        now = time.time()
        state = self._initial_phases_state(phases)
        run_title = title.strip() if title and title.strip() else f"Run — {scenario['name']}"
        await self.db.execute(
            """
            INSERT INTO purple_team_runs
            (run_id, scenario_id, title, status, phases_state_json, created_at, updated_at, created_by, workspace_id)
            VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?)
            """,
            (run_id, scenario_id, run_title, json.dumps(state), now, now, owner, workspace_id),
        )
        return await self.get_run(run_id)

    async def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        await self._ensure_tables()
        row = await self.db.fetchone(
            """
            SELECT run_id, scenario_id, title, status, phases_state_json, created_at, updated_at, created_by, workspace_id
            FROM purple_team_runs WHERE run_id = ?
            """,
            (run_id,),
        )
        if not row:
            return None
        scenario = await self.get_scenario(row["scenario_id"])
        phases_state = json.loads(row["phases_state_json"]) if row["phases_state_json"] else []
        return {
            "run_id": row["run_id"],
            "scenario_id": row["scenario_id"],
            "scenario": scenario,
            "title": row["title"],
            "status": row["status"],
            "phases_state": phases_state,
            "created_by": row["created_by"],
            "workspace_id": row["workspace_id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def list_runs(self, limit: int = 50, viewer: Optional[str] = None) -> List[Dict[str, Any]]:
        """`viewer` restricts the list to runs that user created or that belong to a workspace they are a member of; None (platform administrator) lists everything."""
        await self._ensure_tables()
        cap = max(1, min(limit, 200))
        where, params = "", []
        if viewer is not None:
            mine = sorted(await self.workspaces_of(viewer))
            where = "WHERE created_by = ?" + (f" OR workspace_id IN ({','.join('?' for _ in mine)})" if mine else "")
            params = [viewer, *mine]
        rows = await self.db.fetchall(
            f"""
            SELECT run_id, scenario_id, title, status, phases_state_json, created_at, updated_at
            FROM purple_team_runs {where} ORDER BY updated_at DESC LIMIT ?
            """,
            (*params, cap),
        )
        result: List[Dict[str, Any]] = []
        for row in rows:
            ps = json.loads(row["phases_state_json"]) if row["phases_state_json"] else []
            done = sum(1 for p in ps if p.get("status") == "completed")
            result.append(
                {
                    "run_id": row["run_id"],
                    "scenario_id": row["scenario_id"],
                    "title": row["title"],
                    "status": row["status"],
                    "phase_progress": {"completed": done, "total": len(ps)},
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                }
            )
        return result

    async def update_run_status(self, run_id: str, status: str) -> Optional[Dict[str, Any]]:
        allowed = {"active", "completed", "cancelled"}
        if status not in allowed:
            raise ValueError(f"status must be one of {allowed}")
        await self._ensure_tables()
        now = time.time()
        await self.db.execute(
            "UPDATE purple_team_runs SET status = ?, updated_at = ? WHERE run_id = ?",
            (status, now, run_id),
        )
        return await self.get_run(run_id)

    async def update_phase(
        self,
        run_id: str,
        phase_id: str,
        *,
        analysis_id: Optional[str] = None,
        phase_status: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Attach a binary analysis to a phase and/or update phase status."""
        await self._ensure_tables()
        run = await self.get_run(run_id)
        if not run:
            raise ValueError("run not found")
        phases_state: List[Dict[str, Any]] = list(run["phases_state"])
        found = False
        allowed_phase = {"pending", "in_progress", "completed", "skipped", "failed"}
        new_state: List[Dict[str, Any]] = []
        for p in phases_state:
            if p.get("phase_id") != phase_id:
                new_state.append(dict(p))
                continue
            found = True
            updated = dict(p)
            if analysis_id is not None:
                updated["analysis_id"] = analysis_id
            if phase_status is not None:
                if phase_status not in allowed_phase:
                    raise ValueError(f"phase_status must be one of {allowed_phase}")
                updated["status"] = phase_status
            if notes is not None:
                updated["notes"] = notes
            new_state.append(updated)
        if not found:
            raise ValueError("phase_id not in run")
        now = time.time()
        await self.db.execute(
            """
            UPDATE purple_team_runs SET phases_state_json = ?, updated_at = ? WHERE run_id = ?
            """,
            (json.dumps(new_state), now, run_id),
        )
        out = await self.get_run(run_id)
        if out is None:
            raise RuntimeError("run disappeared after update")
        return out

    async def append_exploit_to_phase(
        self, run_id: str, phase_id: str, exploit_id: str
    ) -> Dict[str, Any]:
        await self._ensure_tables()
        run = await self.get_run(run_id)
        if not run:
            raise ValueError("run not found")
        phases_state: List[Dict[str, Any]] = []
        for p in run["phases_state"]:
            if p.get("phase_id") == phase_id:
                ids = list(p.get("exploit_ids") or [])
                if exploit_id not in ids:
                    ids.append(exploit_id)
                phases_state.append({**p, "exploit_ids": ids})
            else:
                phases_state.append(dict(p))
        now = time.time()
        await self.db.execute(
            """
            UPDATE purple_team_runs SET phases_state_json = ?, updated_at = ? WHERE run_id = ?
            """,
            (json.dumps(phases_state), now, run_id),
        )
        out = await self.get_run(run_id)
        if out is None:
            raise RuntimeError("run disappeared after update")
        return out

    async def start_phase_execution(
        self, run_id: str, phase_id: str, target: str, executed_by: str
    ) -> Dict[str, Any]:
        """
        Marks a phase as execution_status="running" and returns immediately;
        the caller (router) is responsible for scheduling the background task
        that actually invokes the engine and later calls
        record_phase_execution_result(). Mirrors ReconService.save_scan's
        status="running" pattern used by siorf/api/routers/recon.py.
        """
        await self._ensure_tables()
        run = await self.get_run(run_id)
        if not run:
            raise ValueError("run not found")
        phases_state: List[Dict[str, Any]] = []
        found = False
        for p in run["phases_state"]:
            if p.get("phase_id") != phase_id:
                phases_state.append(dict(p))
                continue
            found = True
            if p.get("execution_status") == "running":
                raise ValueError("phase execution already in progress")
            updated = dict(p)
            updated["execution_status"] = "running"
            updated["execution_target"] = target
            updated["last_error"] = None
            phases_state.append(updated)
        if not found:
            raise ValueError("phase_id not in run")
        now = time.time()
        await self.db.execute(
            "UPDATE purple_team_runs SET phases_state_json = ?, updated_at = ? WHERE run_id = ?",
            (json.dumps(phases_state), now, run_id),
        )
        out = await self.get_run(run_id)
        if out is None:
            raise RuntimeError("run disappeared after update")
        return out

    async def record_phase_execution_result(
        self,
        run_id: str,
        phase_id: str,
        executed_by: str,
        started_at: float,
        result: Optional[PhaseExecutionResult] = None,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Writes a purple_team_phase_execution_log row and updates the phase's
        execution_status. Does NOT touch the human-facing "status" field
        (pending/in_progress/completed/...) — that stays operator-driven via
        update_phase(), so this is additive to the existing manual workflow.
        """
        await self._ensure_tables()
        run = await self.get_run(run_id)
        if not run:
            raise ValueError("run not found")

        log_id = str(uuid.uuid4())
        finished_at = time.time()
        success = bool(result.success) if result else False
        summary = result.summary if result else None
        engine_output = json.dumps(result.engine_output) if result else None
        target = result.target if result else None
        execution_kind = result.execution_kind if result else "unknown"

        await self.db.execute(
            """
            INSERT INTO purple_team_phase_execution_log (
                log_id, run_id, phase_id, execution_kind, target, executed_by,
                started_at, finished_at, success, summary, engine_output_json, error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log_id,
                run_id,
                phase_id,
                execution_kind,
                target or "",
                executed_by,
                started_at,
                finished_at,
                1 if success else 0,
                summary,
                engine_output,
                error,
            ),
        )

        new_execution_status = "succeeded" if success else ("failed" if result else "denied" if error else "failed")

        phases_state: List[Dict[str, Any]] = []
        found = False
        for p in run["phases_state"]:
            if p.get("phase_id") != phase_id:
                phases_state.append(dict(p))
                continue
            found = True
            updated = dict(p)
            updated["execution_status"] = new_execution_status
            updated["execution_result_ref"] = log_id
            if error:
                updated["last_error"] = error
            phases_state.append(updated)
        if not found:
            raise ValueError("phase_id not in run")

        now = time.time()
        await self.db.execute(
            "UPDATE purple_team_runs SET phases_state_json = ?, updated_at = ? WHERE run_id = ?",
            (json.dumps(phases_state), now, run_id),
        )
        out = await self.get_run(run_id)
        if out is None:
            raise RuntimeError("run disappeared after update")
        return out

    async def get_phase_execution_log(self, run_id: str, phase_id: str) -> Optional[Dict[str, Any]]:
        """Most recent execution-log row for a phase, or None if never executed."""
        await self._ensure_tables()
        row = await self.db.fetchone(
            """
            SELECT log_id, run_id, phase_id, execution_kind, target, executed_by,
                   started_at, finished_at, success, summary, engine_output_json, error
            FROM purple_team_phase_execution_log
            WHERE run_id = ? AND phase_id = ?
            ORDER BY started_at DESC LIMIT 1
            """,
            (run_id, phase_id),
        )
        if not row:
            return None
        return {
            "log_id": row["log_id"],
            "run_id": row["run_id"],
            "phase_id": row["phase_id"],
            "execution_kind": row["execution_kind"],
            "target": row["target"],
            "executed_by": row["executed_by"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "success": bool(row["success"]) if row["success"] is not None else None,
            "summary": row["summary"],
            "engine_output": json.loads(row["engine_output_json"]) if row.get("engine_output_json") else None,
            "error": row["error"],
        }


_purple_team_service: Optional[PurpleTeamService] = None


async def get_purple_team_service() -> PurpleTeamService:
    global _purple_team_service
    if _purple_team_service is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        if hasattr(db, "__await__"):
            db = await db
        if hasattr(db, "connect"):
            try:
                if hasattr(db, "_conn") and getattr(db, "_conn", None) is None:
                    await db.connect()
                elif hasattr(db, "_pool") and getattr(db, "_pool", None) is None:
                    await db.connect()
            except Exception:
                pass
        _purple_team_service = PurpleTeamService(db)
    return _purple_team_service

"""
Schedule Service - Manage scheduled scans

Handles cron-based scheduling, one-time schedules, and recurring scans.
"""

import asyncio
import json
import time
import uuid
from typing import Optional, List, Dict, Any
from datetime import datetime

from siorf.utils.logger import Logger
from siorf.storage.shared_db import shared_database
from siorf.api.services.scan_service import ScanService
from siorf.api.services.report_service import execute_due_report_schedules

# schedule_type values a schedule row may carry (siorf/storage/migrations/
# 0007_add_schedule_type.py). "web_scan" is the original/default behavior -
# every schedule created before this column existed defaults to it.
SCHEDULE_TYPE_WEB_SCAN = "web_scan"
SCHEDULE_TYPE_NETWORK_DISCOVERY = "network_discovery"
SCHEDULE_TYPE_SCANNER_MODULE = "scanner_module"


class ScheduleDenied(PermissionError):
    """A scheduled (or manually triggered) run was not authorized by campaign governance."""


class ScheduleService:
    """
    Service for managing scheduled scans.
    """

    def __init__(self, scan_service: Optional[ScanService] = None):
        """
        Initialize schedule service.
        
        Args:
            scan_service: Optional scan service instance
        """
        self.scan_service = scan_service
        self.logger = Logger.get_logger(__name__)
        
        # Try to import croniter
        try:
            from croniter import croniter
            self.croniter = croniter
            self.cron_available = True
        except ImportError:
            self.logger.warning("croniter not installed. Install with: pip install croniter")
            self.cron_available = False
    
    async def create_schedule(
        self,
        user_id: str,
        name: str,
        cron_expression: str,
        scan_config: Dict[str, Any],
        active: bool = True,
        schedule_type: str = SCHEDULE_TYPE_WEB_SCAN,
    ) -> Dict[str, Any]:
        """
        Create a new schedule.

        Args:
            user_id: User ID
            name: Schedule name
            cron_expression: Cron expression (e.g., "0 0 * * *" for daily)
            scan_config: Scan configuration - shape depends on schedule_type:
                web_scan (default): {target, config, scope, depth}
                network_discovery: {target} (a CIDR/IP range already an
                    authorized IP/CIDR row - see siorf/network_discovery/engine.py)
                scanner_module: {module_id, target, config} for one of
                    network-device-posture/credentialed-infrastructure/
                    active-directory-ldap/cloud-snapshot-scan
            active: Whether schedule is active
            schedule_type: "web_scan" | "network_discovery" | "scanner_module"

        Returns:
            Created schedule
        """
        if not self.cron_available:
            raise ValueError("croniter not available")

        valid_types = {SCHEDULE_TYPE_WEB_SCAN, SCHEDULE_TYPE_NETWORK_DISCOVERY, SCHEDULE_TYPE_SCANNER_MODULE}
        if schedule_type not in valid_types:
            raise ValueError(f"Invalid schedule_type '{schedule_type}'; must be one of {sorted(valid_types)}")

        # Validate cron expression
        try:
            cron = self.croniter(cron_expression, datetime.now())
            next_run = cron.get_next(datetime)
        except Exception as e:
            raise ValueError(f"Invalid cron expression: {e}")

        db = shared_database()
        schedule_id = f"schedule_{int(time.time())}_{user_id}"

        await db.execute(
            """
            INSERT INTO schedules (
                schedule_id, user_id, name, cron_expression, scan_config, active,
                created_at, updated_at, next_run, schedule_type
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                schedule_id,
                user_id,
                name,
                cron_expression,
                json.dumps(scan_config),
                active,
                time.time(),
                time.time(),
                next_run.timestamp(),
                schedule_type,
            )
        )

        return {
            "schedule_id": schedule_id,
            "name": name,
            "cron_expression": cron_expression,
            "scan_config": scan_config,
            "active": active,
            "schedule_type": schedule_type,
            "next_run": next_run.timestamp()
        }
    
    async def list_schedules(
        self,
        user_id: Optional[str] = None,
        active_only: bool = False
    ) -> List[Dict[str, Any]]:
        """
        List schedules.
        
        Args:
            user_id: Optional user ID filter
            active_only: Only return active schedules
            
        Returns:
            List of schedules
        """
        db = shared_database()
        
        query = "SELECT * FROM schedules WHERE 1=1"
        params = []
        
        if user_id:
            query += " AND user_id = ?"
            params.append(user_id)
        
        if active_only:
            query += " AND active = ?"
            params.append(True)
        
        query += " ORDER BY created_at DESC"
        
        schedules = await db.fetchall(query, tuple(params))
        
        result = []
        for schedule in schedules:
            result.append({
                "schedule_id": schedule.get("schedule_id"),
                "user_id": schedule.get("user_id"),
                "name": schedule.get("name"),
                "cron_expression": schedule.get("cron_expression"),
                "scan_config": json.loads(schedule.get("scan_config", "{}")),
                "active": bool(schedule.get("active", True)),
                "schedule_type": schedule.get("schedule_type") or SCHEDULE_TYPE_WEB_SCAN,
                "created_at": schedule.get("created_at", 0),
                "updated_at": schedule.get("updated_at", 0),
                "last_run": schedule.get("last_run"),
                "next_run": schedule.get("next_run")
            })
        
        return result
    
    async def update_schedule(
        self,
        schedule_id: str,
        name: Optional[str] = None,
        cron_expression: Optional[str] = None,
        scan_config: Optional[Dict[str, Any]] = None,
        active: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Update a schedule.
        
        Args:
            schedule_id: Schedule ID
            name: Optional new name
            cron_expression: Optional new cron expression
            scan_config: Optional new scan config
            active: Optional active status
            
        Returns:
            Updated schedule
        """
        db = shared_database()
        
        # Get existing schedule
        schedule = await db.fetchone(
            "SELECT * FROM schedules WHERE schedule_id = ?",
            (schedule_id,)
        )
        
        if not schedule:
            raise ValueError(f"Schedule {schedule_id} not found")
        
        # Update fields
        updates = []
        params = []
        
        if name is not None:
            updates.append("name = ?")
            params.append(name)
        
        if cron_expression is not None:
            # Validate cron expression
            if self.cron_available:
                try:
                    cron = self.croniter(cron_expression, datetime.now())
                    next_run = cron.get_next(datetime)
                    updates.append("cron_expression = ?")
                    updates.append("next_run = ?")
                    params.append(cron_expression)
                    params.append(next_run.timestamp())
                except Exception as e:
                    raise ValueError(f"Invalid cron expression: {e}")
        
        if scan_config is not None:
            updates.append("scan_config = ?")
            params.append(json.dumps(scan_config))
        
        if active is not None:
            updates.append("active = ?")
            params.append(active)

        # Resuming: a next_run left over from before the pause would fire at once.
        if active and not schedule.get("active") and cron_expression is None:
            if not self.cron_available:
                raise ValueError("croniter not available")
            resumed = self.croniter(schedule.get("cron_expression"), datetime.now()).get_next(datetime)
            updates.append("next_run = ?")
            params.append(resumed.timestamp())
        
        if updates:
            updates.append("updated_at = ?")
            params.append(time.time())
            params.append(schedule_id)
            
            query = f"UPDATE schedules SET {', '.join(updates)} WHERE schedule_id = ?"
            await db.execute(query, tuple(params))
        
        # Return updated schedule
        updated = await db.fetchone(
            "SELECT * FROM schedules WHERE schedule_id = ?",
            (schedule_id,)
        )
        
        return {
            "schedule_id": updated.get("schedule_id"),
            "name": updated.get("name"),
            "cron_expression": updated.get("cron_expression"),
            "scan_config": json.loads(updated.get("scan_config", "{}")),
            "active": bool(updated.get("active", True)),
            "schedule_type": updated.get("schedule_type") or SCHEDULE_TYPE_WEB_SCAN,
            "next_run": updated.get("next_run")
        }
    
    async def delete_schedule(self, schedule_id: str) -> bool:
        """
        Delete a schedule.
        
        Args:
            schedule_id: Schedule ID
            
        Returns:
            True if deleted
        """
        db = shared_database()
        
        result = await db.execute(
            "DELETE FROM schedules WHERE schedule_id = ?",
            (schedule_id,)
        )
        
        return result.rowcount > 0
    
    async def trigger_schedule(self, schedule_id: str) -> Dict[str, Any]:
        """
        Runs a schedule immediately, bypassing its cron next_run - does not
        alter next_run/last_run, so the regular recurring cadence is
        unaffected by a manual trigger. Raises ValueError if the schedule
        doesn't exist.
        """
        db = shared_database()
        schedule = await db.fetchone("SELECT * FROM schedules WHERE schedule_id = ?", (schedule_id,))
        if not schedule:
            raise ValueError(f"Schedule {schedule_id} not found")

        schedule_type = schedule.get("schedule_type") or SCHEDULE_TYPE_WEB_SCAN
        scan_config = json.loads(schedule.get("scan_config", "{}"))
        user_id = schedule.get("user_id")

        run_id = await self._dispatch_schedule(schedule_type, scan_config, user_id)
        return {"schedule_id": schedule_id, "schedule_type": schedule_type, "run_id": run_id}

    async def pause_schedule(self, schedule_id: str) -> bool:
        """
        Pause a schedule.

        Args:
            schedule_id: Schedule ID
            
        Returns:
            True if paused
        """
        return await self.update_schedule(schedule_id, active=False)
    
    async def resume_schedule(self, schedule_id: str) -> bool:
        """
        Resume a schedule.
        
        Args:
            schedule_id: Schedule ID
            
        Returns:
            True if resumed
        """
        return await self.update_schedule(schedule_id, active=True)
    
    async def execute_due_schedules(self) -> List[Dict[str, Any]]:
        """
        Execute all due schedules, dispatching each by its schedule_type.

        Returns:
            List of executed schedules
        """
        db = shared_database()
        current_time = time.time()

        # Get due schedules
        schedules = await db.fetchall(
            "SELECT * FROM schedules WHERE active = ? AND next_run <= ?",
            (True, current_time)
        )

        executed = []

        for schedule in schedules:
            try:
                schedule_id = schedule.get("schedule_id")
                schedule_type = schedule.get("schedule_type") or SCHEDULE_TYPE_WEB_SCAN
                scan_config = json.loads(schedule.get("scan_config", "{}"))
                user_id = schedule.get("user_id")

                try:
                    run_id = await self._dispatch_schedule(schedule_type, scan_config, user_id)
                except ScheduleDenied as exc:
                    # not authorized: nothing runs, and the schedule still advances so it is re-evaluated at its next slot instead of every tick
                    self.logger.warning(f"Schedule {schedule_id} not run: {exc}")
                    run_id = None

                # Update schedule
                cron_expression = schedule.get("cron_expression")
                if self.cron_available:
                    cron = self.croniter(cron_expression, datetime.fromtimestamp(current_time))
                    next_run = cron.get_next(datetime)

                    await db.execute(
                        """
                        UPDATE schedules SET
                            last_run = ?,
                            next_run = ?,
                            updated_at = ?
                        WHERE schedule_id = ?
                        """,
                        (current_time, next_run.timestamp(), current_time, schedule_id)
                    )

                executed.append({
                    "schedule_id": schedule_id,
                    "schedule_type": schedule_type,
                    "run_id": run_id,
                })

            except Exception as e:
                self.logger.error(f"Failed to execute schedule {schedule.get('schedule_id')}: {e}", exc_info=True)

        # Report schedules (siorf/api/services/report_service.py) share this tick.
        if self.scan_service:
            try:
                executed.extend(await execute_due_report_schedules(db, self.scan_service, current_time))
            except Exception as e:  # noqa: BLE001
                self.logger.error(f"Failed to execute report schedules: {e}", exc_info=True)

        # ASM change monitors (siorf/core/realtime_intelligence.py) too. They only read recorded ASM data.
        try:
            from siorf.core.realtime_intelligence import execute_due_monitors

            executed.extend(await execute_due_monitors(db, current_time))
        except Exception as e:  # noqa: BLE001
            self.logger.error(f"Failed to execute ASM monitors: {e}", exc_info=True)

        # Living SaaS threat models: regenerate evidence-mode models whose ASM data changed.
        try:
            from siorf.api.services.saas_threat_model_service import execute_due_threat_model_refresh

            refreshed = await execute_due_threat_model_refresh(db, current_time)
            if refreshed:
                executed.extend(f"threat-model-refresh:{r['new_model_id']}" for r in refreshed)
        except Exception as e:  # noqa: BLE001
            self.logger.error(f"Failed to refresh SaaS threat models: {e}", exc_info=True)

        return executed

    async def _dispatch_schedule(
        self, schedule_type: str, scan_config: Dict[str, Any], user_id: Optional[str]
    ) -> Optional[str]:
        """Routes a due schedule to the right engine by schedule_type. Each
        branch fires the actual scan as a background task and returns
        immediately with an id to poll - a schedule tick must never block on
        a full scan/run completing, since one slow schedule would otherwise
        stall every other due schedule in the same tick."""
        owner = await self._load_owner(schedule_type, user_id)
        await self._authorize_schedule(schedule_type, scan_config, user_id)
        from siorf.billing import entitlements

        if not entitlements.enforcement_enabled():
            return await self._run_schedule(schedule_type, scan_config, user_id)
        # Plan limits apply when the schedule fires, as for an interactive run.
        from fastapi import HTTPException

        from siorf.api.dependencies import get_database as get_async_database

        module = {SCHEDULE_TYPE_NETWORK_DISCOVERY: "network_discovery",
                  SCHEDULE_TYPE_SCANNER_MODULE: "scanner_module"}.get(schedule_type, "web_scan")
        db = await get_async_database()
        try:
            async with entitlements.entitled(db, owner, (scan_config.get("workspace_id"),), module):
                run_id = await self._run_schedule(schedule_type, scan_config, user_id)
                if run_id is None:
                    await entitlements.release_current()
        except HTTPException as exc:
            raise ScheduleDenied(str(exc.detail)) from exc
        return run_id

    async def _run_schedule(
        self, schedule_type: str, scan_config: Dict[str, Any], user_id: Optional[str]
    ) -> Optional[str]:
        if schedule_type == SCHEDULE_TYPE_NETWORK_DISCOVERY:
            return await self._run_network_discovery_schedule(scan_config, user_id)
        if schedule_type == SCHEDULE_TYPE_SCANNER_MODULE:
            return await self._run_scanner_module_schedule(scan_config, user_id)
        return await self._run_web_scan_schedule(scan_config, user_id)

    async def _load_owner(self, schedule_type: str, user_id: Optional[str]) -> Dict[str, Any]:
        """The schedule's owner as they stand NOW. A schedule must not outlive the account
        or the permission that created it, so this runs every time it fires."""
        from siorf.api.auth import dependencies as auth
        from siorf.api.auth.rbac import Permission, Role, check_permission, get_permissions_for_role
        from siorf.api.dependencies import get_database as get_async_database

        row = None
        if user_id:
            db = await get_async_database()
            row = await db.fetchone("SELECT role, active FROM users WHERE user_id = ?", (user_id,))
        role = str(row["role"]) if row and row["active"] else None
        if not row and user_id and auth.IS_DEVELOPMENT:
            # The configured development user has no users row (see get_current_user_dependency).
            from siorf.config import get_config

            config = get_config()
            if config.get("api.dev_user_enabled", False) and user_id == config.get("api.dev_user_id"):
                role = Role.ADMIN.value
        if role is None:
            raise ScheduleDenied("the schedule owner no longer exists or is disabled")

        needed = Permission.NETWORK_DISCOVERY_CREATE if schedule_type == SCHEDULE_TYPE_NETWORK_DISCOVERY else Permission.SCANS_CREATE
        permissions = [p.value for p in get_permissions_for_role(role)]
        if not check_permission(permissions, needed):
            raise ScheduleDenied(f"the schedule owner no longer has the {needed.value} permission")
        return {"user_id": str(user_id), "role": role, "permissions": permissions}

    async def _authorize_schedule(self, schedule_type: str, scan_config: Dict[str, Any], user_id: Optional[str]) -> None:
        """The same campaign gate interactive runs go through, evaluated when the schedule FIRES (membership, campaign state, scope and testing window may have changed since it was created).
        A schedule names its campaign with `workspace_id` + `campaign_id` in scan_config; CAMPAIGN_REQUIRED_FOR_SCANS=true makes that mandatory."""
        from siorf.campaigns.gate import campaign_required

        campaign_id, ws = scan_config.get("campaign_id"), scan_config.get("workspace_id")
        if not campaign_id and not campaign_required():
            return
        target = str(scan_config.get("target") or "")
        module_id = str(scan_config.get("module_id") or "")
        is_module = schedule_type == SCHEDULE_TYPE_SCANNER_MODULE and bool(module_id) and bool(target)
        if is_module:
            from siorf.scanner_modules.access import OFFLINE_MODULES

            if module_id in OFFLINE_MODULES:
                return  # offline / file-only run: no campaign gate, as for interactive runs
        if not (campaign_id and ws):
            raise ScheduleDenied("this deployment requires workspace_id and campaign_id in the schedule's scan_config")

        from siorf.api.dependencies import get_database as get_async_database
        from siorf.campaigns.governance import Actor
        from siorf.campaigns.service import service_for
        from siorf.intelligence.errors import IntelligenceError

        db = await get_async_database()
        user = await db.fetchone("SELECT role, active FROM users WHERE user_id = ?", (user_id,))
        if not user or not user["active"]:
            raise ScheduleDenied("the schedule owner no longer exists or is disabled")
        admin = str(user["role"]).lower() == "admin"
        if not admin and not await db.fetchone("SELECT 1 AS x FROM workspace_members WHERE workspace_id = ? AND user_id = ?", (str(ws), user_id)):
            raise ScheduleDenied("the schedule owner is not a member of this workspace")
        targets = [target]
        if is_module:
            from siorf.scanner_modules.access import ScannerAccessDenied, campaign_targets, check_run_access

            config = scan_config.get("config") or {}
            try:
                # The run gate first: it refuses server files the owner may not name before any of them is read.
                await check_run_access(db, {"user_id": user_id, "role": user["role"]}, module_id, target, config,
                                       workspace_id=str(ws))
                targets = await campaign_targets(module_id, target, config)
            except ScannerAccessDenied as exc:
                raise ScheduleDenied(str(exc)) from exc
            if not targets:
                return  # nothing is tested over the network
        try:
            more = {"extra_targets": tuple(targets[1:])} if len(targets) > 1 else {}
            await service_for(db).authorize_execution(str(ws), Actor(str(user_id), admin), str(campaign_id), targets[0], engine=f"schedule:{schedule_type}", **more)
        except IntelligenceError as exc:
            raise ScheduleDenied(str(exc))

    async def _run_web_scan_schedule(self, scan_config: Dict[str, Any], user_id: Optional[str]) -> Optional[str]:
        if not self.scan_service:
            self.logger.warning("Scan service not available for web_scan schedule execution")
            return None
        owner = await self._load_owner(SCHEDULE_TYPE_WEB_SCAN, user_id)

        from siorf.api.services.scan_launch import SERVER_OWNED_KEYS, stamp_workspace

        config = {k: v for k, v in (scan_config.get("config") or {}).items() if k not in SERVER_OWNED_KEYS}
        # Only the campaign _authorize_schedule checked may be attached to the scan.
        config.pop("campaign_id", None)
        if scan_config.get("campaign_id"):
            config["campaign_id"] = scan_config["campaign_id"]
        workspace_id = str(scan_config.get("workspace_id") or "").strip() or None
        db = None
        if workspace_id:
            from fastapi import HTTPException

            from siorf.api.auth.rbac import check_workspace_scan_quota, enforce_workspace
            from siorf.api.dependencies import get_database as get_async_database

            db = await get_async_database()
            try:
                await enforce_workspace(owner, workspace_id, db=db)
                await check_workspace_scan_quota(db, workspace_id)
            except HTTPException as exc:
                raise ScheduleDenied(str(exc.detail)) from exc
            config["_workspace_id"] = workspace_id

        scan, reused = await self.scan_service.create_scan(
            target=scan_config.get("target"),
            config=config,
            scope=scan_config.get("scope"),
            depth=scan_config.get("depth", "unlimited"),
            requesting_user=owner,
        )
        if scan and not reused:
            await stamp_workspace(db, workspace_id, scan.job_id)
        return scan.job_id if scan else None

    async def _run_network_discovery_schedule(
        self, scan_config: Dict[str, Any], user_id: Optional[str]
    ) -> Optional[str]:
        target = scan_config.get("target")
        if not target:
            self.logger.warning("network_discovery schedule has no target in scan_config; skipping")
            return None

        from siorf.api.dependencies import get_database as get_async_database
        from siorf.api.services.network_discovery_service import NetworkDiscoveryService
        from siorf.config import Config
        from siorf.network_discovery import NetworkDiscoveryEngine, NetworkDiscoveryError
        from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

        async_db = await get_async_database()
        service = NetworkDiscoveryService(async_db)
        authorized_targets_repo = AuthorizedTargetsRepository(async_db)

        scan_id = str(uuid.uuid4())
        await service.save_scan(
            scan_id=scan_id, target=target, results={}, status="running",
            progress={"stage": "queued", "progress": 0.0}, created_by=user_id,
        )

        cfg = Config().config.get("network_discovery", {})
        engine = NetworkDiscoveryEngine(config=cfg, authorized_targets_repo=authorized_targets_repo)

        from siorf.durable_queue.runtime import get_queue

        queue = get_queue()
        if queue is not None:
            from siorf.durable_queue.authz import actor

            await queue.enqueue(
                "network_discovery", scan_id,
                {"args": {"scan_id": scan_id, "target": target},
                 "who": actor(
                     {"user_id": user_id}, "network_discovery:create",
                     workspace_id=scan_config.get("workspace_id"), campaign_id=scan_config.get("campaign_id")),
                 "engine": "schedule:network_discovery"},
                replay_safe=False, owner_id=user_id)
            return scan_id

        async def _run() -> None:
            try:
                results = await engine.run_discovery(target)
                await service.save_scan(
                    scan_id=scan_id, target=target, results=results, status="completed",
                    progress={"stage": "complete", "progress": 1.0},
                )
            except NetworkDiscoveryError as exc:
                await service.update_scan_status(scan_id, "failed", {"stage": exc.code, "error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self.logger.error(f"Scheduled network discovery {scan_id} failed: {exc}", exc_info=True)
                await service.update_scan_status(scan_id, "failed", {"stage": "failed", "error": str(exc)})

        asyncio.create_task(_run())
        return scan_id

    async def _run_scanner_module_schedule(
        self, scan_config: Dict[str, Any], user_id: Optional[str]
    ) -> Optional[str]:
        module_id = scan_config.get("module_id")
        target = scan_config.get("target")
        if not module_id or not target:
            self.logger.warning("scanner_module schedule missing module_id/target in scan_config; skipping")
            return None

        from siorf.api.dependencies import get_database as get_async_database
        from siorf.api.services.scanner_modules_service import ScannerModulesService
        from siorf.scanner_modules import ScannerModuleEngine
        from fastapi import HTTPException

        from siorf.scanner_modules.access import ScannerAccessDenied, check_run_access

        async_db = await get_async_database()
        service = ScannerModulesService(async_db)

        # Re-checked when the schedule fires: authorizations and ownership may have changed.
        owner = await async_db.fetchone("SELECT role FROM users WHERE user_id = ?", (user_id,))
        workspace_id = str(scan_config.get("workspace_id") or "").strip() or None
        try:
            await check_run_access(
                async_db, {"user_id": user_id, "role": owner["role"] if owner else ""},
                module_id, str(target), scan_config.get("config") or {}, workspace_id=workspace_id,
            )
        except ScannerAccessDenied as exc:
            raise ScheduleDenied(str(exc)) from exc
        except HTTPException as exc:  # the owner is no longer a member of the schedule's workspace
            raise ScheduleDenied(str(exc.detail)) from exc

        run_id = str(uuid.uuid4())
        await service.save_run(
            run_id=run_id, module_id=module_id, target=target,
            config=scan_config.get("config", {}), results={}, status="running",
            progress={"stage": "queued", "progress": 0.0}, created_by=user_id,
            tenant_workspace_id=workspace_id,
        )

        from siorf.durable_queue.runtime import get_queue

        queue = get_queue()
        if queue is not None:
            from siorf.durable_queue.authz import actor
            from siorf.durable_queue.jobs import scanner_module_replay_safe
            from siorf.scanner_modules.access import OFFLINE_MODULES

            campaign = None if module_id in OFFLINE_MODULES else scan_config.get("campaign_id")
            await queue.enqueue(
                "scanner_module", run_id,
                {"module_id": module_id, "target": target, "config": scan_config.get("config") or {},
                 "oob": [None, None], "workspace_id": workspace_id, "engine": "schedule:scanner_module",
                 "who": actor(
                     {"user_id": user_id}, "scans:create",
                     workspace_id=scan_config.get("workspace_id"), campaign_id=campaign)},
                replay_safe=scanner_module_replay_safe(module_id), owner_id=user_id)
            return run_id

        async def _run() -> None:
            try:
                results = await ScannerModuleEngine().run(module_id, target, config=scan_config.get("config", {}))
                await service.save_run(
                    run_id=run_id, module_id=module_id, target=target,
                    config=scan_config.get("config", {}), results=results, status="completed",
                    progress={"stage": "complete", "progress": 1.0},
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.error(f"Scheduled scanner-module run {run_id} ({module_id}) failed: {exc}", exc_info=True)
                await service.update_status(run_id, "failed", {"stage": "failed", "error": str(exc)})

        asyncio.create_task(_run())
        return run_id


def get_schedule_service() -> ScheduleService:
    """
    FastAPI dependency to get schedule service instance.
    
    Returns:
        ScheduleService instance
    """
    # Get global scan_service from schedules router
    from siorf.api.routers.schedules import scan_service
    return ScheduleService(scan_service)


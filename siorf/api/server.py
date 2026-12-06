"""
FastAPI Server - Main API server setup
"""

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.encoders import jsonable_encoder
from starlette.exceptions import HTTPException as StarletteHTTPException
import html
import os
import time
from pathlib import Path
from typing import Optional, Dict, Any
from contextlib import asynccontextmanager
import asyncio

from siorf.config import get_config
from siorf.controller.orchestrator import Orchestrator
from siorf.utils.logger import Logger
from siorf import __version__
from siorf.api.auth.password import hash_password
from .dependencies import get_database
from .auth.jwt_handler import validate_jwt_secret_key
from .middleware.security import SecurityHeadersMiddleware
from .middleware.correlation import CorrelationIDMiddleware, get_correlation_id
from .middleware.rate_limit import RateLimitMiddleware
from .middleware.logging import RequestLoggingMiddleware
from .middleware.metrics import MetricsMiddleware
from .middleware.timeout import TimeoutMiddleware
from .middleware.backward_compat import BackwardCompatMiddleware
from .middleware.cors_preflight import CORSPreflightMiddleware
from .exceptions import APIException, ErrorCode, create_error_response
from .routers import (
    scans_router,
    workbench_router,
    findings_router,
    reports_router,
    status_router,
    settings_router,
    users_router,
    audits_router,
    platform_audit_router,
    intelligence_router,
    intelligence_governance_router,
    identity_router,
    reasoning_router,
    blast_radius_router,
    scan_pipelines_router,
    digital_twin_router,
    campaigns_router,
    agent_gateway_router,
    redteam_ops_router,
    redteam_gateway_router,
    agent_fleet_router,
    agent_fleet_gateway_router,
    attack_reference_router,
    purple_intelligence_router,
    purple_ops_router,
    purple_ingest_router,
    validation_router,
    metasploit_router,
    evidence_intel_router,
    attack_graph_evidence_router,
    campaign_replay_router,
    finding_imports_router,
    queue_jobs_router,
    auth_router,
    billing_router,
    system_router,
    files_router,
    notifications_router,
    webhooks_router,
    analytics_router,
    api_keys_router,
    comments_router,
    activity_router,
    schedules_router,
    templates_router,
    sessions_router,
    retention_router,
    batch_router,
    archive_router,
    backup_router,
    payloads_router,
    rules_router,
    binary_analysis_router,
    code_audit_router,
    repo_review_router,
    recon_router,
    network_discovery_router,
    attack_graph_router,
    unified_engagement_router,
    remediation_router,
    asm_router,
    asm_monitoring_router,
    mutation_corpus_router,
    sca_router,
    container_router,
    sast_router,
    scan_diff_router,
    authz_diff_router,
    fp_tracking_router,
    secrets_router,
    cspm_router,
    mobile_router,
    purple_team_router,
    integrations_router,
    dashboard_router,
    command_center_router,
    search_router,
    charts_router,
    workspaces_router,
    export_router,
    ui_router,
    realtime_router,
    exploitdb_router,
    exploit_intel_router,
    feed_intel_router,
    rulepacks_router,
    cve_templates_router,
    local_llm_router,
    scanner_modules_router,
    authenticated_dast_router,
    saas_intake_router,
    saas_intake_discovery_router,
    saas_threat_model_router,
    tenant_assignment_router,
    ssdlc_router,
    assistant_router,
    benchmarks_router,
    attack_intelligence_router,
    continuous_loop_router,
)
from .routers.tools import router as tools_router, set_tools
from .routers.extensions import router as extensions_router, set_plugin_manager
from .routers.extension_catalog import router as extension_catalog_router
from .routers.leaked_credentials import router as leaked_credentials_router
from .routers.auth_mfa import router as auth_mfa_router
from .routers.auth_saml import router as auth_saml_router
from .routers.scim import router as scim_router, admin_router as scim_admin_router

# GraphQL router (if available)
try:
    from .graphql.router import router as graphql_router
    graphql_available = True
except ImportError:
    graphql_available = False
    Logger.get_logger(__name__).warning("GraphQL not available. Install strawberry-graphql: pip install strawberry-graphql")
from .websocket.router import router as websocket_router
from .routers.scans import set_scan_service as set_scans_service
from .routers.findings import set_scan_service as set_findings_service
from .routers.workbench import set_scan_service as set_workbench_service
from .routers.reports import set_scan_service as set_reports_service
from .routers.status import set_scan_service as set_status_service
from .routers.retention import set_scan_service as set_retention_service
from .routers.archive import set_scan_service as set_archive_service
from .services.scan_service import ScanService

logger = Logger.get_logger(__name__)

# Global orchestrator instance
_orchestrator: Optional[Orchestrator] = None
_scan_service: Optional[ScanService] = None


async def _ensure_local_dev_user() -> None:
    """Bootstrap a local development login user when explicitly enabled."""
    environment = os.getenv("ENVIRONMENT", "development")
    if environment == "production":
        return

    config = get_config()
    if not config.get("api.dev_user_enabled", False):
        return

    dev_user_id = config.get("api.dev_user_id")
    dev_username = config.get("api.dev_username")
    dev_password = os.getenv("SIORF_DEV_PASSWORD", "").strip()

    if not dev_user_id or not dev_username:
        logger.warning("Skipping dev login bootstrap because dev user id/username is missing")
        return

    if not dev_password:
        logger.warning("Skipping dev login bootstrap because SIORF_DEV_PASSWORD is not set")
        return

    try:
        db = await get_database()
        existing_user = await db.fetchone(
            "SELECT * FROM users WHERE username = ?",
            (dev_username,)
        )

        now = time.time()
        await db.upsert_user(
            {
                "user_id": existing_user.get("user_id", dev_user_id) if existing_user else dev_user_id,
                "username": dev_username,
                "password_hash": hash_password(dev_password),
                "role": "admin",
                "active": True,
                "metadata": {"bootstrap": "dev-login", "managed_username": dev_username},
                "created_at": existing_user.get("created_at", now) if existing_user else now,
                "updated_at": now,
            }
        )
        logger.info(f"Development login user ensured for username={dev_username}")
    except Exception as e:
        logger.error(f"Failed to bootstrap development login user: {e}", exc_info=True)


_campaign_maintenance = None
_ops_maintenance = None
_validation_maintenance = None
_evidence_maintenance = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager for application startup and shutdown.
    
    Replaces deprecated @app.on_event decorators with modern lifespan approach
    for better shutdown handling during reloads.
    """
    global _orchestrator, _scan_service, _campaign_maintenance, _ops_maintenance, _validation_maintenance, _evidence_maintenance

    # Kept in this lifespan scope so shutdown can safely stop it even when
    # an earlier, unrelated startup component fails.
    schedule_loop = None

    # Startup
    logger.info("Server startup event triggered")
    
    # Initialize orchestrator (non-blocking - errors won't prevent server from starting)
    try:
        config = get_config()
        logger.info("Initializing orchestrator...")
        _orchestrator = Orchestrator(config=config.config)
        _scan_service = ScanService(_orchestrator)
        logger.info("Orchestrator and ScanService initialized successfully")
        
        # Set scan service in routers
        set_scans_service(_scan_service)
        set_findings_service(_scan_service)
        set_workbench_service(_scan_service)
        set_reports_service(_scan_service)
        set_status_service(_scan_service)
        set_retention_service(_scan_service)
        set_archive_service(_scan_service)
        
        # Set scan service for dashboard and analytics
        from .routers.dashboard import set_scan_service as set_dashboard_service
        from .routers.analytics import set_scan_service as set_analytics_service
        from .routers.search import set_scan_service as set_search_service
        from .routers.charts import set_scan_service as set_charts_service
        from .routers.command_center import set_scan_service as set_command_center_service
        from .routers.assistant import set_scan_service as set_assistant_service
        set_dashboard_service(_scan_service)
        set_analytics_service(_scan_service)
        set_search_service(_scan_service)
        set_charts_service(_scan_service)
        set_command_center_service(_scan_service)
        set_assistant_service(_scan_service)
        
        # Initialize tools
        from siorf.tools.intruder import Intruder
        from siorf.tools.repeater import Repeater
        from siorf.tools.proxy import Proxy
        tools_config = config.config.get("tools", {})
        _intruder = Intruder(config=tools_config.get("intruder", {}))
        _repeater = Repeater(config=tools_config.get("repeater", {}))
        _proxy_tool = Proxy(config=tools_config.get("proxy", {}))
        set_tools(intruder=_intruder, repeater=_repeater, proxy=_proxy_tool)
        logger.info("Tools (Intruder, Repeater, Proxy) initialized")
        
        # Initialize plugin manager
        from siorf.extensions.plugin_manager import PluginManager
        extensions_config = config.config.get("extensions", {})
        _plugin_manager = PluginManager(config=extensions_config)
        set_plugin_manager(_plugin_manager)
        logger.info("Plugin manager initialized")
        
        # Pass plugin manager to orchestrator for event dispatching
        if _orchestrator:
            _orchestrator.plugin_manager = _plugin_manager
            logger.info("Plugin manager connected to orchestrator")
        
        # Start worker pool if available (non-blocking)
        if _orchestrator and hasattr(_orchestrator, 'worker_pool') and _orchestrator.worker_pool:
            try:
                await _orchestrator.worker_pool.start()
                logger.info("Worker pool started successfully")
            except Exception as e:
                logger.error(f"Failed to start worker pool: {e}", exc_info=True)

        await _ensure_local_dev_user()

        # Durable scan queue and embedded worker. The maintenance loops below
        # are registered so only the leader process of a cluster runs them.
        from siorf.durable_queue import runtime as queue_runtime
        await queue_runtime.start_for_api(_orchestrator)
        run_once = queue_runtime.run_once_per_cluster

        # Start continuous ML self-training (periodic retrain from
        # completed-scan findings; no-op if disabled or sklearn missing).
        ml_config = config.config.get("ml", {})
        if ml_config.get("enabled") and ml_config.get("auto_train", {}).get("enabled", True) and _scan_service:
            try:
                from siorf.core.ml_auto_trainer import start_ml_auto_trainer
                from siorf.core.ml_auto_trainer import stop_ml_auto_trainer
                await run_once(
                    "ml_auto_trainer",
                    lambda: start_ml_auto_trainer(_scan_service, config=ml_config) and None,
                    stop_ml_auto_trainer)
            except Exception as e:
                logger.warning(f"ML auto-trainer failed to start: {e}")

        # Start periodic audit-log anomaly detection (off-hours bursts,
        # rapid scope escalation, hash-chain integrity violations).
        audit_anomaly_config = config.config.get("audit_anomaly_detection", {})
        if audit_anomaly_config.get("enabled", True):
            try:
                from siorf.api.services.audit_anomaly_service import start_audit_anomaly_runner
                from siorf.api.services.audit_anomaly_service import stop_audit_anomaly_runner
                await run_once(
                    "audit_anomaly",
                    lambda: start_audit_anomaly_runner(config=audit_anomaly_config) and None,
                    stop_audit_anomaly_runner)
            except Exception as e:
                logger.warning(f"Audit anomaly runner failed to start: {e}")

        # Start live OOB (HTTP + DNS) callback listeners, if enabled.
        # Off by default - see siorf/attack_engine/oob_listener.py.
        oob_config = config.config.get("oob", {})
        if oob_config.get("live_listeners_enabled"):
            try:
                from siorf.attack_engine.oob_listener import start_oob_listeners, stop_oob_listeners as _stop_oob
                # Only one process can own the callback ports: the maintenance leader.
                await run_once("oob_listeners", lambda: start_oob_listeners(config=oob_config), _stop_oob)
            except Exception as e:
                logger.warning(f"OOB live listeners failed to start: {e}")

        # Start the continuous scan loop, if enabled. Off by default - see
        # siorf/controller/continuous_loop.py. Never fires exploitation on
        # its own regardless of config.
        if _orchestrator:
            try:
                from .routers.continuous_loop import set_orchestrator as set_loop_orchestrator
                set_loop_orchestrator(_orchestrator)

                await run_once(
                    "continuous_loop",
                    lambda: _orchestrator.start_continuous_loop() and None,
                    _orchestrator.stop_continuous_loop)

                async def _on_new_assets(values):
                    for value in values:
                        await _orchestrator.trigger_continuous_scan(value)

                from siorf.api.services.asm_service import get_asm_service
                asm_service = await get_asm_service()
                asm_service.on_new_assets = _on_new_assets
            except Exception as e:
                logger.warning(f"Continuous scan loop failed to start: {e}")

        # Start the schedule execution loop, if enabled. Off by default - see
        # siorf/controller/schedule_loop.py. Only drives
        # ScheduleService.execute_due_schedules(), never scans on its own.
        try:
            schedule_loop_config = config.config.get("schedule_loop", {})
            from siorf.controller.schedule_loop import ScheduleExecutionLoop
            from siorf.api.services.schedule_service import get_schedule_service
            from .routers.schedules import set_schedule_loop

            schedule_service = get_schedule_service()
            schedule_loop = ScheduleExecutionLoop(schedule_service, config=schedule_loop_config)
            set_schedule_loop(schedule_loop)
            await run_once("schedule_loop", lambda: schedule_loop.start() and None, schedule_loop.stop)
        except Exception as e:
            logger.warning(f"Schedule execution loop failed to start: {e}")

        # Start the Intelligence Core outbox consumer (risk recalculation). On by default, harmless when no events exist;
        # set intelligence.event_loop.enabled=false to disable. See siorf/intelligence/worker.py.
        try:
            ic_config = config.config.get("intelligence", {}).get("event_loop", {})
            if ic_config.get("enabled", True):
                from siorf.api.dependencies import get_database as _get_db
                from siorf.intelligence.worker import start_event_loop
                from siorf.intelligence.worker import stop_event_loop
                ic_db = await _get_db()
                await run_once("intelligence_events",
                               lambda: start_event_loop(ic_db, ic_config), stop_event_loop)
        except Exception as e:
            logger.warning(f"Intelligence event loop failed to start: {e}")

        # Phase 4 campaign upkeep: expire campaigns, pause scans of non-active campaigns, scheduled evidence-integrity runs. On by default;
        # CAMPAIGN_MAINTENANCE_ENABLED=false disables it. See siorf/campaigns/maintenance.py.
        try:
            if os.getenv("CAMPAIGN_MAINTENANCE_ENABLED", "true").lower() not in ("0", "false", "no") and _orchestrator:
                from siorf.api.dependencies import get_database as _get_db2
                from siorf.campaigns.maintenance import CampaignMaintenance
                _campaign_maintenance = CampaignMaintenance(_get_db2, _orchestrator.pause_scan)
                await run_once("campaign_maintenance", _campaign_maintenance.start, _campaign_maintenance.stop)
                logger.info("Campaign maintenance loop started")
        except Exception as e:
            logger.warning(f"Campaign maintenance loop failed to start: {e}")

        # Phase 4B operations upkeep (enrollment/session/endpoint expiry, controller + endpoint health, certificate warnings, revocation reconciliation). REDTEAM_OPS_WORKER_ENABLED=false disables it.
        try:
            if os.getenv("REDTEAM_OPS_WORKER_ENABLED", "true").lower() not in ("0", "false", "no"):
                from siorf.api.dependencies import get_database as _get_db3
                from siorf.redteam_ops.workers import OpsMaintenance
                _ops_maintenance = OpsMaintenance(_get_db3)
                await run_once("redteam_ops", _ops_maintenance.start, _ops_maintenance.stop)
                logger.info("Redteam operations worker started")
        except Exception as e:
            logger.warning(f"Redteam operations worker failed to start: {e}")

        # Phase 4C validation module upkeep (signature/manifest re-verification, revocation propagation to plans). VALIDATION_WORKER_ENABLED=false disables it.
        try:
            if os.getenv("VALIDATION_WORKER_ENABLED", "true").lower() not in ("0", "false", "no"):
                from siorf.api.dependencies import get_database as _get_db4
                from siorf.validation.workers import ValidationMaintenance
                _validation_maintenance = ValidationMaintenance(_get_db4)
                await run_once("validation", _validation_maintenance.start, _validation_maintenance.stop)
                logger.info("Validation worker started")
        except Exception as e:
            logger.warning(f"Validation worker failed to start: {e}")

        # Phase 4E evidence upkeep (signed custody checkpoints, integrity verification, storage reconciliation, export jobs). EVIDENCE_WORKER_ENABLED=false disables it.
        try:
            if os.getenv("EVIDENCE_WORKER_ENABLED", "true").lower() not in ("0", "false", "no"):
                from siorf.api.dependencies import get_database as _get_db5
                from siorf.evidence_intel.workers import EvidenceIntelMaintenance
                _evidence_maintenance = EvidenceIntelMaintenance(_get_db5)
                await run_once("evidence_intel", _evidence_maintenance.start, _evidence_maintenance.stop)
                logger.info("Evidence intelligence worker started")
        except Exception as e:
            logger.warning(f"Evidence intelligence worker failed to start: {e}")

        # Phase 5 agent fleet upkeep (expire unreported tasks, close queued work that can no longer be authorized). AGENT_FLEET_WORKER_ENABLED=false disables it.
        try:
            if os.getenv("AGENT_FLEET_WORKER_ENABLED", "true").lower() not in ("0", "false", "no"):
                from siorf.api.dependencies import get_database as _get_db6
                from siorf.agentfleet.workers import FleetMaintenance
                _fleet_maintenance = FleetMaintenance(_get_db6)
                await run_once("agent_fleet", _fleet_maintenance.start, _fleet_maintenance.stop)
                logger.info("Agent fleet worker started")
        except Exception as e:
            logger.warning(f"Agent fleet worker failed to start: {e}")

        # Encrypt secrets of integrations saved before encryption at rest existed (idempotent; needs CREDENTIAL_ENCRYPTION_KEY).
        try:
            from siorf.api.dependencies import get_database as _get_db_int
            from siorf.integrations.sync import encrypt_stored_integrations
            n = await encrypt_stored_integrations(await _get_db_int())
            if n:
                logger.info(f"Encrypted stored secrets of {n} integration(s)")
        except Exception as e:
            logger.warning(f"Integration secret encryption skipped: {e}")

        # Phase 6 continuous validation (due schedules, telemetry retention). Off unless PURPLE_SCHEDULER_ENABLED=true; only passive-observation scenarios run unattended.
        try:
            if os.getenv("PURPLE_SCHEDULER_ENABLED", "false").lower() in ("1", "true", "yes"):
                from siorf.api.dependencies import get_database as _get_db7
                from siorf.purpleops.platform import scheduler_loop
                purple_db = await _get_db7()

                def _start_purple():
                    app.state.purple_scheduler = asyncio.create_task(
                        scheduler_loop(purple_db, float(os.getenv("PURPLE_SCHEDULER_INTERVAL", "60"))))

                await run_once("purple_scheduler", _start_purple,
                               lambda: app.state.purple_scheduler.cancel())
                logger.info("Purple team scheduler started")
        except Exception as e:
            logger.warning(f"Purple team scheduler failed to start: {e}")

        # Start the optional Exploit-DB scheduled sync loop, if enabled. Off
        # by default - see siorf/exploitation/exploitdb_sync_loop.py. The
        # manual POST /api/v1/exploitdb/sync endpoint is unaffected either way.
        exploitdb_config = config.config.get("exploitdb", {})
        if exploitdb_config.get("scheduled_sync", {}).get("enabled") and _orchestrator:
            try:
                from siorf.exploitation.exploitdb_sync_loop import start_exploitdb_sync_loop
                from siorf.exploitation.exploitdb_sync_loop import stop_exploitdb_sync_loop
                await run_once(
                    "exploitdb_sync",
                    lambda: start_exploitdb_sync_loop(
                        _orchestrator.storage, config=exploitdb_config["scheduled_sync"]) and None,
                    stop_exploitdb_sync_loop)
            except Exception as e:
                logger.warning(f"Exploit-DB scheduled sync loop failed to start: {e}")

        # Start the optional ATT&CK group-catalog scheduled sync, if enabled.
        # Off by default - see siorf/threat_intel/group_sync_loop.py. The
        # catalog is otherwise synced on demand.
        group_sync_config = config.config.get("threat_intel", {}).get("group_sync", {})
        if group_sync_config.get("enabled"):
            try:
                from siorf.threat_intel.group_sync_loop import start_group_sync_loop
                from siorf.threat_intel.group_sync_loop import stop_group_sync_loop
                await run_once(
                    "attack_group_sync",
                    lambda: start_group_sync_loop(config=group_sync_config) and None,
                    stop_group_sync_loop)
            except Exception as e:
                logger.warning(f"ATT&CK group scheduled sync loop failed to start: {e}")
    except Exception as e:
        logger.error(f"Failed to initialize orchestrator: {e}")
        import traceback
        logger.error(traceback.format_exc())
        # Continue anyway - service will return 503 errors but server will still run
        _orchestrator = None
        _scan_service = None
        logger.warning("Server will continue without orchestrator - some endpoints may return 503")
    
    yield
    
    # Shutdown
    logger.info("Server shutdown event triggered")
    # Hand queued scans back and release the leader lease before stopping the rest.
    try:
        from siorf.durable_queue import runtime as queue_runtime_shutdown
        await queue_runtime_shutdown.shutdown()
    except Exception as e:
        logger.warning(f"Scan queue shutdown error: {e}")
    if getattr(app.state, "purple_scheduler", None):
        app.state.purple_scheduler.cancel()
    try:
        from siorf.core.ml_auto_trainer import stop_ml_auto_trainer
        await stop_ml_auto_trainer()
    except Exception as e:
        logger.debug(f"ML auto-trainer stop error (non-fatal): {e}")
    try:
        from siorf.api.services.audit_anomaly_service import stop_audit_anomaly_runner
        await stop_audit_anomaly_runner()
    except Exception as e:
        logger.debug(f"Audit anomaly runner stop error (non-fatal): {e}")
    try:
        from siorf.attack_engine.oob_listener import stop_oob_listeners
        await stop_oob_listeners()
    except Exception as e:
        logger.debug(f"OOB listener stop error (non-fatal): {e}")
    try:
        from siorf.intelligence.worker import stop_event_loop
        await stop_event_loop()
    except Exception as e:
        logger.debug(f"Intelligence event loop stop error (non-fatal): {e}")
    try:
        if _validation_maintenance:
            await _validation_maintenance.stop()
    except Exception as e:
        logger.debug(f"Validation worker stop error (non-fatal): {e}")
    try:
        if _evidence_maintenance:
            await _evidence_maintenance.stop()
    except Exception as e:
        logger.debug(f"Evidence worker stop error (non-fatal): {e}")
    try:
        if _ops_maintenance:
            await _ops_maintenance.stop()
    except Exception as e:
        logger.debug(f"Redteam ops worker stop error (non-fatal): {e}")
    try:
        if _campaign_maintenance:
            await _campaign_maintenance.stop()
    except Exception as e:
        logger.debug(f"Campaign maintenance stop error (non-fatal): {e}")
    try:
        from siorf.exploitation.exploitdb_sync_loop import stop_exploitdb_sync_loop
        await stop_exploitdb_sync_loop()
    except Exception as e:
        logger.debug(f"Exploit-DB scheduled sync loop stop error (non-fatal): {e}")
    try:
        from siorf.threat_intel.group_sync_loop import stop_group_sync_loop
        await stop_group_sync_loop()
    except Exception as e:
        logger.debug(f"ATT&CK group scheduled sync loop stop error (non-fatal): {e}")
    try:
        if _orchestrator:
            await _orchestrator.stop_continuous_loop()
    except Exception as e:
        logger.debug(f"Continuous scan loop stop error (non-fatal): {e}")
    try:
        if schedule_loop:
            await schedule_loop.stop()
    except Exception as e:
        logger.debug(f"Schedule execution loop stop error (non-fatal): {e}")
    try:
        from siorf.api.routers.tools import _proxy as _tools_proxy
        if _tools_proxy is not None and _tools_proxy.is_running:
            await _tools_proxy.stop()
    except Exception as e:
        logger.debug(f"Proxy tool stop error (non-fatal): {e}")
    try:
        if _orchestrator:
            await _orchestrator.shutdown()
    except asyncio.CancelledError:
        logger.warning("Shutdown cancelled - server reloading")
        raise
    except Exception as e:
        logger.error(f"Error during shutdown: {e}", exc_info=True)
    finally:
        logger.info("Shutdown complete")


def _is_verbose_debug_allowed() -> bool:
    """Whether the unhandled-exception handler may reveal exception details.

    Fails closed: only an explicitly recognized non-production ENVIRONMENT
    value allows verbose debug output. Every other ENVIRONMENT check in
    this codebase defaults an unset value to "development"
    (os.getenv("ENVIRONMENT", "development")) â€” consistent with this app's
    convention â€” but that meant a deployment that simply forgot to set
    ENVIRONMENT (despite .env.example documenting ENVIRONMENT=production as
    the intended default) silently leaked raw exception messages and type
    names to every API client on any unhandled error. Ambiguity here
    (unset or an unrecognized value) is treated as production instead.
    """
    environment = os.getenv("ENVIRONMENT", "").strip().lower()
    return environment in {"development", "dev", "local", "test", "testing"}


def _validate_production_config() -> None:
    """
    Validate production configuration requirements.
    
    Raises:
        ValueError: If required production configuration is missing or invalid
    """
    environment = os.getenv("ENVIRONMENT", "development")
    is_production = environment == "production"
    
    if not is_production:
        return  # Skip validation in development
    
    errors = []
    
    # Validate JWT secret key
    try:
        validate_jwt_secret_key()
    except ValueError as e:
        errors.append(str(e))
    
    # Validate DATABASE_URL if using PostgreSQL
    database_type = os.getenv("DATABASE_TYPE", "sqlite").lower()
    if database_type == "postgresql":
        database_url = os.getenv("DATABASE_URL")
        if not database_url:
            errors.append(
                "DATABASE_URL environment variable is required when DATABASE_TYPE=postgresql"
            )
    
    # Validate CORS_ORIGINS
    cors_origins = os.getenv("CORS_ORIGINS", "")
    if not cors_origins:
        errors.append(
            "CORS_ORIGINS environment variable must be set in production. "
            "Set it to a comma-separated list of allowed origins."
        )
    
    if errors:
        error_message = "Production configuration validation failed:\n" + "\n".join(f"  - {e}" for e in errors)
        logger.error(error_message)
        raise ValueError(error_message)


def create_app() -> FastAPI:
    """
    Create and configure FastAPI application.
    
    Returns:
        Configured FastAPI app
    """
    # Determine environment
    environment = os.getenv("ENVIRONMENT", "development")
    is_production = environment == "production"
    
    # Validate production configuration before starting
    _validate_production_config()
    
    app = FastAPI(
        title="ANAVESHAK API",
        description="ANAVESHAK Security Testing Framework API",
        version=__version__,
        docs_url="/api/docs" if not is_production else None,  # Disable docs in production
        redoc_url="/api/redoc" if not is_production else None,
        # Request size limit: 1GB
        max_request_size=int(os.getenv("MAX_REQUEST_SIZE", "1073741824")),  # 1GB default
        lifespan=lifespan,  # Use modern lifespan context manager
    )
    
    # Add middleware in order (last added = first executed)
    # CORS must be added LAST so it executes FIRST to handle preflight OPTIONS requests
    
    # 0. Backward compatibility (first - handles old /api/* routes)
    app.add_middleware(BackwardCompatMiddleware)
    # 1. Correlation ID (adds ID to all requests)
    app.add_middleware(CorrelationIDMiddleware)
    
    # 2. Metrics collection (collect Prometheus metrics)
    app.add_middleware(MetricsMiddleware)
    
    # 3. Request timeout (enforce maximum request duration)
    config = get_config()
    request_timeout = config.get("timeouts.request", 30.0)
    app.add_middleware(
        TimeoutMiddleware,
        timeout=request_timeout
    )
    
    # 4. Request logging (log all requests)
    app.add_middleware(RequestLoggingMiddleware)
    
    # 5. Security headers (add security headers to responses)
    app.add_middleware(SecurityHeadersMiddleware)
    
    # 6. Rate limiting (limit request rate)
    app.add_middleware(
        RateLimitMiddleware,
        per_user_limit=int(os.getenv("RATE_LIMIT_PER_USER", "100")),
        per_ip_limit=int(os.getenv("RATE_LIMIT_PER_IP", "200"))
    )
    
    # 7. Response compression (compress responses > 1KB)
    app.add_middleware(GZipMiddleware, minimum_size=1000)
    
    # 8. CORS middleware - MUST be added LAST so it executes FIRST (outermost)
    # This ensures OPTIONS preflight requests are handled before other middleware
    cors_origins_str = os.getenv("CORS_ORIGINS", "")
    if cors_origins_str:
        allowed_origins = [origin.strip() for origin in cors_origins_str.split(",") if origin.strip()]
        logger.info(f"CORS: Using origins from CORS_ORIGINS env var: {allowed_origins}")
        
        # In development, always add localhost origins even if CORS_ORIGINS is set
        if not is_production:
            localhost_origins = [
                "http://localhost:3000",
                "http://localhost:3001",
                "http://127.0.0.1:3000",
                "http://127.0.0.1:3001"
            ]
            # Add localhost origins if not already present
            for origin in localhost_origins:
                if origin not in allowed_origins:
                    allowed_origins.append(origin)
            logger.info(f"CORS: Added localhost origins for development: {allowed_origins}")
    else:
        # In production, require CORS_ORIGINS to be set
        if is_production:
            allowed_origins = []
            logger.warning("CORS_ORIGINS not set in production - API will not be accessible from frontend")
        else:
            # Development: Use dev_cors_origins from config/env var, or fallback to localhost defaults
            try:
                web_config = config.get_section("web")
                dev_cors_origins = web_config.get("dev_cors_origins", [])
                
                if dev_cors_origins:
                    allowed_origins = dev_cors_origins
                    logger.info(f"CORS: Allowing origins from config in development: {allowed_origins}")
                else:
                    # Development fallback: Allow common localhost origins for local development
                    allowed_origins = [
                        "http://localhost:3000",
                        "http://localhost:3001",
                        "http://127.0.0.1:3000",
                        "http://127.0.0.1:3001"
                    ]
                    logger.info(
                        f"CORS: Using default development origins: {allowed_origins}. "
                        "Set CORS_ORIGINS or configure dev_cors_origins to customize."
                    )
            except Exception as e:
                # Fallback if config access fails
                allowed_origins = [
                    "http://localhost:3000",
                    "http://localhost:3001",
                    "http://127.0.0.1:3000",
                    "http://127.0.0.1:3001"
                ]
                logger.warning(f"CORS: Config access failed, using default origins: {e}")
    
    if not allowed_origins and is_production:
        logger.warning("CORS_ORIGINS not set in production! API may not be accessible from frontend.")
    
    # Ensure we have at least default origins in development
    if not allowed_origins and not is_production:
        allowed_origins = [
            "http://localhost:3000",
            "http://localhost:3001",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:3001"
        ]
        logger.info(f"CORS: Fallback to default development origins: {allowed_origins}")
    
    # Final safety check - never use empty origins list (would break CORS)
    if not allowed_origins:
        logger.error("CORS: allowed_origins is empty! CORS will not work. Setting to localhost defaults.")
        allowed_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]
    
    logger.info(f"CORS: Final configuration - allow_origins={allowed_origins}, is_production={is_production}")
    
    # Add CORS middleware - this should automatically handle OPTIONS preflight requests
    # The middleware intercepts OPTIONS requests and returns appropriate CORS headers
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "Origin",
            "X-Requested-With",
            "X-Correlation-ID",
            "X-Workspace-Id",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
            "Accept-Language",
            "Cache-Control"
        ],
        expose_headers=["X-Correlation-ID", "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"],
        max_age=3600,  # Cache preflight for 1 hour
    )
    
    # Add CORS Preflight middleware LAST (so it executes FIRST - outermost layer)
    # This intercepts OPTIONS requests before FastAPI routing can reject them
    app.add_middleware(CORSPreflightMiddleware)
    
    # Initialize orchestrator variables (will be initialized in startup event)
    global _orchestrator, _scan_service
    _orchestrator = None
    _scan_service = None
    
    # Scan services will be set after orchestrator initialization
    
    # Backward compatibility is handled in the exception handler (http_exception_handler)
    # No need for duplicate routes - let 404s be caught and handled
    
    # Include routers with API versioning
    # Note: CORS middleware will automatically handle OPTIONS preflight requests
    # Auth router already has /api/v1/auth prefix
    app.include_router(auth_router)
    app.include_router(auth_mfa_router)
    app.include_router(auth_saml_router)
    app.include_router(scim_router)
    app.include_router(scim_admin_router)
    app.include_router(billing_router)
    
    # All other routers - check if they already have prefix
    # If they have /api prefix, use as-is, otherwise add /api/v1
    app.include_router(scans_router)
    app.include_router(findings_router)
    app.include_router(workbench_router)
    app.include_router(reports_router)
    app.include_router(status_router)
    app.include_router(settings_router)
    app.include_router(users_router)
    app.include_router(audits_router)
    app.include_router(platform_audit_router)
    app.include_router(intelligence_router)
    app.include_router(intelligence_governance_router)
    app.include_router(identity_router)
    app.include_router(reasoning_router)
    app.include_router(blast_radius_router)
    app.include_router(digital_twin_router)
    app.include_router(campaigns_router)
    app.include_router(agent_gateway_router)
    app.include_router(redteam_ops_router)
    app.include_router(metasploit_router)
    app.include_router(redteam_gateway_router)
    app.include_router(agent_fleet_router)
    app.include_router(agent_fleet_gateway_router)
    app.include_router(attack_reference_router)
    app.include_router(purple_intelligence_router)
    app.include_router(purple_ops_router)
    app.include_router(purple_ingest_router)
    app.include_router(validation_router)
    app.include_router(evidence_intel_router)
    app.include_router(attack_graph_evidence_router)
    app.include_router(campaign_replay_router)
    app.include_router(finding_imports_router)
    app.include_router(queue_jobs_router)
    app.include_router(system_router)
    app.include_router(files_router)
    app.include_router(notifications_router)
    app.include_router(webhooks_router)
    app.include_router(analytics_router)
    app.include_router(api_keys_router)
    app.include_router(comments_router)
    app.include_router(activity_router)
    app.include_router(schedules_router)
    app.include_router(templates_router)
    app.include_router(sessions_router)
    app.include_router(retention_router)
    app.include_router(batch_router)
    app.include_router(archive_router)
    app.include_router(backup_router)
    app.include_router(payloads_router)
    app.include_router(rules_router)
    app.include_router(binary_analysis_router)
    app.include_router(code_audit_router)
    app.include_router(repo_review_router)
    app.include_router(recon_router)
    app.include_router(network_discovery_router)
    app.include_router(attack_graph_router)
    app.include_router(unified_engagement_router)
    app.include_router(remediation_router)
    app.include_router(asm_router)
    app.include_router(asm_monitoring_router)
    app.include_router(mutation_corpus_router)
    app.include_router(sca_router)
    app.include_router(container_router)
    app.include_router(sast_router)
    app.include_router(scan_pipelines_router)
    app.include_router(scan_diff_router)
    app.include_router(authz_diff_router)
    app.include_router(fp_tracking_router)
    app.include_router(secrets_router)
    app.include_router(cspm_router)
    app.include_router(mobile_router)
    app.include_router(purple_team_router)
    app.include_router(integrations_router)
    app.include_router(dashboard_router)
    app.include_router(command_center_router)
    app.include_router(search_router)
    app.include_router(charts_router)
    app.include_router(workspaces_router)
    app.include_router(export_router)
    app.include_router(ui_router)
    app.include_router(realtime_router)
    app.include_router(exploitdb_router)
    app.include_router(exploit_intel_router)
    app.include_router(feed_intel_router)
    app.include_router(rulepacks_router)
    app.include_router(cve_templates_router)
    app.include_router(local_llm_router)
    app.include_router(scanner_modules_router)
    app.include_router(authenticated_dast_router)
    app.include_router(saas_intake_router)
    app.include_router(saas_intake_discovery_router)
    app.include_router(saas_threat_model_router)
    app.include_router(tenant_assignment_router)
    app.include_router(ssdlc_router)
    app.include_router(assistant_router)
    app.include_router(benchmarks_router)
    app.include_router(attack_intelligence_router)
    app.include_router(continuous_loop_router)
    app.include_router(tools_router)
    app.include_router(extensions_router)
    app.include_router(extension_catalog_router)
    app.include_router(leaked_credentials_router)
    app.include_router(websocket_router)
    
    # Add global OPTIONS handler AFTER all routers (catch-all for CORS preflight)
    # This ensures OPTIONS requests are handled even if routes don't explicitly support them
    @app.options("/{full_path:path}")
    async def global_options_handler(request: Request):
        """Handle CORS preflight OPTIONS requests globally."""
        # CORS middleware will add the headers, we just need to return 200
        from starlette.responses import Response
        return Response(status_code=200)
    
    # GraphQL endpoint (if available)
    if graphql_available:
        app.include_router(graphql_router)
    
    # Root endpoint - API info
    @app.get("/", response_class=HTMLResponse)
    async def root(request: Request):
        """API root endpoint."""
        return HTMLResponse(content="""
        <html>
            <head><title>SIORF API</title></head>
            <body>
                <h1>SIORF API Server</h1>
                <p>API is running. Use the React frontend or API endpoints directly.</p>
                <p><a href="/api/v1/health">Health Check</a> | <a href="/docs">API Documentation</a></p>
            </body>
        </html>
        """)
    
    # Legacy HTML routes - redirect to API docs
    @app.get("/scans", response_class=HTMLResponse)
    async def scans_page(request: Request):
        """Legacy scans page - use API instead."""
        return HTMLResponse(content="<h1>Scans</h1><p>Use API endpoint: <code>GET /api/v1/scans</code> or React frontend</p>")
    
    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    async def scan_detail_page(request: Request, scan_id: str):
        """Legacy scan detail page - use API instead."""
        safe_id = html.escape(scan_id)
        return HTMLResponse(content=f"<h1>Scan {safe_id}</h1><p>Use API endpoint: <code>GET /api/v1/scans/{safe_id}</code> or React frontend</p>")
    
    @app.get("/findings", response_class=HTMLResponse)
    async def findings_page(request: Request):
        """Legacy findings page - use API instead."""
        return HTMLResponse(content="<h1>Findings</h1><p>Use API endpoint: <code>GET /api/v1/findings</code> or React frontend</p>")
    
    @app.get("/reports", response_class=HTMLResponse)
    async def reports_page(request: Request):
        """Legacy reports page - use API instead."""
        return HTMLResponse(content="<h1>Reports</h1><p>Use API endpoints or React frontend</p>")

    @app.get("/settings", response_class=HTMLResponse)
    async def settings_page(request: Request):
        """Legacy settings page - use API instead."""
        return HTMLResponse(content="<h1>Settings</h1><p>Use API endpoint: <code>GET /api/v1/settings</code> or React frontend</p>")

    @app.get("/users", response_class=HTMLResponse)
    async def users_page(request: Request):
        """Legacy users page - use API instead."""
        return HTMLResponse(content="<h1>Users</h1><p>Use API endpoint: <code>GET /api/v1/users</code> or React frontend</p>")

    @app.get("/audits", response_class=HTMLResponse)
    async def audits_page(request: Request):
        """Legacy audits page - use API instead."""
        return HTMLResponse(content="<h1>Audits</h1><p>Use API endpoint: <code>GET /api/v1/audits</code> or React frontend</p>")
    
    # Error handlers
    @app.exception_handler(APIException)
    async def api_exception_handler(request: Request, exc: APIException):
        """Handle API exceptions with standardized format."""
        correlation_id = get_correlation_id(request)
        return JSONResponse(
            status_code=exc.status_code,
            content=create_error_response(
                error_code=exc.error_code,
                message=exc.message,
                correlation_id=correlation_id,
                detail=exc.detail
            ),
            headers={"X-Correlation-ID": correlation_id}
        )
    
    async def _get_current_user_or_none(request: Request) -> Optional[Dict[str, Any]]:
        """Get current user or None if not authenticated. Used for backward compat routes."""
        try:
            from siorf.api.auth.dependencies import get_current_user_dependency
            from fastapi.security import HTTPAuthorizationCredentials
            from fastapi import Depends
            
            # Try to get credentials
            credentials = None
            token = request.cookies.get("access_token")
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[7:]
            
            if token:
                from fastapi.security import HTTPBearer
                security = HTTPBearer(auto_error=False)
                credentials = await security(request)
            
            if credentials or token:
                try:
                    return await get_current_user_dependency(request, credentials)
                except Exception:
                    pass
            
            # Check if anonymous access is allowed
            config = get_config()
            allow_anonymous = config.get("api.anonymous_access", False)
            dev_user_enabled = config.get("api.dev_user_enabled", False)
            environment = os.getenv("ENVIRONMENT", "development")
            is_production = environment == "production"
            
            # Only allow dev user in development mode and if explicitly enabled
            # In production, dev user is completely disabled
            if not is_production and allow_anonymous and dev_user_enabled:
                from siorf.api.auth.rbac import Role, get_permissions_for_role
                admin_permissions = [p.value for p in get_permissions_for_role(Role.ADMIN.value)]
                dev_user_id = config.get("api.dev_user_id")
                dev_username = config.get("api.dev_username")
                
                # Require env vars in development - fail if not set
                if not dev_user_id or not dev_username:
                    logger.error(
                        "Dev user enabled but ANAVESHAK_DEV_USER_ID or ANAVESHAK_DEV_USERNAME not set. "
                        "Set these environment variables in development mode."
                    )
                    return None
                
                return {
                    "user_id": dev_user_id,
                    "username": dev_username,
                    "role": Role.ADMIN.value,
                    "permissions": admin_permissions
                }
            
            return None
        except Exception:
            return None
    
    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        """Handle HTTP exceptions."""
        # Handle 404s for backward compatibility
        if exc.status_code == 404:
            path = request.url.path
            
            # Get current user or require authentication in production
            current_user = await _get_current_user_or_none(request)
            if not current_user:
                correlation_id = get_correlation_id(request)
                return JSONResponse(
                    status_code=401,
                    content=create_error_response(
                        error_code=ErrorCode.AUTH_REQUIRED,
                        message="Authentication required",
                        correlation_id=correlation_id
                    ),
                    headers={"X-Correlation-ID": correlation_id}
                )
            
            # Backward compatibility: redirect old /api/* to /api/v1/*
            # These handlers are called directly, so their route dependencies do
            # not run: apply the same permission here.
            if path in ("/api/status", "/api/stats"):
                from siorf.api.auth.rbac import Permission, check_permission
                if not check_permission(current_user.get("permissions", []), Permission.SCANS_READ):
                    return JSONResponse(status_code=403, content={"detail": "Permission denied: scans:read required"})

            if path == "/api/status":
                from siorf.api.routers.status import get_system_status
                try:
                    return JSONResponse(content=jsonable_encoder(await get_system_status(current_user=current_user)))
                except Exception as e:
                    logger.warning(f"Backward compat /api/status failed: {e}")
                    correlation_id = get_correlation_id(request)
                    return JSONResponse(
                        status_code=503,
                        content=create_error_response(
                            error_code=ErrorCode.SERVICE_UNAVAILABLE,
                            message="Service temporarily unavailable",
                            correlation_id=correlation_id
                        ),
                        headers={"X-Correlation-ID": correlation_id}
                    )
            
            elif path == "/api/stats":
                from siorf.api.routers.status import get_statistics
                try:
                    return JSONResponse(content=jsonable_encoder(await get_statistics(current_user=current_user)))
                except Exception as e:
                    logger.warning(f"Backward compat /api/stats failed: {e}")
                    correlation_id = get_correlation_id(request)
                    return JSONResponse(
                        status_code=503,
                        content=create_error_response(
                            error_code=ErrorCode.SERVICE_UNAVAILABLE,
                            message="Service temporarily unavailable",
                            correlation_id=correlation_id
                        ),
                        headers={"X-Correlation-ID": correlation_id}
                    )
            
            elif path.startswith("/api/scans") and not path.startswith("/api/v1"):
                from siorf.api.routers.scans import list_scans
                status = request.query_params.get("status")
                limit = int(request.query_params.get("limit", 50))
                offset = int(request.query_params.get("offset", 0))
                try:
                    result = await list_scans(status=status, limit=limit, offset=offset, current_user=current_user)
                    correlation_id = get_correlation_id(request)
                    return JSONResponse(status_code=200, content=result, headers={"X-Correlation-ID": correlation_id})
                except Exception as e:
                    logger.warning(f"Backward compat /api/scans failed: {e}")
                    correlation_id = get_correlation_id(request)
                    return JSONResponse(
                        status_code=503,
                        content=create_error_response(
                            error_code=ErrorCode.SERVICE_UNAVAILABLE,
                            message="Service temporarily unavailable",
                            correlation_id=correlation_id
                        ),
                        headers={"X-Correlation-ID": correlation_id}
                    )
            
            elif path.startswith("/api/findings") and not path.startswith("/api/v1"):
                from siorf.api.routers.findings import get_all_findings
                severity = request.query_params.get("severity")
                vuln_type = request.query_params.get("vuln_type")
                limit = int(request.query_params.get("limit", 50))
                offset = int(request.query_params.get("offset", 0))
                try:
                    result = await get_all_findings(severity=severity, type=vuln_type, limit=limit, offset=offset, current_user=current_user)
                    correlation_id = get_correlation_id(request)
                    return JSONResponse(status_code=200, content=result, headers={"X-Correlation-ID": correlation_id})
                except Exception as e:
                    logger.warning(f"Backward compat /api/findings failed: {e}")
                    correlation_id = get_correlation_id(request)
                    return JSONResponse(
                        status_code=503,
                        content=create_error_response(
                            error_code=ErrorCode.SERVICE_UNAVAILABLE,
                            message="Service temporarily unavailable",
                            correlation_id=correlation_id
                        ),
                        headers={"X-Correlation-ID": correlation_id}
                    )
        
        # Normal HTTP exception handling
        correlation_id = get_correlation_id(request)
        
        # Map status codes to error codes
        error_code_map = {
            400: ErrorCode.INVALID_INPUT,
            401: ErrorCode.AUTH_REQUIRED,
            403: ErrorCode.PERMISSION_DENIED,
            404: ErrorCode.NOT_FOUND,
            409: ErrorCode.CONFLICT,
            422: ErrorCode.VALIDATION_ERROR,
            429: ErrorCode.RATE_LIMIT_EXCEEDED,
            500: ErrorCode.INTERNAL_ERROR,
            503: ErrorCode.SERVICE_UNAVAILABLE
        }
        
        error_code = error_code_map.get(exc.status_code, ErrorCode.INTERNAL_ERROR)
        message = exc.detail if isinstance(exc.detail, str) else "An error occurred"
        
        return JSONResponse(
            status_code=exc.status_code,
            content=create_error_response(
                error_code=error_code,
                message=message,
                correlation_id=correlation_id
            ),
            headers={"X-Correlation-ID": correlation_id}
        )
    
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        """Handle validation errors."""
        correlation_id = get_correlation_id(request)
        # "input" and "ctx" echo what the caller sent, which may be a password or
        # token: keep them out of both the log and the response.
        validation_errors = [
            {k: v for k, v in err.items() if k in ("type", "loc", "msg")}
            for err in exc.errors()
        ]

        # Log validation errors for debugging (especially important in production)
        logger = Logger.get_logger(__name__)
        logger.warning(
            f"Validation error on {request.method} {request.url.path}",
            extra={
                "correlation_id": correlation_id,
                "method": request.method,
                "path": request.url.path,
                "validation_errors": validation_errors,
                "client_ip": request.client.host if request.client else "unknown"
            }
        )
        
        return JSONResponse(
            status_code=422,
            content=create_error_response(
                error_code=ErrorCode.VALIDATION_ERROR,
                message="Validation error",
                correlation_id=correlation_id,
                detail={"errors": validation_errors}
            ),
            headers={"X-Correlation-ID": correlation_id}
        )
    
    @app.exception_handler(Exception)
    async def general_exception_handler(request: Request, exc: Exception):
        """Handle all other exceptions."""
        import traceback
        error_detail = str(exc)
        error_traceback = traceback.format_exc()
        correlation_id = get_correlation_id(request)
        
        # Log full error with traceback
        logger.error(
            f"Unhandled exception: {error_detail}",
            extra={
                "correlation_id": correlation_id,
                "exception_type": type(exc).__name__,
                "traceback": error_traceback
            },
            exc_info=True
        )
        
        # Production-safe error response (see _is_verbose_debug_allowed's
        # docstring for why this fails closed on ambiguous ENVIRONMENT).
        is_verbose_debug_allowed = _is_verbose_debug_allowed()

        detail = {}
        if is_verbose_debug_allowed:
            # Include error details in development
            detail = {
                "error_detail": error_detail,
                "exception_type": type(exc).__name__
            }

        return JSONResponse(
            status_code=500,
            content=create_error_response(
                error_code=ErrorCode.INTERNAL_ERROR,
                message=error_detail if is_verbose_debug_allowed else "Internal server error",
                correlation_id=correlation_id,
                detail=detail
            ),
            headers={"X-Correlation-ID": correlation_id}
        )
    
    # Health check endpoint (no auth required)
    @app.get("/api/v1/health")
    async def health_check():
        """Health check endpoint."""
        return {
            "status": "healthy",
            "version": __version__
        }

    # Prometheus metrics endpoint (no auth required)
    @app.get("/api/v1/metrics")
    async def metrics():
        """Prometheus metrics endpoint."""
        try:
            from .middleware.metrics import generate_latest, CONTENT_TYPE_LATEST, PROMETHEUS_AVAILABLE
            from fastapi.responses import Response
            
            if not PROMETHEUS_AVAILABLE:
                return Response(
                    content="Prometheus client not installed",
                    status_code=503,
                    media_type="text/plain"
                )
            
            return Response(
                content=generate_latest(),
                media_type=CONTENT_TYPE_LATEST
            )
        except Exception as e:
            logger.error(f"Metrics endpoint error: {e}")
            return Response(
                content="Metrics unavailable",
                status_code=503,
                media_type="text/plain"
            )
    
    # Readiness endpoint (checks database and orchestrator)
    @app.get("/api/v1/ready")
    async def readiness_check():
        """Readiness check endpoint - verifies system is ready to serve requests."""
        checks = {
            "database": False,
            "orchestrator": False
        }
        
        # Check database using the shared connection pool the app serves from.
        # (Previously this created a throwaway database instance per request,
        # which re-ran the full schema-init DDL and spun up/tore down a new
        # asyncpg pool on every probe - wasteful and prone to 503s under the
        # concurrent probing a multi-worker/k8s deployment generates.)
        try:
            db = await get_database()
            await db.fetchone("SELECT 1")
            checks["database"] = True
        except Exception as e:
            logger.error(f"Database readiness check failed: {e}")
        
        # Check orchestrator
        checks["orchestrator"] = _orchestrator is not None and _scan_service is not None
        
        all_ready = all(checks.values())
        
        status_code = 200 if all_ready else 503
        
        return JSONResponse(
            status_code=status_code,
            content={
                "ready": all_ready,
                "checks": checks
            }
        )
    
    # Handle 404 for favicon and other common requests
    @app.get("/favicon.ico")
    async def favicon():
        """Handle favicon requests."""
        from fastapi.responses import Response
        return Response(status_code=204)  # No content
    
    return app


def get_orchestrator() -> Optional[Orchestrator]:
    """Get orchestrator instance."""
    return _orchestrator


def get_scan_service() -> Optional[ScanService]:
    """Get scan service instance."""
    return _scan_service


# Create app instance for uvicorn
app = create_app()

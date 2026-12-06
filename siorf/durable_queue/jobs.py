"""Queued job kinds beyond web scans and the SAST/SCA/secrets/CSPM uploads.

Every handler re-checks authorization where the job touches a target or reads user data,
then calls the same background function the in-process path uses.

``REPLAY_SAFE`` jobs only analyse stored input or refresh the platform's own data, so a
crashed run is started again. All others send traffic or execute something; after a crash
they are closed as "interrupted" and wait for a person.
"""

import asyncio
import importlib
import json
import os
import tempfile
import time
from typing import Any, Dict, Optional, Tuple

from siorf.utils.logger import Logger

from . import authz
from .handlers import Handler, Refused

logger = Logger.get_logger(__name__)

ACTIVE = ("running", "queued", "paused")
REPLAY_SAFE = frozenset({
    "container", "mobile", "code_audit", "repo_review", "saas_zip", "binary",
    "intel_ingest", "export", "bulk_export", "cve_templates", "reeval",
})


async def _database() -> Any:
    from siorf.api.dependencies import get_database

    return await get_database()


def _payload(row: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(row.get("payload") or "{}")


def _router(name: str) -> Any:
    return importlib.import_module(f"siorf.api.routers.{name}")


async def _service(name: str, getter: Optional[str] = None) -> Any:
    module = importlib.import_module(f"siorf.api.services.{name}_service")
    return await getattr(module, getter or f"get_{name}_service")()


def _state(status: str) -> str:
    """The record status for a queue outcome."""
    return "running" if status in ("queued", "paused") else "failed"


class Context:
    """What handlers need from the process that runs them."""

    def __init__(self, orchestrator: Any):
        self.orchestrator = orchestrator

    def scan_service(self) -> Any:
        from siorf.api.dependencies import get_scan_service
        from siorf.api.services.scan_service import ScanService

        try:
            service = get_scan_service()
        except Exception:  # noqa: BLE001 - standalone worker without the API app
            service = None
        return service or ScanService(self.orchestrator)


class RecordHandler(Handler):
    """A job whose state lives in one row of a module table."""

    service_name = ""
    table = ""
    key = ""
    update = "update_scan_status"

    def __init__(self, context: Context):
        self.context = context
        self._ensured = False

    async def service(self) -> Any:
        service = await _service(self.service_name)
        if not self._ensured:  # once: heartbeats call this every few seconds
            await service._ensure_table_exists()
            self._ensured = True
        return service

    async def status(self, ref_id: str) -> Optional[str]:
        service = await self.service()
        row = await service.db.fetchone(
            f"SELECT status FROM {self.table} WHERE {self.key} = ?", (ref_id,))
        return row["status"] if row else None

    async def authorize(self, db: Any, payload: Dict[str, Any]) -> None:
        """Raise Refused when the job may no longer run."""

    async def execute(self, row: Dict[str, Any], payload: Dict[str, Any], service: Any) -> None:
        raise NotImplementedError

    async def run(self, row: Dict[str, Any]) -> None:
        if await self.status(row["ref_id"]) not in ACTIVE:
            return  # deleted, or already finished
        payload = _payload(row)
        await self.authorize(await _database(), payload)
        await self.execute(row, payload, await self.service())

    async def exists(self, row: Dict[str, Any]) -> bool:
        return await self.status(row["ref_id"]) is not None

    async def on_stopped(self, row: Dict[str, Any], status: str, reason: str) -> None:
        current = await self.status(row["ref_id"])
        if current not in ACTIVE:
            return
        state = _state(status)
        if state == "running":
            state = current
        await getattr(await self.service(), self.update)(
            row["ref_id"], state, {"stage": status, "error": reason})

    async def touch(self, ref_id: str) -> None:
        service = await self.service()
        await service.db.execute(
            f"UPDATE {self.table} SET updated_at = ? WHERE {self.key} = ? "
            "AND status IN ('running', 'queued')",
            (time.time(), ref_id),
        )


def _blob(row: Dict[str, Any]) -> bytes:
    if row.get("payload_blob") is None:
        raise Refused("The queued upload is no longer available; upload it again")
    return bytes(row["payload_blob"])


# -- static analysis of stored input ------------------------------------------

class ContainerJob(RecordHandler):
    service_name, table, key = "container", "container_scans", "scan_id"

    async def execute(self, row, payload, service):
        await _router("container")._run_scan_background(
            data=_blob(row), container_service=service, **payload)


class MobileJob(RecordHandler):
    service_name, table, key = "mobile", "mobile_scans", "scan_id"

    async def execute(self, row, payload, service):
        await _router("mobile")._run_scan_background(
            data=_blob(row), mobile_service=service, **payload)


class CodeAuditJob(RecordHandler):
    service_name, table, key, update = "code_audit", "code_audits", "audit_id", "update_audit_status"

    async def execute(self, row, payload, service):
        await _router("code_audit")._run_audit_background(
            zip_bytes=_blob(row), audit_service=service, **payload)


class SaasZipJob(RecordHandler):
    service_name, table, key = "saas_intake_discovery", "saas_intake_discovery_jobs", "job_id"
    update = "update_job_status"

    async def execute(self, row, payload, service):
        await _router("saas_intake_discovery")._run_zip_discovery_background(
            zip_bytes=_blob(row), discovery_service=service, **payload)


def binary_source(tmp_path: str, source: Dict[str, Any], temporary: bool) -> Tuple[Dict[str, Any], Optional[bytes]]:
    """(payload fields, blob) for a binary analysis: the durable stored upload when there is
    one (shared storage), otherwise the bytes themselves. Removes the API's temp file."""
    stored = (source or {}).get("storage_path")
    if stored and os.path.isfile(stored):
        fields, blob = {"path": str(stored)}, None
    elif temporary:
        with open(tmp_path, "rb") as handle:
            blob = handle.read()
        fields = {"path": None, "suffix": os.path.splitext(tmp_path)[1]}
    else:
        fields, blob = {"path": tmp_path}, None
    if temporary and os.path.exists(tmp_path):
        os.unlink(tmp_path)
    return fields, blob


class BinaryJob(RecordHandler):
    service_name, table, key = "binary_analysis", "binary_analyses", "analysis_id"
    update = "update_analysis_status"

    async def execute(self, row, payload, service):
        path, suffix = payload.pop("path", None), payload.pop("suffix", "")
        temporary = path is None
        if temporary:
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as handle:
                handle.write(_blob(row))
                path = handle.name
        elif not os.path.isfile(path):
            raise Refused("The stored binary is not available to this worker; upload it again")
        try:
            await _router("binary_analysis")._run_analysis_background(
                tmp_path=path, analysis_service=service, cleanup_temp_file=temporary, **payload)
        finally:
            if temporary and os.path.exists(path):
                os.unlink(path)


class SandboxJob(RecordHandler):
    """Fuzzing of the uploaded binary in the container sandbox; its state is in the results."""

    service_name, table, key = "binary_analysis", "binary_analyses", "analysis_id"

    async def status(self, ref_id):
        service = await self.service()
        analysis = await service.get_analysis(ref_id)
        if not analysis:
            return None
        return str(((analysis.get("results") or {}).get("sandbox_dynamic") or {}).get("status") or "none")

    async def exists(self, row):  # cheap: heartbeats must not load the whole results document
        return await RecordHandler.status(self, row["ref_id"]) is not None

    async def _store(self, ref_id: str, changes: Dict[str, Any]) -> None:
        service = await self.service()
        current = await service.get_analysis(ref_id)
        results = dict(current.get("results") or {})
        results["sandbox_dynamic"] = {**(results.get("sandbox_dynamic") or {}), **changes}
        await service.save_analysis(
            analysis_id=ref_id, file_path=current.get("file_path") or "",
            file_hash=current.get("file_hash") or "",
            analysis_type=current.get("analysis_type") or "comprehensive", results=results,
            status=current.get("status") or "completed", progress=current.get("progress") or {})

    async def authorize(self, db, payload):
        user = await authz.recheck(db, payload["who"])
        service = await self.service()
        analysis = await service.get_analysis(payload["analysis_id"])
        owner = (analysis or {}).get("uploaded_by")
        if user and owner and user["role"] != "admin" and owner != user["user_id"]:
            raise Refused("Not run: the requester no longer has access to this analysis")

    async def execute(self, row, payload, service):
        router = _router("binary_analysis")
        if not os.path.isfile(payload["binary_path"]):
            raise Refused("The stored binary is not available to this worker; upload it again")
        await self._store(row["ref_id"], {"started_at": time.time()})
        await router._run_sandbox_job(
            row["ref_id"], router.SandboxFuzzRequest(**payload["request"]), service, payload["binary_path"])

    async def on_stopped(self, row, status, reason):
        if status in ("queued", "paused") or await self.status(row["ref_id"]) != "running":
            return
        await self._store(row["ref_id"], {"status": status, "reason": reason, "finished_at": time.time()})

    async def touch(self, ref_id):
        return None


# -- jobs that send traffic ----------------------------------------------------

def _recon_enabled() -> None:
    from siorf.config import Config

    if not Config().config.get("recon", {}).get("enabled", True):
        raise Refused("Not run: the recon module is disabled on this instance")


async def _targets_repository() -> Any:
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    return AuthorizedTargetsRepository(await _database())


class ReconJob(RecordHandler):
    service_name, table, key = "recon", "recon_scans", "scan_id"

    async def authorize(self, db, payload):
        _recon_enabled()
        await authz.recheck(db, payload["who"], targets=[payload["args"]["target"]], engine="recon")

    async def execute(self, row, payload, service):
        await _router("recon")._run_recon_background(
            recon_service=service, scan_service=self.context.scan_service(),
            authorized_targets_repo=await _targets_repository(), **payload["args"])


class AsmJob(RecordHandler):
    service_name, table, key = "recon", "recon_scans", "scan_id"

    async def authorize(self, db, payload):
        _recon_enabled()
        await authz.recheck(db, payload["who"], targets=[payload["args"]["target"]], engine="recon")

    async def execute(self, row, payload, service):
        asm = await _service("asm")
        if asm.on_new_assets is None:  # the API process wires this at startup; workers do it here
            async def _on_new_assets(values):
                for value in values:
                    await self.context.orchestrator.trigger_continuous_scan(value)

            asm.on_new_assets = _on_new_assets
        await _router("asm")._run_asm_scan_background(
            asm_service=asm, recon_service=service,
            authorized_targets_repo=await _targets_repository(), **payload["args"])


class NetworkDiscoveryJob(RecordHandler):
    service_name, table, key = "network_discovery", "network_discovery_scans", "scan_id"

    async def authorize(self, db, payload):
        from siorf.config import Config

        if not Config().config.get("network_discovery", {}).get("enabled", False):
            raise Refused("Not run: network discovery is disabled on this instance "
                          "(NETWORK_SCAN_EXECUTION_ENABLED)")
        await authz.recheck(
            db, payload["who"], networks=[payload["args"]["target"]],
            engine=payload.get("engine") or "network_discovery")

    async def execute(self, row, payload, service):
        await _router("network_discovery")._run_network_discovery_background(
            network_discovery_service=service,
            authorized_targets_repo=await _targets_repository(), **payload["args"])


class SaasUrlJob(RecordHandler):
    service_name, table, key = "saas_intake_discovery", "saas_intake_discovery_jobs", "job_id"
    update = "update_job_status"

    async def authorize(self, db, payload):
        from siorf.config import Config

        if not Config().config.get("saas_intake_discovery", {}).get("enabled", True):
            raise Refused("Not run: SaaS intake discovery is disabled on this instance")
        await authz.recheck(db, payload["who"], targets=[payload["args"]["target"]], engine="recon")

    async def execute(self, row, payload, service):
        await _router("saas_intake_discovery")._run_url_discovery_background(
            discovery_service=service, recon_service=await _service("recon"),
            authorized_targets_repo=await _targets_repository(), **payload["args"])


def scanner_module_replay_safe(module_id: str) -> bool:
    """Modules that read files or stored results. Secret validation presents real credentials
    to their providers, so it is not repeated unattended."""
    from siorf.scanner_modules.access import OFFLINE_MODULES

    return module_id in OFFLINE_MODULES and module_id != "secret-validator"


class ScannerModuleJob(RecordHandler):
    service_name, table, key = "scanner_modules", "scanner_module_runs", "run_id"
    update = "update_status"

    async def authorize(self, db, payload):
        from siorf.campaigns.gate import campaign_required
        from siorf.scanner_modules.access import ScannerAccessDenied, campaign_targets, check_run_access

        module_id, target, config = payload["module_id"], payload["target"], payload["config"]
        who = payload["who"]
        user = await authz.recheck(db, {**who, "campaign_id": None}) if who.get("user_id") else None
        if payload.get("ssdlc"):
            # SSDLC runs are authorized by the linked intake's allow-list and approval.
            ssdlc = payload["ssdlc"]
            service = await _service("ssdlc")
            scope = type("Scope", (), {"is_admin": bool(ssdlc.get("admin"))})()
            try:
                await service.authorize_pipeline_target(ssdlc["workspace_id"], target, config, scope)
            except ValueError as exc:
                raise Refused(f"Not run: {exc}") from exc
            return
        if user is None:
            raise Refused("Not run: this run has no owner to authorize it")
        try:
            await check_run_access(
                db, user, module_id, target, config, workspace_id=payload.get("workspace_id"))
            targets = await campaign_targets(module_id, target, config)
        except ScannerAccessDenied as exc:
            raise Refused(f"Not run: {exc}") from exc
        if targets and (who.get("campaign_id") or campaign_required()):
            await _campaign(db, user, who, targets, payload.get("engine") or "scanner_module")

    async def execute(self, row, payload, service):
        from siorf.attack_engine.oob_collaborator import oob_owner

        router = _router("scanner_modules")
        body = router.ScannerModuleRunCreate(
            module_id=payload["module_id"], target=payload["target"], config=payload["config"])
        with oob_owner(*payload.get("oob", (None, None))):
            await router._run_background(row["ref_id"], body, service)


async def _campaign(db, user, who, targets, engine):
    from fastapi import HTTPException

    from siorf.campaigns.gate import enforce_campaign_gate

    more = {"extra_targets": tuple(targets[1:])} if len(targets) > 1 else {}
    try:
        await enforce_campaign_gate(
            db, user, who.get("workspace_id"), who.get("campaign_id"), targets[0], engine,
            recheck=True, **more)
    except HTTPException as exc:
        raise Refused(f"Not run: {exc.detail}") from exc


class PurplePhaseJob(Handler):
    """ref_id is "<run_id>:<phase_id>". Never replayed: every kind sends traffic."""

    def __init__(self, context: Context):
        self.context = context

    async def _phase(self, ref_id: str) -> Tuple[Any, Optional[Dict[str, Any]], str, str]:
        run_id, _, phase_id = ref_id.partition(":")
        service = await _service("purple_team")
        run = await service.get_run(run_id)
        phase = _router("purple_team")._phase_state(run, phase_id) if run else None
        return service, phase, run_id, phase_id

    async def run(self, row):
        from fastapi import HTTPException

        from siorf.purple_team.phase_executors import _kill_switch_enabled

        service, phase, run_id, phase_id = await self._phase(row["ref_id"])
        if not phase or phase.get("execution_status") != "running":
            return
        payload, router, db = _payload(row), _router("purple_team"), await _database()
        if not _kill_switch_enabled():
            raise Refused("Not run: purple-team phase execution is disabled on this instance")
        args = payload["args"]
        user = await authz.recheck(db, payload["who"], targets=[args["target"]], engine="purple_team")
        if user:
            try:
                await router._visible_run(service, run_id, user)
            except HTTPException as exc:
                raise Refused("Not run: the requester no longer has access to this run") from exc
        edb_id = confirm_token = None
        if args["execution_kind"] == "exploit_poc":
            from siorf.api.auth.rbac import Permission, check_permission
            from siorf.utils.credential_crypto import decrypt_credential

            if not user or not check_permission(user["permissions"], Permission.POC_EXECUTE):
                raise Refused("Not run: the requester no longer has the poc:execute permission")
            edb_id = payload["poc"]["edb_id"]
            confirm_token = decrypt_credential(payload["poc"]["confirm_token"])
        await router._run_phase_execution_background(
            run_id=run_id, phase_id=phase_id, edb_id=edb_id, confirm_token=confirm_token, svc=service,
            authorized_targets_repo=await _targets_repository(), **args)

    async def exists(self, row):
        return (await self._phase(row["ref_id"]))[1] is not None

    async def on_stopped(self, row, status, reason):
        if status in ("queued", "paused"):
            return
        service, phase, run_id, phase_id = await self._phase(row["ref_id"])
        if not phase or phase.get("execution_status") != "running":
            return
        args = _payload(row).get("args") or {}
        await service.record_phase_execution_result(
            run_id, phase_id, args.get("executed_by") or "unknown", row["created_at"],
            result=None, error=f"{status}: {reason}")


# -- platform data jobs --------------------------------------------------------

class IntelIngestJob(Handler):
    """One ingestion request: one batch, or several run one after another. Idempotent."""

    def __init__(self, context: Context):
        self.context = context

    async def _running(self, db: Any, batch_id: str) -> bool:
        row = await db.fetchone("SELECT status FROM ic_batches WHERE batch_id = ?", (batch_id,))
        return bool(row) and row["status"] == "running"

    async def run(self, row):
        from siorf.intelligence.service import IntelligenceService

        payload, router, db = _payload(row), _router("intelligence"), await _database()
        await authz.recheck(db, payload["who"])
        service = IntelligenceService(db)
        await service.ensure_schema()
        for item in payload["items"]:
            if not await self._running(db, item["batch_id"]):
                continue  # finished before a restart
            adapter = router.ADAPTERS[item["adapter_id"]]
            try:
                await service.run_batch(
                    adapter, payload["who"]["workspace_id"], payload["actor"], item["options"],
                    item["batch_id"])
            except Exception as exc:  # noqa: BLE001 - one adapter never stops the rest
                logger.error(f"Ingestion adapter {adapter.adapter_id} raised {type(exc).__name__}")

    async def on_stopped(self, row, status, reason):
        if status in ("queued", "paused"):
            return
        db = await _database()
        for item in _payload(row).get("items") or []:
            await db.execute(
                "UPDATE ic_batches SET status = 'failed', completed_at = ?, errors = ? "
                "WHERE batch_id = ? AND status = 'running'",
                (time.time(), json.dumps([{"source_id": "*", "error": reason}]), item["batch_id"]))


class ExportJob(Handler):
    def __init__(self, context: Context):
        self.context = context

    async def _db(self) -> Any:
        from siorf.storage.shared_db import shared_database

        db = shared_database()
        await db.connect()
        return db

    async def run(self, row):
        from siorf.api.services import export_service

        db = await self._db()
        job = await db.fetchone("SELECT status FROM export_jobs WHERE export_id = ?", (row["ref_id"],))
        if not job or job["status"] not in ("pending", "processing"):
            return
        payload = _payload(row)
        who = payload["who"]
        user = await authz.load_user(await _database(), who["user_id"], who["permissions"])
        if not export_service.may_export(payload["args"]["entity"], user):
            raise Refused("Not run: the requester no longer has permission to export this data")
        args = payload["args"]
        await export_service.run_export(
            db, self.context.scan_service(), user, row["ref_id"], args["entity"], args["fmt"],
            args["filters"], args["fields"], args["include_metadata"])

    async def on_stopped(self, row, status, reason):
        db = await self._db()
        state = "pending" if status in ("queued", "paused") else "failed"
        await db.execute(
            "UPDATE export_jobs SET status = ? WHERE export_id = ? AND status IN ('pending', 'processing')",
            (state, row["ref_id"]))


async def save_bulk_export(db: Any, job: Dict[str, Any]) -> None:
    content = job.get("content")
    body = {k: v for k, v in job.items() if k != "content"}
    if content is not None:
        body["content_is_text"] = isinstance(content, str)
        content = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    now = time.time()
    await db.execute(
        "INSERT INTO bulk_export_jobs (export_id, created_by, body, content, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (export_id) DO UPDATE SET "
        "body = excluded.body, content = excluded.content, updated_at = excluded.updated_at",
        (job["export_id"], job.get("created_by"), json.dumps(body, default=str), content, now, now))


async def load_bulk_export(db: Any, export_id: str) -> Optional[Dict[str, Any]]:
    row = await db.fetchone("SELECT body, content FROM bulk_export_jobs WHERE export_id = ?", (export_id,))
    if not row:
        return None
    job = json.loads(row["body"])
    if row["content"] is not None:
        raw = bytes(row["content"])
        job["content"] = raw.decode("utf-8") if job.get("content_is_text") else raw
    return job


class BulkExportJob(Handler):
    def __init__(self, context: Context):
        self.context = context

    async def run(self, row):
        db = await _database()
        job = await load_bulk_export(db, row["ref_id"])
        if not job or job["status"] not in ("pending", "processing"):
            return
        who = _payload(row)["who"]
        user = await authz.recheck(db, who)
        router, service = _router("scans"), self.context.scan_service()
        if router.scan_service is None:
            router.scan_service = service
        visible = [s for s in job["scan_ids"]
                   if await router.scan_service.get_scan(s, requesting_user=user)]
        if not visible:
            raise Refused("Not run: the requester can no longer read any of these scans")
        router._export_jobs[row["ref_id"]] = job
        try:
            await router._process_bulk_export(
                row["ref_id"], visible, job["format"], job["include_findings"])
            await save_bulk_export(db, job)
        finally:
            router._export_jobs.pop(row["ref_id"], None)

    async def on_stopped(self, row, status, reason):
        db = await _database()
        job = await load_bulk_export(db, row["ref_id"])
        if job and job["status"] in ("pending", "processing"):
            job["status"] = "pending" if status in ("queued", "paused") else "failed"
            job["error"] = reason
            await save_bulk_export(db, job)


async def save_repo_review(db: Any, job: Dict[str, Any]) -> None:
    await db.execute(
        "INSERT INTO repo_review_jobs (review_id, owner, status, progress, results, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (review_id) DO UPDATE SET status = excluded.status, "
        "progress = excluded.progress, results = excluded.results, updated_at = excluded.updated_at",
        (job["review_id"], job["owner"], job["status"], json.dumps(job["progress"], default=str),
         json.dumps(job["results"], default=str), job["created_at"], job["updated_at"]))


async def load_repo_review(db: Any, review_id: str) -> Optional[Dict[str, Any]]:
    row = await db.fetchone("SELECT * FROM repo_review_jobs WHERE review_id = ?", (review_id,))
    if not row:
        return None
    return {**dict(row), "progress": json.loads(row["progress"]), "results": json.loads(row["results"])}


class RepoReviewJob(Handler):
    def __init__(self, context: Context):
        self.context = context

    async def run(self, row):
        from siorf.utils.credential_crypto import decrypt_credential

        db = await _database()
        job = await load_repo_review(db, row["ref_id"])
        if not job or job["status"] != "running":
            return
        payload, router = _payload(row), _router("repo_review")
        await authz.recheck(db, payload["who"])
        request = payload["request"]
        for part in (request, request.get("base"), request.get("head")):
            if part and part.get("private_token"):
                part["private_token"] = decrypt_credential(part["private_token"])
        compare = "base" in request
        model = router.RepoCompareRequest if compare else router.RepoReviewRequest
        router._JOBS[row["ref_id"]] = job

        async def flush() -> None:
            while True:
                await asyncio.sleep(2.0)
                if job["status"] == "running":
                    await save_repo_review(db, job)

        flusher = asyncio.create_task(flush())
        try:
            await (router._run_compare if compare else router._run_review)(row["ref_id"], model(**request))
            flusher.cancel()
            await asyncio.gather(flusher, return_exceptions=True)
            await save_repo_review(db, job)
        finally:
            flusher.cancel()
            router._JOBS.pop(row["ref_id"], None)

    async def on_stopped(self, row, status, reason):
        db = await _database()
        job = await load_repo_review(db, row["ref_id"])
        if job and job["status"] == "running":
            if status not in ("queued", "paused"):
                job["status"] = "failed"
            job["progress"] = {"stage": status, "error": reason}
            job["updated_at"] = time.time()
            await save_repo_review(db, job)


class CveTemplateJob(Handler):
    def __init__(self, context: Context):
        self.context = context

    async def _repository(self) -> Tuple[Any, Any]:
        from siorf.storage.cve_template_repository import CveTemplateRepository

        db = await _database()
        return db, CveTemplateRepository(db)

    async def run(self, row):
        from siorf.intel.cve_template_generator import CveTemplateGenerator

        db, repository = await self._repository()
        existing = await repository.get_sync_run(row["ref_id"])
        if existing and existing["status"] != "running":
            return
        payload = _payload(row)
        await authz.recheck(db, payload["who"])
        # The generator creates the run row itself; drop the placeholder or the crashed attempt.
        await db.execute("DELETE FROM cve_template_sync_runs WHERE run_id = ?", (row["ref_id"],))
        await CveTemplateGenerator(db).run(run_id=row["ref_id"], trigger_source=payload["trigger"])

    async def on_stopped(self, row, status, reason):
        if status in ("queued", "paused"):
            return
        _db, repository = await self._repository()
        existing = await repository.get_sync_run(row["ref_id"])
        if existing and existing["status"] == "running":
            await repository.update_sync_run(
                row["ref_id"], status="failed", error=reason, finished_at=time.time())


class ReevalJob(Handler):
    def __init__(self, context: Context):
        self.context = context

    async def run(self, row):
        from siorf.intel.reeval_service import ReevalService

        await ReevalService(await _database(), self.context.scan_service()).reevaluate_after_sync(
            _payload(row)["trigger"])


HANDLERS = {
    "container": ContainerJob,
    "mobile": MobileJob,
    "code_audit": CodeAuditJob,
    "repo_review": RepoReviewJob,
    "recon": ReconJob,
    "asm": AsmJob,
    "network_discovery": NetworkDiscoveryJob,
    "saas_url": SaasUrlJob,
    "saas_zip": SaasZipJob,
    "binary": BinaryJob,
    "binary_sandbox": SandboxJob,
    "scanner_module": ScannerModuleJob,
    "purple_phase": PurplePhaseJob,
    "intel_ingest": IntelIngestJob,
    "export": ExportJob,
    "bulk_export": BulkExportJob,
    "cve_templates": CveTemplateJob,
    "reeval": ReevalJob,
}


def build_handlers(orchestrator: Any) -> Dict[str, Handler]:
    context = Context(orchestrator)
    return {kind: handler(context) for kind, handler in HANDLERS.items()}

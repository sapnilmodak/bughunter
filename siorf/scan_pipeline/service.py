"""Storage and execution of scan pipelines. The nodes themselves are executed by ``runners``."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from siorf.api.auth.rbac import Permission, TenantScope, check_permission
from siorf.scan_pipeline import graph as g
from siorf.scan_pipeline import runners, schema
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

HEARTBEAT_SECONDS = 20.0
CANCEL_POLL_SECONDS = 2.0
STALE_SECONDS = 900.0
MAX_ACTIVE_RUNS = 3
_STALE_MESSAGE = "The run stopped reporting progress (for example after a server restart)"


class PipelineNotFound(LookupError):
    pass


class PipelineBusy(RuntimeError):
    pass


class PipelineConflict(RuntimeError):
    pass


class ScanPipelineService:
    def __init__(self, db: Any):
        self.db = db
        self._ready = False
        self._tasks: set = set()
        self._start_lock = asyncio.Lock()
        self._cancel_events: Dict[str, asyncio.Event] = {}

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for statement in schema.DDL:
            await self.db.execute(statement)
        self._ready = True

    # ------------------------------------------------------------------ pipelines
    @staticmethod
    def _definition(name: str, graph: Any) -> Tuple[str, Dict[str, Any]]:
        title = (name or "").strip()
        if not title or len(title) > 120:
            raise g.PipelineError("Name is required and limited to 120 characters")
        clean = g.validate_graph(graph)
        for node in clean["nodes"]:
            url = node["params"].get("repo_url") if node["type"] == "git_source" else None
            if url:
                # Credentials must never be stored. The scheme rules are applied at run time.
                g.check_repo_url(url, allow_local_paths=True)
        return title, clean

    @staticmethod
    def _pipeline(row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "pipeline_id": row["pipeline_id"], "name": row["name"], "graph": json.loads(row["graph"]),
            "created_by": row["created_by"], "created_at": row["created_at"], "updated_at": row["updated_at"],
        }

    async def list_pipelines(self, scope: TenantScope) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall(
            "SELECT * FROM sp_pipelines WHERE tenant_workspace_id = ? ORDER BY updated_at DESC LIMIT 200",
            (scope.workspace_id,))
        return [self._pipeline(dict(r)) for r in rows]

    async def get_pipeline(self, pipeline_id: str, scope: TenantScope) -> Dict[str, Any]:
        await self.ensure_schema()
        row = await self.db.fetchone(
            "SELECT * FROM sp_pipelines WHERE pipeline_id = ? AND tenant_workspace_id = ?",
            (pipeline_id, scope.workspace_id))
        if not row:
            raise PipelineNotFound("Pipeline not found")
        return self._pipeline(dict(row))

    async def create_pipeline(self, name: str, graph: Any, scope: TenantScope, user_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        title, clean = self._definition(name, graph)
        pipeline_id, now = str(uuid.uuid4()), time.time()
        await self.db.execute(
            "INSERT INTO sp_pipelines (pipeline_id, tenant_workspace_id, name, graph, created_by, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (pipeline_id, scope.workspace_id, title, json.dumps(clean), user_id, now, now))
        return await self.get_pipeline(pipeline_id, scope)

    async def update_pipeline(self, pipeline_id: str, name: str, graph: Any, scope: TenantScope) -> Dict[str, Any]:
        await self.get_pipeline(pipeline_id, scope)
        title, clean = self._definition(name, graph)
        await self.db.execute(
            "UPDATE sp_pipelines SET name = ?, graph = ?, updated_at = ? "
            "WHERE pipeline_id = ? AND tenant_workspace_id = ?",
            (title, json.dumps(clean), time.time(), pipeline_id, scope.workspace_id))
        return await self.get_pipeline(pipeline_id, scope)

    async def delete_pipeline(self, pipeline_id: str, scope: TenantScope) -> None:
        """Removes the pipeline and its run history. The scan records the runs created stay."""
        await self.get_pipeline(pipeline_id, scope)
        for table in ("sp_runs", "sp_pipelines"):
            await self.db.execute(
                f"DELETE FROM {table} WHERE pipeline_id = ? AND tenant_workspace_id = ?",
                (pipeline_id, scope.workspace_id))

    # ------------------------------------------------------------------ runs
    def _run(self, row: Dict[str, Any], detail: bool) -> Dict[str, Any]:
        status, error = row["status"], row["error"]
        if status == "running" and time.time() - float(row["updated_at"]) > STALE_SECONDS:
            status, error = "failed", _STALE_MESSAGE
        out = {
            "run_id": row["run_id"], "pipeline_id": row["pipeline_id"], "name": row["name"], "status": status,
            "verdict": row["verdict"], "error": error, "created_by": row["created_by"],
            "created_at": row["created_at"], "updated_at": row["updated_at"],
        }
        if detail:
            out["graph"] = json.loads(row["graph"])
            out["nodes"] = json.loads(row["nodes"])
        return out

    async def list_runs(self, pipeline_id: str, scope: TenantScope) -> List[Dict[str, Any]]:
        await self.get_pipeline(pipeline_id, scope)
        rows = await self.db.fetchall(
            "SELECT run_id, pipeline_id, name, status, verdict, error, created_by, created_at, updated_at "
            "FROM sp_runs WHERE pipeline_id = ? AND tenant_workspace_id = ? ORDER BY created_at DESC LIMIT 50",
            (pipeline_id, scope.workspace_id))
        return [self._run(dict(r), detail=False) for r in rows]

    async def get_run(self, run_id: str, scope: TenantScope) -> Dict[str, Any]:
        await self.ensure_schema()
        row = await self.db.fetchone(
            "SELECT * FROM sp_runs WHERE run_id = ? AND tenant_workspace_id = ?", (run_id, scope.workspace_id))
        if not row:
            raise PipelineNotFound("Run not found")
        return self._run(dict(row), detail=True)

    async def _preflight(self, graph: Dict[str, Any], context: runners.Context) -> None:
        """Everything that can refuse a run is checked before any clone, upload read or network I/O."""
        g.check_runnable(graph)
        permissions = context.user.get("permissions", [])
        for node in graph["nodes"]:
            definition = g.CATALOG[node["type"]]
            required = definition["permission"]
            if required and not check_permission(permissions, Permission(required)):
                raise runners.PipelineForbidden(f"{definition['label']} needs the {required} permission")
        for node in graph["nodes"]:
            consumers = g.repo_consumers(graph, node["id"]) if node["type"] == "git_source" else []
            await runners.preflight(node, consumers, context)

    async def check(self, graph: Any, scope: TenantScope, user: Dict[str, Any]) -> Dict[str, Any]:
        """Would this graph be allowed to start? Runs every pre-start check and starts nothing."""
        clean = g.validate_graph(graph)
        context = runners.Context(db=self.db, scope=scope, user=user)
        await self._preflight(clean, context)
        # Asking must not use up quota: reserve to learn whether the plan allows it, then give back.
        await runners.release_plan(list((await runners.reserve_plan(clean, context)).values()), context)
        return {"ok": True}

    async def start_run(self, pipeline_id: str, scope: TenantScope, user: Dict[str, Any]) -> Dict[str, Any]:
        pipeline = await self.get_pipeline(pipeline_id, scope)
        graph = g.validate_graph(pipeline["graph"])
        context = runners.Context(db=self.db, scope=scope, user=user)
        await self._preflight(graph, context)
        states = {
            n["id"]: {"type": n["type"], "status": "pending", "detail": {}, "error": None}
            for n in graph["nodes"]
        }
        run_id, now = str(uuid.uuid4()), time.time()
        async with self._start_lock:
            row = await self.db.fetchone(
                "SELECT COUNT(*) AS c FROM sp_runs WHERE tenant_workspace_id = ? AND status = ? AND updated_at > ?",
                (scope.workspace_id, "running", now - STALE_SECONDS))
            if int(row["c"]) >= MAX_ACTIVE_RUNS:
                raise PipelineBusy(f"This workspace already has {MAX_ACTIVE_RUNS} pipeline runs in progress")
            reserved = await runners.reserve_plan(graph, context)
            try:
                await self.db.execute(
                    "INSERT INTO sp_runs (run_id, pipeline_id, tenant_workspace_id, name, status, verdict, error, "
                    "graph, nodes, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (run_id, pipeline_id, scope.workspace_id, pipeline["name"], "running", None, None,
                     json.dumps(graph), json.dumps(states), str(user.get("user_id", "unknown")), now, now))
            except BaseException:
                await runners.release_plan(list(reserved.values()), context)
                raise
        self._cancel_events[run_id] = asyncio.Event()
        task = asyncio.create_task(self._execute(run_id, pipeline["name"], graph, states, context, reserved))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return await self.get_run(run_id, scope)

    async def cancel_run(self, run_id: str, scope: TenantScope) -> Dict[str, Any]:
        """Marks the run cancelled. The process executing it (this one or another worker) stops its nodes."""
        run = await self.get_run(run_id, scope)
        if run["status"] != "running":
            raise PipelineConflict(f"The run is already {run['status']}")
        await self.db.execute(
            "UPDATE sp_runs SET status = ?, error = ?, updated_at = ? "
            "WHERE run_id = ? AND tenant_workspace_id = ? AND status = ?",
            ("cancelled", runners.CANCEL_REASON, time.time(), run_id, scope.workspace_id, "running"))
        event = self._cancel_events.get(run_id)
        if event:
            event.set()
        return await self.get_run(run_id, scope)

    async def wait_for_runs(self) -> None:
        """Used by tests."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks))

    async def _execute(
        self, run_id: str, name: str, graph: Dict[str, Any], states: Dict[str, Any], context: runners.Context,
        reserved: Dict[str, str],
    ) -> None:
        nodes = {n["id"]: n for n in graph["nodes"]}
        parents = g.parents_of(graph)
        outputs: Dict[str, Dict[str, Any]] = {}
        tasks: Dict[str, asyncio.Task] = {}
        lock = asyncio.Lock()
        cancel = self._cancel_events.setdefault(run_id, asyncio.Event())

        async def save() -> None:
            async with lock:
                await self.db.execute(
                    "UPDATE sp_runs SET nodes = ?, updated_at = ? WHERE run_id = ? AND status = ?",
                    (json.dumps(states, default=str), time.time(), run_id, "running"))

        async def run_node(node_id: str) -> None:
            if parents[node_id]:
                await asyncio.gather(*(tasks[p] for p in parents[node_id]))
            state = states[node_id]
            blocked = [p for p in parents[node_id] if states[p]["status"] != "completed"]
            if blocked:
                # A gate or report must never be built from a partial set of inputs.
                state.update(status="skipped", error="An earlier node did not complete")
                await save()
                return
            state.update(status="running", started_at=time.time())
            await save()
            try:
                if cancel.is_set():
                    raise asyncio.CancelledError()
                above = [(states[p]["type"], outputs[p]) for p in parents[node_id]]
                consumers = g.repo_consumers(graph, node_id) if nodes[node_id]["type"] == "git_source" else []
                outputs[node_id] = await self._run_node(
                    name, nodes[node_id], above, consumers, state["detail"], context)
                state["status"] = "completed"
            except Exception as exc:  # noqa: BLE001 - one failed node must not abort the others
                logger.warning("Pipeline run %s node %s failed: %s", run_id, node_id, exc)
                state.update(status="failed", error=str(getattr(exc, "detail", exc))[:1000])
            state["finished_at"] = time.time()
            await save()

        async def watch() -> None:
            """Heartbeat, and stop the nodes once the run is cancelled here or by another worker."""
            last_beat = time.time()
            while True:
                try:
                    await asyncio.wait_for(cancel.wait(), timeout=CANCEL_POLL_SECONDS)
                except asyncio.TimeoutError:
                    pass
                try:
                    if not cancel.is_set():
                        row = await self.db.fetchone("SELECT status FROM sp_runs WHERE run_id = ?", (run_id,))
                        # A deleted pipeline removes the row: that stops the run too.
                        if not row or row["status"] == "cancelled":
                            cancel.set()
                    if cancel.is_set():
                        for task in tasks.values():
                            task.cancel()
                        return
                    if time.time() - last_beat >= HEARTBEAT_SECONDS:
                        last_beat = time.time()
                        await save()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Pipeline watcher failed for %s: %s", run_id, exc)

        watcher = asyncio.create_task(watch())
        status, error, verdict = "completed", None, None
        try:
            for node_id in g.topological_order(graph):
                tasks[node_id] = asyncio.create_task(run_node(node_id))
            results = await asyncio.gather(*tasks.values(), return_exceptions=True)
            if not cancel.is_set():
                for result in results:
                    if isinstance(result, BaseException):
                        raise result
            if any(s["status"] != "completed" for s in states.values()):
                status, error = "failed", "One or more nodes did not complete"
            gates = [s for s in states.values() if s["type"] == "gate"]
            verdict = g.worst_verdict([s["detail"].get("verdict") for s in gates])
            if verdict == "passed" and any(s["status"] != "completed" for s in gates):
                verdict = "inconclusive"
        except Exception as exc:  # noqa: BLE001
            logger.error("Pipeline run %s failed: %s", run_id, exc, exc_info=True)
            status, error = "failed", str(exc)[:1000]
            for task in tasks.values():
                task.cancel()
        finally:
            watcher.cancel()
            self._cancel_events.pop(run_id, None)
        if cancel.is_set():
            status, error, verdict = "cancelled", runners.CANCEL_REASON, None
            for state in states.values():
                if state["status"] != "completed":
                    state.update(status="cancelled", error=None)
        # A node that never created a scan record of its own gives its reserved scan back.
        await runners.release_plan([
            usage_id for node_id, usage_id in reserved.items()
            if states[node_id]["detail"].get("reused")
            or not (states[node_id]["detail"].get("scan_id") or states[node_id]["detail"].get("scan_ids"))
        ], context)
        try:
            # A cancellation that arrived while the last node finished must not be overwritten.
            await self.db.execute(
                "UPDATE sp_runs SET status = CASE WHEN status = 'cancelled' THEN status ELSE ? END, "
                "verdict = ?, error = CASE WHEN status = 'cancelled' THEN error ELSE ? END, "
                "nodes = ?, updated_at = ? WHERE run_id = ?",
                (status, verdict, error, json.dumps(states, default=str), time.time(), run_id))
        except Exception as exc:  # noqa: BLE001
            logger.error("Could not store the result of pipeline run %s: %s", run_id, exc, exc_info=True)

    async def _run_node(
        self, name: str, node: Dict[str, Any], above: List[Tuple[str, Dict[str, Any]]], consumers: List[str],
        detail: Dict[str, Any], context: runners.Context,
    ) -> Dict[str, Any]:
        """Runs one node. ``detail`` is shown in the UI; the return value feeds the nodes below."""
        node_type, params = node["type"], node["params"]

        def carried(key: str) -> list:
            seen: list = []
            for _, output in above:
                for item in output.get(key, []):
                    if item not in seen:
                        seen.append(item)
            return seen

        out: Dict[str, Any] = {key: carried(key) for key in ("incomplete", "gates", "inventory", "sources")}
        out["findings"] = g.merge_findings([output.get("findings", []) for _, output in above])
        # A repository snapshot stays available to every step further down the chain.
        for _, output in above:
            if "snapshot" in output:
                out["snapshot"] = output["snapshot"]

        if node_type == "git_source":
            snapshot = await runners.clone(params, consumers, context)
            out["snapshot"] = snapshot
            out["sources"] = out["sources"] + [f"{params['repo_url']} @ {snapshot['resolved_ref']}"]
            detail.update(resolved_ref=snapshot["resolved_ref"], size_bytes=len(snapshot["zip"]))
        elif node_type in g.INVENTORY:
            counts = await runners.INVENTORY_RUNNERS[node_type](params, context, detail)
            detail["counts"] = counts
            out["inventory"] = out["inventory"] + [
                {"label": g.CATALOG[node_type]["label"], "target": params["target"], "counts": counts}]
        elif node_type in g.SCANNERS:
            if node_type in g.REPO_SCANNERS:
                results = await runners.scan_repository(node_type, params, out["snapshot"], context, detail)
            else:
                results = await runners.SCAN_RUNNERS[node_type](params, context, detail)
            findings, incomplete = g.normalize_findings(node_type, results)
            findings = g.merge_findings([findings])
            if len(findings) > g.MAX_FINDINGS:
                incomplete.append(f"{node_type}: only the {g.MAX_FINDINGS} most severe findings were passed on")
            # Findings from further up travel on with this scanner's own, so a chain loses nothing.
            out["findings"] = g.merge_findings([out["findings"], findings[: g.MAX_FINDINGS]])
            out["incomplete"] = out["incomplete"] + incomplete
            detail.update(counts=g.severity_counts(findings), incomplete=incomplete)
        elif node_type == "verify":
            before = len(out["findings"])
            out["findings"] = g.apply_filter(out["findings"], params)
            detail.update(input=before, output=len(out["findings"]), counts=g.severity_counts(out["findings"]))
        elif node_type == "gate":
            verdict = g.evaluate_gate(out["findings"], out["incomplete"], params)
            out["gates"] = out["gates"] + [verdict]
            detail.update(verdict, counts=g.severity_counts(out["findings"]), items=out["findings"][: g.MAX_ITEMS])
        elif node_type == "report":
            markdown = g.build_report(
                name, out["findings"], out["incomplete"], out["gates"], out["inventory"], out["sources"])
            detail.update(markdown=markdown, findings=len(out["findings"]), items=out["findings"][: g.MAX_ITEMS],
                          incomplete=out["incomplete"])
        return out


_service: Optional[ScanPipelineService] = None


async def get_scan_pipeline_service() -> ScanPipelineService:
    """FastAPI DI provider, mirrors get_sast_service()."""
    global _service
    from siorf.api.dependencies import get_database

    if _service is None:
        _service = ScanPipelineService(await get_database())
    return _service

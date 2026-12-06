"""ExecutionEngine: the Phase 6 / 4D runner. See the package docstring (siorf/purpleops/execution/__init__.py) for what this is and is not.

Two execution paths, chosen by the module's adapter, never by the caller:
* `adapter.network is True`  (tls-configuration-check, http-security-headers-check) -> `_run_sandboxed`: a disposable, hardened Docker container
  (siorf/purpleops/execution/ + docker/purple-execution-sandbox/) runs the adapter, isolated the same way siorf/binary_analysis/sandbox/runner.py already
  isolates untrusted binaries: no new privileges, every capability dropped, a read-only root filesystem, a tmpfs /tmp, CPU/memory/PID limits and a
  wall-clock timeout, as a non-root user. The container needs real network egress to reach the authorised target (unlike the binary sandbox, which needs
  none at all), so it is NOT given `--network none`; what destination it may reach is instead enforced by the SAME allowlist the adapter already checks
  in-process today (`RunContext.guard`, see siorf.validation.adapters) - this engine does not invent a second egress control. See
  docs/phase6/PHASE_6_4D_EXECUTION_ENGINE.md for why a per-destination kernel firewall was not attempted in this slice.
* every other adapter (software-version-check, asset-configuration-check: no network, no filesystem/process access beyond already-collected inventory
  data) -> `_run_in_process`: runs directly, exactly as Phase 4C's own runner already executes it. Isolation level is reported honestly as "in_process".
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from siorf.utils.logger import Logger
from siorf.validation.adapters import Limits, PolicyViolation, RunContext, get_adapter

logger = Logger.get_logger(__name__)

DEFAULT_IMAGE = "siorf/purple-execution-sandbox:1"
SANDBOXED, IN_PROCESS = "sandboxed_docker", "in_process"
STATUSES = ("completed", "failed", "timeout", "policy_blocked")
_JOB_SLOTS = threading.BoundedSemaphore(int(os.getenv("SIORF_EXECUTION_SANDBOX_MAX_JOBS", "4")))


def _cfg(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    c = dict(config or {})
    return {
        "image": c.get("image") or os.getenv("SIORF_EXECUTION_SANDBOX_IMAGE", DEFAULT_IMAGE),
        "docker": c.get("docker") or shutil.which("docker") or "docker",
        # same host/API-container path-translation knobs as siorf/binary_analysis/sandbox/runner.py, for the same reason: the API process may itself be
        # running inside a container that mounts the host's Docker socket, in which case the paths it writes job files to differ from what the daemon sees.
        "work_root": c.get("work_root") or os.getenv("SIORF_EXECUTION_SANDBOX_WORK_ROOT") or tempfile.gettempdir(),
        "host_work_root": c.get("host_work_root") or os.getenv("SIORF_EXECUTION_SANDBOX_HOST_WORK_ROOT") or "",
        "memory": c.get("memory", "256m"),
        "cpus": str(c.get("cpus", "0.5")),
        "pids_limit": str(c.get("pids_limit", 64)),
        "grace_seconds": int(c.get("grace_seconds", 15)),
    }


def sandbox_status(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Docker CLI/daemon/image availability. Same checks as siorf.binary_analysis.sandbox.runner.sandbox_status (not imported from there: that function's "not
    built" message hardcodes the OTHER sandbox's build path, which would misdirect anyone reading this one's status for siorf/purple-execution-sandbox)."""
    cfg = _cfg(config)
    if not shutil.which(cfg["docker"]) and not Path(cfg["docker"]).is_file():
        return {"available": False, "reason": "docker CLI not found on the API host", "image": cfg["image"]}
    try:
        info = subprocess.run([cfg["docker"], "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": f"docker not runnable: {exc}", "image": cfg["image"]}
    if info.returncode != 0:
        return {"available": False, "reason": f"docker daemon unavailable: {(info.stderr or info.stdout).strip()[:300]}", "image": cfg["image"]}
    img = subprocess.run([cfg["docker"], "image", "inspect", cfg["image"]], capture_output=True, text=True, timeout=20, check=False)
    if img.returncode != 0:
        return {"available": False, "image": cfg["image"], "docker_version": info.stdout.strip(),
                "reason": f"sandbox image {cfg['image']} not built (docker build -t {cfg['image']} -f docker/purple-execution-sandbox/Dockerfile .)"}
    return {"available": True, "image": cfg["image"], "docker_version": info.stdout.strip()}


def _docker_run_prefix(cfg: Dict[str, Any], *, job_host_dir: str, name: str) -> List[str]:
    """Hardened `docker run` prefix. Same flag set as docker_run_args() in siorf/binary_analysis/sandbox/runner.py (no-new-privileges, cap-drop ALL,
    memory/cpu/pids limits, ulimit core=0, read-only rootfs, run as the API's own uid); factored separately here (not imported) because the mount layout
    differs - this engine mounts a job spec and a work directory, not a target binary and an AFL working directory - and, unlike the binary sandbox, this
    container needs network egress to reach its authorised target, so `--network none` is intentionally NOT part of this prefix."""
    args = [
        cfg["docker"], "run", "--rm", "--name", name,
        "--read-only",
        "--tmpfs", "/tmp:rw,size=16m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--memory", cfg["memory"], "--memory-swap", cfg["memory"],
        "--cpus", cfg["cpus"],
        "--pids-limit", cfg["pids_limit"],
        "--ulimit", "core=0",
        "-v", f"{job_host_dir}/job:/job:ro",
        "-v", f"{job_host_dir}/work:/work:rw",
    ]
    # the adapter inside the container applies the address rules, so it needs the operator's settings
    for name in ("VALIDATION_ALLOWED_PRIVATE_NETWORKS", "REDTEAM_ALLOW_LOOPBACK_ENDPOINTS"):
        if os.getenv(name):
            args += ["-e", f"{name}={os.getenv(name)}"]
    if hasattr(os, "getuid"):
        args += ["--user", f"{os.getuid()}:{os.getgid()}"]
    args.append(cfg["image"])
    return args


@dataclasses.dataclass
class ExecutionResult:
    execution_id: str
    status: str                      # completed | failed | timeout | policy_blocked
    isolation: str                   # sandboxed_docker | in_process
    adapter_id: str
    allowed_targets: Tuple[Tuple[str, Optional[int]], ...]
    started_at: float
    finished_at: float
    duration_ms: int
    output: Optional[Dict[str, Any]] = None   # AdapterOutput as a dict (status/verification_level/confidence/summary/observations/evidence/cleanup_status/error)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


class ExecutionEngine:
    def __init__(self, config: Optional[Dict[str, Any]] = None, run: Any = None):
        self.cfg = _cfg(config)
        self._run = run or subprocess.run

    def status(self) -> Dict[str, Any]:
        return sandbox_status(self.cfg)

    async def run(self, *, adapter_id: str, config: Dict[str, Any], input_data: Dict[str, Any], allowed_targets: Sequence[Tuple[str, Optional[int]]], asset: Optional[Dict[str, Any]] = None,
                  timeout_seconds: int = 30, max_requests: int = 5, max_output_bytes: int = 200_000, cadata: Optional[str] = None) -> ExecutionResult:
        eid, started = str(uuid.uuid4()), time.time()
        targets = tuple((h, p) for h, p in allowed_targets)
        try:
            ad = get_adapter(adapter_id)
        except KeyError:
            return ExecutionResult(eid, "failed", IN_PROCESS, adapter_id, targets, started, time.time(), 0, error=f"unknown adapter '{adapter_id}'")
        limits = Limits(max(1, int(timeout_seconds)), max(1, int(max_requests)), max(1024, int(max_output_bytes)))
        if not ad.network:
            return await self._run_in_process(eid, ad, asset, input_data, config, targets, limits, cadata, started)
        return await self._run_sandboxed(eid, ad, asset, input_data, config, targets, limits, cadata, started)

    # ------------------------------------------------------------------ in-process (offline adapters: no isolation benefit, none attempted)
    async def _run_in_process(self, eid: str, ad: Any, asset: Optional[Dict[str, Any]], input_data: Dict[str, Any], config: Dict[str, Any], targets: Tuple[Tuple[str, Optional[int]], ...],
                              limits: Limits, cadata: Optional[str], started: float) -> ExecutionResult:
        ctx = RunContext(asset=asset, input=input_data, config=config, allowed_targets=list(targets), limits=limits, cadata=cadata)
        try:
            out = await ad.run(ctx)
            return self._finish(eid, "completed", IN_PROCESS, ad.adapter_id, targets, started, output=out)
        except PolicyViolation as exc:
            return self._finish(eid, "policy_blocked", IN_PROCESS, ad.adapter_id, targets, started, error=str(exc))
        except Exception as exc:  # noqa: BLE001 - message may carry target data; only the type is kept
            logger.warning("purple.execution.in_process_failed adapter=%s error=%s", ad.adapter_id, exc)
            return self._finish(eid, "failed", IN_PROCESS, ad.adapter_id, targets, started, error=type(exc).__name__)

    # ------------------------------------------------------------------ sandboxed (network adapters)
    async def _run_sandboxed(self, eid: str, ad: Any, asset: Optional[Dict[str, Any]], input_data: Dict[str, Any], config: Dict[str, Any], targets: Tuple[Tuple[str, Optional[int]], ...],
                             limits: Limits, cadata: Optional[str], started: float) -> ExecutionResult:
        # the docker calls block for up to the whole run: keep them off the API's event loop. The thread owns the job slot and cleanup, so they hold even if the request is cancelled.
        return await asyncio.to_thread(self._run_container, eid, ad, asset, input_data, config, targets, limits, cadata, started)

    def _run_container(self, eid: str, ad: Any, asset: Optional[Dict[str, Any]], input_data: Dict[str, Any], config: Dict[str, Any], targets: Tuple[Tuple[str, Optional[int]], ...],
                       limits: Limits, cadata: Optional[str], started: float) -> ExecutionResult:
        st = self.status()
        if not st["available"]:
            return self._finish(eid, "failed", SANDBOXED, ad.adapter_id, targets, started, error=f"execution sandbox unavailable: {st.get('reason')}")
        if not _JOB_SLOTS.acquire(blocking=False):
            return self._finish(eid, "failed", SANDBOXED, ad.adapter_id, targets, started, error="execution sandbox is busy (job slots exhausted)")
        job_dir = Path(self.cfg["work_root"]) / f"siorf-purple-exec-{uuid.uuid4().hex[:12]}"
        try:
            (job_dir / "job").mkdir(parents=True)
            (job_dir / "work").mkdir(parents=True)
            job = {"adapter_id": ad.adapter_id, "config": config, "input": input_data, "asset": asset, "allowed_targets": [list(t) for t in targets], "cadata": cadata,
                   "limits": {"timeout_seconds": limits.timeout_seconds, "max_requests": limits.max_requests, "max_output_bytes": limits.max_output_bytes}}
            (job_dir / "job" / "input.json").write_text(json.dumps(job, default=str), encoding="utf-8")
            os.chmod(job_dir / "job" / "input.json", 0o444)
            host_dir = self._host_path(job_dir)
            cmd = _docker_run_prefix(self.cfg, job_host_dir=host_dir, name=job_dir.name)
            try:
                proc = self._run(cmd, capture_output=True, text=True, timeout=limits.timeout_seconds + self.cfg["grace_seconds"], check=False)
            except subprocess.TimeoutExpired:
                # the timeout only killed the docker CLI: the daemon keeps the container (and its network access) running until it is removed
                left = self._remove_container(job_dir.name)
                return self._finish(eid, "timeout", SANDBOXED, ad.adapter_id, targets, started,
                                    error=f"container did not exit within {limits.timeout_seconds + self.cfg['grace_seconds']}s" + (f"; it could not be removed: {left}" if left else ""))
            out_file = job_dir / "work" / "output.json"
            if not out_file.exists():
                detail = (proc.stderr or proc.stdout or "").strip()[-800:]
                return self._finish(eid, "failed", SANDBOXED, ad.adapter_id, targets, started, error=f"container exited {proc.returncode} without a result: {detail}" if detail else f"container exited {proc.returncode} without a result")
            try:
                body = json.loads(out_file.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                return self._finish(eid, "failed", SANDBOXED, ad.adapter_id, targets, started, error=f"result unreadable: {type(exc).__name__}")
            if body.get("error") == "timeout":
                return self._finish(eid, "timeout", SANDBOXED, ad.adapter_id, targets, started, error="adapter timed out inside the sandbox")
            if not body.get("ok"):
                err = str(body.get("error") or "unknown sandbox error")
                status = "policy_blocked" if err.startswith("policy_violation") else "failed"
                return self._finish(eid, status, SANDBOXED, ad.adapter_id, targets, started, error=err)
            return self._finish(eid, "completed", SANDBOXED, ad.adapter_id, targets, started, output=body["output"])  # already a plain dict (the sandbox wrote it as JSON)
        finally:
            _JOB_SLOTS.release()
            _force_rmtree(job_dir)

    def _remove_container(self, name: str) -> Optional[str]:
        """Force-remove a job container; returns why it may still exist, or None."""
        try:
            proc = self._run([self.cfg["docker"], "rm", "-f", name], capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.error("purple.execution.container_remove_failed name=%s error=%s", name, exc)
            return type(exc).__name__
        if proc.returncode != 0:
            logger.error("purple.execution.container_remove_failed name=%s error=%s", name, (proc.stderr or "").strip()[:300])
            return (proc.stderr or f"exit {proc.returncode}").strip()[:200]
        return None

    def _host_path(self, local_dir: Path) -> str:
        if not self.cfg["host_work_root"]:
            return str(local_dir)
        rel = local_dir.relative_to(Path(self.cfg["work_root"]))
        return str(Path(self.cfg["host_work_root"]) / rel).replace("\\", "/")

    def _finish(self, eid: str, status: str, isolation: str, adapter_id: str, targets: Tuple[Tuple[str, Optional[int]], ...], started: float, output: Any = None,
               error: Optional[str] = None) -> ExecutionResult:
        finished = time.time()
        out_dict = dataclasses.asdict(output) if dataclasses.is_dataclass(output) else output
        return ExecutionResult(eid, status, isolation, adapter_id, targets, started, finished, int((finished - started) * 1000), output=out_dict, error=error)


def _force_rmtree(path: Path) -> None:
    """rmtree that also removes the read-only job spec (needed on Windows); same approach as siorf/binary_analysis/sandbox/runner.py's helper of the same name."""
    import shutil as _shutil
    import stat

    def _onerror(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if path.exists():
        _shutil.rmtree(path, onerror=_onerror)

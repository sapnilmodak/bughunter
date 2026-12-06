"""
Purple-team phase execution — dispatches a phase's ``execution_kind`` to an
existing, already-safety-gated engine and returns a normalized result.

No new attack logic lives here. Every executor is a thin wrapper around a
scanner/exploit engine that already exists elsewhere in the codebase:

  recon              -> siorf.recon.ReconEngine.run_recon()
  exposed_service    -> siorf.attack_engine.SecurityMisconfigEngine.test()
  exploit_poc        -> siorf.exploitation.poc_runner.PoCRunner (preview/execute)
  binary_exploit_dev -> siorf.binary_analysis.BinaryAnalysisEngine.develop_exploit()
  manual             -> no engine; caller should not invoke execute_phase() for this kind

Every kind that touches a real target goes through the same allow-list +
scope gate siorf/exploitation/poc_runner.py already enforces
(AuthorizedTargetsRepository.is_authorized + ScopeEnforcementEngine), plus
an independent kill switch, before any engine is invoked.
"""

from __future__ import annotations

import ipaddress
import os
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, Optional
from urllib.parse import urlparse

from siorf.core.scope_enforcement_engine import ScopeEnforcementEngine
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class PhaseExecutionError(Exception):
    """Raised for gate failures or engine errors. `code` maps to an HTTP status."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass
class PhaseExecutionResult:
    execution_kind: str
    target: str
    success: bool
    summary: str
    engine_output: Dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0
    error: Optional[str] = None


def _kill_switch_enabled() -> bool:
    """
    Independent of RBAC — mirrors poc_runner.py's POC_EXECUTION_ENABLED gate.
    PURPLE_TEAM_EXECUTION_ENABLED defaults to whatever POC_EXECUTION_ENABLED
    is set to, so a single flag can gate both unless operators want to
    separate them.
    """
    explicit = os.getenv("PURPLE_TEAM_EXECUTION_ENABLED")
    if explicit is not None:
        return explicit.lower() in ("1", "true", "yes")
    return os.getenv("POC_EXECUTION_ENABLED", "false").lower() in ("1", "true", "yes")


def _as_ip_or_network(target: str) -> Optional[str]:
    """Return a bare IP/CIDR string if `target` denotes one (optionally wrapped
    in a URL or host:port), else None for a hostname/domain target.

    Examples: "10.0.0.5" -> "10.0.0.5"; "10.0.0.0/16" -> "10.0.0.0/16";
    "http://10.0.0.5:8080/x" -> "10.0.0.5"; "example.com" -> None;
    "localhost" -> None.
    """
    value = (target or "").strip()
    if not value:
        return None
    try:
        ipaddress.ip_network(value, strict=False)
        return value
    except ValueError:
        pass
    try:
        parsed = urlparse(value if "://" in value else f"//{value}")
        host = parsed.hostname
        if host:
            ipaddress.ip_address(host)
            return host
    except ValueError:
        pass
    return None


async def authorize_target(
    target: str,
    authorized_targets_repo: AuthorizedTargetsRepository,
    scope_engine: Optional[ScopeEnforcementEngine] = None,
) -> Dict[str, Any]:
    """
    Gates 1-3 shared by every phase executor that touches a real target:
    kill switch, authorized_targets allow-list, scope engine defense-in-depth.

    Returns the matched authorized_targets row on success. Raises
    PhaseExecutionError on any gate failure — callers must not proceed.
    """
    if not _kill_switch_enabled():
        raise PhaseExecutionError(
            "execution_disabled", "Purple-team phase execution is disabled on this instance"
        )

    # IP / CIDR targets authorize against is_network_authorized (containment in
    # an authorized IP-range row), e.g. a whole lab subnet registered once.
    # is_network_authorized already enforces subnet containment, so the
    # hostname scope validator below (which rejects bare IPs) is not applied.
    net_target = _as_ip_or_network(target)
    if net_target is not None:
        net_ok, net_row = await authorized_targets_repo.is_network_authorized(net_target)
        if not net_ok:
            raise PhaseExecutionError(
                "target_not_authorized",
                f"{target} is not within any authorized IP/CIDR target",
            )
        return net_row

    is_authorized, row = await authorized_targets_repo.is_authorized(target)
    if not is_authorized:
        raise PhaseExecutionError(
            "target_not_authorized", f"{target} is not an authorized target"
        )

    engine = scope_engine or ScopeEnforcementEngine(config={"strict_scope": False, "auto_block": True})
    if row and row.get("target"):
        engine.scope_validator.add_domain(row["target"])
    scope_allowed, scope_reason = engine.validate_and_block(target)
    if not scope_allowed:
        raise PhaseExecutionError("out_of_scope", scope_reason)

    return row


async def _execute_recon(target: str, phase: Dict[str, Any], context: Dict[str, Any]) -> PhaseExecutionResult:
    from siorf.recon import ReconEngine

    cfg = context.get("recon_config") or {}
    engine = ReconEngine(config=cfg, authorized_targets_repo=context["authorized_targets_repo"])
    start = time.monotonic()
    results = await engine.run_recon(target)
    duration_ms = int((time.monotonic() - start) * 1000)

    subdomains = len(results.get("subdomains") or [])
    ports = len(results.get("ports") or [])
    endpoints = len(results.get("endpoints") or [])
    summary = f"Recon complete: {subdomains} subdomains, {ports} open ports, {endpoints} endpoints"
    return PhaseExecutionResult(
        execution_kind="recon",
        target=target,
        success=True,
        summary=summary,
        engine_output=results,
        duration_ms=duration_ms,
    )


async def _execute_exposed_service(target: str, phase: Dict[str, Any], context: Dict[str, Any]) -> PhaseExecutionResult:
    from siorf.attack_engine import SecurityMisconfigEngine

    cfg = context.get("attack_config") or {}
    engine = SecurityMisconfigEngine(config=cfg)
    start = time.monotonic()
    findings = await engine.test(target)
    duration_ms = int((time.monotonic() - start) * 1000)

    summary = f"Security misconfiguration check complete: {len(findings)} findings"
    return PhaseExecutionResult(
        execution_kind="exposed_service",
        target=target,
        success=True,
        summary=summary,
        engine_output={"findings": findings},
        duration_ms=duration_ms,
    )


async def _execute_graphql(target: str, phase: Dict[str, Any], context: Dict[str, Any]) -> PhaseExecutionResult:
    from siorf.attack_engine import GraphQLEngine

    engine = GraphQLEngine(config=context.get("attack_config") or {})
    start = time.monotonic()
    findings = await engine.test(target) or []
    duration_ms = int((time.monotonic() - start) * 1000)
    summary = (
        f"GraphQL assessment complete: {len(findings)} findings"
        if findings else "GraphQL assessment complete: endpoint not GraphQL or no findings"
    )
    return PhaseExecutionResult(
        execution_kind="graphql",
        target=target,
        success=True,
        summary=summary,
        engine_output={"findings": findings},
        duration_ms=duration_ms,
    )


async def _execute_csrf(target: str, phase: Dict[str, Any], context: Dict[str, Any]) -> PhaseExecutionResult:
    from siorf.attack_engine import CSRFEngine

    engine = CSRFEngine(config=context.get("attack_config") or {})
    start = time.monotonic()
    finding = await engine.test(target)
    duration_ms = int((time.monotonic() - start) * 1000)
    findings = [finding] if finding else []
    summary = f"CSRF check complete: {len(findings)} findings"
    return PhaseExecutionResult(
        execution_kind="csrf",
        target=target,
        success=True,
        summary=summary,
        engine_output={"findings": findings},
        duration_ms=duration_ms,
    )


async def _execute_exploit_poc(target: str, phase: Dict[str, Any], context: Dict[str, Any]) -> PhaseExecutionResult:
    """
    Requires context["edb_id"] and context["confirm_token"] — obtained by the
    router calling PoCRunner.preview() first and surfacing the token to the
    operator for confirmation, exactly like siorf/api/routers/exploitdb.py
    already does. This executor only performs the confirm+execute half.
    """
    from siorf.exploitation.poc_runner import PoCRunner

    edb_id = context.get("edb_id")
    confirm_token = context.get("confirm_token")
    if not edb_id or not confirm_token:
        raise PhaseExecutionError(
            "confirmation_required",
            "exploit_poc phases require edb_id and a confirm_token from a prior preview() call",
        )

    runner: PoCRunner = context["poc_runner"]
    start = time.monotonic()
    result = await runner.execute(
        edb_id=edb_id,
        target_url=target,
        executed_by=context.get("executed_by", "unknown"),
        confirm_token=confirm_token,
        finding_id=context.get("finding_id"),
    )
    duration_ms = int((time.monotonic() - start) * 1000)

    success = result.exit_code == 0 and not result.timed_out
    # "success" only means the script ran to completion. An exit code says
    # nothing about whether the target was actually exploited.
    summary = (
        f"PoC {edb_id} {'ran to completion' if success else 'did not complete cleanly'} "
        f"(exit_code={result.exit_code}, timed_out={result.timed_out}); "
        "exploitation NOT verified"
    )
    return PhaseExecutionResult(
        execution_kind="exploit_poc",
        target=target,
        success=success,
        summary=summary,
        engine_output={
            "stdout": result.stdout,
            "stderr": result.stderr,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "log_id": result.log_id,
            "success_basis": "process_exit_code",
            "exploitation_verified": False,
        },
        duration_ms=duration_ms,
    )


async def _execute_binary_exploit_dev(target: str, phase: Dict[str, Any], context: Dict[str, Any]) -> PhaseExecutionResult:
    """
    Reuses the same engine path already wired at
    siorf/api/routers/purple_team.py's POST .../exploit endpoint
    (BinaryAnalysisEngine.develop_exploit). This executor is provided for
    completeness so phase_id -> execution_kind dispatch is uniform, but the
    router keeps its existing dedicated endpoint for this kind since it also
    needs to persist the exploit via BinaryAnalysisService.
    """
    raise PhaseExecutionError(
        "use_dedicated_endpoint",
        "binary_exploit_dev phases use POST /runs/{run_id}/phases/{phase_id}/exploit, not /execute",
    )


_EXECUTORS: Dict[str, Callable[[str, Dict[str, Any], Dict[str, Any]], Awaitable[PhaseExecutionResult]]] = {
    "recon": _execute_recon,
    "exposed_service": _execute_exposed_service,
    "initial_access": _execute_exposed_service,
    "graphql": _execute_graphql,
    "csrf": _execute_csrf,
    "exploit_poc": _execute_exploit_poc,
    "binary_exploit_dev": _execute_binary_exploit_dev,
}


def get_executor(execution_kind: str):
    """Returns the executor function for a kind, or None for 'manual'/unknown kinds."""
    return _EXECUTORS.get(execution_kind)


async def execute_phase(
    execution_kind: str,
    target: str,
    phase: Dict[str, Any],
    context: Dict[str, Any],
) -> PhaseExecutionResult:
    """
    Runs authorize_target() gates, then dispatches to the matching executor.
    Raises PhaseExecutionError for gate failures or unknown/manual kinds —
    callers are responsible for catching this and recording a "denied" or
    "failed" execution_status rather than letting it propagate unhandled.
    """
    executor = get_executor(execution_kind)
    if executor is None:
        raise PhaseExecutionError(
            "no_executor", f"No automated executor for execution_kind '{execution_kind}'"
        )

    await authorize_target(target, context["authorized_targets_repo"], context.get("scope_engine"))
    return await executor(target, phase, context)

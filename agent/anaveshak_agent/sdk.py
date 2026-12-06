"""Agent SDK: the stable, versioned interfaces other agent runtimes (for example a future Windows service wrapper or a Go/Rust port) implement or consume.

SDK_INTERFACE_VERSION 1.0. Compatibility rules: a minor bump only adds optional members; a major bump may change signatures. A runtime declares the interface version it implements in its
status output; the control plane's policy may require a minimum. There is deliberately NO interface for running arbitrary commands, scripts or reading arbitrary paths: capabilities are fixed
functions registered through `register_capability`, which refuses anything outside the signed catalog.
"""
from __future__ import annotations

import abc
from typing import Any, Callable, Dict, List, Optional

from anaveshak_agent import SDK_INTERFACE_VERSION
from anaveshak_agent.capabilities import REGISTRY

__all__ = ["SDK_INTERFACE_VERSION", "Identity", "EnrollmentClient", "Transport", "PolicyEvaluator", "HealthReporter", "InventoryCollector", "CapabilityRegistry", "ResultReporter",
           "AuditEmitter", "CertificateRenewer", "LifecycleManager", "register_capability"]


class Identity(abc.ABC):
    @abc.abstractmethod
    def sign(self, message: bytes) -> str: ...
    @abc.abstractmethod
    def certificate_info(self) -> Dict[str, Any]: ...


class EnrollmentClient(abc.ABC):
    @abc.abstractmethod
    def enroll(self, token: str, rotate: bool = False) -> Dict[str, Any]: ...


class Transport(abc.ABC):
    @abc.abstractmethod
    def request(self, method: str, path: str, payload: Any = None, *, signed: bool = True, agent_id: Optional[str] = None, raw: bool = False) -> Any: ...


class PolicyEvaluator(abc.ABC):
    @abc.abstractmethod
    def current(self) -> Optional[Dict[str, Any]]: ...
    @abc.abstractmethod
    def authorize_task(self, envelope: Any, open_tasks: int, seen_task_ids: List[str]): ...


class HealthReporter(abc.ABC):
    @abc.abstractmethod
    def collect(self, **kw: Any) -> Dict[str, Any]: ...


class InventoryCollector(abc.ABC):
    @abc.abstractmethod
    def collect(self, kind: str) -> Dict[str, Any]: ...


class CapabilityRegistry(abc.ABC):
    @abc.abstractmethod
    def get(self, capability_id: str) -> Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]: ...


class ResultReporter(abc.ABC):
    @abc.abstractmethod
    def report(self, task_id: str, status: str, output: Dict[str, Any], error: Optional[str]) -> None: ...


class AuditEmitter(abc.ABC):
    @abc.abstractmethod
    def emit(self, event: str, detail: Any = None) -> None: ...


class CertificateRenewer(abc.ABC):
    @abc.abstractmethod
    def renew(self, token: str) -> Dict[str, Any]: ...


class LifecycleManager(abc.ABC):
    @abc.abstractmethod
    def run_forever(self) -> None: ...
    @abc.abstractmethod
    def shutdown(self, *a: Any) -> None: ...


def register_capability(capability_id: str, fn: Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]], catalog: Dict[str, Any]) -> None:
    """Adds an implementation for a capability that is ALREADY in the signed catalog (same id). A capability not in the catalog, or one whose schema accepts command/script/path-like inputs,
    is refused: the SDK cannot be used to smuggle in a generic execution primitive."""
    entry = next((c for c in catalog["capabilities"] if c["capability_id"] == capability_id), None)
    if entry is None:
        raise ValueError(f"'{capability_id}' is not in the signed capability catalog")
    import re
    forbidden = re.compile(r"(^|_)(cmd|command|commands|shell|exec|execute|eval|script|code|payload|path|file|filename|binary|executable|argv|args|bash|powershell)(_|$)", re.I)
    def names(s: Any) -> List[str]:
        out: List[str] = []
        if isinstance(s, dict):
            for k, v in (s.get("properties") or {}).items():
                out.append(k); out += names(v)
        return out
    bad = [n for n in names(entry["input_schema"]) if forbidden.search(n)]
    if bad:
        raise ValueError(f"capability schema declares dangerous parameters: {bad}")
    REGISTRY[capability_id] = fn

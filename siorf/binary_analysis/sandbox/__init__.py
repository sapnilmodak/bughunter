"""Sandboxed dynamic testing (real execution in a locked-down container)."""

from .crash_triage import crash_finding, dedupe, parse_gdb_output
from .runner import SandboxFuzzSession, docker_run_args, elf_support, sandbox_status

__all__ = [
    "SandboxFuzzSession", "crash_finding", "dedupe", "docker_run_args", "elf_support",
    "parse_gdb_output", "sandbox_status",
]

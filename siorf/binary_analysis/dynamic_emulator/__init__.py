"""
Dynamic Analysis Module

CPU emulation, memory management, syscall handling, execution tracing.
"""

from .cpu_emulator import CPUEmulator, ExecutionState
from .memory_manager import MemoryManager, MemoryRegion
from .syscall_handler import SyscallHandler
from .execution_tracer import ExecutionTracer

__all__ = [
    "CPUEmulator", "ExecutionState",
    "MemoryManager", "MemoryRegion",
    "SyscallHandler",
    "ExecutionTracer",
]


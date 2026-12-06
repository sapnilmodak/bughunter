"""
System resource view.

The resource state and its thresholds come from controller.resource_manager.ResourceManager (the
same class, and configuration, the orchestrator uses). This module only adds the absolute memory
totals that ResourceManager does not report.
"""

import time
from typing import Any, Dict, Optional

import psutil

from siorf.controller.resource_manager import ResourceManager

_MB = 1024 * 1024


class MemoryMonitor:
    """Point-in-time view of host memory/CPU as seen by the API process."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.manager = ResourceManager(config=config)

    def snapshot(self) -> Dict[str, Any]:
        """Blocks for about 0.2 s while CPU usage is sampled."""
        state, metrics = self.manager.check_resources()
        total_mb = psutil.virtual_memory().total / _MB
        available_mb = metrics["system_memory_available_mb"]
        return {
            "state": state.value,
            "sampled_at": time.time(),
            "memory": {
                "total_mb": round(total_mb, 1),
                "available_mb": round(available_mb, 1),
                "used_mb": round(total_mb - available_mb, 1),
                "percent": round(metrics["system_memory_percent"], 1),
            },
            "cpu": {"percent": round(metrics["system_cpu_percent"], 1)},
            "process": {
                "memory_mb": round(metrics["process_memory_mb"], 1),
                "memory_percent": round(metrics["process_memory_percent"], 2),
                "cpu_percent": round(metrics["process_cpu_percent"], 1),
            },
            "thresholds": {
                "memory_warning_percent": self.manager.memory_warning_threshold * 100,
                "memory_critical_percent": self.manager.memory_critical_threshold * 100,
                "cpu_warning_percent": self.manager.cpu_warning_threshold * 100,
                "cpu_critical_percent": self.manager.cpu_critical_threshold * 100,
            },
        }

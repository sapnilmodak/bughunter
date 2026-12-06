"""
Controller Models - Shared data models for controller module

Contains ScanJob and ScanState definitions to avoid circular imports.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from enum import Enum


class ScanState(Enum):
    """Scan job states"""
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanJob:
    """Represents a scan job"""
    job_id: str
    target: str
    state: ScanState
    config: Dict[str, Any]
    created_at: float
    updated_at: float
    checkpoint: Optional[Dict[str, Any]] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    progress: Dict[str, Any] = field(default_factory=lambda: {
        "phase": "pending",
        "auth": {"status": "pending", "outcome": None, "detected_login_url": None},
        "discovery": {"status": "pending", "endpoints_found": 0, "pages_crawled": 0},
        "attack": {"status": "pending", "tests_executed": 0, "endpoints_completed": 0, "total_endpoints": 0},
        "detection": {"status": "pending", "findings_count": 0},
        "ai_planning": {"status": "pending", "high_value_retests": 0},
        "exploitation": {"status": "pending", "pocs_generated": 0},
        "reporting": {"status": "pending"}
    })
    stats: Dict[str, Any] = field(default_factory=lambda: {
        "endpoints_discovered": 0,
        "tests_executed": 0,
        "findings_count": 0,
        "pocs_generated": 0,
        "pocx_generated": 0,
        "start_time": None,
        "end_time": None,
        "duration": None
    })
    poc_results: Optional[Dict[str, Any]] = None
    report: Optional[str] = None
    # Playwright storage_state (cookies/localStorage) from a browser-mode
    # auth phase (_run_browser_auth_phase in orchestrator.py) - in-memory
    # only, not persisted via _persist_job's whitelist, since it's only
    # needed within the single discovery-phase call that immediately
    # follows auth in the same process/job-run, not across a pause/resume
    # reload from DB.
    browser_storage_state: Optional[Dict[str, Any]] = None
    # AuthRole (siorf/discovery/auth_handler.py) produced by either auth
    # phase - same in-memory-only rationale as browser_storage_state above.
    auth_role: Optional[Any] = None


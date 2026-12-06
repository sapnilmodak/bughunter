"""
Models - Data models

Defines data models, ORM-like interface, validation, and relationships.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from siorf.utils.logger import Logger


@dataclass
class FindingRecord:
    job_id: str
    finding: Dict[str, Any]
    created_at: float


@dataclass
class JobRecord:
    job_id: str
    target: str
    state: str
    config: Dict[str, Any]
    progress: Dict[str, Any]
    stats: Dict[str, Any]
    findings: List[Dict[str, Any]] = field(default_factory=list)
    report: Optional[Dict[str, Any]] = None
    created_at: float = 0.0
    updated_at: float = 0.0


@dataclass
class CheckpointRecord:
    job_id: str
    checkpoint: Dict[str, Any]
    updated_at: float


@dataclass
class SessionRecord:
    session_id: str
    target: str
    cookies: Dict[str, str]
    headers: Dict[str, str]
    auth_state: Optional[Dict[str, Any]]
    metadata: Dict[str, Any]
    created_at: float
    updated_at: float


class Models:
    """
    Data models for SIORF.

    ORM-like interface with validation.
    """

    def __init__(self):
        """Initialize models."""
        self.logger = Logger.get_logger(__name__)

    Finding = FindingRecord
    Job = JobRecord
    Checkpoint = CheckpointRecord
    Session = SessionRecord


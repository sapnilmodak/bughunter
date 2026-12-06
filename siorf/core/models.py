"""
Core Models - Data structures for SIORF

Defines Target, Endpoint, Request, Response, and Finding dataclasses.
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from datetime import datetime
from uuid import uuid4


@dataclass
class Target:
    """Represents a scan target"""
    url: str
    scope: Optional[Dict[str, Any]] = None


@dataclass
class Endpoint:
    """Represents an API endpoint"""
    url: str
    method: str = "GET"
    parameters: List[str] = field(default_factory=list)
    headers: Optional[Dict[str, str]] = None
    auth_required: bool = False


@dataclass
class Request:
    """Represents an HTTP request"""
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    cookies: Dict[str, str] = field(default_factory=dict)
    params: Dict[str, str] = field(default_factory=dict)


@dataclass
class Response:
    """Represents an HTTP response"""
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    url: str = ""
    elapsed_time: float = 0.0
    
    def text(self) -> str:
        """Get response body as text"""
        try:
            return self.body.decode('utf-8', errors='ignore')
        except Exception:
            return ""


@dataclass
class Finding:
    """Represents a vulnerability finding"""
    vulnerability: str
    endpoint: str
    parameter: str
    payload: str
    confidence: float = 0.0
    evidence: Dict[str, Any] = field(default_factory=dict)
    method: str = "GET"
    severity: str = "medium"
    timestamp: datetime = field(default_factory=datetime.now)
    id: str = field(default_factory=lambda: uuid4().hex)
    vuln_type: str = ""
    context: str = "unknown"

    def __post_init__(self) -> None:
        if not self.vuln_type:
            self.vuln_type = self.vulnerability


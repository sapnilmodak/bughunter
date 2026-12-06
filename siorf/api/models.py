"""
API Models - Pydantic models for API requests and responses
"""

from typing import Optional, List, Dict, Any, Union
from datetime import datetime
import json as _json

from pydantic import BaseModel, Field, ConfigDict, field_validator


class ScanCreate(BaseModel):
    """Request model for creating a scan"""
    model_config = ConfigDict(extra="ignore")

    target: str = Field(..., description="Target URL or domain", min_length=1)
    config: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Scan configuration")
    scope: Optional[Dict[str, Any]] = Field(default=None, description="Scope configuration")
    depth: Optional[Union[str, int]] = Field(default="unlimited", description="Crawl depth")


class ScanResponse(BaseModel):
    """Response model for scan"""
    model_config = ConfigDict(from_attributes=True)

    job_id: str
    target: str
    state: str
    created_at: float
    updated_at: float
    progress: Dict[str, Any]
    stats: Dict[str, Any]
    reused_existing: bool = False


class ScanStatus(BaseModel):
    """Scan status response"""
    job_id: str
    target: str
    state: str
    progress: Dict[str, Any]
    stats: Dict[str, Any]
    findings_count: int
    created_at: float
    updated_at: float
    target_context: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional host_ip / host_mac / label from scan config (ops context).",
    )


class FindingResponse(BaseModel):
    """Response model for finding"""
    finding_id: Optional[str] = None
    scan_id: Optional[str] = None
    finding_index: Optional[int] = None
    vulnerability: str
    endpoint: str
    parameter: Optional[str] = None
    payload: Optional[str] = None
    confidence: float
    severity: str
    method: str
    metrics: Optional[Dict[str, Any]] = None
    evidence: Optional[Any] = None
    proof: Optional[Dict[str, Any]] = None
    timestamp: Optional[float] = None
    status: str = "open"
    fingerprint: Optional[str] = None
    lifecycle: Optional[Dict[str, Any]] = None
    due_date: Optional[float] = None
    sla_policy: Optional[str] = None
    owner: Optional[str] = None
    created_at: Optional[float] = None
    updated_at: Optional[float] = None
    description: Optional[str] = None
    cve_ids: List[str] = Field(default_factory=list)
    cvss: Optional[Any] = None
    exploitdb_matches: List[Dict[str, Any]] = Field(default_factory=list)
    exploit_intelligence: Optional[Dict[str, Any]] = None
    poc: Optional[Dict[str, Any]] = None
    poc_verified: Optional[bool] = None
    verification_error: Optional[str] = None
    verification: Optional[Dict[str, Any]] = None
    exploit_validation: Optional[Dict[str, Any]] = None
    deep_exploitation: Optional[Dict[str, Any]] = None


class FindingDetail(FindingResponse):
    """Detailed finding response with PoC"""
    request: Optional[Dict[str, Any]] = None
    response: Optional[Dict[str, Any]] = None
    test_results: Optional[Dict[str, Any]] = None


class ReportRequest(BaseModel):
    """Request model for generating report"""
    format: str = Field(default="html", description="Report format: html, json, markdown, pdf")
    scan_id: str


class ReportResponse(BaseModel):
    """Response model for report"""
    report_id: str
    scan_id: str
    format: str
    generated_at: float
    content: Optional[str] = None
    download_url: Optional[str] = None


class ErrorResponse(BaseModel):
    """Error response model"""
    error: str
    detail: Optional[str] = None
    code: Optional[int] = None


class PaginationParams(BaseModel):
    """Pagination parameters"""
    limit: int = Field(default=50, ge=1, le=1000)
    offset: int = Field(default=0, ge=0)


class SystemStatus(BaseModel):
    """System status response"""
    active_scans: int
    queue_size: int
    worker_stats: Dict[str, Any]
    total_scans: int
    total_findings: int


class HealthResponse(BaseModel):
    """Health check response"""
    status: str
    version: str
    timestamp: float


class SettingsResponse(BaseModel):
    """Settings response"""
    settings: Dict[str, Any]
    updated_at: Optional[float] = None


class SettingsUpdate(BaseModel):
    """Settings update request"""
    settings: Dict[str, Any]


class UserBase(BaseModel):
    """User base model"""
    user_id: str
    username: str
    role: str = "viewer"
    active: bool = True
    metadata: Dict[str, Any] = Field(default_factory=dict)


class UserCreate(UserBase):
    """User create request"""
    pass


class UserUpdate(BaseModel):
    """User update request"""
    username: Optional[str] = None
    role: Optional[str] = None
    active: Optional[bool] = None
    metadata: Optional[Dict[str, Any]] = None


class UserResponse(UserBase):
    """User response"""
    created_at: Optional[float] = None
    updated_at: Optional[float] = None


class AuditEntry(BaseModel):
    """Audit log entry"""
    id: int
    actor: str
    action: str
    detail: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("detail", mode="before")
    @classmethod
    def _detail_as_dict(cls, v: Any) -> Any:
        """Some writers stored `detail` as a JSON *string* (double-encoded). One such row made every audit listing, and the anomaly
        detector that reads it, fail. Decode it (up to twice); anything that is still not an object is kept as {"raw": ...}."""
        for _ in range(2):
            if isinstance(v, (str, bytes)):
                try:
                    v = _json.loads(v)
                except ValueError:
                    break
        if v is None:
            return {}
        return v if isinstance(v, dict) else {"raw": v if isinstance(v, (str, int, float, bool, list)) else str(v)}

    created_at: float
    # Hash-chain fields (siorf/utils/audit_chain.py) - None for entries
    # written before the hash-chain migration was applied.
    entry_hash: Optional[str] = None
    previous_hash: Optional[str] = None


class AuditListResponse(BaseModel):
    """Audit list response"""
    items: List[AuditEntry]
    total: int

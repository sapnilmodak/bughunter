"""Normalised records produced by ingestion adapters and consumed by the intelligence service."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class Ref:
    """Reference to a canonical entity by natural key (resolved to an id by the service). kind: 'asset' | 'finding'."""
    kind: str
    type: str          # asset_type, or 'finding'
    key: str           # canonical_key, or fingerprint for findings


def asset_ref(asset_type: str, canonical_key: str) -> Ref:
    return Ref("asset", asset_type, canonical_key)


def finding_ref(fingerprint: str) -> Ref:
    return Ref("finding", "finding", fingerprint)


@dataclass
class SourceRef:
    """Where the original record lives. The payload itself is NOT copied; only its hash is kept."""
    engine: str
    table: str
    id: str
    payload_hash: str


@dataclass
class EvidenceIn:
    evidence_type: str
    content: Any
    classification: str = "internal"


@dataclass
class AssetIn:
    asset_type: str
    canonical_key: str
    display_name: str
    observed_at: float
    attributes: Dict[str, Any] = field(default_factory=dict)
    identifiers: List[Tuple[str, str]] = field(default_factory=list)
    lifecycle: str = "discovered"
    first_seen: Optional[float] = None
    evidence: List[EvidenceIn] = field(default_factory=list)


@dataclass
class FindingIn:
    asset: Ref
    category: str
    title: str
    severity: str
    confidence: str
    verification: str
    fingerprint: str
    source_engine: str
    observed_at: float
    description: str = ""
    refs: List[Tuple[str, str]] = field(default_factory=list)       # ('CVE'|'CWE'|'ATTACK', value)
    detail: Dict[str, Any] = field(default_factory=dict)
    evidence: List[EvidenceIn] = field(default_factory=list)
    initial_status: str = "new"
    scores: List[Tuple[str, Optional[float], Optional[str], str]] = field(default_factory=list)   # (score_type e.g. 'cvss3', score, vector, source engine)


@dataclass
class RelationshipIn:
    rel_type: str
    source: Ref
    target: Ref
    status: str
    observed_at: float


@dataclass
class Record:
    """Everything derived from ONE source row; applied atomically."""
    source: SourceRef
    observed_at: float
    assets: List[AssetIn] = field(default_factory=list)
    findings: List[FindingIn] = field(default_factory=list)
    relationships: List[RelationshipIn] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass
class RecordError:
    """A source row the adapter could not normalise. Counted as a failed record and reported, never skipped silently."""
    source_id: str
    message: str

"""
Container/IaC Scan Models - data structures for the three scan modes:
Dockerfile linting, built-image package/CVE scanning, and Kubernetes
manifest misconfiguration scanning.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class DockerfileFinding:
    """A single static-pattern hit in a linted Dockerfile."""
    rule_id: str
    line: int
    severity: str  # "info", "low", "medium", "high", "critical"
    description: str
    snippet: str = ""


@dataclass
class ImagePackage:
    """A single OS or language package extracted from an image layer."""
    name: str
    version: str
    ecosystem: str  # OSV ecosystem: "Debian", "Alpine", "PyPI", "npm", ...
    source_layer: str
    source_name: Optional[str] = None
    source_version: Optional[str] = None


@dataclass
class ImageFinding:
    """A single vulnerability reported by OSV.dev against an image package."""
    package: str
    ecosystem: str
    installed_version: str
    vulnerability_id: str
    aliases: List[str] = field(default_factory=list)
    summary: str = ""
    details: str = ""
    severity: str = "unknown"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    fixed_version: Optional[str] = None
    source_layer: str = ""
    references: List[str] = field(default_factory=list)


@dataclass
class K8sFinding:
    """A single misconfiguration hit in a Kubernetes manifest."""
    rule_id: str
    severity: str
    description: str
    resource_kind: str
    resource_name: str
    document_index: int
    path: str = ""  # dotted path within the document, e.g. "spec.containers[0].securityContext"
    snippet: str = ""


@dataclass
class ComposeFinding:
    """A single container-escape / isolation misconfiguration in a
    docker-compose file (or a `docker run` wrapper), carrying a manually
    reproducible proof-of-concept so a reviewer can confirm it independently."""
    rule_id: str
    severity: str
    description: str
    service: str = ""               # compose service the issue is on
    path: str = ""                  # e.g. "services.workspace.volumes[0]"
    snippet: str = ""
    impact: str = ""                # why it matters / blast radius
    remediation: str = ""           # concrete daemon-side fix
    references: List[str] = field(default_factory=list)
    # Reproduction so a human can confirm the finding by hand. `confirm` are
    # SAFE read-only checks; `exploit` are authorized-only proof steps that
    # actually demonstrate impact; `expected` is what a vulnerable host returns.
    poc: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ContainerScanResult:
    """Aggregate result of a container/IaC scan run (one of the three modes)."""
    scan_mode: str = ""  # "dockerfile" | "image" | "k8s_manifest" | "compose"
    dockerfile_findings: List[DockerfileFinding] = field(default_factory=list)
    image_findings: List[ImageFinding] = field(default_factory=list)
    k8s_findings: List[K8sFinding] = field(default_factory=list)
    compose_findings: List["ComposeFinding"] = field(default_factory=list)
    packages_scanned: int = 0
    packages_vulnerable: int = 0
    layers_parsed: int = 0
    documents_parsed: int = 0
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    dependencies_unchecked: int = 0
    findings_missing_details: int = 0
    incomplete: bool = False
    summary: str = ""
    risk_score: int = 100
    risk_band: str = "clean"

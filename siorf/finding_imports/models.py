"""Contract between the third-party report parsers and the import service."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_FINDINGS = 20000
MAX_TITLE = 300
MAX_TEXT = 8000          # description / remediation
MAX_SNIPPET = 2000       # evidence excerpt


class ParseError(ValueError):
    """The document cannot be read as the requested format. The message is shown to the uploader."""


@dataclass
class ParsedFinding:
    title: str
    severity: str                       # one of SEVERITIES; "unknown" when the source gives none
    target: str                         # URL, host, host:port, file path, package or image: what is affected
    target_kind: str                    # "url" | "host" | "service" | "file" | "package" | "image"
    rule_id: str = ""                   # plugin id / check id / template id
    description: str = ""
    remediation: str = ""
    cves: List[str] = field(default_factory=list)     # upper-case "CVE-YYYY-NNNN"
    cwes: List[str] = field(default_factory=list)     # "CWE-79"
    cvss_score: Optional[float] = None  # 0..10, only when the source states it
    cvss_vector: str = ""
    location: str = ""                  # line number, parameter, port/protocol: distinguishes hits on one target
    evidence: str = ""                  # excerpt; the service redacts it before storing


@dataclass
class ParseResult:
    format_id: str
    tool: str
    findings: List[ParsedFinding] = field(default_factory=list)
    skipped: int = 0                    # source entries that could not be normalised
    warnings: List[str] = field(default_factory=list)   # at most 50, human readable


@dataclass(frozen=True)
class FormatInfo:
    format_id: str
    label: str
    extensions: tuple                   # e.g. (".sarif", ".json")

    def describe(self) -> Dict[str, Any]:
        return {"format_id": self.format_id, "label": self.label, "extensions": list(self.extensions)}

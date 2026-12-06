"""
Component Version Engine - Vulnerable/outdated component detection (OWASP A06)

Extracts version-bearing signatures from response headers, HTML body, and
linked script filenames, and flags versions below a curated known-safe
floor. This does not confirm exploitability - findings are informational,
same "possible_X" spirit as siorf/code_audit/detectors.py.
"""

import re
from typing import Optional, Dict, Any, List, Tuple

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient


class ComponentVersionEngine:
    """
    Component/version fingerprinting engine for SIORF.

    Endpoint-level, single request - no per-parameter mutation. Version
    floors below are a fixed reference table (like a small CVE index),
    not an adaptive threshold.
    """

    KNOWN_MINIMUM_SAFE_VERSIONS: Dict[str, str] = {
        "jquery": "3.5.0",
        "bootstrap": "4.3.1",
        "angular.js": "1.8.0",
        "apache": "2.4.50",
        "nginx": "1.20.0",
        "php": "7.4.0",
        "wordpress": "5.8.0",
        "openssl": "1.1.1",
    }

    HEADER_VERSION_RE = re.compile(r"([A-Za-z][\w.-]*)/(\d+(?:\.\d+)+)")
    META_GENERATOR_RE = re.compile(
        r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']', re.IGNORECASE
    )
    JS_FILENAME_RE = re.compile(r"([\w.-]+)-(\d+(?:\.\d+)+)(?:\.min)?\.js")
    JS_BANNER_PATTERNS = [
        (r"jQuery\s+JavaScript\s+Library\s+v(\d+(?:\.\d+)+)", "jquery"),
        (r"Bootstrap\s+v(\d+(?:\.\d+)+)", "bootstrap"),
        (r"React\s+v?(\d+(?:\.\d+)+)", "react"),
    ]

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize component version engine.

        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.http_client = HTTPClient(config=self.config.get("http", {}))

        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)

    async def test(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Test for outdated/vulnerable components on an endpoint.

        Args:
            endpoint: Endpoint URL
            session_id: Optional session identifier

        Returns:
            List of finding dictionaries (empty if none detected)
        """
        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        self.logger.info(f"Testing component versions on {endpoint}")

        try:
            response = await self.http_client.get(endpoint, session_id=session_id)
        except Exception as e:
            self.logger.debug(f"Request failed for {endpoint}: {e}")
            return []

        if response.status_code >= 400:
            return []

        body = response.body.decode("utf-8", errors="ignore")

        candidates: List[Tuple[str, str, str]] = []
        candidates.extend(self._extract_header_versions(response.headers))
        candidates.extend(self._extract_meta_generator(body))
        candidates.extend(self._extract_js_versions(body))

        return self._build_findings(endpoint, candidates)

    def _extract_header_versions(
        self,
        headers: Dict[str, str]
    ) -> List[Tuple[str, str, str]]:
        """Pull product/version pairs from Server and X-Powered-By headers."""
        out: List[Tuple[str, str, str]] = []
        for header_name in ("Server", "X-Powered-By"):
            value = headers.get(header_name, "")
            for match in self.HEADER_VERSION_RE.finditer(value):
                product, version = match.group(1), match.group(2)
                out.append((product.lower(), version, "header"))
        return out

    def _extract_meta_generator(self, body: str) -> List[Tuple[str, str, str]]:
        """Pull product/version from <meta name="generator"> tags."""
        out: List[Tuple[str, str, str]] = []
        for match in self.META_GENERATOR_RE.finditer(body):
            content = match.group(1).strip()
            parts = content.rsplit(" ", 1)
            if len(parts) == 2 and re.match(r"^\d+(\.\d+)+$", parts[1]):
                out.append((parts[0].lower(), parts[1], "meta_generator"))
        return out

    def _extract_js_versions(self, body: str) -> List[Tuple[str, str, str]]:
        """Pull product/version from linked script filenames and banner comments."""
        out: List[Tuple[str, str, str]] = []
        for match in self.JS_FILENAME_RE.finditer(body):
            product, version = match.group(1), match.group(2)
            out.append((product.lower(), version, "js_filename"))
        for pattern, product in self.JS_BANNER_PATTERNS:
            match = re.search(pattern, body)
            if match:
                out.append((product, match.group(1), "js_banner"))
        return out

    @staticmethod
    def _version_tuple(version: str) -> Tuple[int, ...]:
        parts = []
        for segment in version.split("."):
            digits = re.match(r"\d+", segment)
            parts.append(int(digits.group(0)) if digits else 0)
        return tuple(parts)

    def _is_outdated(self, version: str, minimum_safe: str) -> bool:
        v = self._version_tuple(version)
        m = self._version_tuple(minimum_safe)
        length = max(len(v), len(m))
        v = v + (0,) * (length - len(v))
        m = m + (0,) * (length - len(m))
        return v < m

    def _build_findings(
        self,
        endpoint: str,
        candidates: List[Tuple[str, str, str]]
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        seen = set()

        for product, version, source in candidates:
            minimum_safe = self.KNOWN_MINIMUM_SAFE_VERSIONS.get(product)
            if not minimum_safe:
                continue
            if not self._is_outdated(version, minimum_safe):
                continue

            key = (product, version)
            if key in seen:
                continue
            seen.add(key)

            findings.append({
                "vulnerability": "outdated_component",
                "endpoint": endpoint,
                "confidence": 0.4,
                "severity": "low",
                "evidence": {
                    "note": "Possible outdated component detected - verify against CVE databases",
                    "product": product,
                    "detected_version": version,
                    "known_safe_minimum": minimum_safe,
                    "source": source,
                },
            })

        return findings

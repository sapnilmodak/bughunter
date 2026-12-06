"""
SSRF Detector - Comprehensive Server-Side Request Forgery detection

Detects SSRF vulnerabilities by analysing response content for internal
network data, cloud metadata endpoints, internal service banners,
timing differences, and DNS/IP-based indicators.
"""

from typing import Dict, Any, List, Optional
import re
import ipaddress


class SSRFDetector:
    """
    Detect SSRF vulnerability evidence in HTTP responses.

    Categories:
    - Internal IP / localhost responses (high confidence)
    - Cloud metadata endpoint responses (AWS/GCP/Azure) (critical)
    - Internal service banners (SSH, Redis, Memcached..) (high)
    - Error messages leaking internal hostnames (medium)
    - Blind SSRF indicators via DNS or timing (medium)
    """

    # Direct internal IP address patterns in response body
    INTERNAL_IP_PATTERNS = [
        r"\b127\.\d+\.\d+\.\d+\b",           # Loopback
        r"\b10\.\d+\.\d+\.\d+\b",            # Class A private
        r"\b172\.(1[6-9]|2\d|3[01])\.\d+\.\d+\b",  # Class B private
        r"\b192\.168\.\d+\.\d+\b",           # Class C private
        r"\b169\.254\.\d+\.\d+\b",           # Link-local / APIPA
        r"\bfc[0-9a-f]{2}::",                # IPv6 ULA
        r"\[::1\]",                           # IPv6 loopback
    ]

    # Cloud metadata endpoint responses
    CLOUD_METADATA_PATTERNS = [
        r"ami-id",                            # AWS EC2 metadata
        r"instance-id",
        r"iam/security-credentials",
        r"latest/meta-data",
        r"computeMetadata/v1",               # GCP metadata
        r"metadata\.google\.internal",
        r"169\.254\.169\.254",               # AWS/GCP metadata IP
        r"fd00:ec2::254",                    # AWS IPv6 metadata
        r"instanceMetadata",
        r"MSI_ENDPOINT",                     # Azure MSI
        r"azure\.com/metadata",
    ]

    # Internal service banners — protocol handshake bytes a normal web app
    # response can never legitimately contain, so these stay unconditional
    # (not gated on baseline diff).
    SERVICE_BANNER_PATTERNS = [
        r"SSH-\d+\.\d+",                     # SSH banner
        r"\+OK\s+POP3",                      # POP3
        r"\* OK.*IMAP",                      # IMAP
        r"220.*SMTP",                        # SMTP
        r"\+PONG",                           # Redis PONG
        r"STORED\r\n",                       # Memcached
    ]

    # Verbose connection-status text (curl/telnet-style) — unlike the above,
    # these phrases ("Connection refused", "Connected to localhost") can
    # legitimately appear in an app's own static error copy, so they're
    # gated on baseline diff the same way as INTERNAL_HOST_PATTERNS/ERROR_PATTERNS.
    CONNECTION_STATUS_PATTERNS = [
        r"Trying 127\.\d+",                  # telnet/curl verbose
        r"Connected to localhost",
        r"Connected to 127\.",
        r"Connection refused",               # May indicate port scan success on SSRF
    ]

    # Internal hostname / network leak patterns
    INTERNAL_HOST_PATTERNS = [
        r"localhost",
        r"\.internal\b",
        r"\.local\b",
        r"\.corp\b",
        r"\.intranet\b",
        r"\.lan\b",
        r"\binternal\b",
        r"\bmetadata\b",
    ]

    # Error message patterns that reveal SSRF attempt processed
    ERROR_PATTERNS = [
        r"connection refused",
        r"failed to connect",
        r"could not connect",
        r"error.*connecting",
        r"getaddrinfo.*failed",
        r"no route to host",
        r"network is unreachable",
        r"connection timed out",
        r"curl error",
        r"guzzle.*connection",
    ]

    def detect(
        self,
        response_text: str,
        response_time_ms: Optional[float] = None,
        baseline_time_ms: Optional[float] = None,
        response_headers: Optional[Dict[str, str]] = None,
        baseline_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Detect SSRF indicators in HTTP response.

        Args:
            response_text: HTTP response body text
            response_time_ms: Response time in milliseconds (for timing analysis)
            baseline_time_ms: Baseline response time for timing comparison
            response_headers: Optional response headers
            baseline_text: Response body from an unmodified baseline request
                (same endpoint, no injected payload), when available. Used to
                suppress internal-hostname/network-error matches that are
                just how the app always responds (a generic "Internal Server
                Error" page, a page whose own copy mentions "metadata", etc.)
                rather than evidence produced by the injected SSRF payload.
                Cloud-metadata and internal-IP/service-banner matches are not
                gated on this since a public app's response legitimately
                should never contain those regardless of baseline content.

        Returns:
            Dict with:
              - is_ssrf: bool
              - severity: "critical" | "high" | "medium" | "low" | None
              - confidence: 0.0–1.0
              - category: str (cloud_metadata | internal_ip | service_banner | network_error | timing)
              - indicators: list of matched patterns
              - matched_pattern: str
        """
        result: Dict[str, Any] = {
            "is_ssrf": False,
            "severity": None,
            "confidence": 0.0,
            "category": None,
            "indicators": [],
            "matched_pattern": None,
        }

        if not response_text:
            # Could still detect via timing if provided
            pass

        text = response_text or ""
        baseline = baseline_text or ""
        indicators: List[str] = []
        confidence = 0.0
        severity = None
        category = None

        # 1. Cloud metadata (CRITICAL — always highest priority)
        for pattern in self.CLOUD_METADATA_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                indicators.append(f"cloud_metadata:{pattern}")
                result["is_ssrf"] = True
                result["matched_pattern"] = result["matched_pattern"] or m.group()
                confidence = max(confidence, 0.98)
                severity = "critical"
                category = "cloud_metadata"

        # 2. Internal IP addresses in response body (HIGH)
        for pattern in self.INTERNAL_IP_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                indicators.append(f"internal_ip:{m.group()}")
                result["is_ssrf"] = True
                result["matched_pattern"] = result["matched_pattern"] or m.group()
                confidence = max(confidence, 0.85)
                severity = severity or "high"
                category = category or "internal_ip"

        # 3. Service banners (HIGH)
        for pattern in self.SERVICE_BANNER_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                indicators.append(f"service_banner:{pattern}")
                result["is_ssrf"] = True
                result["matched_pattern"] = result["matched_pattern"] or m.group()
                confidence = max(confidence, 0.80)
                severity = severity or "high"
                category = category or "service_banner"

        # 3b. Verbose connection-status text (MEDIUM) — baseline-gated like
        # internal hostnames/errors below, since this phrasing can appear in
        # an app's own static error copy independent of any injected payload.
        for pattern in self.CONNECTION_STATUS_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m and not re.search(pattern, baseline, re.IGNORECASE):
                indicators.append(f"connection_status:{pattern}")
                result["is_ssrf"] = True
                result["matched_pattern"] = result["matched_pattern"] or m.group()
                confidence = max(confidence, 0.65)
                severity = severity or "medium"
                category = category or "service_banner"

        # 4. Internal hostname patterns (MEDIUM) — only counts if the match
        # is new relative to baseline, since bare words like "internal" or
        # "metadata" routinely appear in ordinary page copy/markup.
        for pattern in self.INTERNAL_HOST_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m and not re.search(pattern, baseline, re.IGNORECASE):
                indicators.append(f"internal_host:{pattern}")
                result["is_ssrf"] = True
                result["matched_pattern"] = result["matched_pattern"] or m.group()
                confidence = max(confidence, 0.65)
                severity = severity or "medium"
                category = category or "internal_hostname"

        # 5. Error messages that confirm SSRF attempted connection (MEDIUM) —
        # same baseline-diff gate: a site that always 500s or always shows
        # "connection refused" copy shouldn't be flagged from that alone.
        for pattern in self.ERROR_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m and not re.search(pattern, baseline, re.IGNORECASE):
                indicators.append(f"connection_error:{pattern}")
                result["is_ssrf"] = True
                result["matched_pattern"] = result["matched_pattern"] or m.group()
                confidence = max(confidence, 0.6)
                severity = severity or "medium"
                category = category or "network_error"

        # 6. Timing-based blind SSRF detection (LOW/MEDIUM)
        if response_time_ms and baseline_time_ms:
            time_diff = response_time_ms - baseline_time_ms
            if time_diff > 3000:  # 3 second delay
                pct = round(time_diff / max(baseline_time_ms, 1) * 100, 1)
                indicators.append(f"timing_delay:{time_diff:.0f}ms (+{pct}% over baseline)")
                result["is_ssrf"] = True
                confidence = max(confidence, 0.55)
                severity = severity or "medium"
                category = category or "timing"

        result["indicators"] = indicators
        result["confidence"] = round(confidence, 2)
        result["severity"] = severity
        result["category"] = category
        return result

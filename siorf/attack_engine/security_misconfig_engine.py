"""
Security Misconfiguration Engine - Security misconfiguration testing (OWASP A05)

Checks a single endpoint for missing security headers, permissive CORS,
verbose error/stack-trace disclosure, directory listing exposure, and weak
TLS configuration. Endpoint-level, not parameter-level - one page can carry
several independent misconfigurations at once, so findings are returned as
a list rather than a single verdict.
"""

import asyncio
import re
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse
from siorf.utils.tls_fingerprinter import TLSFingerprinter


class SecurityMisconfigEngine:
    """
    Security misconfiguration attack engine for SIORF.

    Inspects headers, body, and TLS configuration for common OWASP A05
    misconfigurations. X-Frame-Options is intentionally not checked here -
    that's ClickjackingEngine's responsibility.
    """

    ERROR_PATTERNS = [
        (r"Traceback \(most recent call last\)", "python_traceback"),
        (r"django\.core\.exceptions", "django_error"),
        (r"Whitelabel Error Page", "spring_whitelabel_error"),
        (r"System\.Exception|\bat System\.", "aspnet_exception"),
        (r"Fatal error:.*on line \d+", "php_fatal_error"),
        (r"Warning:.*in.*on line \d+", "php_warning"),
        (r"Microsoft OLE DB Provider for SQL Server", "mssql_ole_db_error"),
        (r"ORA-\d{5}", "oracle_error_code"),
    ]

    DIRECTORY_LISTING_PATTERNS = [
        r"Index of /",
        r"<title>Directory listing for",
        r"\[To Parent Directory\]",
    ]

    MISSING_HEADER_CHECKS = [
        ("Strict-Transport-Security", "https_only"),
        ("X-Content-Type-Options", "always"),
        ("Content-Security-Policy", "always"),
        ("Referrer-Policy", "always"),
        ("Permissions-Policy", "always"),
    ]

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize security misconfiguration engine.

        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.http_client = HTTPClient(config=self.config.get("http", {}))
        self.tls_fingerprinter = TLSFingerprinter(config=self.config.get("tls", {}))

        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)

    async def test(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Test for security misconfigurations on an endpoint.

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

        self.logger.info(f"Testing security misconfiguration on {endpoint}")

        try:
            response = await self.http_client.get(endpoint, session_id=session_id)
        except Exception as e:
            self.logger.debug(f"Request failed for {endpoint}: {e}")
            return []

        findings: List[Dict[str, Any]] = []

        header_finding = self._check_missing_headers(endpoint, response)
        if header_finding:
            findings.append(header_finding)

        cors_finding = await self._check_cors(endpoint, session_id)
        if cors_finding:
            findings.append(cors_finding)

        error_finding = self._check_verbose_errors(endpoint, response)
        if error_finding:
            findings.append(error_finding)

        listing_finding = self._check_directory_listing(endpoint, response)
        if listing_finding:
            findings.append(listing_finding)

        tls_finding = await self._check_weak_tls(endpoint)
        if tls_finding:
            findings.append(tls_finding)

        return findings

    def _check_missing_headers(
        self,
        endpoint: str,
        response: HTTPResponse
    ) -> Optional[Dict[str, Any]]:
        """Flag absent security headers, aggregated into one finding."""
        is_https = urlparse(endpoint).scheme == "https"
        headers_lower = {k.lower() for k in response.headers.keys()}

        missing = []
        for header_name, applicability in self.MISSING_HEADER_CHECKS:
            if applicability == "https_only" and not is_https:
                continue
            if header_name.lower() not in headers_lower:
                missing.append(header_name)

        if not missing:
            return None

        confidence = min(0.5 + 0.1 * len(missing), 0.9)
        return {
            "vulnerability": "security_misconfiguration",
            "endpoint": endpoint,
            "confidence": confidence,
            "severity": "low",
            "evidence": {
                "issue": "missing_security_headers",
                "missing_headers": missing,
                "status_code": response.status_code,
                "headers": dict(response.headers),
            },
        }

    async def _check_cors(
        self,
        endpoint: str,
        session_id: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Probe with a foreign Origin header and inspect the CORS response."""
        probe_origin = "https://siorf-cors-probe.invalid"
        try:
            response = await self.http_client.get(
                endpoint,
                headers={"Origin": probe_origin},
                session_id=session_id,
            )
        except Exception as e:
            self.logger.debug(f"CORS probe failed for {endpoint}: {e}")
            return None

        acao = response.headers.get("Access-Control-Allow-Origin", "")
        acac = response.headers.get("Access-Control-Allow-Credentials", "").lower()

        if not acao:
            return None

        if acao == "*" and acac == "true":
            return {
                "vulnerability": "security_misconfiguration",
                "endpoint": endpoint,
                "confidence": 0.9,
                "severity": "high",
                "evidence": {
                    "issue": "permissive_cors",
                    "detail": "wildcard_origin_with_credentials",
                    "access_control_allow_origin": acao,
                    "access_control_allow_credentials": acac,
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                },
            }

        if acao == probe_origin:
            return {
                "vulnerability": "security_misconfiguration",
                "endpoint": endpoint,
                "confidence": 0.85,
                "severity": "high",
                "evidence": {
                    "issue": "permissive_cors",
                    "detail": "reflected_origin",
                    "access_control_allow_origin": acao,
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                },
            }

        if acao == "*":
            return {
                "vulnerability": "security_misconfiguration",
                "endpoint": endpoint,
                "confidence": 0.5,
                "severity": "medium",
                "evidence": {
                    "issue": "permissive_cors",
                    "detail": "wildcard_origin",
                    "access_control_allow_origin": acao,
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                },
            }

        return None

    def _check_verbose_errors(
        self,
        endpoint: str,
        response: HTTPResponse
    ) -> Optional[Dict[str, Any]]:
        """Search the response body for framework stack-trace signatures."""
        body = response.body.decode("utf-8", errors="ignore")

        for pattern, signature in self.ERROR_PATTERNS:
            if re.search(pattern, body):
                return {
                    "vulnerability": "security_misconfiguration",
                    "endpoint": endpoint,
                    "confidence": 0.75 if response.status_code >= 500 else 0.6,
                    "severity": "medium",
                    "evidence": {
                        "issue": "verbose_error_disclosure",
                        "signature": signature,
                        "status_code": response.status_code,
                        "headers": dict(response.headers),
                        "body_sample": body[:500],
                    },
                }

        return None

    def _check_directory_listing(
        self,
        endpoint: str,
        response: HTTPResponse
    ) -> Optional[Dict[str, Any]]:
        """Search the response body for autoindex-style directory listings."""
        body = response.body.decode("utf-8", errors="ignore")

        for pattern in self.DIRECTORY_LISTING_PATTERNS:
            if re.search(pattern, body):
                return {
                    "vulnerability": "security_misconfiguration",
                    "endpoint": endpoint,
                    "confidence": 0.8,
                    "severity": "medium",
                    "evidence": {
                        "issue": "directory_listing",
                        "matched_pattern": pattern,
                        "status_code": response.status_code,
                        "headers": dict(response.headers),
                        "body_sample": body[:500],
                    },
                }

        return None

    async def _check_weak_tls(self, endpoint: str) -> Optional[Dict[str, Any]]:
        """Inspect TLS version, cipher, and certificate validity."""
        parsed = urlparse(endpoint)
        if parsed.scheme != "https" or not parsed.hostname:
            return None

        host = parsed.hostname
        port = parsed.port or 443

        tls_info = await asyncio.to_thread(
            self.tls_fingerprinter.fingerprint_tls, host, port
        )
        if tls_info.get("error"):
            return None

        issues: Dict[str, Any] = {}
        severity = "medium"

        tls_version = tls_info.get("tls_version")
        if tls_version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
            issues["weak_protocol"] = tls_version
            severity = "high"

        certificate = tls_info.get("certificate") or {}
        not_after = certificate.get("notAfter")
        if not_after:
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                expiry = expiry.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                warn_days = self.config.get("cert_expiry_warn_days", 30)
                if expiry < now:
                    issues["certificate_expired"] = not_after
                    severity = "high"
                elif (expiry - now).days <= warn_days:
                    issues["certificate_expiring_soon"] = not_after
            except ValueError:
                pass

        subject = certificate.get("subject")
        issuer = certificate.get("issuer")
        if subject and issuer and subject == issuer:
            issues["self_signed"] = True

        if not issues:
            return None

        return {
            "vulnerability": "security_misconfiguration",
            "endpoint": endpoint,
            "confidence": 0.8,
            "severity": severity,
            "evidence": {
                "issue": "weak_tls",
                "tls_version": tls_version,
                "cipher_suite": tls_info.get("cipher_suite"),
                **issues,
            },
        }

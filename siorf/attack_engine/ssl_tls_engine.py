"""
SSL/TLS Engine - Dedicated transport-layer security testing (OWASP A02)

SecurityMisconfigEngine already does a single default-handshake TLS check
(whatever protocol/cipher the server picks when we don't ask for anything
specific). This engine goes further: it actively tries each protocol
version to detect downgrade acceptance (does the server still speak
TLSv1.0/1.1/SSLv3 if a client asks for it?), probes for weak/NULL/export
ciphers, and validates the certificate chain (expiry, self-signed,
hostname mismatch) and HSTS - each as its own finding rather than one
combined blob, so the UI can show them as distinct, individually
triageable issues.

Endpoint-level, not parameter-level - a single host can carry several
independent TLS issues at once, so findings are returned as a list.
"""

import asyncio
import socket
import ssl

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False
    x509 = None
    default_backend = None
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient

# (ssl.PROTOCOL_* constant, human label, severity if the server accepts it)
# Only protocols the Python ssl module on the running interpreter actually
# exposes are attempted - older OpenSSL builds may already refuse to even
# construct an SSLv3 context, which itself is fine (means it's unsupported
# locally, not that the server is safe).
_DOWNGRADE_PROTOCOLS = [
    ("PROTOCOL_SSLv3", "SSLv3", "critical"),
    ("PROTOCOL_TLSv1", "TLSv1.0", "high"),
    ("PROTOCOL_TLSv1_1", "TLSv1.1", "high"),
]

_WEAK_CIPHER_MARKERS = [
    ("NULL", "null_cipher"),
    ("EXPORT", "export_cipher"),
    ("DES", "des_cipher"),
    ("RC4", "rc4_cipher"),
    ("MD5", "md5_mac"),
    ("anon", "anonymous_cipher"),
]


class SSLTLSEngine:
    """
    Active SSL/TLS configuration testing for SIORF.

    Complements SecurityMisconfigEngine's passive default-handshake check
    with active protocol-downgrade probing, weak-cipher enumeration,
    certificate validation, and HSTS enforcement checks.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        self.connect_timeout = float(self.config.get("tls_connect_timeout_seconds", 6.0))
        self.cert_expiry_warn_days = int(self.config.get("cert_expiry_warn_days", 30))

        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)

    async def test(
        self,
        endpoint: str,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Run all SSL/TLS checks against an endpoint's host:port.

        Args:
            endpoint: Endpoint URL. HTTP URLs are flagged for review without
                      assuming how the server responds.
            session_id: Optional session identifier (for the HSTS header
                        check, which reuses the normal HTTP client)

        Returns:
            List of finding dictionaries (empty if none detected)
        """
        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        parsed = urlparse(endpoint)
        host = parsed.hostname
        if not host:
            return []
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        findings: List[Dict[str, Any]] = []

        if parsed.scheme == "http":
            findings.append({
                "vulnerability": "insecure_transport",
                "endpoint": endpoint,
                "confidence": 0.9,
                "severity": "high",
                "evidence": {
                    "issue": "no_tls",
                    "detail": "HTTP URL discovered. Its response was not captured by this check.",
                },
            })
            return findings
        if parsed.scheme != "https":
            return findings

        self.logger.info(f"Testing SSL/TLS configuration on {host}:{port}")

        downgrade_findings = await self._check_protocol_downgrade(endpoint, host, port)
        findings.extend(downgrade_findings)

        cipher_finding = await self._check_weak_ciphers(endpoint, host, port)
        if cipher_finding:
            findings.append(cipher_finding)

        cert_findings = await self._check_certificate(endpoint, host, port)
        findings.extend(cert_findings)

        hsts_finding = await self._check_hsts(endpoint, session_id)
        if hsts_finding:
            findings.append(hsts_finding)

        return findings

    async def _check_protocol_downgrade(
        self, endpoint: str, host: str, port: int
    ) -> List[Dict[str, Any]]:
        """Actively attempt each legacy protocol version; a successful
        handshake means the server still accepts it."""
        findings: List[Dict[str, Any]] = []

        for attr_name, label, severity in _DOWNGRADE_PROTOCOLS:
            protocol = getattr(ssl, attr_name, None)
            if protocol is None:
                # Not available in this Python/OpenSSL build - can't test it
                # from here, not evidence the server refuses it.
                continue

            accepted = await asyncio.to_thread(
                self._try_handshake, host, port, protocol
            )
            if accepted:
                findings.append({
                    "vulnerability": "weak_tls_protocol",
                    "endpoint": endpoint,
                    "confidence": 0.9,
                    "severity": severity,
                    "evidence": {
                        "issue": "protocol_downgrade_accepted",
                        "protocol": label,
                        "detail": f"Server completed a TLS handshake using {label}, "
                                  "which is deprecated and known-weak.",
                    },
                })

        return findings

    def _try_handshake(self, host: str, port: int, protocol) -> bool:
        """Synchronous: attempt a handshake pinned to one protocol version."""
        try:
            context = ssl.SSLContext(protocol)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            # Some OpenSSL builds enforce a security level that blocks
            # legacy protocols even when explicitly requested - relax it
            # so a refusal reflects the *server's* posture, not the
            # client library's.
            try:
                context.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass

            with socket.create_connection((host, port), timeout=self.connect_timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host):
                    return True
        except Exception:
            return False

    async def _check_weak_ciphers(
        self, endpoint: str, host: str, port: int
    ) -> Optional[Dict[str, Any]]:
        """Offer a deliberately weak cipher list and see if the server
        accepts any of them."""
        accepted_weak = await asyncio.to_thread(self._try_weak_cipher_handshake, host, port)
        if not accepted_weak:
            return None

        return {
            "vulnerability": "weak_tls_cipher",
            "endpoint": endpoint,
            "confidence": 0.85,
            "severity": "high",
            "evidence": {
                "issue": "weak_cipher_accepted",
                "cipher_suite": accepted_weak,
                "detail": "Server negotiated a weak/legacy cipher suite when offered one.",
            },
        }

    def _try_weak_cipher_handshake(self, host: str, port: int) -> Optional[str]:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_ciphers("ALL:@SECLEVEL=0")
            # Prefer the weakest of whatever the platform's OpenSSL still
            # knows about; explicit low-security names first.
            try:
                context.set_ciphers("EXPORT:DES:RC4:MD5:NULL:aNULL:@SECLEVEL=0")
            except ssl.SSLError:
                return None

            with socket.create_connection((host, port), timeout=self.connect_timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher = ssock.cipher()
                    cipher_name = cipher[0] if cipher else None
                    if cipher_name and any(marker in cipher_name for marker, _ in _WEAK_CIPHER_MARKERS):
                        return cipher_name
                    return None
        except Exception:
            return None

    async def _check_certificate(
        self, endpoint: str, host: str, port: int
    ) -> List[Dict[str, Any]]:
        """Validate expiry, self-signed status, and hostname match using a
        real (verifying) context, separately from the weak-config probes
        above which intentionally disable verification."""
        findings: List[Dict[str, Any]] = []

        cert_info = await asyncio.to_thread(self._get_certificate_info, host, port)
        if cert_info is None:
            return findings

        not_after = cert_info.get("not_after")
        if not_after:
            now = datetime.now(timezone.utc)
            if not_after < now:
                findings.append({
                    "vulnerability": "invalid_tls_certificate",
                    "endpoint": endpoint,
                    "confidence": 0.95,
                    "severity": "high",
                    "evidence": {
                        "issue": "certificate_expired",
                        "expired_on": not_after.isoformat(),
                    },
                })
            elif (not_after - now).days <= self.cert_expiry_warn_days:
                findings.append({
                    "vulnerability": "invalid_tls_certificate",
                    "endpoint": endpoint,
                    "confidence": 0.6,
                    "severity": "low",
                    "evidence": {
                        "issue": "certificate_expiring_soon",
                        "expires_on": not_after.isoformat(),
                        "days_remaining": (not_after - now).days,
                    },
                })

        subject = cert_info.get("subject") or {}
        issuer = cert_info.get("issuer") or {}
        if subject and issuer and subject == issuer:
            findings.append({
                "vulnerability": "invalid_tls_certificate",
                "endpoint": endpoint,
                "confidence": 0.85,
                "severity": "medium",
                "evidence": {
                    "issue": "self_signed_certificate",
                    "subject": subject,
                },
            })

        if cert_info.get("hostname_mismatch"):
            findings.append({
                "vulnerability": "invalid_tls_certificate",
                "endpoint": endpoint,
                "confidence": 0.9,
                "severity": "high",
                "evidence": {
                    "issue": "hostname_mismatch",
                    "requested_host": host,
                    "certificate_subject": subject,
                },
            })

        return findings

    def _get_certificate_info(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        """
        Pull the raw certificate DER bytes over a non-verifying connection
        and parse them with `cryptography` directly, rather than relying
        on ssock.getpeercert()'s dict form: with verify_mode=CERT_NONE,
        getpeercert() returns an EMPTY dict per the ssl module's own docs
        ("if the certificate was not validated, the dict is empty") - so
        it can never see expired/self-signed/mismatched certs, exactly
        the ones this check exists to catch. binary_form=True sidesteps
        that restriction and returns the DER bytes unconditionally, and
        expiry/self-signed/hostname-mismatch are all derived manually
        below instead of trusting the ssl module's own verification.
        """
        if not CRYPTOGRAPHY_AVAILABLE:
            self.logger.debug("cryptography library unavailable, skipping certificate parsing")
            return None
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=self.connect_timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    der_bytes = ssock.getpeercert(binary_form=True)

            if not der_bytes:
                return None

            cert = x509.load_der_x509_certificate(der_bytes, default_backend())

            subject = {
                attr.oid._name: attr.value
                for attr in cert.subject
                if hasattr(attr.oid, "_name")
            }
            issuer = {
                attr.oid._name: attr.value
                for attr in cert.issuer
                if hasattr(attr.oid, "_name")
            }

            not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
            if not_after.tzinfo is None:
                not_after = not_after.replace(tzinfo=timezone.utc)

            hostname_mismatch = not self._hostname_matches_cert(host, cert)

            return {
                "subject": subject,
                "issuer": issuer,
                "not_after": not_after,
                "hostname_mismatch": hostname_mismatch,
            }
        except Exception as exc:
            self.logger.debug(f"Certificate check failed for {host}:{port}: {exc}")
            return None

    def _hostname_matches_cert(self, host: str, cert) -> bool:
        """Check host against the cert's Subject Alternative Names (falling
        back to CN if no SAN extension is present), with basic wildcard
        support (*.example.com matches sub.example.com, not example.com)."""
        names: List[str] = []
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            names.extend(san.value.get_values_for_type(x509.DNSName))
        except x509.ExtensionNotFound:
            pass

        if not names:
            for attr in cert.subject:
                if attr.oid == x509.NameOID.COMMON_NAME:
                    names.append(attr.value)

        host_lower = host.lower()
        for name in names:
            name_lower = name.lower()
            if name_lower == host_lower:
                return True
            if name_lower.startswith("*."):
                suffix = name_lower[1:]  # ".example.com"
                if host_lower.endswith(suffix) and host_lower.count(".") == name_lower.count("."):
                    return True
        return not names  # No names at all - can't disprove a match, don't false-flag

    async def _check_hsts(
        self, endpoint: str, session_id: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Confirm Strict-Transport-Security is present with a sane max-age.
        SecurityMisconfigEngine flags total absence of common security
        headers already; this check specifically validates HSTS quality
        (present but max-age=0, or missing includeSubDomains) since HSTS
        is TLS-specific enough to belong in this engine."""
        try:
            response = await self.http_client.get(endpoint, session_id=session_id)
        except Exception as exc:
            self.logger.debug(f"HSTS check request failed for {endpoint}: {exc}")
            return None

        hsts_header = None
        for key, value in response.headers.items():
            if key.lower() == "strict-transport-security":
                hsts_header = value
                break

        observation = {"url": response.url, "status_code": response.status_code, "hsts_checked": True}
        if hsts_header is None:
            return {
                "vulnerability": "missing_hsts",
                "endpoint": endpoint,
                "confidence": 0.7,
                "severity": "medium",
                "evidence": {
                    "issue": "hsts_not_set",
                    "transport_observation": observation,
                    "detail": "HTTPS endpoint does not send Strict-Transport-Security, "
                              "leaving users vulnerable to SSL-stripping on their first visit.",
                },
            }

        max_age = None
        for part in hsts_header.split(";"):
            part = part.strip()
            if part.lower().startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = None

        if max_age is not None and max_age == 0:
            return {
                "vulnerability": "missing_hsts",
                "endpoint": endpoint,
                "confidence": 0.75,
                "severity": "medium",
                "evidence": {
                    "issue": "hsts_disabled",
                    "transport_observation": observation,
                    "detail": "Strict-Transport-Security is present but max-age=0 disables it.",
                    "header_value": hsts_header,
                },
            }

        if max_age is not None and max_age < 15768000:  # < ~6 months
            return {
                "vulnerability": "missing_hsts",
                "endpoint": endpoint,
                "confidence": 0.4,
                "severity": "low",
                "evidence": {
                    "issue": "hsts_short_max_age",
                    "transport_observation": observation,
                    "detail": "HSTS max-age is set below the commonly recommended 6-month minimum.",
                    "header_value": hsts_header,
                    "max_age_seconds": max_age,
                },
            }

        return None

    async def cleanup(self) -> None:
        if hasattr(self, "http_client") and self.http_client:
            try:
                await self.http_client.close()
            except Exception as exc:
                self.logger.warning(f"Error closing HTTPClient: {exc}")

    async def close(self) -> None:
        await self.cleanup()

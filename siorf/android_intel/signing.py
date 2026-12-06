"""
APK signing metadata: which signature schemes are present and which
certificates they carry. Signatures are NOT cryptographically verified, and the
output says so.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, List, Optional

from siorf.android_intel.safezip import ArchiveError, SafeApk

SIG_BLOCK_MAGIC = b"APK Sig Block 42"
SCHEME_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
MAX_CERTIFICATES = 20


def _signing_block(data: bytes) -> Dict[int, bytes]:
    """ID-value pairs of the APK Signing Block, located before the central directory."""
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0 or eocd + 20 > len(data):
        return {}
    central = struct.unpack_from("<I", data, eocd + 16)[0]
    if central < 32 or central > len(data) or data[central - 16:central] != SIG_BLOCK_MAGIC:
        return {}
    size = struct.unpack_from("<Q", data, central - 24)[0]
    start = central - size - 8
    if start < 0 or size < 24:
        return {}
    pairs: Dict[int, bytes] = {}
    cursor, end = start + 8, central - 24
    while cursor + 12 <= end and len(pairs) < 100:
        length = struct.unpack_from("<Q", data, cursor)[0]
        if length < 4 or cursor + 8 + length > end:
            break
        identifier = struct.unpack_from("<I", data, cursor + 8)[0]
        pairs[identifier] = data[cursor + 12:cursor + 8 + length]
        cursor += 8 + length
    return pairs


def _prefixed(data: bytes) -> List[bytes]:
    items, cursor = [], 0
    while cursor + 4 <= len(data) and len(items) < 100:
        length = struct.unpack_from("<I", data, cursor)[0]
        if cursor + 4 + length > len(data):
            break
        items.append(data[cursor + 4:cursor + 4 + length])
        cursor += 4 + length
    return items


def _certificates_from_scheme(value: bytes) -> List[bytes]:
    certificates: List[bytes] = []
    for sequence in _prefixed(value)[:1]:
        for signer in _prefixed(sequence):
            parts = _prefixed(signer)
            if not parts:
                continue
            signed = _prefixed(parts[0])  # [digests, certificates, attributes...]
            if len(signed) >= 2:
                certificates.extend(_prefixed(signed[1]))
    return certificates


def _describe(der: bytes, scheme: str) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"scheme": scheme, "sha256": hashlib.sha256(der).hexdigest()}
    try:
        from cryptography import x509

        certificate = x509.load_der_x509_certificate(der)
        entry["subject"] = certificate.subject.rfc4514_string()
        entry["issuer"] = certificate.issuer.rfc4514_string()
        entry["not_valid_before"] = certificate.not_valid_before.isoformat()
        entry["not_valid_after"] = certificate.not_valid_after.isoformat()
        entry["signature_hash"] = (certificate.signature_hash_algorithm.name
                                   if certificate.signature_hash_algorithm else None)
        entry["debug_certificate"] = "CN=Android Debug" in entry["subject"]
    except ImportError:
        entry["parse_error"] = "cryptography library unavailable"
    except Exception as exc:  # noqa: BLE001 - untrusted DER
        entry["parse_error"] = f"{type(exc).__name__}: {exc}"[:200]
    return entry


def analyze_signing(data: bytes, apk: SafeApk) -> Dict[str, Any]:
    schemes: List[str] = []
    certificates: List[Dict[str, Any]] = []
    errors: List[str] = []

    signature_files = [
        name for name in apk.names
        if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC"))
    ]
    if signature_files:
        schemes.append("v1")
    for name in signature_files[:5]:
        try:
            from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

            for certificate in pkcs7.load_der_pkcs7_certificates(apk.read(name, 2 * 1024 * 1024)):
                certificates.append(_describe(certificate.public_bytes(Encoding.DER), "v1"))
        except ImportError:
            errors.append("cryptography library unavailable; v1 certificates not parsed")
        except (ArchiveError, Exception) as exc:  # noqa: BLE001 - untrusted DER
            errors.append(f"{name}: {type(exc).__name__}: {exc}"[:200])

    pairs = _signing_block(data)
    for identifier, scheme in SCHEME_IDS.items():
        if identifier not in pairs:
            continue
        schemes.append(scheme)
        found: Optional[List[bytes]] = _certificates_from_scheme(pairs[identifier])
        if not found:
            errors.append(f"{scheme} block present but no certificate could be read")
        certificates.extend(_describe(der, scheme) for der in (found or [])[:MAX_CERTIFICATES])

    return {
        "signed": bool(schemes),
        "schemes": schemes,
        "certificates": certificates[:MAX_CERTIFICATES],
        "signature_verification": "not_performed",
        "errors": errors,
    }

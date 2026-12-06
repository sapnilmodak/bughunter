"""Versioned module manifest contract, artifact digest and Ed25519 signature verification.

A module is DECLARATIVE: its artifact is the canonical JSON of the adapter specification (`adapter.id` + `adapter.config`). It never contains code. The platform runs only adapters
that are registered in `siorf.validation.adapters` (reviewed platform code); a manifest can select and parameterise one, nothing more. The manifest is signed (Ed25519, standard
`cryptography` library, over canonical JSON); the signature must verify against a TRUSTED, unrevoked publisher key, and the artifact digest in the manifest must equal the digest of
the artifact that was submitted."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Dict, List, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

MANIFEST_SCHEMA_VERSION = "1.0"
CATEGORIES = ("network_configuration", "tls_certificate", "web_application", "api_authorization", "identity_configuration", "cloud_iam", "container_configuration", "kubernetes_policy",
              "vulnerability_prerequisite", "software_version_exposure", "security_control", "lab_attack_emulation")
RISKS = ("low", "medium", "high", "critical")
ENVIRONMENTS = ("production", "staging", "development", "lab", "isolated_lab")
PRECONDITION_TYPES = ("asset_type", "operating_system", "software_version", "service_availability", "configuration", "identity_permission", "network_reachability", "authorization",
                      "campaign_scope", "execution_window", "environment")
FORBIDDEN_PARAM_NAMES = re.compile(r"(^|_)(cmd|command|commands|shell|exec|execute|eval|script|code|payload|shellcode|binary|executable|program|argv|args|bash|powershell|interpreter)(_|$)", re.I)
MODULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.-]{1,20})?$")
MAX_MANIFEST_BYTES = 64 * 1024

_STR = {"type": "string", "minLength": 1, "maxLength": 500}
MANIFEST_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "additionalProperties": False,
    "required": ["manifest_schema_version", "module_id", "name", "version", "publisher", "category", "risk", "adapter", "artifact_sha256", "capabilities", "supported_asset_types", "methodology",
                 "input_schema", "expected_observations", "evidence_requirements", "execution", "cleanup"],
    "properties": {
        "manifest_schema_version": {"const": MANIFEST_SCHEMA_VERSION},
        "module_id": {"type": "string", "pattern": MODULE_ID_RE.pattern},
        "name": {"type": "string", "minLength": 1, "maxLength": 120},
        "description": {"type": "string", "maxLength": 2000},
        "version": {"type": "string", "pattern": VERSION_RE.pattern},
        "publisher": {"type": "string", "minLength": 1, "maxLength": 100},
        "category": {"enum": list(CATEGORIES)},
        "risk": {"enum": list(RISKS)},
        "adapter": {"type": "object", "additionalProperties": False, "required": ["id"], "properties": {"id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{2,63}$"}, "config": {"type": "object"}}},
        "artifact_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "capabilities": {"type": "array", "minItems": 1, "maxItems": 20, "items": {"type": "string", "pattern": "^[a-z0-9_.-]{2,64}$"}},
        "supported_platforms": {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 50}},
        "supported_asset_types": {"type": "array", "minItems": 1, "maxItems": 20, "items": {"type": "string", "maxLength": 50}},
        "methodology": {"type": "string", "minLength": 10, "maxLength": 2000},
        "input_schema": {"type": "object"},
        "preconditions": {"type": "array", "maxItems": 30, "items": {"type": "object", "required": ["type"], "properties": {"type": {"enum": list(PRECONDITION_TYPES)}}}},
        "expected_observations": {"type": "array", "minItems": 1, "maxItems": 30, "items": {"type": "object", "additionalProperties": False, "required": ["name"],
                                                                                                "properties": {"name": {"type": "string", "pattern": "^[a-z0-9_.-]{2,64}$"}, "description": _STR}}},
        "evidence_requirements": {"type": "object", "additionalProperties": False, "properties": {"capture": {"type": "array", "items": {"type": "string", "maxLength": 64}, "maxItems": 30},
                                                                                              "redact": {"type": "array", "items": {"type": "string", "maxLength": 64}, "maxItems": 30}}},
        "required_permissions": {"type": "array", "maxItems": 10, "items": {"type": "string", "pattern": "^[a-z0-9_.:-]{3,64}$"}},
        "execution": {"type": "object", "additionalProperties": False, "required": ["timeout_seconds"],
                      "properties": {"timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 300}, "max_requests": {"type": "integer", "minimum": 1, "maximum": 1000},
                                     "max_output_bytes": {"type": "integer", "minimum": 1024, "maximum": 5_000_000}, "egress": {"enum": ["target_only"]}}},
        "environments": {"type": "array", "minItems": 1, "items": {"enum": list(ENVIRONMENTS)}},
        "cleanup": {"type": "object", "additionalProperties": False, "required": ["required"], "properties": {"required": {"type": "boolean"}, "description": _STR}},
    },
}
_VALIDATOR = Draft202012Validator(MANIFEST_SCHEMA)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def artifact_of(manifest: Dict[str, Any]) -> str:
    """The artifact is the canonical adapter specification: what will actually run."""
    return canonical({"adapter": manifest.get("adapter", {})}).decode()


def _walk_keys(o: Any, path: str = "") -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(o, dict):
        for k, v in o.items():
            out.append((path, str(k)))
            out += _walk_keys(v, f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            out += _walk_keys(v, f"{path}[{i}]")
    return out


def validate_manifest(m: Any) -> List[str]:
    """All problems with a manifest (empty list = acceptable). Pure, deterministic, no I/O."""
    if not isinstance(m, dict):
        return ["manifest must be a JSON object"]
    try:
        if len(canonical(m)) > MAX_MANIFEST_BYTES:
            return [f"manifest exceeds {MAX_MANIFEST_BYTES} bytes"]
    except Exception:
        return ["manifest is not serialisable"]
    errors = sorted((f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}" for e in _VALIDATOR.iter_errors(m)))[:20]
    if errors:
        return errors
    out: List[str] = []
    ins = m["input_schema"]
    try:
        Draft202012Validator.check_schema(ins)
    except SchemaError as exc:
        return [f"input_schema is not a valid JSON Schema: {exc.message[:160]}"]
    if ins.get("type") != "object" or ins.get("additionalProperties") is not False:
        out.append("input_schema must be an object schema with additionalProperties=false (unknown parameters are rejected)")
    for where, key in _walk_keys(ins.get("properties", {})):
        if FORBIDDEN_PARAM_NAMES.search(key):
            out.append(f"input_schema declares a dangerous parameter '{key}': modules cannot accept commands, scripts, payloads or code as input")
    for pc in m.get("preconditions", []):
        if pc["type"] not in PRECONDITION_TYPES:
            out.append(f"unknown precondition type {pc['type']}")
    if m["risk"] in ("high", "critical") and set(m.get("environments", ENVIRONMENTS)) - {"isolated_lab", "lab"}:
        out.append("high/critical risk modules may only declare the 'lab' / 'isolated_lab' environments")
    if m["category"] == "lab_attack_emulation" and m["risk"] == "low":
        out.append("laboratory ATT&CK emulation cannot be classified low risk")
    if m["category"] == "lab_attack_emulation" and set(m.get("environments", [])) - {"isolated_lab", "lab"}:
        out.append("laboratory ATT&CK emulation is restricted to lab / isolated_lab environments")
    return out


def verify_digest(manifest: Dict[str, Any], artifact: str) -> bool:
    """The artifact submitted must equal what the manifest pins, and must itself be the canonical adapter spec of the manifest (so the digest cannot be satisfied by a different payload)."""
    return sha256_hex(artifact.encode()) == manifest.get("artifact_sha256") and artifact == artifact_of(manifest)


def load_public_key(pem: str) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key((pem or "").strip().encode())
    except Exception:
        raise ValueError("publisher key must be a PEM public key")
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("only Ed25519 publisher keys are supported")
    return key


def key_fingerprint(pem: str) -> str:
    raw = load_public_key(pem).public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sha256_hex(raw)


def verify_signature(public_pem: str, manifest: Dict[str, Any], signature_b64: str) -> bool:
    try:
        load_public_key(public_pem).verify(base64.b64decode(signature_b64, validate=True), canonical(manifest))
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


def sign_manifest(private_key: Ed25519PrivateKey, manifest: Dict[str, Any]) -> str:
    """Used by publishers (and tests). Signs the canonical manifest bytes."""
    return base64.b64encode(private_key.sign(canonical(manifest))).decode()


def public_pem(private_key: Ed25519PrivateKey) -> str:
    return private_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

"""
Structured evidence contract for binary-analysis findings.

This is a schema definition, not a sample finding: `build_evidence()` only
ever fills a field from an actual analysis result passed in by the caller.
Anything not determined stays `None` (or an explicit resolution-state
string, e.g. `location.type = "not_applicable"`), per the project rule that
missing information must never be fabricated.

`validate_evidence()` is the gate that stops an indicator-only record (no
code_reference / no completed validation layer beyond "metadata") from
ever being persisted with confidence_tier="confirmed".
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# Layer 1: metadata/keyword indicator only (e.g. a raw string match).
# Layer 2: structural artifact analysis (manifest/zip/resource structure).
# Layer 3: semantic code analysis (real DEX/native instruction decoding).
# Layer 4: reachability / data-flow analysis.
# Layer 5: security impact assessment.
# Layer 6: authorized controlled runtime validation.
# Layer 7: evidence-backed finding classification (this record itself).
VALIDATION_LAYERS = (
    "metadata_indicator",
    "structural_analysis",
    "semantic_code_analysis",
    "reachability_analysis",
    "security_impact_assessment",
    "controlled_runtime_validation",
    "finding_classification",
)

# Location types for section 6 ("remove default address substitution").
LOCATION_TYPES = (
    "dex_instruction_offset",
    "native_virtual_address",
    "relative_virtual_address",
    "file_offset",
    "manifest_element",
    "resource_location",
    "unresolved",
    "not_applicable",
)

SECURITY_CLASSIFICATIONS = (
    "informational_indicator",
    "protected_implementation",
    "potential_weakness",
    "needs_review",
    "confirmed_vulnerability",
    "false_positive",
)


def build_evidence(
    *,
    artifact_id: Optional[str] = None,
    artifact_sha256: Optional[str] = None,
    artifact_type: Optional[str] = None,
    artifact_path: Optional[str] = None,
    dex_file: Optional[str] = None,
    class_name: Optional[str] = None,
    method_signature: Optional[str] = None,
    instruction_offset: Optional[int] = None,
    instruction: Optional[str] = None,
    code_reference: Optional[str] = None,
    rule_id: Optional[str] = None,
    rule_version: Optional[str] = None,
    analysis_engine: str = "siorf.binary_analysis",
    engine_version: Optional[str] = None,
    source_type: Optional[str] = None,
    location: Optional[Dict[str, Any]] = None,
    reachability_status: Optional[str] = None,
    security_impact: Optional[str] = None,
    security_classification: Optional[str] = None,
    highest_validation_layer: Optional[str] = None,
    confidence: Optional[str] = None,
    validation_status: Optional[str] = None,
    limitations: Optional[List[str]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build one evidence record. Every field a caller doesn't pass stays
    None - this never invents a class name, address, or code snippet."""
    if location is not None and location.get("type") not in LOCATION_TYPES:
        raise ValueError(f"Unknown location.type: {location.get('type')!r}")
    if highest_validation_layer is not None and highest_validation_layer not in VALIDATION_LAYERS:
        raise ValueError(f"Unknown validation layer: {highest_validation_layer!r}")
    if security_classification is not None and security_classification not in SECURITY_CLASSIFICATIONS:
        raise ValueError(f"Unknown security_classification: {security_classification!r}")

    record: Dict[str, Any] = {
        "evidence_id": None,
        "artifact_id": artifact_id,
        "artifact_sha256": artifact_sha256,
        "artifact_type": artifact_type,
        "artifact_path": artifact_path,
        "dex_file": dex_file,
        "class_name": class_name,
        "method_signature": method_signature,
        "instruction_offset": instruction_offset,
        "instruction": instruction,
        "code_reference": code_reference,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "analysis_engine": analysis_engine,
        "engine_version": engine_version,
        "source_type": source_type,
        "location": location or {"type": "not_applicable"},
        "reachability_status": reachability_status,
        "security_impact": security_impact,
        "security_classification": security_classification,
        "highest_validation_layer": highest_validation_layer,
        "confidence": confidence,
        "validation_status": validation_status,
        "limitations": limitations or [],
    }
    if extra:
        record.update(extra)
    return record


def validate_evidence(evidence: Dict[str, Any], confidence_tier: str) -> Optional[str]:
    """Returns an error string if this evidence is not strong enough to
    justify confidence_tier, else None. Called before persisting a finding -
    the thing section 4 calls "prevent indicator-only records from being
    classified as confirmed vulnerabilities."""
    if confidence_tier != "confirmed":
        return None

    layer = evidence.get("highest_validation_layer")
    if layer in (None, "metadata_indicator"):
        return (
            "confidence_tier='confirmed' requires evidence beyond a metadata/keyword "
            f"indicator (highest_validation_layer={layer!r})"
        )
    if not evidence.get("code_reference") and not evidence.get("instruction") and evidence.get("location", {}).get("type") not in (
        "manifest_element",
    ):
        return "confidence_tier='confirmed' requires a concrete code_reference or instruction, not just an indicator"
    return None

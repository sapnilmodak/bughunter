"""Lightweight semver/version-range comparator for CPE and OSV affected-ranges.

No external dependency (no `packaging`/`semver` package assumed available);
implements a permissive dotted-numeric comparator sufficient for CPE
versionStartIncluding/versionEndExcluding/versionEndIncluding and OSV
affected[].ranges/versions comparison. Not a full semver spec implementation
(no pre-release/build-metadata precedence rules) - documented limitation,
sufficient for CVE-matching purposes where versions are typically plain
dotted numerics (e.g. "2.1.4", "10.0").
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

_VERSION_TOKEN_RE = re.compile(r"\d+")


def parse_version(value: str) -> Tuple[int, ...]:
    """Parse a dotted version string into a comparable tuple of ints.

    Non-numeric segments (e.g. "1.2.0-beta") are handled by extracting only
    the numeric runs, so "1.2.0-beta" parses the same as "1.2.0" - a
    documented lossy fallback rather than proper pre-release ordering."""
    if not value:
        return (0,)
    tokens = _VERSION_TOKEN_RE.findall(str(value))
    if not tokens:
        return (0,)
    return tuple(int(t) for t in tokens)


def compare_versions(a: str, b: str) -> int:
    """-1 if a<b, 0 if a==b, 1 if a>b, comparing parse_version(a) vs parse_version(b)."""
    pa, pb = parse_version(a), parse_version(b)
    length = max(len(pa), len(pb))
    pa = pa + (0,) * (length - len(pa))
    pb = pb + (0,) * (length - len(pb))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


_NUMERIC_VERSION = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,12}){0,7}")


def nvd_cpe_range_evidence(record: Dict[str, Any], product_cpe: str, version: str) -> Dict[str, Any]:
    """Evaluate identifier-bound numeric evidence from the flattened NVD snapshot."""
    product = product_cpe.split(":")
    if "nvd_recent" not in (record.get("sources") or []) or "custom_json" in (record.get("sources") or []):
        return {"status": "no_nvd_data", "matches": []}
    fields = ("version_start_including", "version_start_excluding", "version_end_including", "version_end_excluding")
    matches = []
    for entry in record.get("cpe_matches") or []:
        if not isinstance(entry, dict) or entry.get("vulnerable") is not True or "version_start_excluding" not in entry:
            continue
        criterion = entry.get("criteria")
        if not isinstance(criterion, str) or "\\" in criterion:
            continue
        parts = criterion.split(":")
        if len(parts) != 13 or parts[:5] != product or any(part != "*" for part in parts[6:]):
            continue
        bounds = {field: entry[field] for field in fields if entry.get(field) is not None}
        if any(not isinstance(bound, str) or not _NUMERIC_VERSION.fullmatch(bound) for bound in bounds.values()):
            continue
        exact = parts[5]
        if exact == "*":
            if not bounds:
                continue
        elif not _NUMERIC_VERSION.fullmatch(exact) or compare_versions(version, exact) != 0:
            continue
        checks = {
            "version_start_including": lambda cmp: cmp >= 0,
            "version_start_excluding": lambda cmp: cmp > 0,
            "version_end_including": lambda cmp: cmp <= 0,
            "version_end_excluding": lambda cmp: cmp < 0,
        }
        if all(checks[field](compare_versions(version, bound)) for field, bound in bounds.items()):
            matches.append({"criteria": criterion, "bounds": bounds})
    return {"status": "candidate" if matches else "no_supported_match", "matches": matches[:10]}


@dataclass
class VersionRange:
    """A single affected-version range, expressed via whichever bound
    fields the source (NVD CPE or OSV) actually populated. All fields are
    optional; version_in_range() only checks the bounds that are set."""

    introduced: Optional[str] = None
    fixed: Optional[str] = None
    last_affected: Optional[str] = None
    version_start_including: Optional[str] = None
    version_end_excluding: Optional[str] = None
    version_end_including: Optional[str] = None
    exact_versions: Optional[List[str]] = field(default_factory=list)


def version_in_range(version: str, vrange: VersionRange) -> bool:
    """True if `version` falls inside vrange per whichever bound fields are set."""
    if vrange.exact_versions:
        return any(compare_versions(version, v) == 0 for v in vrange.exact_versions)

    if vrange.version_start_including is not None:
        if compare_versions(version, vrange.version_start_including) < 0:
            return False
    if vrange.introduced is not None:
        if compare_versions(version, vrange.introduced) < 0:
            return False

    if vrange.version_end_excluding is not None:
        if compare_versions(version, vrange.version_end_excluding) >= 0:
            return False
    if vrange.version_end_including is not None:
        if compare_versions(version, vrange.version_end_including) > 0:
            return False
    if vrange.fixed is not None:
        if compare_versions(version, vrange.fixed) >= 0:
            return False
    if vrange.last_affected is not None:
        if compare_versions(version, vrange.last_affected) > 0:
            return False

    has_any_bound = any(
        [
            vrange.version_start_including,
            vrange.introduced,
            vrange.version_end_excluding,
            vrange.version_end_including,
            vrange.fixed,
            vrange.last_affected,
        ]
    )
    return has_any_bound


def _ranges_from_cve_record(cve_record: Dict[str, Any]) -> List[VersionRange]:
    """Build VersionRange objects from whatever cpe_matches/affected_ranges/
    affected_versions fields feed_manager.py attached to a merged CVE record."""
    ranges: List[VersionRange] = []

    for cpe_match in cve_record.get("cpe_matches") or []:
        if not isinstance(cpe_match, dict):
            continue
        if cpe_match.get("vulnerable") is False:
            continue
        ranges.append(
            VersionRange(
                version_start_including=cpe_match.get("version_start_including"),
                version_end_excluding=cpe_match.get("version_end_excluding"),
                version_end_including=cpe_match.get("version_end_including"),
            )
        )

    for affected_range in cve_record.get("affected_ranges") or []:
        if not isinstance(affected_range, dict):
            continue
        events = affected_range.get("events") or []
        introduced = None
        fixed = None
        last_affected = None
        for event in events:
            if not isinstance(event, dict):
                continue
            if "introduced" in event:
                introduced = event["introduced"]
            if "fixed" in event:
                fixed = event["fixed"]
            if "last_affected" in event:
                last_affected = event["last_affected"]
        if introduced or fixed or last_affected:
            ranges.append(VersionRange(introduced=introduced, fixed=fixed, last_affected=last_affected))

    exact_versions = cve_record.get("affected_versions") or []
    if exact_versions:
        ranges.append(VersionRange(exact_versions=list(exact_versions)))

    return ranges


def match_product_version(product: str, version: str, cve_record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Match a detected (product, version) pair against a cve_record's stored
    cpe_matches / affected_ranges / affected_versions (see feed_manager.py).

    Returns:
      {
        "matched": bool,
        "match_type": "exact_version_in_range" | "product_only" | "none",
        "cve_id": str,
        "matched_range": Optional[Dict],
        "confidence_boost": float,   # 0.0-0.4, dominant boost for exact match
      }
    """
    cve_id = str(cve_record.get("cve_id") or cve_record.get("id") or "")
    ranges = _ranges_from_cve_record(cve_record)

    if not ranges:
        # No structured version data available for this CVE - fall back to
        # a weak product-name-only signal if the product string appears in
        # the CVE's description/aliases, so callers still get *some* signal
        # rather than a hard "no match" when intel simply hasn't been enriched.
        description = str(cve_record.get("description") or "").lower()
        if product and product.lower() in description:
            return {
                "matched": True,
                "match_type": "product_only",
                "cve_id": cve_id,
                "matched_range": None,
                "confidence_boost": 0.1,
            }
        return {"matched": False, "match_type": "none", "cve_id": cve_id, "matched_range": None, "confidence_boost": 0.0}

    for vrange in ranges:
        if version_in_range(version, vrange):
            return {
                "matched": True,
                "match_type": "exact_version_in_range",
                "cve_id": cve_id,
                "matched_range": vrange.__dict__,
                "confidence_boost": 0.4,
            }

    return {"matched": False, "match_type": "none", "cve_id": cve_id, "matched_range": None, "confidence_boost": 0.0}


def match_product_version_bulk(
    product: str,
    version: str,
    cve_records: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Same as match_product_version, applied across many CVE records;
    returns only matched=True entries, sorted by confidence_boost desc."""
    if not product or not version:
        return []
    results = [match_product_version(product, version, record) for record in cve_records if isinstance(record, dict)]
    matched = [r for r in results if r["matched"]]
    matched.sort(key=lambda r: r["confidence_boost"], reverse=True)
    return matched

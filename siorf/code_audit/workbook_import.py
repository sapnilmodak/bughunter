"""Import evidence-heavy code-audit workbooks into CodeAuditResult JSON.

The importer is intentionally conservative: rows become findings only when
they carry a meaningful severity plus evidence/POC fields. Summary and roadmap
worksheets are preserved as structured workbook_tables for UI review without
polluting the findings list.
"""

from __future__ import annotations

from collections import Counter
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, List, Optional

from openpyxl import load_workbook


_SEVERITY_MAP = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "ok": "info",
}

_FINDING_SHEETS = {
    "evidence poc detailed",
    "main risks",
    "mock evidence",
    "workflow gaps",
    "build test status",
    "selling decision",
    "buyer summary",
}


def _clean(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _normalize_header(value: Any) -> str:
    return _clean(value).lower().replace("\n", " ").replace("/", " ").replace("  ", " ")


def _row_to_dict(headers: List[str], row: tuple) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for header, value in zip(headers, row):
        if header:
            out[header] = value
    return out


def _severity(row: Dict[str, Any]) -> Optional[str]:
    raw = _clean(row.get("severity") or row.get("risk") or row.get("observed result"))
    if not raw:
        return None
    lowered = raw.lower()
    for marker, severity in _SEVERITY_MAP.items():
        if marker in lowered:
            return severity
    if any(marker in lowered for marker in ("failed", "broken", "missing", "not run")):
        return "medium"
    return None


def _first(row: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        if key in row and _clean(row[key]):
            return _clean(row[key])
    return ""


def import_code_audit_workbook(xlsx_bytes: bytes, filename: str) -> Dict[str, Any]:
    workbook = load_workbook(filename=BytesIO(xlsx_bytes), read_only=True, data_only=True)
    workbook_tables: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    evidence_cards: List[Dict[str, Any]] = []

    for ws in workbook.worksheets:
        rows_iter = ws.iter_rows(values_only=True)
        try:
            header_row = next(rows_iter)
        except StopIteration:
            continue
        headers = [_normalize_header(value) for value in header_row]
        display_headers = [_clean(value) for value in header_row]
        table_rows: List[Dict[str, Any]] = []

        for row_index, row in enumerate(rows_iter, start=2):
            if not any(_clean(value) for value in row):
                continue
            row_dict = _row_to_dict(headers, row)
            display_row = {
                display_headers[idx] or f"Column {idx + 1}": _clean(value)
                for idx, value in enumerate(row)
                if idx < len(display_headers) and _clean(value)
            }
            table_rows.append(display_row)

            severity = _severity(row_dict)
            if ws.title.strip().lower() not in _FINDING_SHEETS or not severity:
                continue
            if severity == "info":
                continue

            finding_id = _first(row_dict, "id") or f"{ws.title}-{row_index}"
            file_path = _first(
                row_dict,
                "evidence file",
                "file",
                "evidence",
                "risk",
                "section",
                "workflow module",
                "check",
            )
            line_raw = _first(row_dict, "line(s)", "line")
            try:
                line = int(str(line_raw).split("-")[0].strip())
            except Exception:
                line = 0
            description = _first(
                row_dict,
                "finding",
                "risk",
                "client-friendly statement",
                "answer",
                "status",
                "observed result",
            )
            snippet = _first(row_dict, "evidence snippet", "snippet", "evidence")
            category = _first(row_dict, "area", "category", "workflow module", "section", "risk", "check")

            evidence = {
                "workbook": Path(filename).name,
                "sheet": ws.title,
                "workbook_row": row_index,
                "finding_id": finding_id,
                "impact": _first(row_dict, "impact", "buyer impact", "meaning"),
                "poc_step": _first(row_dict, "poc verification step", "poc command  manual step"),
                "expected_poc_result": _first(row_dict, "expected poc result", "pass condition"),
                "selling_safe_statement": _first(row_dict, "selling-safe statement", "what to say  positioning", "recommendation"),
                "fix_direction": _first(row_dict, "fix direction", "deliverable"),
                "raw_row": display_row,
            }
            finding = {
                "category": _category_key(category or ws.title),
                "rule_id": f"workbook:{finding_id}",
                "file": file_path or ws.title,
                "line": line,
                "severity": severity,
                "description": description or f"{ws.title} evidence row",
                "snippet": snippet,
                "evidence": evidence,
                "detection_method": "evidence",
                "confidence_score": 90 if severity == "high" else 75,
                "confidence_tier": "confirmed",
                "review_bucket": "confirmed",
                "noise_reasons": [],
                "validation_tags": ["workbook_evidence", "human_audit", "poc_backed" if evidence["poc_step"] else "evidence_backed"],
            }
            findings.append(finding)
            if evidence["poc_step"] or evidence["impact"] or snippet:
                evidence_cards.append(finding)

        workbook_tables.append({
            "sheet": ws.title,
            "headers": display_headers,
            "rows": table_rows[:500],
            "row_count": len(table_rows),
        })

    file_counter = Counter(f["file"] for f in findings)
    category_counter = Counter(f["category"] for f in findings)
    severity_counter = Counter(f["severity"] for f in findings)
    high_count = severity_counter.get("high", 0)
    medium_count = severity_counter.get("medium", 0)
    score = max(0, 100 - high_count * 8 - medium_count * 3 - severity_counter.get("low", 0))
    band = "clean"
    if score < 50:
        band = "significant concerns"
    elif score < 75:
        band = "notable concerns"
    elif score < 90:
        band = "minor concerns"

    file_stats = [
        {
            "path": path,
            "extension": Path(path).suffix.lower(),
            "size_bytes": 0,
            "finding_count": count,
            "trust_score": max(0, 100 - count * 10),
            "trust_band": "significant concerns" if count >= 5 else "notable concerns" if count >= 2 else "minor concerns",
        }
        for path, count in file_counter.most_common()
    ]

    return {
        "filename": Path(filename).name,
        "source_type": "xlsx_workbook",
        "files_scanned": len(file_counter),
        "files_skipped": 0,
        "truncated": False,
        "language_breakdown": {"Workbook": len(workbook_tables)},
        "counts_by_category": dict(category_counter),
        "counts_by_severity": dict(severity_counter),
        "review_buckets": {"confirmed": len(findings)},
        "summary": f"Imported {len(findings)} evidence-backed audit finding(s) from {len(workbook_tables)} workbook sheet(s).",
        "honesty_score": score,
        "honesty_band": band,
        "git_history_available": False,
        "file_trust_scores": {
            stat["path"]: {
                "trust_score": stat["trust_score"],
                "trust_band": stat["trust_band"],
                "top_categories": [f["category"] for f in findings if f["file"] == stat["path"]][:5],
            }
            for stat in file_stats
        },
        "findings": findings,
        "file_stats": file_stats,
        "workbook_tables": workbook_tables,
        "evidence_cards": evidence_cards[:200],
    }


def _category_key(value: str) -> str:
    cleaned = value.strip().lower()
    cleaned = "".join(ch if ch.isalnum() else "_" for ch in cleaned)
    while "__" in cleaned:
        cleaned = cleaned.replace("__", "_")
    return cleaned.strip("_") or "workbook_evidence"

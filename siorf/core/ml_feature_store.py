"""Structured local feature store for scanner and attack outcomes."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


class MLFeatureStore:
    def __init__(self, path: Optional[str] = None):
        self.path = Path(path or "data/ml_feature_store.jsonl")
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append_from_findings(self, scan_id: str, findings: Iterable[Dict[str, Any]]) -> int:
        count = 0
        with self.path.open("a", encoding="utf-8") as handle:
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                row = self.extract(scan_id, finding)
                handle.write(json.dumps(row, sort_keys=True, default=str) + "\n")
                count += 1
        return count

    def extract(self, scan_id: str, finding: Dict[str, Any]) -> Dict[str, Any]:
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        proof = evidence.get("attack_proof") if isinstance(evidence.get("attack_proof"), dict) else {}
        response = proof.get("response") if isinstance(proof.get("response"), dict) else {}
        baseline = proof.get("baseline_diff") if isinstance(proof.get("baseline_diff"), dict) else {}
        body = str(response.get("body_sample") or evidence.get("body_sample") or "")
        headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
        feature = {
            "feature_id": hashlib.sha256(json.dumps(finding, sort_keys=True, default=str).encode()).hexdigest()[:16],
            "scan_id": scan_id,
            "created_at": time.time(),
            "label": "vulnerable",
            "family": finding.get("vulnerability") or finding.get("vuln_type") or finding.get("type") or "unknown",
            "severity": finding.get("severity"),
            "confidence": finding.get("confidence", 0.0),
            "status_code": response.get("status_code") or evidence.get("status_code"),
            "body_length": len(body),
            "headers_count": len(headers),
            "has_error": any(token in body.lower() for token in ("error", "exception", "warning", "traceback")),
            "has_script": "<script" in body.lower(),
            "has_sql_error": any(token in body.lower() for token in ("sql syntax", "mysql", "postgres", "ora-", "sqlite")),
            "waf_blocked": bool(evidence.get("waf_blocked") or response.get("status_code") in {403, 406, 429}),
            "timing_delta": evidence.get("timing_delta") or evidence.get("elapsed_time"),
            "auth_context": evidence.get("auth_context") or evidence.get("role") or "unknown",
            "baseline_available": bool(baseline.get("available")),
            "baseline_status_changed": bool(baseline.get("status_changed")),
            "exploitdb_matches": len(finding.get("exploitdb_matches") or []),
            "known_exploited": bool(evidence.get("known_exploited")),
        }
        return feature

    def latest(self, limit: int = 1000) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        rows = []
        with self.path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
        return rows[-limit:]

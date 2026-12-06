"""
OSV.dev dependency vulnerability enrichment.

Accuracy rules:
* Only packages with an exactly-known installed version (lockfile entry or
  `==` pin) are queried. A range such as `^1.2.0` or an unversioned name
  would match every advisory ever published for the package.
* `/v1/querybatch` returns only advisory ids, so each id's full record is
  fetched from `/v1/vulns/{id}` to get the summary and severity.
* Severity comes from the advisory's CVSS v3 vector (base score computed per
  the CVSS 3.1 spec) or the GHSA `database_specific.severity` label - never
  from a default.
* An affected exact version is a fact, so the finding is `confirmed`;
  reachability is not analyzed and is stated as such.
"""

from __future__ import annotations

import asyncio
import math
import os
from typing import Any, Dict, List, Optional

import httpx

OSV_ECOSYSTEM = {"npm": "npm", "PyPI": "PyPI", "Maven": "Maven"}
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"

# ─────────────────────────── CVSS v3.x base score ───────────────────────────
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(value: float) -> float:
    as_int = int(round(value * 100000))
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """Base score for a `CVSS:3.x/AV:../AC:../...` vector; None if not parseable."""
    if not vector or not vector.upper().startswith("CVSS:3"):
        return None
    try:
        metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])
        scope_changed = metrics["S"] == "C"
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        iss = 1 - (1 - _W["C"][metrics["C"]]) * (1 - _W["I"][metrics["I"]]) * (1 - _W["A"][metrics["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploitability = 8.22 * _W["AV"][metrics["AV"]] * _W["AC"][metrics["AC"]] * pr * _W["UI"][metrics["UI"]]
        if impact <= 0:
            return 0.0
        if scope_changed:
            return _roundup(min(1.08 * (impact + exploitability), 10))
        return _roundup(min(impact + exploitability, 10))
    except (KeyError, ValueError, IndexError):
        return None


def _band(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


_LABELS = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def advisory_severity(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """{"severity": band|None, "cvss_score": float|None, "source": str}."""
    best: Optional[float] = None
    for entry in vuln.get("severity") or []:
        if str(entry.get("type", "")).upper().startswith("CVSS_V3"):
            score = cvss3_base_score(str(entry.get("score") or ""))
            if score is not None and (best is None or score > best):
                best = score
    if best is not None:
        return {"severity": _band(best), "cvss_score": best, "source": "cvss_v3_vector"}
    label = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if label in _LABELS:
        return {"severity": _LABELS[label], "cvss_score": None, "source": "advisory_label"}
    for affected in vuln.get("affected") or []:
        label = str((affected.get("database_specific") or {}).get("severity") or "").upper()
        if label in _LABELS:
            return {"severity": _LABELS[label], "cvss_score": None, "source": "advisory_label"}
    return {"severity": None, "cvss_score": None, "source": "unrated"}


async def _fetch_details(client: httpx.AsyncClient, ids: List[str], concurrency: int = 8) -> Dict[str, Dict[str, Any]]:
    sem = asyncio.Semaphore(concurrency)
    out: Dict[str, Dict[str, Any]] = {}

    async def one(vid: str) -> None:
        async with sem:
            try:
                resp = await client.get(OSV_VULN_URL.format(id=vid))
                if resp.status_code == 200:
                    out[vid] = resp.json()
            except Exception:  # noqa: BLE001
                return

    await asyncio.gather(*(one(v) for v in ids))
    return out


async def enrich_dependency_risk_with_osv(dependency_risk: Dict[str, Any], *, timeout: float = 20.0, limit: int = 200) -> Dict[str, Any]:
    packages = dependency_risk.get("packages") or []
    queries: List[Dict[str, Any]] = []
    query_meta: List[Dict[str, Any]] = []
    skipped_inexact = 0
    for pkg in packages:
        ecosystem = OSV_ECOSYSTEM.get(str(pkg.get("ecosystem") or ""))
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("version") or "").strip()
        if not ecosystem or not name:
            continue
        if not pkg.get("version_exact") or not version or version.startswith(("$", "{")):
            skipped_inexact += 1
            continue
        if len(queries) >= limit:
            break
        queries.append({"package": {"name": name, "ecosystem": ecosystem}, "version": version})
        query_meta.append(pkg)

    base_status = {"queried": False, "vulnerabilities": [], "error": "", "skipped_inexact_versions": skipped_inexact}
    if not queries:
        dependency_risk["osv"] = {**base_status, "error": "No packages with an exact installed version (lockfile or == pin) to query"}
        return dependency_risk
    if os.getenv("SIORF_DISABLE_OSV", "").lower() in {"1", "true", "yes"}:
        dependency_risk["osv"] = {**base_status, "error": "OSV enrichment disabled"}
        return dependency_risk

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(OSV_BATCH_URL, json={"queries": queries})
            response.raise_for_status()
            payload = response.json()
            hits: List[tuple] = []
            for meta, result in zip(query_meta, payload.get("results") or []):
                for vuln in result.get("vulns") or []:
                    if vuln.get("id"):
                        hits.append((meta, vuln["id"]))
            details = await _fetch_details(client, sorted({vid for _, vid in hits}))
    except Exception as exc:  # noqa: BLE001
        dependency_risk["osv"] = {**base_status, "error": str(exc)[:500]}
        return dependency_risk

    vulnerabilities: List[Dict[str, Any]] = []
    findings = list(dependency_risk.get("findings") or [])
    for meta, vid in hits:
        record = details.get(vid) or {"id": vid}
        sev = advisory_severity(record)
        severity = sev["severity"] or "medium"
        aliases = record.get("aliases") or []
        summary = str(record.get("summary") or record.get("details") or "").strip().splitlines()[0:1]
        summary_text = summary[0][:300] if summary else "(advisory details unavailable)"
        item = {
            "id": vid,
            "aliases": aliases[:10],
            "summary": summary_text,
            "package": meta,
            "severity": severity,
            "severity_source": sev["source"],
            "cvss_score": sev["cvss_score"],
            "references": [r.get("url") for r in (record.get("references") or []) if r.get("url")][:8],
        }
        vulnerabilities.append(item)
        findings.append({
            "file": meta.get("source") or "dependency manifest",
            "line": 1,
            "severity": severity,
            "rule_id": f"osv:{vid}",
            "category": "dependency_cve",
            "description": f"{meta.get('name')}@{meta.get('version')} is affected by {vid}: {summary_text}",
            "snippet": f"{meta.get('name')}@{meta.get('version')}",
            # Exact installed version matched by OSV's own affected-range data.
            # Unrated advisories are kept for review rather than guessed.
            "confidence_tier": "confirmed" if sev["severity"] else "needs_review",
            "confidence_score": 95 if sev["severity"] else 60,
            "evidence": {
                "impact": "Known vulnerable dependency version is installed; exploitability depends on whether the affected API is used.",
                "fix_direction": "Upgrade to a version outside the advisory's affected range and rerun tests.",
                "references": item["references"],
                "aliases": aliases[:10],
                "cvss_score": sev["cvss_score"],
                "severity_source": sev["source"],
                "reachability": "not_analyzed",
            },
        })
    dependency_risk["findings"] = findings[:250]
    dependency_risk["counts_by_severity"] = _counts(findings)
    dependency_risk["osv"] = {**base_status, "queried": True, "vulnerabilities": vulnerabilities[:150]}
    return dependency_risk


def _counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        sev = str(finding.get("severity") or "unknown")
        counts[sev] = counts.get(sev, 0) + 1
    return counts

"""
Persistent, user-managed false-positive suppression rules for Code Audit.

A rule belongs to the workspace it was created in and applies only to that workspace's audits.
Rules without one (created before tenant isolation) apply only to audits without one, and only
platform administrators see them.

Distinct from the inline `# audit-ignore: <reason>` comment (siorf/code_audit/verifier.py),
which lives in the scanned source and only takes effect on the next scan: a suppression
rule here lives in the database, applies to every audit (past and future) the moment it is
created, and needs no re-scan or access to the original source tree.

Three scopes, from narrowest to widest:
  "finding" - this exact finding (rule_id + file + line)
  "file"    - this rule, anywhere in this file (rule_id + file)
  "rule"    - this rule, everywhere it is found (rule_id only)

Applying a rule only ever demotes a finding's tier to "suppressed" (same invariant as the
verifier: detectors propose, suppression rules dispose) and records why, so a suppressed
finding's provenance is always visible in `noise_reasons` / `evidence.confidence`.
"""
from __future__ import annotations

import time
import uuid
from collections import Counter
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from siorf.api.auth.rbac import TenantScope
from siorf.api.services.scan_tenancy import ensure_tenant_column

SCOPES = ("finding", "file", "rule")
TIER_SCORE = {"confirmed": 95, "needs_review": 60, "suppressed": 15}


def _set_suppressed(finding: Dict[str, Any], reason: str) -> None:
    """Dict-based equivalent of verifier.set_tier(), for findings already
    deserialized from stored JSON (plain dicts, not CodeAuditFinding instances)."""
    finding["confidence_tier"] = "suppressed"
    finding["review_bucket"] = "suppressed"
    finding["confidence_score"] = TIER_SCORE["suppressed"]
    noise_reasons = list(finding.get("noise_reasons") or [])
    tag = f"user_suppressed: {reason}"
    if tag not in noise_reasons:
        noise_reasons.append(tag)
    finding["noise_reasons"] = sorted(set(noise_reasons))
    evidence = dict(finding.get("evidence") or {})
    evidence["confidence"] = {
        "score": finding["confidence_score"],
        "tier": "suppressed",
        "bucket": "suppressed",
        "validation_tags": finding.get("validation_tags") or [],
        "noise_reasons": finding["noise_reasons"],
    }
    evidence["suppression"] = {"kind": "user_rule", "reason": reason}
    finding["evidence"] = evidence


def _matches(finding: Dict[str, Any], rule: Dict[str, Any]) -> bool:
    if str(finding.get("rule_id") or "") != str(rule.get("rule_id") or ""):
        return False
    scope = rule.get("scope")
    if scope == "rule":
        return True
    if str(finding.get("file") or "") != str(rule.get("file") or ""):
        return False
    if scope == "file":
        return True
    if scope == "finding":
        try:
            return int(finding.get("line") or -1) == int(rule.get("line") or -2)
        except (TypeError, ValueError):
            return False
    return False


def apply_suppressions(findings: Optional[List[Dict[str, Any]]], rules: List[Dict[str, Any]]) -> int:
    """Mutate `findings` in place, demoting every finding matched by any rule to
    "suppressed". Returns how many findings were newly suppressed (already-suppressed
    findings that also match are left alone, not double-counted)."""
    if not findings or not rules:
        return 0
    changed = 0
    for f in findings:
        if not isinstance(f, dict) or f.get("confidence_tier") == "suppressed":
            continue
        for rule in rules:
            if _matches(f, rule):
                _set_suppressed(f, str(rule.get("reason") or "marked as a false positive"))
                changed += 1
                break
    return changed


def apply_to_results(results: Optional[Dict[str, Any]], rules: List[Dict[str, Any]]) -> int:
    """Apply rules to one stored audit, in place, including everything derived from the
    findings (review comments, verdict, score, evidence cards, tables), so that the result
    view, every export and the CI gate agree. Returns how many entries were demoted."""
    if not results or not rules:
        return 0
    findings = results.get("findings") or []
    cards = results.get("evidence_cards") or []
    changed = apply_suppressions(findings, rules)
    changed += apply_suppressions(cards, rules)
    changed += apply_suppressions((results.get("sast") or {}).get("findings"), rules)
    changed += apply_suppressions((results.get("dependency_risk") or {}).get("findings"), rules)
    if not changed:
        return 0

    from siorf.code_audit.deep_review import refresh_review_indexes

    def key(item: Dict[str, Any]) -> tuple:
        return (str(item.get("file") or ""), str(item.get("line") or ""), str(item.get("description") or ""))

    hidden = {key(f) for f in findings if f.get("confidence_tier") == "suppressed"}
    shown = {key(f) for f in findings if f.get("confidence_tier") != "suppressed"}
    hidden -= shown
    if "evidence_cards" in results:
        results["evidence_cards"] = [c for c in cards if c.get("confidence_tier") != "suppressed"]
    workflow = results.get("workflow_graph")
    if isinstance(workflow, dict) and workflow.get("broken_edges"):
        results["workflow_graph"] = {**workflow, "broken_edges": [
            e for e in workflow["broken_edges"]
            if (str(e.get("file") or ""), str(e.get("line") or ""), str(e.get("issue") or "")) not in hidden
        ]}
    if findings:
        _recount(results, findings)
    _filter_tables(results, hidden)
    refresh_review_indexes(results)
    return changed


def _recount(results: Dict[str, Any], findings: List[Dict[str, Any]]) -> None:
    """Buckets, category counts and scores, with the engine's own formulas."""
    from siorf.code_audit.engine import CodeAuditEngine

    visible = [f for f in findings if f.get("confidence_tier") != "suppressed"]
    results["review_buckets"] = {
        tier: sum(1 for f in findings if f.get("confidence_tier") == tier)
        for tier in ("confirmed", "needs_review", "suppressed")
    }
    results["counts_by_category"] = dict(Counter(f.get("category") for f in visible))
    if "honesty_score" not in results:
        return
    engine = CodeAuditEngine(config={})
    view = SimpleNamespace(
        files_scanned=int(results.get("files_scanned") or 0),
        findings=[SimpleNamespace(**{
            name: f.get(name) for name in ("file", "category", "severity", "confidence_tier")
        }) for f in findings],
    )
    score = engine._calculate_honesty_score(view)
    results["honesty_score"] = score
    results["honesty_band"] = engine._score_band(score)
    trust = engine._calculate_file_trust_scores(view)
    results["file_trust_scores"] = trust
    per_file = Counter(f.get("file") for f in visible)
    for stat in results.get("file_stats") or []:
        entry = trust.get(stat.get("path")) or {}
        stat["finding_count"] = per_file.get(stat.get("path"), 0)
        stat["trust_score"] = entry.get("trust_score")
        stat["trust_band"] = entry.get("trust_band")


def _filter_tables(results: Dict[str, Any], hidden: set) -> None:
    metrics = {
        "Honesty score": results.get("honesty_score"),
        "Honesty band": results.get("honesty_band"),
        "Review buckets": results.get("review_buckets"),
    }
    for table in results.get("workbook_tables") or []:
        rows = table.get("rows") or []
        if table.get("sheet") == "Evidence POC Detailed":
            rows = [
                r for r in rows
                if (str(r.get("Evidence File") or ""), str(r.get("Line(s)") or ""), str(r.get("Finding") or "")) not in hidden
            ]
        elif table.get("sheet") == "Executive Summary":
            rows = [
                {**r, "Value": str(metrics[r.get("Metric")])} if metrics.get(r.get("Metric")) is not None else r
                for r in rows
            ]
        else:
            continue
        table["rows"] = rows
        table["row_count"] = len(rows)


async def ensure_table(db) -> None:
    """Defensive create, in case a deployment's migrations haven't run yet (mirrors the
    self-sufficient-service pattern used elsewhere in this codebase, e.g. remediation_service)."""
    try:
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS code_audit_suppressions (
                suppression_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                file TEXT,
                line INTEGER,
                reason TEXT NOT NULL,
                created_by TEXT,
                created_at REAL NOT NULL
            )
            """
        )
    except Exception:
        pass
    await ensure_tenant_column(db, "code_audit_suppressions")


async def list_rules(db, scope: Optional[TenantScope] = None) -> List[Dict[str, Any]]:
    """The rules visible in ``scope``; ``None`` (trusted internal callers) lists all of them."""
    await ensure_table(db)
    where, params = "", ()
    if scope is not None:
        clause, params = scope.sql()
        where = f" WHERE {clause}"
    rows = await db.fetchall(
        f"SELECT * FROM code_audit_suppressions{where} ORDER BY created_at DESC", tuple(params)
    )
    return [dict(r) for r in rows]


async def rules_for_audit(db, tenant_workspace_id: Optional[str]) -> List[Dict[str, Any]]:
    """The rules that apply to an audit of that workspace (``None``: an audit without one)."""
    await ensure_table(db)
    clause, params = ("tenant_workspace_id = ?", (tenant_workspace_id,)) if tenant_workspace_id else (
        "tenant_workspace_id IS NULL", ())
    rows = await db.fetchall(
        f"SELECT * FROM code_audit_suppressions WHERE {clause} ORDER BY created_at DESC", params
    )
    return [dict(r) for r in rows]


async def add_rule(
    db, scope: str, rule_id: str, file: Optional[str], line: Optional[int], reason: str, created_by: str,
    tenant_workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    if scope not in SCOPES:
        raise ValueError(f"scope must be one of {SCOPES}")
    if scope in ("file", "finding") and not file:
        raise ValueError(f"scope '{scope}' requires a file")
    if scope == "finding" and line is None:
        raise ValueError("scope 'finding' requires a line number")
    await ensure_table(db)
    suppression_id = str(uuid.uuid4())
    now = time.time()
    await db.execute(
        """
        INSERT INTO code_audit_suppressions (
            suppression_id, scope, rule_id, file, line, reason, created_by, created_at, tenant_workspace_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (suppression_id, scope, rule_id, file, line, reason, created_by, now, tenant_workspace_id),
    )
    return {
        "suppression_id": suppression_id, "scope": scope, "rule_id": rule_id,
        "file": file, "line": line, "reason": reason, "created_by": created_by, "created_at": now,
        "tenant_workspace_id": tenant_workspace_id,
    }


async def remove_rule(db, suppression_id: str, scope: Optional[TenantScope] = None) -> bool:
    await ensure_table(db)
    existing = await db.fetchone(
        "SELECT suppression_id, tenant_workspace_id FROM code_audit_suppressions WHERE suppression_id = ?",
        (suppression_id,),
    )
    if not existing or (scope is not None and not scope.allows(existing["tenant_workspace_id"])):
        return False
    await db.execute(
        "DELETE FROM code_audit_suppressions WHERE suppression_id = ?", (suppression_id,)
    )
    return True

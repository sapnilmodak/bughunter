#!/usr/bin/env python
"""Anaveshak CI/CD CLI: start a scan, poll it to completion, export results,
and apply a policy gate exit code so pipelines can fail builds on findings.

Usage:
    anaveshak_cli.py --api-url http://localhost:8000 --api-key $ANAVESHAK_API_KEY \
        scan --target https://example.test --wait --max-severity high

    anaveshak_cli.py --api-url http://localhost:8000 --api-key $ANAVESHAK_API_KEY \
        export --run-id <scanner-module-run-id> --format sarif --output results.sarif

Exit codes:
    0  scan completed and passed the policy gate (or no gate configured)
    1  scan completed but violated the policy gate (max-severity exceeded)
    2  scan failed, timed out, or the CLI hit a usage/connection error
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

try:
    import httpx
except ImportError:
    print("ERROR: httpx is required. Install with: pip install httpx", file=sys.stderr)
    sys.exit(2)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_EXCLUDED_STATUSES = {"accepted-risk", "accepted_risk", "false-positive", "false_positive", "fixed", "verified"}


class AnaveshakClient:
    def __init__(self, api_url: str, api_key: Optional[str]) -> None:
        self.api_url = api_url.rstrip("/")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self.client = httpx.Client(base_url=self.api_url, headers=headers, timeout=30.0)

    def start_scan(self, target: str, scope: Optional[str], config: Dict[str, Any]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"target": target, "config": config}
        if scope:
            payload["scope"] = scope
        resp = self.client.post("/api/v1/scans", json=payload)
        resp.raise_for_status()
        return resp.json()

    def get_scan(self, scan_id: str) -> Dict[str, Any]:
        resp = self.client.get(f"/api/v1/scans/{scan_id}")
        resp.raise_for_status()
        return resp.json()

    def get_findings(self, scan_id: str) -> Any:
        resp = self.client.get(f"/api/v1/scans/{scan_id}/detail")
        resp.raise_for_status()
        return resp.json()

    def export_scanner_module_run(self, run_id: str, fmt: str, *, include_suppressed: bool = False) -> bytes:
        suffix = {"sarif": "export.sarif", "junit": "export.junit.xml", "gitlab": "export.gitlab-sast.json"}[fmt]
        resp = self.client.get(
            f"/api/v1/scanner-modules/runs/{run_id}/{suffix}",
            params={"include_suppressed": str(include_suppressed).lower()},
        )
        resp.raise_for_status()
        return resp.content


def cmd_scan(args: argparse.Namespace) -> int:
    client = AnaveshakClient(args.api_url, args.api_key)
    config: Dict[str, Any] = {}
    if args.config:
        try:
            config = json.loads(args.config)
        except json.JSONDecodeError as exc:
            print(f"ERROR: --config is not valid JSON: {exc}", file=sys.stderr)
            return 2

    try:
        started = client.start_scan(args.target, args.scope, config)
    except httpx.HTTPStatusError as exc:
        print(f"ERROR: failed to start scan: {exc.response.status_code} {exc.response.text}", file=sys.stderr)
        return 2
    except httpx.HTTPError as exc:
        print(f"ERROR: could not reach {args.api_url}: {exc}", file=sys.stderr)
        return 2

    scan_id = started["job_id"]
    print(f"Started scan {scan_id} for target {args.target}")

    if not args.wait:
        print(json.dumps(started, indent=2))
        return 0

    deadline = time.monotonic() + args.timeout
    state = started.get("state", "queued")
    scan = started
    while time.monotonic() < deadline:
        scan = client.get_scan(scan_id)
        state = scan.get("state", "unknown")
        progress = scan.get("progress", {}).get("percentage", 0)
        print(f"  scan {scan_id}: {state} ({progress}%)")
        if state in {"completed", "failed", "error", "cancelled"}:
            break
        time.sleep(args.poll_interval)
    else:
        print(f"ERROR: scan {scan_id} did not complete within {args.timeout}s", file=sys.stderr)
        return 2

    if state != "completed":
        print(f"ERROR: scan {scan_id} ended in state '{state}'", file=sys.stderr)
        return 2

    findings_count = scan.get("findings_count", 0)
    print(f"Scan {scan_id} completed with {findings_count} finding(s)")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(scan, fh, indent=2)
        print(f"Wrote scan summary to {args.output}")

    return _apply_policy_gate(client, scan_id, args)


def _apply_policy_gate(client: AnaveshakClient, scan_id: str, args: argparse.Namespace) -> int:
    if not args.max_severity and not args.fail_on_sla_breach:
        return 0

    threshold = SEVERITY_ORDER.get(args.max_severity.lower()) if args.max_severity else None
    if args.max_severity and threshold is None:
        print(f"ERROR: unknown --max-severity '{args.max_severity}'", file=sys.stderr)
        return 2

    try:
        detail = client.get_findings(scan_id)
    except httpx.HTTPError as exc:
        print(f"ERROR: could not fetch findings for policy gate: {exc}", file=sys.stderr)
        return 2

    findings = detail.get("findings", detail) if isinstance(detail, dict) else detail
    if not isinstance(findings, list):
        findings = []

    allowed_fingerprints = _load_fingerprints(args.allowed_fingerprints)
    if allowed_fingerprints is None:
        return 2

    summary = evaluate_policy(
        findings,
        max_severity=args.max_severity,
        excluded_statuses=_split_csv_set(args.exclude_status, DEFAULT_EXCLUDED_STATUSES),
        included_statuses=_split_csv_set(args.include_status, set()),
        allowed_fingerprints=allowed_fingerprints,
        fail_on_sla_breach=args.fail_on_sla_breach,
        now=time.time(),
    )

    if args.policy_output:
        _write_policy_summary(args.policy_output, summary)

    if summary["failed"]:
        print(
            f"POLICY GATE FAILED: {summary['violation_count']} violation(s), "
            f"{summary['suppressed_count']} suppressed, {summary['evaluated_count']} evaluated",
            file=sys.stderr,
        )
        for violation in summary["violations"][:20]:
            finding = violation["finding"]
            print(
                f"  - [{finding.get('severity')}] {finding.get('title', finding.get('id', 'finding'))} "
                f"status={_finding_status(finding)} fingerprint={_finding_fingerprint(finding) or 'n/a'} "
                f"reason={','.join(violation['reasons'])}",
                file=sys.stderr,
            )
        return 1

    if args.max_severity:
        print(f"Policy gate passed: no active findings at or above '{args.max_severity}' severity")
    if args.fail_on_sla_breach:
        print("SLA gate passed: no active overdue findings")
    return 0


def evaluate_policy(
    findings: Iterable[Dict[str, Any]],
    *,
    max_severity: Optional[str],
    excluded_statuses: Set[str],
    included_statuses: Set[str],
    allowed_fingerprints: Set[str],
    fail_on_sla_breach: bool,
    now: float,
) -> Dict[str, Any]:
    threshold = SEVERITY_ORDER.get(max_severity.lower()) if max_severity else None
    violations: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []
    evaluated_count = 0

    for finding in findings:
        status = _finding_status(finding)
        fingerprint = _finding_fingerprint(finding)
        suppression_reason = _suppression_reason(
            status=status,
            fingerprint=fingerprint,
            excluded_statuses=excluded_statuses,
            included_statuses=included_statuses,
            allowed_fingerprints=allowed_fingerprints,
        )
        if suppression_reason:
            suppressed.append({"reason": suppression_reason, "finding": _policy_finding(finding)})
            continue

        evaluated_count += 1
        reasons: List[str] = []
        severity = str(finding.get("severity", "info")).lower()
        if threshold is not None and SEVERITY_ORDER.get(severity, 0) >= threshold:
            reasons.append(f"severity>={max_severity}")
        if fail_on_sla_breach and _is_sla_overdue(finding, now):
            reasons.append("sla-overdue")
        if reasons:
            violations.append({"reasons": reasons, "finding": _policy_finding(finding)})

    return {
        "failed": bool(violations),
        "violation_count": len(violations),
        "suppressed_count": len(suppressed),
        "evaluated_count": evaluated_count,
        "violations": violations,
        "suppressed": suppressed,
    }


def _suppression_reason(
    *,
    status: str,
    fingerprint: Optional[str],
    excluded_statuses: Set[str],
    included_statuses: Set[str],
    allowed_fingerprints: Set[str],
) -> Optional[str]:
    if fingerprint and fingerprint in allowed_fingerprints:
        return "fingerprint-allowlisted"
    if included_statuses and status not in included_statuses:
        return "status-not-included"
    if status in excluded_statuses:
        return "status-excluded"
    return None


def _finding_status(finding: Dict[str, Any]) -> str:
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    status = lifecycle.get("status") or finding.get("status") or "open"
    return str(status).strip().lower()


def _finding_fingerprint(finding: Dict[str, Any]) -> Optional[str]:
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    value = finding.get("fingerprint") or lifecycle.get("fingerprint")
    return str(value).strip() if value else None


def _finding_due_date(finding: Dict[str, Any]) -> Optional[float]:
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    value = finding.get("due_date") or lifecycle.get("due_date")
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _is_sla_overdue(finding: Dict[str, Any], now: float) -> bool:
    due_date = _finding_due_date(finding)
    return due_date is not None and due_date < now


def _policy_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": finding.get("id"),
        "title": finding.get("title", finding.get("vulnerability", "finding")),
        "severity": str(finding.get("severity", "info")).lower(),
        "status": _finding_status(finding),
        "fingerprint": _finding_fingerprint(finding),
        "due_date": _finding_due_date(finding),
        "endpoint": finding.get("endpoint"),
        "rule_id": finding.get("rule_id"),
    }


def _split_csv_set(raw: Optional[str], default: Set[str]) -> Set[str]:
    if raw is None:
        return {item.lower() for item in default}
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _load_fingerprints(path: Optional[str]) -> Optional[Set[str]]:
    if not path:
        return set()
    try:
        values = set()
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            item = line.strip()
            if item and not item.startswith("#"):
                values.add(item)
        return values
    except OSError as exc:
        print(f"ERROR: could not read --allowed-fingerprints '{path}': {exc}", file=sys.stderr)
        return None


def _write_policy_summary(path: str, summary: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)


def cmd_export(args: argparse.Namespace) -> int:
    client = AnaveshakClient(args.api_url, args.api_key)
    try:
        content = client.export_scanner_module_run(
            args.run_id,
            args.format,
            include_suppressed=args.include_suppressed,
        )
    except httpx.HTTPStatusError as exc:
        print(f"ERROR: export failed: {exc.response.status_code} {exc.response.text}", file=sys.stderr)
        return 2
    except httpx.HTTPError as exc:
        print(f"ERROR: could not reach {args.api_url}: {exc}", file=sys.stderr)
        return 2

    output_path = args.output or f"anaveshak-{args.run_id}.{args.format}"
    with open(output_path, "wb") as fh:
        fh.write(content)
    print(f"Wrote {args.format} report to {output_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="anaveshak", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api-url", default="http://localhost:8000", help="Anaveshak API base URL")
    parser.add_argument("--api-key", default=None, help="Bearer token (or set ANAVESHAK_API_KEY)")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Start a scan, optionally wait and apply a policy gate")
    scan_parser.add_argument("--target", required=True)
    scan_parser.add_argument("--scope", default=None)
    scan_parser.add_argument("--config", default=None, help="JSON scan config")
    scan_parser.add_argument("--wait", action="store_true", help="Poll until the scan finishes")
    scan_parser.add_argument("--poll-interval", type=float, default=5.0)
    scan_parser.add_argument("--timeout", type=float, default=1800.0, help="Max seconds to wait for completion")
    scan_parser.add_argument("--max-severity", default=None, choices=list(SEVERITY_ORDER.keys()), help="Fail the build if any finding meets/exceeds this severity")
    scan_parser.add_argument("--exclude-status", default=None, help="Comma-separated statuses ignored by policy gate")
    scan_parser.add_argument("--include-status", default=None, help="Comma-separated statuses exclusively evaluated by policy gate")
    scan_parser.add_argument("--allowed-fingerprints", default=None, help="Text file of finding fingerprints ignored by policy gate")
    scan_parser.add_argument("--fail-on-sla-breach", action="store_true", help="Fail when an evaluated finding is past due_date")
    scan_parser.add_argument("--policy-output", default=None, help="Write policy gate summary JSON to this path")
    scan_parser.add_argument("--output", default=None, help="Write the scan summary JSON to this path")
    scan_parser.set_defaults(func=cmd_scan)

    export_parser = subparsers.add_parser("export", help="Export a scanner-module run to a CI-native format")
    export_parser.add_argument("--run-id", required=True)
    export_parser.add_argument("--format", choices=["sarif", "junit", "gitlab"], required=True)
    export_parser.add_argument("--output", default=None)
    export_parser.add_argument("--include-suppressed", action="store_true", help="Include lifecycle-suppressed findings in exported reports")
    export_parser.set_defaults(func=cmd_export)

    return parser


def main(argv: Optional[list] = None) -> int:
    import os

    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.api_key:
        args.api_key = os.environ.get("ANAVESHAK_API_KEY")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

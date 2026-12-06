"""Score the REAL scanner (via its HTTP API) against labelled benchmark cases.

`live_lab.run_probe_case` only replays a hand-written probe from the manifest,
so its precision/recall describe the probe, not the scanner. This runner drives
the actual scan pipeline instead:

    authorize target -> POST /api/v1/scans -> poll -> GET /scans/{id}/detail
    -> write {"findings": [...]} export -> evaluate_benchmark (same gate)

Only targets listed in the manifest are scanned, and each one is added to the
Authorized Targets allow-list first (the scan service refuses anything else).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse
import json
import time

import httpx

from .accuracy import BenchmarkGate, evaluate_benchmark, hydrate_benchmark

TERMINAL_STATES = {"completed", "failed", "cancelled"}


class ScannerApiError(RuntimeError):
    pass


def login(client: httpx.Client, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    if resp.status_code != 200:
        raise ScannerApiError(f"login failed: HTTP {resp.status_code}")
    token = resp.json().get("access_token")
    if not token:
        raise ScannerApiError("login response had no access_token")
    return token


def scan_origin(case: Dict[str, Any]) -> str:
    """Scan the app root, not the single URL the probe used."""
    explicit = case.get("scan_target")
    if explicit:
        return str(explicit)
    parsed = urlparse(str(case.get("target") or ""))
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"case {case.get('case_id')} has no usable target")
    return f"{parsed.scheme}://{parsed.netloc}"


def run_scan_case(
    client: httpx.Client,
    case: Dict[str, Any],
    *,
    profile: str = "active-safe",
    scan_timeout: float = 1800.0,
    poll_seconds: float = 5.0,
    engagement: str = "scanner-benchmark",
) -> Dict[str, Any]:
    """Run one real scan; return {"findings": [...], "meta": {...}}."""
    target = scan_origin(case)

    # AuthorizedTargetsRepository.is_authorized() extracts the bare hostname from the scan target and matches it
    # against each row's `target` value as a domain pattern (siorf/utils/scope_validator.py's `_domain_to_regex`,
    # which assumes a bare domain, not a URL). A row stored as "http://host" never matches that hostname, so the
    # allow-list entry must be the bare host the scan will actually connect to, not the scheme+host scan target.
    host = urlparse(target).hostname or target
    auth_resp = client.post(
        "/api/v1/authorized-targets",
        json={"target": host, "engagement_name": engagement, "notes": "benchmark lab target"},
    )
    if auth_resp.status_code >= 400:
        raise ScannerApiError(f"authorize {host} failed: HTTP {auth_resp.status_code}")

    config = {"profile": profile, **(case.get("scan_config") or {})}
    create = client.post("/api/v1/scans", json={"target": target, "config": config})
    if create.status_code >= 400:
        raise ScannerApiError(f"create scan failed for {target}: HTTP {create.status_code} {create.text[:200]}")
    job_id = create.json()["job_id"]

    started = time.monotonic()
    state = "pending"
    while time.monotonic() - started < scan_timeout:
        status = client.get(f"/api/v1/scans/{job_id}")
        if status.status_code == 200:
            state = str(status.json().get("state") or status.json().get("status") or "").lower()
            if state in TERMINAL_STATES:
                break
        time.sleep(poll_seconds)
    else:
        client.post(f"/api/v1/scans/{job_id}/pause")
        raise ScannerApiError(f"scan {job_id} did not finish within {scan_timeout:.0f}s (last state={state})")

    detail = client.get(f"/api/v1/scans/{job_id}/detail")
    if detail.status_code != 200:
        raise ScannerApiError(f"detail fetch failed for {job_id}: HTTP {detail.status_code}")
    body = detail.json()
    return {
        "findings": list(body.get("findings") or []),
        "meta": {
            "job_id": job_id,
            "target": target,
            "final_state": state,
            "duration_seconds": round(time.monotonic() - started, 1),
            "tests_executed": (body.get("stats") or {}).get("tests_executed"),
        },
    }


def run_scanner_benchmark(
    manifest: Dict[str, Any],
    *,
    base_url: str,
    output_dir: str | Path,
    username: Optional[str] = None,
    password: Optional[str] = None,
    token: Optional[str] = None,
    gate: BenchmarkGate | None = None,
    profile: str = "active-safe",
    scan_timeout: float = 1800.0,
    transport: httpx.BaseTransport | None = None,
) -> Dict[str, Any]:
    out = Path(output_dir)
    (out / "exports").mkdir(parents=True, exist_ok=True)

    with httpx.Client(base_url=base_url, timeout=60.0, transport=transport) as client:
        if not token:
            if not (username and password):
                raise ScannerApiError("provide a token or username+password")
            token = login(client, username, password)
        client.headers["Authorization"] = f"Bearer {token}"

        # One scan per origin: cases that share an app share a scan.
        scans: Dict[str, Dict[str, Any]] = {}
        cases = []
        for case in manifest.get("cases") or []:
            origin = scan_origin(case)
            if origin not in scans:
                scans[origin] = run_scan_case(client, case, profile=profile, scan_timeout=scan_timeout)
            export_name = f"{case['case_id']}.json"
            (out / "exports" / export_name).write_text(
                json.dumps({"findings": scans[origin]["findings"]}, indent=2), encoding="utf-8"
            )
            cases.append(
                {
                    "case_id": case["case_id"],
                    "target": case.get("target"),
                    "benchmark_target": case.get("benchmark_target"),
                    "expected": case.get("expected") or [],
                    "allowed_false_positives": case.get("allowed_false_positives") or [],
                    "findings_path": f"exports/{export_name}",
                }
            )

    benchmark = {
        "name": f"{manifest.get('name', 'suite')}-real-scanner",
        "version": manifest.get("version", "live"),
        "generated_at": time.time(),
        "cases": cases,
    }
    (out / "scanner-benchmark.json").write_text(json.dumps(benchmark, indent=2), encoding="utf-8")
    report = evaluate_benchmark(hydrate_benchmark(benchmark, base_dir=out), gate=gate or BenchmarkGate())
    report["scans"] = {origin: s["meta"] for origin, s in scans.items()}
    report_file = out / "scanner-benchmark-report.json"
    report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return {"report_file": str(report_file), "report": report}

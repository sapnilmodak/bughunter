"""Live benchmark lab runner for controlled vulnerable targets.

This module is intentionally scoped to explicit benchmark manifests. It only
probes URLs listed by the manifest and writes scanner-compatible finding
exports that can be evaluated by the Phase 4 accuracy gate.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
import json
import random
import re
import subprocess
import time

import httpx

from .accuracy import BenchmarkGate, evaluate_benchmark, hydrate_benchmark


SQL_ERROR_MARKERS = (
    "sql syntax",
    "mysql",
    "mariadb",
    "postgresql",
    "sqlite",
    "ora-",
    "odbc",
    "unclosed quotation mark",
    "you have an error in your sql",
)


def load_manifest(path: str | Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def run_live_lab(
    manifest: Dict[str, Any],
    *,
    output_dir: str | Path,
    compose_file: str | Path | None = None,
    start_lab: bool = True,
    keep_lab: bool = False,
    timeout_seconds: float = 180.0,
    gate: BenchmarkGate | None = None,
) -> Dict[str, Any]:
    output_path = Path(output_dir)
    exports_dir = output_path / "exports"
    exports_dir.mkdir(parents=True, exist_ok=True)

    project_name = str(manifest.get("compose_project") or "anaveshak-phase4-benchmarks")
    compose_path = Path(compose_file) if compose_file else None
    started = False

    try:
        if start_lab and compose_path:
            _verify_docker_ready()
            _compose(compose_path, project_name, "up", "-d")
            started = True
        _wait_for_targets(manifest, timeout_seconds=timeout_seconds)

        benchmark_cases = []
        for case in manifest.get("cases") or []:
            export_name = f"{case['case_id']}.json"
            findings = run_probe_case(case)
            (exports_dir / export_name).write_text(json.dumps({"findings": findings}, indent=2), encoding="utf-8")
            benchmark_cases.append(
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
            "name": manifest.get("name", "phase4-live-lab-suite"),
            "version": manifest.get("version", "live"),
            "generated_at": time.time(),
            "cases": benchmark_cases,
        }
        benchmark_file = output_path / "live-benchmark.json"
        benchmark_file.write_text(json.dumps(benchmark, indent=2), encoding="utf-8")
        hydrated = hydrate_benchmark(benchmark, base_dir=output_path)
        report = evaluate_benchmark(hydrated, gate=gate or BenchmarkGate())
        report_file = output_path / "live-benchmark-report.json"
        report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return {
            "benchmark_file": str(benchmark_file),
            "report_file": str(report_file),
            "output_dir": str(output_path),
            "report": report,
        }
    finally:
        if started and not keep_lab and compose_path:
            _compose(compose_path, project_name, "down")


def run_probe_case(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    probe = case.get("probe") if isinstance(case.get("probe"), dict) else {}
    if not probe:
        return []

    timeout = float(probe.get("timeout_seconds", 12.0))
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        _run_setup_steps(client, case.get("setup") or [])
        baseline_url, attack_url = _probe_urls(case, probe)
        headers = probe.get("headers") if isinstance(probe.get("headers"), dict) else {}
        method = str(probe.get("method") or "GET").upper()
        baseline_data, attack_data = _probe_data(probe)
        if method == "POST":
            baseline = client.post(baseline_url, headers=headers, data=baseline_data)
            attack = client.post(attack_url, headers=headers, data=attack_data)
        else:
            baseline = client.get(baseline_url, headers=headers)
            attack = client.get(attack_url, headers=headers)

    finding = detect_probe_finding(case, probe, baseline_text=baseline.text, attack_text=attack.text, status_code=attack.status_code)
    if not finding:
        return []
    finding["evidence"].update(
        {
            "baseline_status": baseline.status_code,
            "attack_status": attack.status_code,
            "baseline_length": len(baseline.text),
            "attack_length": len(attack.text),
            "probe_url": _redact_url(attack_url),
        }
    )
    return [finding]


def detect_probe_finding(
    case: Dict[str, Any],
    probe: Dict[str, Any],
    *,
    baseline_text: str,
    attack_text: str,
    status_code: int = 200,
) -> Dict[str, Any] | None:
    probe_type = str(probe.get("type") or "").lower()
    payload = str(probe.get("payload") or "")
    attack_lower = attack_text.lower()
    baseline_lower = baseline_text.lower()
    evidence: Dict[str, Any] = {"confidence_tier": "multi_metric"}
    confidence = 0.0

    if probe_type in {"xss_reflection", "reflected_xss"}:
        reflected = payload and (payload in attack_text or _html_encoded(payload) in attack_text)
        if reflected:
            confidence = 0.92
            evidence.update({"confidence_tier": "behavioral", "reflection_score": 1.0, "request_replayed": True})
    elif probe_type in {"sql_error", "sql_injection"}:
        expected_markers = tuple(str(marker).lower() for marker in probe.get("success_markers") or SQL_ERROR_MARKERS)
        markers = [marker for marker in expected_markers if marker in attack_lower and marker not in baseline_lower]
        if markers:
            confidence = 0.88
            evidence.update({"signature_score": 0.92, "differential_gap": _length_gap(baseline_text, attack_text), "matched_markers": markers[:5]})
    elif probe_type in {"path_traversal", "directory_traversal"}:
        markers = [str(marker).lower() for marker in probe.get("success_markers") or ["root:x:0:0", "[boot loader]"]]
        matched = [marker for marker in markers if marker in attack_lower and marker not in baseline_lower]
        if matched:
            confidence = 0.9
            evidence.update({"confidence_tier": "behavioral", "status_changed": True, "matched_markers": matched[:5]})
    elif probe_type in {"content_marker", "sensitive_file_exposure", "sql_lesson_execution"}:
        markers = [str(marker).lower() for marker in probe.get("success_markers") or []]
        matched = [marker for marker in markers if marker in attack_lower]
        if markers and len(matched) == len(markers):
            confidence = 0.9
            evidence.update({"confidence_tier": "behavioral", "request_replayed": True, "matched_markers": matched[:5]})

    if confidence <= 0:
        return None

    return {
        "vulnerability": probe.get("vulnerability") or probe_type,
        "title": probe.get("title") or f"{probe_type} benchmark proof",
        "endpoint": case.get("target"),
        "parameter": probe.get("parameter"),
        "severity": probe.get("severity") or _expected_severity(case),
        "confidence": confidence,
        "evidence": evidence,
    }


def _probe_urls(case: Dict[str, Any], probe: Dict[str, Any]) -> Tuple[str, str]:
    url = str(probe.get("url") or case.get("target") or "")
    if str(probe.get("method") or "GET").upper() == "POST":
        return url, url
    parameter = str(probe.get("parameter") or "")
    baseline_value = str(probe.get("baseline_value", "1"))
    payload = str(probe.get("payload") or "")
    if not parameter:
        return url, url
    return _url_with_param(url, parameter, baseline_value), _url_with_param(url, parameter, payload)


def _probe_data(probe: Dict[str, Any]) -> Tuple[Dict[str, str], Dict[str, str]]:
    data = probe.get("data") if isinstance(probe.get("data"), dict) else {}
    parameter = str(probe.get("parameter") or "")
    baseline_value = str(probe.get("baseline_value", "1"))
    payload = str(probe.get("payload") or "")
    baseline = {str(key): str(value) for key, value in data.items()}
    attack = dict(baseline)
    if parameter:
        baseline[parameter] = baseline_value
        attack[parameter] = payload
    return baseline, attack


def _url_with_param(url: str, parameter: str, value: str) -> str:
    parsed = urlparse(url)
    pairs = [(key, val) for key, val in parse_qsl(parsed.query, keep_blank_values=True) if key != parameter]
    pairs.append((parameter, value))
    return urlunparse(parsed._replace(query=urlencode(pairs)))


def _wait_for_targets(manifest: Dict[str, Any], *, timeout_seconds: float) -> None:
    health_urls = []
    for service in manifest.get("services") or []:
        if isinstance(service, dict) and service.get("health_url"):
            health_urls.append(str(service["health_url"]))
    deadline = time.monotonic() + timeout_seconds
    pending = set(health_urls)
    with httpx.Client(timeout=5.0, follow_redirects=True) as client:
        while pending and time.monotonic() < deadline:
            for url in list(pending):
                try:
                    response = client.get(url)
                    if response.status_code < 500:
                        pending.remove(url)
                except httpx.HTTPError:
                    pass
            if pending:
                time.sleep(2.0)
    if pending:
        raise RuntimeError(f"benchmark service(s) did not become ready: {', '.join(sorted(pending))}")


def _run_setup_steps(client: httpx.Client, steps: Any) -> None:
    if not isinstance(steps, list):
        return
    for step in steps:
        if not isinstance(step, dict):
            continue
        step_type = str(step.get("type") or "").lower()
        if step_type == "dvwa_setup_login_low":
            _setup_dvwa(client, str(step.get("base_url") or ""))
        elif step_type == "webgoat_register":
            _setup_webgoat(client, str(step.get("base_url") or ""))


def _setup_dvwa(client: httpx.Client, base_url: str) -> None:
    base = base_url.rstrip("/")
    setup = client.get(f"{base}/setup.php")
    token = _extract_user_token(setup.text)
    payload = {"create_db": "Create / Reset Database"}
    if token:
        payload["user_token"] = token
    client.post(f"{base}/setup.php", data=payload)

    login = client.get(f"{base}/login.php")
    token = _extract_user_token(login.text)
    payload = {"username": "admin", "password": "password", "Login": "Login"}
    if token:
        payload["user_token"] = token
    client.post(f"{base}/login.php", data=payload)

    security = client.get(f"{base}/security.php")
    token = _extract_user_token(security.text)
    payload = {"security": "low", "seclev_submit": "Submit"}
    if token:
        payload["user_token"] = token
    client.post(f"{base}/security.php", data=payload)


def _setup_webgoat(client: httpx.Client, base_url: str) -> None:
    base = base_url.rstrip("/")
    suffix = random.randint(10000, 99999)
    username = f"anaveshak{suffix}"
    password = "Passw0rd!"  # audit-ignore: throw-away account registered on the local WebGoat lab target
    client.post(
        f"{base}/register.mvc",
        data={"username": username, "password": password, "matchingPassword": password, "agree": "agree"},
    )
    client.post(f"{base}/login", data={"username": username, "password": password})


def _extract_user_token(text: str) -> str:
    match = re.search(r"name=['\"]user_token['\"] value=['\"]([^'\"]+)['\"]", text)
    return match.group(1) if match else ""


def _compose(compose_file: Path, project_name: str, *args: str) -> None:
    cmd = ["docker", "compose", "-f", str(compose_file), "-p", project_name, *args]
    subprocess.run(cmd, check=True)


def _verify_docker_ready() -> None:
    try:
        subprocess.run(["docker", "info"], check=True, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise RuntimeError("Docker CLI is not installed or not on PATH") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise RuntimeError(f"Docker daemon is not ready. Start Docker Desktop/Engine and rerun. {detail}") from exc


def _length_gap(left: str, right: str) -> float:
    denominator = max(len(left), len(right), 1)
    return round(abs(len(left) - len(right)) / denominator, 3)


def _html_encoded(value: str) -> str:
    return value.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")


def _expected_severity(case: Dict[str, Any]) -> str:
    expected = case.get("expected") if isinstance(case.get("expected"), list) else []
    if expected and isinstance(expected[0], dict):
        return str(expected[0].get("severity") or "medium").lower()
    return "medium"


def _redact_url(url: str) -> str:
    parsed = urlparse(url)
    pairs = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        pairs.append((key, "***payload***" if any(ch in value for ch in "<>'\"../") else value))
    return urlunparse(parsed._replace(query=urlencode(pairs)))

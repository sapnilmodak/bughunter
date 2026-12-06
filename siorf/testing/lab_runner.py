"""
Production lab runner for Regression / FP tracking.

Re-runs the intentionally-vulnerable regression labs (the same fixture
servers and real engines that tests/attack_engine/test_*_lab.py exercise)
WITHOUT pytest, and records each expected-vs-actual outcome into the live
FPTrackingRegistry (fp_tracking_registry table) through the caller-supplied
database. This is what lets /fp-tracking show data in a running deployment:
the pytest labs write to an in-memory DB that is discarded, so they can never
populate the dashboard on their own.

Every lab is fully loopback-only (127.0.0.1 fixture servers) and never
contacts a real target. Each lab is isolated: one failing lab does not stop
the others, and every spawned fixture process is always torn down.
"""

from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.testing.fp_registry import FPTrackingRegistry
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# siorf/testing/lab_runner.py -> parents[2] is the repository root.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_FIXTURES = _REPO_ROOT / "tests" / "fixtures"

LAB_TIMEOUT_SECONDS = 90


def _free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _probe(url: str) -> bool:
    try:
        urllib.request.urlopen(url, timeout=0.25)  # noqa: S310 (loopback fixture only)
        return True
    except urllib.error.HTTPError:
        return True  # server is up, just refused this path
    except OSError:
        return False


async def _wait_ready(base_url: str, attempts: int = 60) -> bool:
    loop = asyncio.get_event_loop()
    for _ in range(attempts):
        if await loop.run_in_executor(None, _probe, f"{base_url}/"):
            return True
        await asyncio.sleep(0.1)
    return False


def _spawn(server_rel: str, port: int) -> subprocess.Popen:
    server = _FIXTURES / server_rel
    return subprocess.Popen(
        [sys.executable, str(server), str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(_REPO_ROOT),
    )


def _terminate(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def _fixture_present(server_rel: str) -> bool:
    return (_FIXTURES / server_rel).exists()


async def _run_sqli_lab(registry: FPTrackingRegistry) -> int:
    from siorf.attack_engine.sqli_engine import SQLIEngine

    port = _free_port()
    proc = _spawn("sqli_lab/server.py", port)
    base_url = f"http://127.0.0.1:{port}"
    recorded = 0
    engine = SQLIEngine(config={})
    try:
        if not await _wait_ready(base_url):
            raise RuntimeError("sqli lab fixture did not become ready")

        vulnerable = await engine.test(f"{base_url}/api/search", "q")
        await registry.record(
            test_id="sqli_lab.union_boolean_extraction",
            vuln_class="sqli",
            expected_result="vulnerable",
            actual_result="vulnerable" if vulnerable else "not_vulnerable",
            proof_status=(vulnerable or {}).get("proof", {}).get("status") if vulnerable else None,
            run_metadata={"finding": vulnerable} if vulnerable else None,
        )
        recorded += 1

        safe = await engine.test(f"{base_url}/api/search-safe", "q")
        await registry.record(
            test_id="sqli_lab.parameterized_control",
            vuln_class="sqli",
            expected_result="not_vulnerable",
            actual_result="vulnerable" if safe else "not_vulnerable",
            run_metadata={"finding": safe} if safe else None,
        )
        recorded += 1
        return recorded
    finally:
        try:
            await engine.http_client.close()
        except Exception:  # noqa: BLE001
            pass
        _terminate(proc)


async def _run_ssrf_lab(registry: FPTrackingRegistry) -> int:
    from siorf.detection.ssrf_detector import SSRFDetector
    from siorf.utils.http_client import HTTPClient

    port = _free_port()
    proc = _spawn("ssrf_lab/server.py", port)
    base_url = f"http://127.0.0.1:{port}"
    internal_url = f"http://127.0.0.1:{port + 1}/internal/metadata"
    client = HTTPClient(config={"timeout": 5, "max_retries": 0})
    detector = SSRFDetector()
    recorded = 0
    try:
        if not await _wait_ready(base_url):
            raise RuntimeError("ssrf lab fixture did not become ready")

        baseline = await client.get(f"{base_url}/api/fetch?url=http://127.0.0.1:{port}/")
        baseline_text = (baseline.body or b"").decode("utf-8", errors="ignore")

        quoted = urllib.parse.quote(internal_url, safe="")
        vulnerable_resp = await client.get(f"{base_url}/api/fetch?url={quoted}")
        vulnerable_text = (vulnerable_resp.body or b"").decode("utf-8", errors="ignore")
        vulnerable = detector.detect(vulnerable_text, baseline_text=baseline_text)
        await registry.record(
            test_id="ssrf_lab.internal_callback_leak",
            vuln_class="ssrf",
            expected_result="vulnerable",
            actual_result="vulnerable" if vulnerable["is_ssrf"] else "not_vulnerable",
            run_metadata=vulnerable,
        )
        recorded += 1

        safe_resp = await client.get(f"{base_url}/api/fetch-safe?url={quoted}")
        safe_text = (safe_resp.body or b"").decode("utf-8", errors="ignore")
        safe = detector.detect(safe_text, baseline_text=baseline_text)
        await registry.record(
            test_id="ssrf_lab.fetch_disabled_control",
            vuln_class="ssrf",
            expected_result="not_vulnerable",
            actual_result="vulnerable" if safe["is_ssrf"] else "not_vulnerable",
            run_metadata=safe,
        )
        recorded += 1
        return recorded
    finally:
        await client.close()
        _terminate(proc)


def _login(base_url: str, username: str, password: str) -> str:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    data = urllib.parse.urlencode({"username": username, "password": password}).encode("utf-8")
    request = urllib.request.Request(f"{base_url}/login", data=data, method="POST")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        response = opener.open(request, timeout=5)  # noqa: S310 (loopback fixture only)
    except urllib.error.HTTPError as exc:
        response = exc
    cookie = response.headers.get("Set-Cookie", "")
    return cookie.split(";", 1)[0] if cookie else ""


async def _run_authz_lab(registry: FPTrackingRegistry) -> int:
    from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine, RoleContext

    port = _free_port()
    proc = _spawn("authz_lab/server.py", port)
    base_url = f"http://127.0.0.1:{port}"
    recorded = 0
    try:
        if not await _wait_ready(base_url):
            raise RuntimeError("authz lab fixture did not become ready")

        loop = asyncio.get_event_loop()
        low = await loop.run_in_executor(None, _login, base_url, "low", "lowpass")
        high = await loop.run_in_executor(None, _login, base_url, "high", "highpass")
        admin = await loop.run_in_executor(None, _login, base_url, "admin", "adminpass")
        if not (low and high and admin):
            raise RuntimeError("authz lab fixture login failed")

        engine = AuthzDiffEngine(config={"similarity_threshold": 0.7})
        roles = [
            RoleContext("low", {"Cookie": low}),
            RoleContext("high", {"Cookie": high}),
            RoleContext("admin", {"Cookie": admin}),
        ]
        try:
            result = await engine.run([{"url": f"{base_url}/api/reports/100", "method": "GET"}], roles)
            public = await engine.run([{"url": f"{base_url}/", "method": "GET"}], roles)
        finally:
            await engine.close()

        await registry.record(
            test_id="authz_lab.cross_tenant_report_read",
            vuln_class="idor",
            expected_result="vulnerable",
            actual_result="vulnerable" if result.get("findings") else "not_vulnerable",
            run_metadata={"finding_count": len(result.get("findings") or [])},
        )
        recorded += 1

        await registry.record(
            test_id="authz_lab.public_page_control",
            vuln_class="idor",
            expected_result="not_vulnerable",
            actual_result="vulnerable" if public.get("findings") else "not_vulnerable",
            run_metadata={"finding_count": len(public.get("findings") or [])},
        )
        recorded += 1
        return recorded
    finally:
        _terminate(proc)


_LABS = [
    ("sqli", "sqli_lab/server.py", _run_sqli_lab),
    ("ssrf", "ssrf_lab/server.py", _run_ssrf_lab),
    ("idor", "authz_lab/server.py", _run_authz_lab),
]


async def run_all_labs(db: Any) -> Dict[str, Any]:
    """Run every regression lab against the live DB and return a per-lab summary.

    Each lab is independent and time-boxed; a failure is reported, never raised.
    """
    registry = FPTrackingRegistry(db)
    results: List[Dict[str, Any]] = []
    total_recorded = 0

    for vuln_class, server_rel, runner in _LABS:
        if not _fixture_present(server_rel):
            results.append({
                "vuln_class": vuln_class,
                "status": "fixtures_unavailable",
                "recorded": 0,
                "error": "lab fixtures are not present in this deployment",
            })
            continue
        try:
            recorded = await asyncio.wait_for(runner(registry), timeout=LAB_TIMEOUT_SECONDS)
            total_recorded += recorded
            results.append({"vuln_class": vuln_class, "status": "ok", "recorded": recorded})
        except asyncio.TimeoutError:
            logger.warning(f"Lab {vuln_class} timed out after {LAB_TIMEOUT_SECONDS}s")
            results.append({"vuln_class": vuln_class, "status": "timeout", "recorded": 0,
                            "error": f"lab exceeded {LAB_TIMEOUT_SECONDS}s"})
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Lab {vuln_class} failed: {exc}", exc_info=True)
            results.append({"vuln_class": vuln_class, "status": "error", "recorded": 0, "error": str(exc)})

    return {"labs": results, "recorded": total_recorded}

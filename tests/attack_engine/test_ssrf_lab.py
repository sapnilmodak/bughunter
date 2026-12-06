import subprocess
import sys
import time
import urllib.request
from contextlib import closing
import socket

import pytest
import pytest_asyncio

from siorf.detection.ssrf_detector import SSRFDetector
from siorf.storage.database import Database
from siorf.testing.fp_registry import FPTrackingRegistry
from siorf.utils.http_client import HTTPClient


def free_port():
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_ssrf_detector_flags_vulnerable_endpoint_and_clears_safe_control(db):
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, "tests/fixtures/ssrf_lab/server.py", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    base_url = f"http://127.0.0.1:{port}"
    internal_url = f"http://127.0.0.1:{port + 1}/internal/metadata"
    registry = FPTrackingRegistry(db)
    client = HTTPClient(config={"timeout": 5, "max_retries": 0})
    detector = SSRFDetector()
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen(f"{base_url}/", timeout=0.25)
                break
            except OSError:
                time.sleep(0.05)

        baseline_response = await client.get(f"{base_url}/api/fetch?url=http://127.0.0.1:{port}/")
        baseline_text = (baseline_response.body or b"").decode("utf-8", errors="ignore")

        vulnerable_response = await client.get(
            f"{base_url}/api/fetch?url={urllib.request.quote(internal_url, safe='')}"
        )
        vulnerable_text = (vulnerable_response.body or b"").decode("utf-8", errors="ignore")
        vulnerable_result = detector.detect(vulnerable_text, baseline_text=baseline_text)
        vulnerable_actual = "vulnerable" if vulnerable_result["is_ssrf"] else "not_vulnerable"
        await registry.record(
            test_id="ssrf_lab.internal_callback_leak",
            vuln_class="ssrf",
            expected_result="vulnerable",
            actual_result=vulnerable_actual,
            run_metadata=vulnerable_result,
        )
        assert vulnerable_result["is_ssrf"] is True, "detector should flag the deliberately-vulnerable endpoint"

        safe_response = await client.get(
            f"{base_url}/api/fetch-safe?url={urllib.request.quote(internal_url, safe='')}"
        )
        safe_text = (safe_response.body or b"").decode("utf-8", errors="ignore")
        safe_result = detector.detect(safe_text, baseline_text=baseline_text)
        safe_actual = "vulnerable" if safe_result["is_ssrf"] else "not_vulnerable"
        await registry.record(
            test_id="ssrf_lab.fetch_disabled_control",
            vuln_class="ssrf",
            expected_result="not_vulnerable",
            actual_result=safe_actual,
            run_metadata=safe_result,
        )
        assert safe_result["is_ssrf"] is False, "detector must not flag the safe control endpoint"

        history = await registry.history(vuln_class="ssrf")
        assert len(history) == 2
        rate = await registry.fp_rate(vuln_class="ssrf")
        assert rate[0]["fp_rate"] == 0.0
    finally:
        await client.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

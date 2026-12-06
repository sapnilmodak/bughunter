import subprocess
import sys
import time
import urllib.request
from contextlib import closing
import socket

import pytest
import pytest_asyncio

from siorf.attack_engine.sqli_engine import SQLIEngine
from siorf.storage.database import Database
from siorf.testing.fp_registry import FPTrackingRegistry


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
async def test_sqli_engine_detects_vulnerable_endpoint_and_clears_safe_control(db):
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, "tests/fixtures/sqli_lab/server.py", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    base_url = f"http://127.0.0.1:{port}"
    registry = FPTrackingRegistry(db)
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen(f"{base_url}/", timeout=0.25)
                break
            except OSError:
                time.sleep(0.05)

        engine = SQLIEngine(config={})

        vulnerable_finding = await engine.test(f"{base_url}/api/search", "q")
        vulnerable_actual = "vulnerable" if vulnerable_finding else "not_vulnerable"
        await registry.record(
            test_id="sqli_lab.union_boolean_extraction",
            vuln_class="sqli",
            expected_result="vulnerable",
            actual_result=vulnerable_actual,
            proof_status=(vulnerable_finding or {}).get("proof", {}).get("status") if vulnerable_finding else None,
            run_metadata={"finding": vulnerable_finding} if vulnerable_finding else None,
        )
        assert vulnerable_finding is not None, "engine should detect the deliberately-vulnerable endpoint"

        safe_finding = await engine.test(f"{base_url}/api/search-safe", "q")
        safe_actual = "vulnerable" if safe_finding else "not_vulnerable"
        await registry.record(
            test_id="sqli_lab.parameterized_control",
            vuln_class="sqli",
            expected_result="not_vulnerable",
            actual_result=safe_actual,
            run_metadata={"finding": safe_finding} if safe_finding else None,
        )
        assert safe_finding is None, "engine must not flag the parameterized safe-control endpoint"

        history = await registry.history(vuln_class="sqli")
        assert len(history) == 2
        rate = await registry.fp_rate(vuln_class="sqli")
        assert rate[0]["fp_rate"] == 0.0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

import subprocess
import sys
import time
import urllib.parse
import urllib.request
from contextlib import closing
import socket

import pytest
import pytest_asyncio

from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine, RoleContext
from siorf.storage.database import Database
from siorf.testing.fp_registry import FPTrackingRegistry


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


def free_port():
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def login(base_url: str, username: str, password: str) -> str:
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    data = urllib.parse.urlencode({"username": username, "password": password}).encode("utf-8")
    request = urllib.request.Request(f"{base_url}/login", data=data, method="POST")
    opener = urllib.request.build_opener(NoRedirect)
    try:
        opener.open(request, timeout=5)
    except urllib.error.HTTPError as exc:
        response = exc
    else:
        response = None
    if response is None:
        return ""
    cookie = response.headers.get("Set-Cookie", "")
    return cookie.split(";", 1)[0]


@pytest.mark.asyncio
async def test_authz_diff_engine_detects_lab_role_matrix_issue(db):
    registry = FPTrackingRegistry(db)
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, "tests/fixtures/authz_lab/server.py", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen(f"{base_url}/", timeout=0.25)
                break
            except OSError:
                time.sleep(0.05)

        low_cookie = login(base_url, "low", "lowpass")
        high_cookie = login(base_url, "high", "highpass")
        admin_cookie = login(base_url, "admin", "adminpass")
        assert low_cookie and high_cookie and admin_cookie

        engine = AuthzDiffEngine(config={"similarity_threshold": 0.7})
        roles = [
            RoleContext("low", {"Cookie": low_cookie}),
            RoleContext("high", {"Cookie": high_cookie}),
            RoleContext("admin", {"Cookie": admin_cookie}),
        ]
        try:
            result = await engine.run([{"url": f"{base_url}/api/reports/100", "method": "GET"}], roles)
            public = await engine.run([{"url": f"{base_url}/", "method": "GET"}], roles)
            expired = await engine.run(
                [{"url": f"{base_url}/app", "method": "GET"}],
                [RoleContext("low", {"Cookie": "lab_session=gone"}), RoleContext("high", {"Cookie": "lab_session=old"})],
            )
        finally:
            await engine.close()

        assert result["matrix"]
        assert len(result["matrix"][0]["roles"]) == 3
        assert result["findings"]
        # A public page and two dead sessions bounced to /login are not findings.
        assert public["evidence"] and public["findings"] == []
        assert expired["matrix"] and expired["findings"] == []
        evidence = result["evidence"][0]
        assert evidence["redacted_request"]["low_role_headers"]["Cookie"] == "[REDACTED]"
        assert evidence["replay_steps"][0]["step"] == "request-as-low-role"
        assert evidence["why_this_is_real"]

        await registry.record(
            test_id="authz_lab.cross_tenant_report_read",
            vuln_class="idor",
            expected_result="vulnerable",
            actual_result="vulnerable" if result["findings"] else "not_vulnerable",
            run_metadata={"finding_count": len(result["findings"])},
        )
        history = await registry.history(vuln_class="idor")
        assert len(history) == 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

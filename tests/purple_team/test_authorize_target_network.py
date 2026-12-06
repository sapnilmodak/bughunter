"""authorize_target() routes IP/CIDR targets to is_network_authorized (so a lab
subnet registered once covers every host in it) while keeping the hostname path
and scope validator for domain targets."""

import asyncio
import os
import unittest

os.environ.setdefault("PURPLE_TEAM_EXECUTION_ENABLED", "true")

from siorf.purple_team.phase_executors import (  # noqa: E402
    PhaseExecutionError,
    _as_ip_or_network,
    authorize_target,
)


class FakeRepo:
    def __init__(self, cidr_ok=True, host_ok=True):
        self.cidr_ok = cidr_ok
        self.host_ok = host_ok
        self.network_calls = []
        self.host_calls = []

    async def is_network_authorized(self, value):
        self.network_calls.append(value)
        return self.cidr_ok, ({"target": "10.0.0.0/16"} if self.cidr_ok else None)

    async def is_authorized(self, value):
        self.host_calls.append(value)
        return self.host_ok, ({"target": "example.com"} if self.host_ok else None)


class _Validator:
    def add_domain(self, d):
        pass


class FakeScopeEngine:
    """Isolates the routing logic from the real scope validator's URL parsing."""
    def __init__(self):
        self.scope_validator = _Validator()

    def validate_and_block(self, target):
        return True, "ok"


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class TestAsIpOrNetwork(unittest.TestCase):
    def test_bare_ip(self):
        self.assertEqual(_as_ip_or_network("10.0.0.5"), "10.0.0.5")

    def test_cidr(self):
        self.assertEqual(_as_ip_or_network("10.0.0.0/16"), "10.0.0.0/16")

    def test_url_wrapped_ip(self):
        self.assertEqual(_as_ip_or_network("http://10.0.0.5:8080/path"), "10.0.0.5")

    def test_domain_is_none(self):
        self.assertIsNone(_as_ip_or_network("example.com"))

    def test_localhost_is_none(self):
        self.assertIsNone(_as_ip_or_network("localhost"))


class TestAuthorizeTargetNetwork(unittest.TestCase):
    def test_ip_in_authorized_range_passes_network_path(self):
        repo = FakeRepo(cidr_ok=True)
        row = run(authorize_target("10.0.0.5", repo))
        self.assertEqual(row["target"], "10.0.0.0/16")
        self.assertEqual(repo.network_calls, ["10.0.0.5"])
        self.assertEqual(repo.host_calls, [])  # domain path not used for IPs

    def test_ip_out_of_range_denied(self):
        repo = FakeRepo(cidr_ok=False)
        with self.assertRaises(PhaseExecutionError) as ctx:
            run(authorize_target("8.8.8.8", repo))
        self.assertEqual(ctx.exception.code, "target_not_authorized")

    def test_domain_still_uses_hostname_path(self):
        repo = FakeRepo(host_ok=True)
        row = run(authorize_target("example.com", repo, FakeScopeEngine()))
        self.assertEqual(row["target"], "example.com")
        self.assertEqual(repo.host_calls, ["example.com"])
        self.assertEqual(repo.network_calls, [])


if __name__ == "__main__":
    unittest.main()

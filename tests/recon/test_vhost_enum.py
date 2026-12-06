"""Virtual-host scanner: a vhost whose response differs from the catch-all
baseline is reported; the default/catch-all is not. No network (HTTP mocked)."""

import asyncio
import unittest

from siorf.recon.vhost_enum import VhostScanner


class FakeResp:
    def __init__(self, status, body=b""):
        self.status_code = status
        self.body = body
        self.headers = {}


class FakeHost:
    """IP serves a small catch-all for unknown hosts, a big page for 'admin',
    and a redirect for 'staging'. Everything keyed off the Host header."""
    def __init__(self):
        self.hosts_seen = []

    async def get(self, url, headers=None, allow_redirects=True):
        host = (headers or {}).get("Host", "")
        self.hosts_seen.append(host)
        if host == "admin.papa.test":
            return FakeResp(200, b"X" * 5000)       # distinct big body
        if host == "staging.papa.test":
            return FakeResp(302, b"")               # redirect
        return FakeResp(200, b"default catch-all")  # baseline for everything else

    async def close(self):
        pass


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class TestVhostScanner(unittest.TestCase):
    def test_distinct_vhosts_found_catchall_filtered(self):
        s = VhostScanner()
        s.http_client = FakeHost()
        results = run(s.scan("203.0.113.10", [
            "papa.test", "admin.papa.test", "staging.papa.test", "www.papa.test",
        ]))
        hosts = {r.hostname for r in results}
        self.assertIn("admin.papa.test", hosts)     # big body != baseline
        self.assertIn("staging.papa.test", hosts)   # redirect
        # papa.test / www.papa.test match the catch-all baseline -> filtered
        self.assertNotIn("papa.test", hosts)
        self.assertNotIn("www.papa.test", hosts)

    def test_redirect_reason_recorded(self):
        s = VhostScanner()
        s.http_client = FakeHost()
        results = run(s.scan("203.0.113.10", ["staging.papa.test"]))
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status_code, 302)
        self.assertIn("redirect", results[0].reason)


if __name__ == "__main__":
    unittest.main()

"""Passive subdomain sources (HackerTarget, OTX, Anubis) parse correctly and
drop out-of-scope / wildcard names. No network (HTTP mocked)."""

import asyncio
import json
import unittest

from siorf.recon.subdomain_enum import SubdomainEnumerator


class FakeResp:
    def __init__(self, status, body=b""):
        self.status_code = status
        self.body = body
        self.headers = {}


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class OneSource:
    """Answers only the given source URL substring; 404 for everything else."""
    def __init__(self, match, resp):
        self.match = match
        self.resp = resp

    async def get(self, url, headers=None, allow_redirects=True):
        if self.match in url:
            return self.resp
        return FakeResp(404)

    async def close(self):
        pass


class TestPassiveSubdomainSources(unittest.TestCase):
    def test_hackertarget_csv_parsed(self):
        e = SubdomainEnumerator()
        e.http_client = OneSource(
            "hackertarget.com",
            FakeResp(200, b"api.papa.test,1.2.3.4\nadmin.papa.test,1.2.3.5\nevil.com,9.9.9.9\n"),
        )
        names = run(e._hackertarget_candidates("papa.test"))
        self.assertIn("api.papa.test", names)
        self.assertIn("admin.papa.test", names)
        self.assertNotIn("evil.com", names)  # out of scope

    def test_hackertarget_error_body_ignored(self):
        e = SubdomainEnumerator()
        e.http_client = OneSource("hackertarget.com", FakeResp(200, b"error check your API count"))
        self.assertEqual(run(e._hackertarget_candidates("papa.test")), set())

    def test_otx_json_parsed(self):
        e = SubdomainEnumerator()
        body = json.dumps({"passive_dns": [
            {"hostname": "cdn.papa.test"}, {"hostname": "*.papa.test"}, {"hostname": "other.net"},
        ]}).encode()
        e.http_client = OneSource("otx.alienvault.com", FakeResp(200, body))
        names = run(e._otx_candidates("papa.test"))
        self.assertIn("cdn.papa.test", names)
        self.assertNotIn("other.net", names)
        self.assertFalse(any("*" in n for n in names))  # wildcard dropped

    def test_anubis_array_parsed(self):
        e = SubdomainEnumerator()
        body = json.dumps(["vpn.papa.test", "mail.papa.test", "bad.example.org"]).encode()
        e.http_client = OneSource("jldc.me", FakeResp(200, body))
        names = run(e._anubis_candidates("papa.test"))
        self.assertEqual(names, {"vpn.papa.test", "mail.papa.test"})


if __name__ == "__main__":
    unittest.main()

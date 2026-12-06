"""OOB blind-vuln scanner: injects collaborator payloads, correlates callbacks.
Mocked Interactsh + HTTP (no real server/target)."""

import asyncio
import unittest

from siorf.attack_engine.oob_scanner import run_oob_scan


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class FakeHttp:
    def __init__(self):
        self.sent = []

    async def get(self, url, allow_redirects=True):
        self.sent.append(url)
        class R:
            status_code = 200
            body = b""
            headers = {}
        return R()

    async def close(self):
        pass


class FakeClient:
    """Simulates Interactsh: a callback arrives for the FIRST param's blind_ssrf."""
    available = True

    def __init__(self, hit_label=None):
        self.hit_label = hit_label
        self.correlation_id = "corr"

    async def register(self):
        return True

    def payload_domain(self):
        return "corr.collab.test"

    async def poll(self, family="oob"):
        if not self.hit_label:
            return []
        return [{"full-id": f"{self.hit_label}.corr.collab.test", "protocol": "dns",
                 "remote-address": "10.0.0.9", "timestamp": "t"}]


class TestOob(unittest.TestCase):
    def test_callback_confirms_blind_finding(self):
        http = FakeHttp()
        # param index 0, blind_ssrf -> label p0 + "blindssrf"[:6]="blinds" = p0blinds
        client = FakeClient(hit_label="p0blinds")
        out = run(run_oob_scan("http://papa.test/fetch", ["url", "next"],
                               client=client, http=http, settle_seconds=0))
        self.assertTrue(out["available"])
        self.assertTrue(out["sent"] > 0)
        self.assertEqual(len(out["confirmed"]), 1)
        c = out["confirmed"][0]
        self.assertEqual(c["parameter"], "url")
        self.assertEqual(c["payload_class"], "blind_ssrf")
        self.assertEqual(c["protocol"], "dns")

    def test_no_callback_no_finding(self):
        out = run(run_oob_scan("http://papa.test/x", ["url"],
                               client=FakeClient(hit_label=None), http=FakeHttp(), settle_seconds=0))
        self.assertEqual(out["confirmed"], [])
        self.assertTrue(out["sent"] > 0)

    def test_unavailable_graceful(self):
        class Down:
            available = False
        out = run(run_oob_scan("http://papa.test/x", ["url"], client=Down(), http=FakeHttp()))
        self.assertFalse(out["available"])
        self.assertEqual(out["confirmed"], [])


if __name__ == "__main__":
    unittest.main()

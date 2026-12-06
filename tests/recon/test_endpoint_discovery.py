"""Endpoint discovery must not map a SPA/Next.js soft-404 (200 + 'page not found')
as a real endpoint. No network (HTTP mocked)."""

import asyncio
import unittest
from urllib.parse import urlparse

from siorf.recon.endpoint_discovery import EndpointDiscoverer

SPA_404 = b"<!doctype html><html><body>404 This page could not be found.</body></html>"


class FakeResp:
    def __init__(self, status, body=b"", headers=None):
        self.status_code = status
        self.body = body
        self.headers = headers or {}


class SpaCatchAll:
    """Every path answers 200 with the same not-found shell (like papa777)."""
    def __init__(self):
        self.requested = []

    async def get(self, url, allow_redirects=True):
        self.requested.append(urlparse(url).path)
        return FakeResp(200, SPA_404)

    async def close(self):
        pass


class SpaWithRealApi(SpaCatchAll):
    """Same SPA shell for everything except a genuine /api/v1 endpoint."""
    async def get(self, url, allow_redirects=True):
        p = urlparse(url).path
        self.requested.append(p)
        if p == "/api/v1":
            return FakeResp(200, b'{"version":1,"service":"papa"}')
        return FakeResp(200, SPA_404)


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class TestEndpointSoft404(unittest.TestCase):
    def test_spa_catch_all_maps_nothing(self):
        d = EndpointDiscoverer()
        d.http_client = SpaCatchAll()
        results = run(d.discover("http://papa/"))
        # /users and friends all return the 404 shell -> none mapped
        self.assertEqual(results, [])

    def test_genuine_endpoint_still_mapped(self):
        d = EndpointDiscoverer()
        d.http_client = SpaWithRealApi()
        results = run(d.discover("http://papa/"))
        urls = {r.url for r in results}
        self.assertIn("http://papa/api/v1", urls)
        # the soft-404 shell paths are filtered out
        self.assertNotIn("http://papa/users", urls)
        self.assertNotIn("http://papa/admin", urls)


if __name__ == "__main__":
    unittest.main()

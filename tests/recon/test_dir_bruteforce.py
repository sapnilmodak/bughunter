"""Deep directory discovery: extended wordlist on by default + recursion into
found directories, with the soft-404 filter intact. No network (HTTP mocked)."""

import asyncio
import unittest
from urllib.parse import urlparse

from siorf.recon.dir_bruteforce import DirectoryBruteforcer


class FakeResp:
    def __init__(self, status, body=b"", headers=None):
        self.status_code = status
        self.body = body
        self.headers = headers or {}


class FakeHTTP:
    """Returns 200 for a fixed set of paths, 404 otherwise (so soft-404 baselines
    stay empty and nothing is filtered)."""
    def __init__(self, hit_paths):
        self.hits = set(hit_paths)
        self.requested = []

    async def get(self, url, allow_redirects=False):
        p = urlparse(url).path
        self.requested.append(p)
        if p in self.hits:
            return FakeResp(200, b"content for " + p.encode())
        return FakeResp(404, b"not found")

    async def close(self):
        pass


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class TestDeepDirDiscovery(unittest.TestCase):
    def test_extended_default_on_and_recursion(self):
        b = DirectoryBruteforcer({"recursion_depth": 2, "max_recurse_dirs": 5})
        # /admin/ is an extended-wordlist dir; /admin/.env is a nested hit under it.
        b.http_client = FakeHTTP({"/admin/", "/admin/.env"})
        results = run(b.discover("http://target/"))
        urls = {r.url for r in results}
        self.assertIn("http://target/admin/", urls)       # extended wordlist ran by default
        self.assertIn("http://target/admin/.env", urls)    # recursion probed under the found dir
        # extended-only paths were actually requested
        self.assertIn("/actuator/health", b.http_client.requested)

    def test_extended_can_be_disabled(self):
        b = DirectoryBruteforcer({"extended_wordlist": False, "recursion_depth": 1})
        b.http_client = FakeHTTP(set())
        run(b.discover("http://target/"))
        # an extended-only path must NOT be requested when disabled
        self.assertNotIn("/actuator/health", b.http_client.requested)
        # a base-wordlist path still is
        self.assertIn("/.git/", b.http_client.requested)

    def test_external_wordlist_file(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            wl = os.path.join(d, "paths.txt")
            with open(wl, "w", encoding="utf-8") as fh:
                fh.write("# comment\n\ncustom-secret-xyz\n/another/custom\n")
            b = DirectoryBruteforcer({"wordlist_path": wl, "recursion_depth": 1})
            b.http_client = FakeHTTP({"/custom-secret-xyz"})
            results = run(b.discover("http://target/"))
            urls = {r.url for r in results}
            self.assertIn("http://target/custom-secret-xyz", urls)   # external path (leading / added) probed + hit
            self.assertIn("/another/custom", b.http_client.requested)

    def test_soft_404_filters_catch_all(self):
        # Every path 200s with identical body -> soft-404 catch-all -> all filtered.
        class AllHit(FakeHTTP):
            async def get(self, url, allow_redirects=False):
                self.requested.append(urlparse(url).path)
                return FakeResp(200, b"same page")
        b = DirectoryBruteforcer({"recursion_depth": 1})
        b.http_client = AllHit(set())
        results = run(b.discover("http://target/"))
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()

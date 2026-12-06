"""Recon browser-crawl + nuclei stages: wiring is correct with the heavy deps
mocked (no real Chromium, no real nuclei binary)."""

import asyncio
import unittest

import siorf.attack_engine.nuclei_adapter as nuclei_adapter
import siorf.discovery.browser_crawler as bc_mod
from siorf.recon.engine import ReconEngine
from siorf.recon.models import ReconResult, EndpointResult


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _FakePage:
    def __init__(self, links=None, forms=None, scripts=None):
        self.links = links or []
        self.forms = forms or []
        self.scripts = scripts or []


class _FakeCrawler:
    available = True

    def __init__(self, config=None):
        pass

    def set_scope(self, domains, paths=None, exclude_paths=None):
        pass

    async def crawl(self, start_url, max_depth=None, **kw):
        # A client-rendered route + a form only reachable after JS runs.
        return [_FakePage(
            links=["http://papa/app/dashboard", "http://evil.com/x"],
            forms=[{"action": "/api/profile/update", "method": "post"}],
            scripts=[],
        )]


class TestBrowserCrawlStage(unittest.TestCase):
    def test_js_rendered_routes_added_cross_origin_dropped(self):
        orig = bc_mod.BrowserCrawler
        bc_mod.BrowserCrawler = _FakeCrawler
        try:
            eng = ReconEngine(config={})
            result = ReconResult(target="papa")
            run(eng._browser_crawl(["http://papa/"], result))
        finally:
            bc_mod.BrowserCrawler = orig
        urls = {e.url: e.source for e in result.endpoints}
        self.assertIn("http://papa/app/dashboard", urls)
        self.assertEqual(urls["http://papa/app/dashboard"], "browser")
        self.assertIn("http://papa/api/profile/update", urls)
        self.assertNotIn("http://evil.com/x", urls)  # out-of-origin dropped

    def test_unavailable_playwright_is_safe_noop(self):
        class _Unavail(_FakeCrawler):
            available = False
        orig = bc_mod.BrowserCrawler
        bc_mod.BrowserCrawler = _Unavail
        try:
            eng = ReconEngine(config={})
            result = ReconResult(target="papa")
            run(eng._browser_crawl(["http://papa/"], result))  # must not raise
        finally:
            bc_mod.BrowserCrawler = orig
        self.assertEqual(result.endpoints, [])


class TestNucleiStage(unittest.TestCase):
    def test_findings_collected_with_target_and_safe_tags(self):
        captured = {}

        def fake_available():
            return {"available": True, "binary": "nuclei", "version": "v3"}

        def fake_scan(url, config=None):
            captured["url"] = url
            captured["config"] = config or {}
            return {"available": True, "engine": "nuclei", "findings": [
                {"rule_id": "tech-detect", "severity": "info", "matched_at": url},
            ]}

        o1, o2 = nuclei_adapter.nuclei_available, nuclei_adapter.run_nuclei_scan
        nuclei_adapter.nuclei_available = fake_available
        nuclei_adapter.run_nuclei_scan = fake_scan
        try:
            eng = ReconEngine(config={})
            findings = run(eng._run_nuclei(["http://papa/"]))
        finally:
            nuclei_adapter.nuclei_available, nuclei_adapter.run_nuclei_scan = o1, o2

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["target"], "http://papa/")
        # Non-destructive template policy was applied.
        extra = captured["config"].get("extra_args") or []
        self.assertIn("-etags", extra)
        joined = " ".join(extra)
        self.assertIn("dos", joined)
        self.assertIn("intrusive", joined)

    def test_unavailable_nuclei_is_safe_noop(self):
        o1 = nuclei_adapter.nuclei_available
        nuclei_adapter.nuclei_available = lambda: {"available": False, "reason": "no binary"}
        try:
            eng = ReconEngine(config={})
            findings = run(eng._run_nuclei(["http://papa/"]))
        finally:
            nuclei_adapter.nuclei_available = o1
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()

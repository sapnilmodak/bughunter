"""JS bundle static extraction: hidden endpoints + leaked secrets, plus the
discoverer wiring that probes JS-found paths and collects secrets. No network
(HTTP mocked)."""

import asyncio
import unittest
from urllib.parse import urlparse

from siorf.recon.js_extract import (
    extract_endpoints_from_js,
    extract_params_from_js,
    extract_secrets_from_js,
)
from siorf.recon.endpoint_discovery import EndpointDiscoverer


BUNDLE = r"""
!function(){const api={baseURL:"https://papa.example/api/v2"};
fetch("/api/internal/users");
axios.get("/api/v3/orders/"+id);
const r = await fetch(`/api/admin/reset?token=${t}`);
$.ajax({url:"/rest/v1/accounts"});
const logo = "/static/logo.png";
const GOOGLE_KEY = "AIza01234567890123456789012345678901234";
const stripe = "@@SK@@51Habcdefghijklmnopqrstuv";
const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcDEF123456789";
const placeholder_api_key = "your-api-key-here";
const real_secret = "s3cr3tP@ssw0rdZ9kQ";
""".replace("@@SK@@", "sk_" "live_")


class TestJsExtract(unittest.TestCase):
    def test_endpoints_pulled_from_bundle(self):
        paths = extract_endpoints_from_js(BUNDLE)
        self.assertIn("/api/v2", paths)           # baseURL host stripped
        self.assertIn("/api/internal/users", paths)
        self.assertIn("/api/v3/orders", paths)    # ${id} interpolation trimmed
        self.assertIn("/api/admin/reset", paths)  # query + ${t} trimmed
        self.assertIn("/rest/v1/accounts", paths)

    def test_static_asset_not_an_endpoint(self):
        paths = extract_endpoints_from_js(BUNDLE)
        self.assertNotIn("/static/logo.png", paths)

    def test_secrets_detected_and_redacted(self):
        secrets = extract_secrets_from_js(BUNDLE, source="bundle.js")
        kinds = {s.kind for s in secrets}
        self.assertIn("google_api_key", kinds)
        self.assertIn("stripe_live_secret", kinds)
        self.assertIn("jwt", kinds)
        # Full secret value must never appear in the redacted form.
        for s in secrets:
            self.assertNotIn("AIza01234567890123456789012345678901234", s.redacted)
            self.assertEqual(s.source, "bundle.js")

    def test_placeholder_not_reported(self):
        secrets = extract_secrets_from_js(BUNDLE)
        redacted_blob = " ".join(s.context + s.redacted for s in secrets)
        self.assertNotIn("your-api-key-here", redacted_blob)


PARAM_JS = r"""
fetch("/api/search?q=hello&page=2&sort_by=date");
axios.get("/api/items", {params:{category:"books", in_stock:true, limit:20}});
const p = new URLSearchParams(); p.append("session_token", t); p.set("redirect_uri", u);
const f = new FormData(); f.append("avatar", file);
function render(){ return null; }
"""


class TestParamExtract(unittest.TestCase):
    def test_params_from_query_axios_urlsearch_formdata(self):
        params = set(extract_params_from_js(PARAM_JS))
        self.assertIn("q", params)
        self.assertIn("page", params)
        self.assertIn("sort_by", params)
        self.assertIn("category", params)
        self.assertIn("in_stock", params)
        self.assertIn("limit", params)
        self.assertIn("session_token", params)
        self.assertIn("redirect_uri", params)
        self.assertIn("avatar", params)

    def test_framework_noise_filtered(self):
        params = set(extract_params_from_js(PARAM_JS))
        for noise in ("function", "return", "null", "const"):
            self.assertNotIn(noise, params)


# --- discoverer wiring (mocked HTTP) --------------------------------------- #

SPA_404 = b"<!doctype html><html><body>404 This page could not be found.</body></html>"
HOME = b"""<!doctype html><html><head>
<script src="/_next/static/app.js"></script>
<script src="https://cdn.other.com/vendor.js"></script>
</head><body>SPA</body></html>"""
JS = b"""fetch("/api/hidden/flag");const k="AIza01234567890123456789012345678901234";"""


class FakeResp:
    def __init__(self, status, body=b""):
        self.status_code = status
        self.body = body
        self.headers = {}


class SpaWithBundle:
    """Homepage lists a JS bundle; the bundle hides /api/hidden/flag + a key.
    Every other path returns the SPA soft-404 shell."""
    def __init__(self):
        self.requested = []

    async def get(self, url, allow_redirects=True):
        p = urlparse(url).path
        self.requested.append(p)
        if p in ("/", ""):
            return FakeResp(200, HOME)
        if p == "/_next/static/app.js":
            return FakeResp(200, JS)
        if p == "/api/hidden/flag":
            return FakeResp(200, b'{"flag":"ok"}')
        return FakeResp(200, SPA_404)

    async def close(self):
        pass


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class TestDiscovererJsWiring(unittest.TestCase):
    def test_js_hidden_endpoint_mapped_and_secret_collected(self):
        d = EndpointDiscoverer()
        d.http_client = SpaWithBundle()
        results = run(d.discover("http://papa/"))
        urls = {r.url for r in results}
        self.assertIn("http://papa/api/hidden/flag", urls)
        # found via the bundle, tagged accordingly
        src = {r.url: r.source for r in results}
        self.assertEqual(src["http://papa/api/hidden/flag"], "js-bundle")
        # secret leaked in the bundle was captured (redacted)
        self.assertTrue(any(s.kind == "google_api_key" for s in d.secrets))

    def test_cross_origin_bundle_not_fetched(self):
        d = EndpointDiscoverer()
        client = SpaWithBundle()
        d.http_client = client
        run(d.discover("http://papa/"))
        self.assertNotIn("/vendor.js", [urlparse("http://x" + p).path for p in client.requested])


if __name__ == "__main__":
    unittest.main()

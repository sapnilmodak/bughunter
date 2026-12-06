"""
Endpoint Discoverer - Finds API endpoints via a common-path wordlist plus a
lightweight same-origin crawl of the homepage (regex-based href/src/fetch
extraction, not a full headless crawler).
"""

import asyncio
import re
import secrets
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from siorf.recon.dir_bruteforce import _fingerprint, _same_page
from siorf.recon.js_extract import (
    LeakedSecret,
    extract_endpoints_from_js,
    extract_params_from_js,
    extract_secrets_from_js,
)
from siorf.recon.models import EndpointResult
from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3", "/api/docs", "/api/swagger",
    "/swagger.json", "/swagger-ui.html", "/openapi.json", "/graphql",
    "/graphiql", "/.well-known/openid-configuration", "/.well-known/security.txt",
    "/rest", "/rest/v1", "/v1", "/v2", "/health", "/healthz", "/status",
    "/metrics", "/actuator", "/actuator/health", "/api/health", "/api/status",
    "/api/users", "/api/user", "/api/login", "/api/auth", "/api/token",
]

_EXTENDED_API_PATHS = [
    "/api/v4", "/api/internal", "/api/private", "/api/public", "/api/mobile",
    "/api/admin", "/api/search", "/api/products", "/api/items", "/api/orders",
    "/api/cart", "/api/payments", "/api/upload", "/api/uploads", "/api/files",
    "/api/profile", "/api/account", "/api/accounts", "/api/session",
    "/api/sessions", "/api/register", "/api/signup", "/api/logout",
    "/api/password", "/api/password/reset", "/api/reset-password",
    "/api/config", "/api/settings", "/api/debug", "/api/test", "/api/dev",
    "/api/graphql", "/api/rest", "/api/docs.json", "/api/openapi.json",
    "/docs", "/swagger", "/swagger-ui", "/swagger-ui/", "/swagger/v1/swagger.json",
    "/openapi.yaml", "/openapi.yml", "/api-docs", "/api-docs/", "/redoc",
    "/wp-json", "/wp-json/wp/v2/users", "/xmlrpc.php", "/jsonrpc",
    "/rpc", "/rpc/v1", "/oauth/token", "/oauth/authorize", "/sso",
    "/login", "/signin", "/signup", "/register", "/logout", "/auth",
    "/token", "/session", "/sessions", "/users", "/user", "/admin",
    "/server-status", "/server-info", "/debug", "/debug/vars",
]

_LINK_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FETCH_RE = re.compile(r"""fetch\(\s*["']([^"']+)["']""", re.IGNORECASE)
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

# Caps so a hostile/huge SPA cannot make a recon run hang or balloon memory.
_MAX_JS_BUNDLES = 20
_MAX_JS_BYTES = 3 * 1024 * 1024  # 3 MB per bundle


class EndpointDiscoverer:
    """Probes common API paths and crawls the homepage for same-origin links."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.concurrency = int(self.config.get("subdomain_concurrency", 20))
        self.http_client = HTTPClient(config={"timeout": 10.0, "max_retries": 1})
        # Leaked secrets found while parsing this origin's JS bundles. The engine
        # reads this after discover() and attaches it to the ReconResult.
        self.secrets: List[LeakedSecret] = []
        # Request parameter names mined from the JS bundles (0 extra requests).
        self.parameters: List[str] = []

    async def discover(self, base_url: str) -> List[EndpointResult]:
        results: List[EndpointResult] = []
        fingerprints: Dict[str, Tuple[int, str, str]] = {}
        semaphore = asyncio.Semaphore(self.concurrency)

        async def probe(path: str, source: str) -> None:
            async with semaphore:
                url = urljoin(base_url, path)
                try:
                    response = await self.http_client.get(url, allow_redirects=False)
                except Exception:
                    return
                # A hard 404 is obviously not an endpoint. A SPA/Next.js app
                # answers 200 for unknown routes with a "page not found" shell,
                # so status alone is not enough — fingerprint it and drop below
                # anything that matches the soft-404 baseline.
                if response.status_code == 404:
                    return
                fingerprints[url] = _fingerprint(response, url)
                results.append(EndpointResult(
                    url=url,
                    method="GET",
                    status_code=response.status_code,
                    content_length=len(response.body or b""),
                    source=source,
                ))

        paths = list(_API_PATHS)
        # Extended API wordlist runs by default now; soft-404 filtering below
        # keeps a SPA catch-all from turning every path into a false hit.
        if self.config.get("extended_wordlist", True) or self.config.get("hidden_api_discovery", False):
            paths.extend(p for p in _EXTENDED_API_PATHS if p not in paths)

        baselines = await self._soft_404_baselines(base_url)

        await asyncio.gather(*(probe(p, "wordlist") for p in paths))
        crawled_paths, script_urls = await self._crawl_homepage(base_url)
        await asyncio.gather(*(probe(p, "crawl") for p in crawled_paths))

        # Deep SPA discovery: pull hidden endpoints and leaked secrets out of the
        # site's own JS bundles. This is what finds the real API surface of a
        # React/Next/Vue app whose homepage HTML reveals nothing.
        if self.config.get("js_bundle_analysis", True) and script_urls:
            js_paths = await self._scan_js_bundles(base_url, script_urls)
            await asyncio.gather(*(probe(p, "js-bundle") for p in js_paths))

        await self.http_client.close()
        # Drop hits whose page is indistinguishable from the server's answer for
        # a path that cannot exist (soft-404 / SPA fallback).
        return [
            hit for hit in results
            if not any(_same_page(fingerprints[hit.url], b) for b in baselines)
        ]

    async def _soft_404_baselines(self, base_url: str) -> List[Tuple[int, str, str]]:
        """Fingerprints of the server's response to paths that cannot exist, so a
        SPA/catch-all that 200s everything (e.g. Next.js 'This page could not be
        found') is detected and its hits are dropped. Probes a plain, an /api/ and
        a dotted path since they often differ."""
        token = secrets.token_hex(8)
        baselines: List[Tuple[int, str, str]] = []
        for path in (f"/siorf-{token}", f"/api/siorf-{token}", f"/siorf-{token}.json"):
            url = urljoin(base_url, path)
            try:
                response = await self.http_client.get(url, allow_redirects=False)
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Endpoint soft-404 baseline failed for {url}: {exc}")
                continue
            if response.status_code != 404:
                baselines.append(_fingerprint(response, url))
        return baselines

    async def _crawl_homepage(self, base_url: str) -> Tuple[Set[str], List[str]]:
        """Return (api-ish paths in the HTML, same-origin <script src> URLs)."""
        try:
            response = await self.http_client.get(base_url)
            if response.status_code >= 400 or not response.body:
                return set(), []
            html = response.body.decode("utf-8", errors="ignore")
        except Exception:
            return set(), []

        origin = urlparse(base_url)
        found: Set[str] = set()
        for match in _LINK_RE.findall(html) + _FETCH_RE.findall(html):
            parsed = urlparse(match)
            if parsed.netloc and parsed.netloc != origin.netloc:
                continue
            path = parsed.path
            if path and path not in ("/",) and "/api" in path.lower():
                found.add(path)

        scripts: List[str] = []
        seen_scripts: Set[str] = set()
        for src in _SCRIPT_SRC_RE.findall(html):
            abs_url = urljoin(base_url, src)
            parsed = urlparse(abs_url)
            if parsed.netloc != origin.netloc:
                continue  # only fetch same-origin bundles
            if not parsed.path.lower().endswith(".js"):
                continue
            if abs_url not in seen_scripts:
                seen_scripts.add(abs_url)
                scripts.append(abs_url)
        return found, scripts[:_MAX_JS_BUNDLES]

    async def _scan_js_bundles(self, base_url: str, script_urls: List[str]) -> Set[str]:
        """Fetch same-origin JS bundles, extract hidden endpoints + leaked
        secrets. Populates self.secrets; returns the extra paths to probe."""
        origin = urlparse(base_url)
        paths: Set[str] = set()
        sem = asyncio.Semaphore(min(self.concurrency, 8))
        secret_scan = self.config.get("js_secret_scan", True)

        async def fetch_one(url: str) -> None:
            async with sem:
                try:
                    response = await self.http_client.get(url, allow_redirects=True)
                except Exception:
                    return
                if response.status_code >= 400 or not response.body:
                    return
                body = response.body[:_MAX_JS_BYTES]
                text = body.decode("utf-8", errors="ignore")
            for p in extract_endpoints_from_js(text):
                parsed = urlparse(urljoin(base_url, p))
                if parsed.netloc and parsed.netloc != origin.netloc:
                    continue
                if parsed.path and parsed.path != "/":
                    paths.add(parsed.path)
            if secret_scan:
                for sec in extract_secrets_from_js(text, source=url):
                    self.secrets.append(sec)
            if self.config.get("param_discovery", True):
                self.parameters.extend(extract_params_from_js(text))

        await asyncio.gather(*(fetch_one(u) for u in script_urls))
        # De-duplicate secrets across bundles by (kind, redacted).
        deduped: Dict[Tuple[str, str], LeakedSecret] = {}
        for s in self.secrets:
            deduped.setdefault((s.kind, s.redacted), s)
        self.secrets = list(deduped.values())
        # De-duplicate parameter names, preserving first-seen order.
        self.parameters = list(dict.fromkeys(self.parameters))
        return paths

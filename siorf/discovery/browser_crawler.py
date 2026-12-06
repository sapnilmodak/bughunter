"""
Browser Crawler - real headless-browser (Playwright) BFS crawler.

HTMLCrawler (html_crawler.py) fetches raw HTML over HTTP and regex/DOM-parses
the static markup - it never runs JavaScript, so client-side-rendered routes
(React/Vue/Angular SPAs that inject links via JS after load) and any content
gated behind a JS-driven auth check are invisible to it. This module closes
that gap by loading each page in real headless Chromium, waiting for the
rendered DOM, and extracting same-origin links/forms from that rendered DOM
instead of the raw response body.

Returns the same CrawledPage shape HTMLCrawler.crawl() returns, so it is a
drop-in alternative wherever HTMLCrawler is used - orchestrator._run_discovery
picks one or the other based on discovery_config["browser_crawl_enabled"];
everything downstream (JS analyzer, endpoint_data assembly, surface_mapper)
is unchanged either way.

Optional, soft dependency: degrades cleanly (returns just the start URL as a
single page) if the `playwright` package or its browser binaries aren't
installed, mirroring siorf/attack_engine/dom_xss_verifier.py's pattern.
"""

import asyncio
import re
from collections import deque
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

from siorf.discovery.html_crawler import CrawledPage
from siorf.utils.helpers import Helpers
from siorf.utils.logger import Logger

# Link text / URL fragments that must never be followed during an
# authenticated crawl - clicking them would end the session the crawler is
# supposed to be testing with, and destructive-method forms (delete/destroy
# actions) must never be auto-submitted just because a crawler found them.
_LOGOUT_PATTERNS = re.compile(r"log[\s_-]?out|sign[\s_-]?out|/logout|/signout", re.IGNORECASE)
_DESTRUCTIVE_FORM_PATTERNS = re.compile(r"delete|destroy|remove|deactivate|terminate", re.IGNORECASE)
_CSRF_FIELD_PATTERNS = re.compile(r"csrf|xsrf|anti[-_]?forgery|request[-_]?verification[-_]?token", re.IGNORECASE)


class BrowserCrawler:
    """Async BFS crawler that renders each page in headless Chromium via Playwright."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        browser_config = self.config.get("browser_crawl", {})
        self.headless = bool(browser_config.get("headless", True))
        self.timeout_ms = int(browser_config.get("timeout_ms", 15000))
        # Browser crawling is far more expensive per-page than HTTP crawling
        # (a real render + JS execution vs. one HTTP fetch) - default caps
        # are intentionally much lower than HTMLCrawler's, not shared with it.
        self.max_pages = int(browser_config.get("max_pages", 40))
        self.max_depth_default = int(browser_config.get("max_depth", 3))
        self.avoid_logout = bool(browser_config.get("avoid_logout_patterns", True))
        self.block_destructive_forms = bool(browser_config.get("block_destructive_methods", True))

        from siorf.utils.scope_validator import ScopeValidator
        scope_config = self.config.get("scope", {})
        self.scope_validator = ScopeValidator(config={"scope": scope_config}) if scope_config else None

        self.visited_urls: Set[str] = set()
        self.crawled_pages: List[CrawledPage] = []

        self.available = False
        try:
            from playwright.async_api import async_playwright
            self.async_playwright = async_playwright
            self.available = True
        except ImportError:
            self.async_playwright = None
            self.logger.warning(
                "BrowserCrawler requested but playwright is not installed/provisioned; "
                "falling back to a single-page result for the start URL."
            )
        self.coverage_report: Dict[str, Any] = self._new_coverage_report()

    @staticmethod
    def playwright_available() -> bool:
        """Cheap availability check callers can use to decide a
        browser_crawl_enabled default *before* constructing a full
        BrowserCrawler (e.g. controller/orchestrator.py choosing whether to
        default JS-rendered crawling on) - same import this class's own
        __init__ already probes, just without needing an instance."""
        try:
            import playwright.async_api  # noqa: F401
            return True
        except ImportError:
            return False

    def set_scope(self, domains: List[str], paths: Optional[List[str]] = None, exclude_paths: Optional[List[str]] = None) -> None:
        if not self.scope_validator:
            from siorf.utils.scope_validator import ScopeValidator
            self.scope_validator = ScopeValidator()
        for domain in domains:
            self.scope_validator.add_domain(domain)
        for path in paths or []:
            self.scope_validator.add_path(path)
        for path in exclude_paths or []:
            self.scope_validator.add_exclusion(path)

    async def crawl(
        self,
        start_url: str,
        max_depth: Optional[Any] = None,
        session_id: Optional[str] = None,
        storage_state: Optional[Dict[str, Any]] = None,
    ) -> List[CrawledPage]:
        """
        BFS-crawl start_url with a real browser. `storage_state` is an
        optional Playwright storage_state dict (cookies + localStorage) -
        pass the output of BrowserAuthHandler.run_login_flow() here to crawl
        an already-authenticated session instead of starting a fresh one.
        """
        self.visited_urls.clear()
        self.crawled_pages.clear()
        self.coverage_report = self._new_coverage_report(start_url)

        if not self.available:
            self.crawled_pages.append(CrawledPage(
                url=start_url, depth=0, status_code=0, links=[], forms=[], scripts=[], title=None,
            ))
            self.coverage_report["playwright_available"] = False
            self.coverage_report["pages_crawled"] = 1
            return self.crawled_pages

        self.coverage_report["authenticated"] = bool(storage_state)
        depth_limit = self.max_depth_default
        if isinstance(max_depth, int):
            depth_limit = max_depth
        elif isinstance(max_depth, str) and max_depth.isdigit():
            depth_limit = int(max_depth)

        base_domain = urlparse(start_url).netloc
        queue = deque([(start_url, 0)])
        self.visited_urls.add(Helpers.normalize_url(start_url))

        try:
            async with self.async_playwright() as pw:
                browser = await pw.chromium.launch(headless=self.headless)
                try:
                    context = await browser.new_context(storage_state=storage_state)
                    try:
                        while queue and len(self.crawled_pages) < self.max_pages:
                            current_url, depth = queue.popleft()
                            if depth > depth_limit:
                                continue

                            page_result = await self._crawl_page(context, current_url, depth)
                            if page_result is None:
                                continue
                            self.crawled_pages.append(page_result)

                            for link in page_result.links:
                                normalized_link = Helpers.normalize_url(link)
                                if normalized_link in self.visited_urls:
                                    continue
                                if not self._is_in_scope(link, base_domain):
                                    continue
                                self.visited_urls.add(normalized_link)
                                queue.append((link, depth + 1))
                    finally:
                        await context.close()
                finally:
                    await browser.close()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Browser crawl failed for {start_url}: {exc}")
            if not self.crawled_pages:
                self.crawled_pages.append(CrawledPage(
                    url=start_url, depth=0, status_code=0, links=[], forms=[], scripts=[], title=None,
                ))

        self.logger.info(f"Browser crawl completed: {len(self.crawled_pages)} page(s) rendered")
        self._finalize_coverage_report()
        return self.crawled_pages

    async def _crawl_page(self, context, url: str, depth: int) -> Optional[CrawledPage]:
        page = await context.new_page()
        browser_api_calls: List[Dict[str, Any]] = []

        def _capture_request(request) -> None:
            try:
                resource_type = request.resource_type
                req_url = request.url
            except Exception:
                return
            if resource_type in {"xhr", "fetch"} and self._is_in_scope(req_url, urlparse(url).netloc):
                browser_api_calls.append({
                    "url": req_url,
                    "method": getattr(request, "method", "GET"),
                    "resource_type": resource_type,
                })

        try:
            page.on("request", _capture_request)
        except Exception:
            pass

        try:
            self.coverage_report["pages_attempted"] += 1
            response = await page.goto(url, timeout=self.timeout_ms, wait_until="networkidle")
            status_code = response.status if response else 0
            if status_code and status_code >= 400:
                self._record_auth_loss(url, status_code)
                return None

            title = await page.title()
            current_url = getattr(page, "url", url)
            if self.coverage_report.get("authenticated") and self._looks_like_auth_loss(current_url, title):
                self.coverage_report["auth_loss_detected"] = True
                self.coverage_report["session_expiry_detected"] = True
                self.coverage_report["auth_loss_urls"].append(current_url)

            # Extract same-origin anchors from the *rendered* DOM (post-JS),
            # not the raw HTML - this is the entire point of using a browser.
            anchors = await page.eval_on_selector_all(
                "a[href]", "els => els.map(e => ({href: e.href, text: (e.textContent || '').trim()}))"
            )
            links: List[str] = []
            for anchor in anchors:
                href = anchor.get("href")
                text = anchor.get("text", "")
                if not href or href.startswith(("javascript:", "mailto:", "tel:")):
                    continue
                if self.avoid_logout and (_LOGOUT_PATTERNS.search(text) or _LOGOUT_PATTERNS.search(href)):
                    self.coverage_report["skipped_logout_links"] += 1
                    continue
                links.append(href)

            # Extract forms, tagging each with its inferred destructiveness
            # so downstream attack engines can choose to skip auto-submitting
            # a delete/destroy-looking form the same way this crawler does.
            raw_forms = await page.eval_on_selector_all(
                "form",
                """els => els.map(f => ({
                    action: f.action || '',
                    method: (f.method || 'get').toUpperCase(),
                    inputs: Array.from(f.querySelectorAll('input,textarea,select')).map(i => ({
                        name: i.name || '', type: i.type || 'text'
                    }))
                }))""",
            )
            forms: List[Dict[str, Any]] = []
            for form in raw_forms:
                self.coverage_report["forms_discovered"] += 1
                action = form.get("action") or url
                label_text = f"{action} {form.get('method', '')}"
                if self.block_destructive_forms and _DESTRUCTIVE_FORM_PATTERNS.search(label_text):
                    self.coverage_report["skipped_destructive_forms"] += 1
                    continue
                # Kept as {"name","type"} dicts (not flattened to bare name
                # strings) so consumers that need to tell a password field
                # from a text field - e.g. login_form_locator.py's
                # auto-detection scoring - can do so without a second DOM
                # query. Callers that only want names (p0_handlers.py) already
                # unwrap defensively (isinstance(f, str) else f.get("name")),
                # so this is a backward-compatible superset, not a shape change.
                forms.append({
                    "action": urljoin(url, action),
                    "method": form.get("method", "GET"),
                    "inputs": [
                        {"name": i.get("name", ""), "type": i.get("type") or "text"}
                        for i in form.get("inputs", [])
                        if i.get("name")
                    ],
                })

            self._record_action_inventory(url, forms)
            self._record_csrf_fields(url, forms)
            self._record_crawl_graph(url, links)

            # SPA API calls: any XHR/fetch this page issued while rendering,
            # captured the same way passive proxy-capture discovers traffic
            # SIORF never generated itself (orchestrator._collect_proxy_capture_endpoints) -
            # these are the endpoints a pure-HTTP crawler can never see since
            # they're only triggered by client-side JS, not present in markup.
            scripts = await page.eval_on_selector_all(
                "script[src]", "els => els.map(e => e.src).filter(Boolean)"
            )
            self._record_browser_api_calls(browser_api_calls)

            return CrawledPage(
                url=url, depth=depth, status_code=status_code or 200,
                links=links, forms=forms, scripts=scripts, title=title,
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Error rendering {url}: {exc}")
            return None
        finally:
            await page.close()

    def _is_in_scope(self, url: str, base_domain: str) -> bool:
        if self.scope_validator:
            return self.scope_validator.is_allowed(url)
        try:
            parsed = urlparse(url)
            if parsed.netloc:
                return parsed.netloc.endswith(f".{base_domain}") or parsed.netloc == base_domain
            return True
        except Exception:
            return False

    def _new_coverage_report(self, start_url: Optional[str] = None) -> Dict[str, Any]:
        return {
            "mode": "browser",
            "start_url": start_url,
            "playwright_available": self.available,
            "authenticated": False,
            "pages_attempted": 0,
            "pages_crawled": 0,
            "unique_urls_seen": 0,
            "links_discovered": 0,
            "forms_discovered": 0,
            "form_actions": [],
            "browser_api_calls": [],
            "browser_api_call_count": 0,
            "csrf_token_fields": [],
            "csrf_token_field_count": 0,
            "crawl_graph": {"nodes": [], "edges": []},
            "skipped_logout_links": 0,
            "skipped_destructive_forms": 0,
            "auth_loss_detected": False,
            "session_expiry_detected": False,
            "auth_loss_urls": [],
        }

    def _record_action_inventory(self, page_url: str, forms: List[Dict[str, Any]]) -> None:
        seen = {
            (item.get("action"), item.get("method"))
            for item in self.coverage_report.get("form_actions", [])
        }
        for form in forms:
            action = form.get("action") or page_url
            method = str(form.get("method", "GET")).upper()
            key = (action, method)
            if key in seen:
                continue
            seen.add(key)
            self.coverage_report["form_actions"].append({
                "page": page_url,
                "action": action,
                "method": method,
                "inputs": [
                    inp.get("name")
                    for inp in form.get("inputs", [])
                    if isinstance(inp, dict) and inp.get("name")
                ],
            })

    def _record_browser_api_calls(self, calls: List[Dict[str, Any]]) -> None:
        existing = {
            (item.get("url"), item.get("method"))
            for item in self.coverage_report.get("browser_api_calls", [])
        }
        for call in calls:
            key = (call.get("url"), call.get("method"))
            if key in existing:
                continue
            existing.add(key)
            self.coverage_report["browser_api_calls"].append(call)
        self.coverage_report["browser_api_call_count"] = len(self.coverage_report["browser_api_calls"])

    def _record_csrf_fields(self, page_url: str, forms: List[Dict[str, Any]]) -> None:
        seen = {
            (item.get("page"), item.get("action"), item.get("field"))
            for item in self.coverage_report.get("csrf_token_fields", [])
        }
        for form in forms:
            action = form.get("action") or page_url
            for inp in form.get("inputs", []) or []:
                if not isinstance(inp, dict):
                    continue
                name = str(inp.get("name") or "")
                if not name or not _CSRF_FIELD_PATTERNS.search(name):
                    continue
                key = (page_url, action, name)
                if key in seen:
                    continue
                seen.add(key)
                self.coverage_report["csrf_token_fields"].append({
                    "page": page_url,
                    "action": action,
                    "field": name,
                    "type": inp.get("type") or "hidden",
                })
        self.coverage_report["csrf_token_field_count"] = len(self.coverage_report["csrf_token_fields"])

    def _record_crawl_graph(self, page_url: str, links: List[str]) -> None:
        graph = self.coverage_report.setdefault("crawl_graph", {"nodes": [], "edges": []})
        nodes = {item.get("url") for item in graph.get("nodes", [])}
        edges = {(item.get("from"), item.get("to")) for item in graph.get("edges", [])}
        if page_url not in nodes:
            graph["nodes"].append({"url": page_url})
            nodes.add(page_url)
        for link in links:
            if link not in nodes:
                graph["nodes"].append({"url": link})
                nodes.add(link)
            edge = (page_url, link)
            if edge not in edges:
                graph["edges"].append({"from": page_url, "to": link})
                edges.add(edge)

    def _record_auth_loss(self, url: str, status_code: int) -> None:
        if self.coverage_report.get("authenticated") and status_code in {401, 403}:
            self.coverage_report["auth_loss_detected"] = True
            self.coverage_report["session_expiry_detected"] = True
            self.coverage_report["auth_loss_urls"].append(url)

    def _looks_like_auth_loss(self, current_url: str, title: Optional[str]) -> bool:
        text = f"{current_url} {title or ''}"
        return bool(re.search(r"login|signin|sign-in|auth|access", text, re.IGNORECASE))

    def _finalize_coverage_report(self) -> None:
        self.coverage_report["pages_crawled"] = len(self.crawled_pages)
        self.coverage_report["unique_urls_seen"] = len(self.visited_urls)
        self.coverage_report["links_discovered"] = sum(len(page.links) for page in self.crawled_pages)
        self.coverage_report["browser_api_call_count"] = len(self.coverage_report["browser_api_calls"])
        self.coverage_report["csrf_token_field_count"] = len(self.coverage_report["csrf_token_fields"])
        self.coverage_report["auth_loss_urls"] = sorted(set(self.coverage_report["auth_loss_urls"]))

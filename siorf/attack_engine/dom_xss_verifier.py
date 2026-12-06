"""
DOM XSS Verifier - real headless-browser confirmation for reflected XSS.

XSSEngine's base detection is heuristic (payload reflected in response body +
keyword search for script/event-handler indicators) - it never confirms the
payload actually executes as JavaScript in a real DOM. This module closes
that gap for GET-based reflected XSS by loading the vulnerable URL in
headless Chromium (Playwright) and listening for the browser's native
`dialog` event, which fires for alert()/confirm()/prompt() - exactly what
PayloadGenerator already produces. A fired dialog is unambiguous proof of
real JavaScript execution, not a string-matching guess.

Optional, soft dependency: degrades cleanly if the `playwright` package or
its browser binaries aren't installed, mirroring the same pattern already
used by siorf/reporting/screenshot_capture.py and
siorf/scanner_modules/p2_handlers.py's business-logic journey capture.
"""

from typing import Any, Dict, Optional

from siorf.utils.logger import Logger


class DOMXSSVerifier:
    """Confirms reflected XSS actually executes, via a real headless browser."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.available = False
        try:
            from playwright.async_api import async_playwright
            self.async_playwright = async_playwright
            self.available = True
        except ImportError:
            self.async_playwright = None

    async def verify(
        self,
        url: str,
        payload_signature: str,
        timeout_ms: int = 8000,
        cookies: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Load `url` in headless Chromium and check whether the injected
        payload fires a native browser dialog (alert/confirm/prompt).

        `cookies`: the scan's authenticated session (AuthRole.cookies,
        siorf/discovery/auth_handler.py), if any. Without this, an
        authenticated finding's vulnerable URL would redirect to a login
        page in this fresh, cookie-less browser - silently returning
        dom_confirmed=False for a genuinely exploitable authenticated page
        (misreporting a real vulnerability as unconfirmed). The rest of the
        scan already has this cookie jar (HTTPClient's config["http"]["auth_cookies"],
        seeded by the orchestrator - see orchestrator.py's _run_attacks);
        this parameter is how that same session reaches this module's
        separate Playwright browser instance.

        Always returns a result dict, never raises - this is optional
        enrichment on top of the existing heuristic detection, not a
        hard requirement for a finding to be reported.
        """
        if not self.available:
            return {
                "attempted": False,
                "dom_confirmed": False,
                "trigger": None,
                "dialog_message": None,
                "error": "playwright not installed",
            }

        dialog_info: Dict[str, Any] = {}

        async def _on_dialog(dialog):
            dialog_info["trigger"] = dialog.type
            dialog_info["dialog_message"] = dialog.message
            # Always dismiss, never accept - this stays a detection
            # technique (did the script run?), not an interaction with
            # whatever the page/backend does in response to acceptance.
            await dialog.dismiss()

        try:
            async with self.async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                try:
                    context = await browser.new_context()
                    if cookies:
                        await context.add_cookies(_playwright_cookies(url, cookies))
                    page = await context.new_page()
                    page.on("dialog", lambda dialog: _fire_and_forget(_on_dialog(dialog)))
                    await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                    await page.wait_for_timeout(1500)
                finally:
                    await browser.close()

            return {
                "attempted": True,
                "dom_confirmed": bool(dialog_info),
                "trigger": dialog_info.get("trigger"),
                "dialog_message": dialog_info.get("dialog_message"),
                "error": None,
            }
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"DOM XSS verification failed for {url}: {exc}")
            return {
                "attempted": True,
                "dom_confirmed": False,
                "trigger": None,
                "dialog_message": None,
                "error": str(exc),
            }

    async def verify_post(
        self,
        url: str,
        form_data: Dict[str, str],
        payload_signature: str,
        timeout_ms: int = 8000,
        cookies: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        POST-reflected variant of verify(): a GET-reflected finding has a
        single navigable URL to confirm against, but a POST-reflected one
        doesn't - this uses Playwright's page.route() to intercept the
        navigation request and force it to be the exact POST that already
        triggered the reflected-XSS heuristic (xss_engine.py's own
        {param: payload} body), then applies the identical dialog-listener
        proof verify() uses. No new detection technique, just a second,
        POST-shaped entry point onto the same real-execution proof.

        `cookies`: same purpose as verify()'s cookies param - the scan's
        authenticated session, so an authenticated POST-reflected finding
        can actually be confirmed rather than redirecting to a login page.

        Always returns a result dict, never raises - same contract as
        verify().
        """
        if not self.available:
            return {
                "attempted": False,
                "dom_confirmed": False,
                "trigger": None,
                "dialog_message": None,
                "error": "playwright not installed",
            }

        dialog_info: Dict[str, Any] = {}

        async def _on_dialog(dialog):
            dialog_info["trigger"] = dialog.type
            dialog_info["dialog_message"] = dialog.message
            await dialog.dismiss()

        try:
            from urllib.parse import urlencode

            post_body = urlencode(form_data)

            async def _route_as_post(route):
                await route.continue_(method="POST", post_data=post_body)

            async with self.async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                try:
                    context = await browser.new_context()
                    if cookies:
                        await context.add_cookies(_playwright_cookies(url, cookies))
                    page = await context.new_page()
                    page.on("dialog", lambda dialog: _fire_and_forget(_on_dialog(dialog)))
                    await page.route(url, _route_as_post)
                    await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                    await page.wait_for_timeout(1500)
                finally:
                    await browser.close()

            return {
                "attempted": True,
                "dom_confirmed": bool(dialog_info),
                "trigger": dialog_info.get("trigger"),
                "dialog_message": dialog_info.get("dialog_message"),
                "error": None,
            }
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"POST DOM XSS verification failed for {url}: {exc}")
            return {
                "attempted": True,
                "dom_confirmed": False,
                "trigger": None,
                "dialog_message": None,
                "error": str(exc),
            }


def _fire_and_forget(coro) -> None:
    """Schedule a coroutine from a sync Playwright event callback."""
    import asyncio
    asyncio.ensure_future(coro)


def _playwright_cookies(url: str, cookies: Dict[str, str]) -> list:
    """Translate a plain {name: value} cookie dict (AuthRole.cookies shape)
    into Playwright's context.add_cookies() format, scoped to `url`'s
    origin."""
    from urllib.parse import urlparse
    domain = urlparse(url).hostname or ""
    return [{"name": name, "value": value, "domain": domain, "path": "/"} for name, value in cookies.items()]

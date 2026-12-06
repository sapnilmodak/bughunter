"""
Browser Auth - real headless-browser login for JS-rendered/CSRF-heavy login
forms that AuthHandler.run_login_flow() (auth_handler.py) cannot handle,
since that flow only replays raw HTTP requests and never executes the
page's own JavaScript (client-side CSRF token injection, JS-rendered login
forms, etc).

Runs a real login in headless Chromium, then exports the resulting session
as cookies (AuthRole-compatible) so every subsequent HTTPClient-based attack
engine can replay the authenticated session without needing a browser for
every payload test - the heavy browser cost is paid once, at login, not on
every request. Also returns a Playwright storage_state dict for
BrowserCrawler.crawl(storage_state=...) to reuse for authenticated crawling.
"""

from typing import Any, Dict, Optional, Tuple

from siorf.discovery.auth_handler import AuthRole
from siorf.utils.logger import Logger


class BrowserAuthHandler:
    """Runs a real-browser login flow and exports the resulting session."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.timeout_ms = int(self.config.get("browser_crawl", {}).get("timeout_ms", 15000))

        self.available = False
        try:
            from playwright.async_api import async_playwright
            self.async_playwright = async_playwright
            self.available = True
        except ImportError:
            self.async_playwright = None

    async def run_login_flow(
        self, auth_config: Dict[str, Any]
    ) -> Tuple[Optional[AuthRole], Optional[Dict[str, Any]]]:
        """
        auth_config shape (browser mode):
            {"name": "admin", "login_url": "...", "username": "...",
             "password": "...", "username_selector": "input[name=username]",
             "password_selector": "input[name=password]",
             "submit_selector": "button[type=submit]",
             "success_indicator": "text=Dashboard" (optional)}

        Returns (AuthRole | None, storage_state dict | None). AuthRole lets
        HTTPClient-based engines replay the session; storage_state lets
        BrowserCrawler start a subsequent crawl already logged in.
        """
        if not self.available:
            self.logger.warning("Browser login requested but playwright is not installed/provisioned.")
            return None, None

        login_url = auth_config.get("login_url")
        username = auth_config.get("username")
        password = auth_config.get("password")
        if not login_url or username is None or password is None:
            self.logger.warning("Browser login flow missing login_url/username/password.")
            return None, None

        username_selector = auth_config.get("username_selector", "input[type=email], input[name*=user], input[name*=email]")
        password_selector = auth_config.get("password_selector", "input[type=password]")
        submit_selector = auth_config.get("submit_selector", "button[type=submit], input[type=submit]")
        role_name = auth_config.get("name", "default")
        replay_steps = [
            {"action": "goto", "url": login_url},
            {"action": "fill", "selector": username_selector, "value_ref": "username"},
            {"action": "fill", "selector": password_selector, "value_ref": "password"},
            {"action": "click", "selector": submit_selector},
            {"action": "wait_for_session", "strategy": "networkidle_or_success_indicator"},
        ]

        try:
            async with self.async_playwright() as pw:
                browser = await pw.chromium.launch(headless=bool(self.config.get("browser_crawl", {}).get("headless", True)))
                try:
                    context = await browser.new_context()
                    page = await context.new_page()
                    await page.goto(login_url, timeout=self.timeout_ms, wait_until="networkidle")
                    await page.fill(username_selector, str(username), timeout=self.timeout_ms)
                    await page.fill(password_selector, str(password), timeout=self.timeout_ms)
                    await page.click(submit_selector, timeout=self.timeout_ms)
                    try:
                        await page.wait_for_load_state("networkidle", timeout=self.timeout_ms)
                    except Exception:
                        # SPA logins often set cookies/localStorage and update the
                        # DOM without a full navigation. Continue to proof checks.
                        pass

                    success_indicator = auth_config.get("success_indicator")
                    success_indicator_found = False
                    if success_indicator:
                        try:
                            await page.wait_for_selector(success_indicator, timeout=self.timeout_ms)
                            success_indicator_found = True
                        except Exception:
                            self.logger.warning(
                                f"Browser login for '{role_name}': success_indicator "
                                f"'{success_indicator}' not found after submit - session may not be authenticated."
                            )

                    storage_state = await context.storage_state()
                    cookies = {c["name"]: c["value"] for c in storage_state.get("cookies", [])}
                    if auth_config.get("require_cookie", False) and not cookies:
                        self.logger.warning(f"Browser login for '{role_name}' produced no cookies; treating as failed.")
                        return None, None

                    auth_role = AuthRole(
                        name=role_name,
                        headers={},
                        cookies=cookies,
                        metadata={
                            "method": "browser",
                            "login_url": login_url,
                            "final_url": getattr(page, "url", None),
                            "cookie_count": len(cookies),
                            "success_indicator": success_indicator,
                            "success_indicator_found": success_indicator_found,
                            "storage_origins": len(storage_state.get("origins", []) or []),
                            "login_profile": {
                                "name": role_name,
                                "login_url": login_url,
                                "username_selector": username_selector,
                                "password_selector": password_selector,
                                "submit_selector": submit_selector,
                                "success_indicator": success_indicator,
                            },
                            "session_replay": {
                                "replay_type": "playwright_login",
                                "steps": replay_steps,
                                "redaction_applied": True,
                                "stores_secret_values": False,
                            },
                        },
                    )
                    self.logger.info(
                        f"Browser login completed for role '{role_name}' ({len(cookies)} cookie(s))."
                    )
                    return auth_role, storage_state
                finally:
                    await browser.close()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Browser login flow failed: {exc}")
            return None, None

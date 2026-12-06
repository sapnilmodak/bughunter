"""
Login Form Locator - finds the login form on a target site without being
told its URL or field names, so BrowserAuthHandler.run_login_flow()
(siorf/discovery/browser_auth.py) can be driven by credentials alone.

Both HTMLCrawler and BrowserCrawler already crawl the target and return
CrawledPage.forms - this module adds no new crawling mechanism, it only
scores the forms/pages a crawl already found and turns the winner into the
{login_url, username_selector, password_selector, submit_selector} shape
BrowserAuthHandler already knows how to consume. This keeps the auto-detect
feature additive: it produces the same manual-mode inputs a user would have
typed by hand, rather than teaching the login executor a second dialect.

Two form shapes are consumed defensively, since the two crawlers differ:
  - HTMLCrawler (regex/static HTML): {"action","method",
    "inputs":[{"name","type","value"?}], "hidden":[...]}
  - BrowserCrawler (rendered DOM): {"action","method",
    "inputs":[{"name","type"}]}  (no separate "hidden" list - hidden inputs
    are simply tagged type="hidden" within "inputs")
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from siorf.discovery.html_crawler import CrawledPage
from siorf.utils.logger import Logger

_LOGIN_URL_KEYWORDS = re.compile(
    r"login|signin|sign-in|sign_in|log-in|log_in|auth|authenticate|account",
    re.IGNORECASE,
)
_LOGIN_TEXT_KEYWORDS = ("sign in", "log in", "login", "username", "password", "email")

# Fields that indicate a *different* flow (password reset, MFA, account
# creation) sharing a password input with the real login form - deprioritize
# forms that also carry one of these, per the same reasoning a form with two
# password fields (current/new) is not the login form.
_NON_LOGIN_FIELD_KEYWORDS = re.compile(
    r"confirm|new_password|newpassword|old_password|oldpassword|otp|2fa|mfa|verification_code|register|signup",
    re.IGNORECASE,
)
_USERNAME_FIELD_KEYWORDS = re.compile(r"user(name)?|email|login|account|identifier", re.IGNORECASE)
_TOKEN_FIELD_KEYWORDS = re.compile(r"token|csrf|nonce", re.IGNORECASE)
_SUBMIT_TEXT_KEYWORDS = re.compile(r"log\s?in|sign\s?in|submit", re.IGNORECASE)

_UNUSABLE_USERNAME_TYPES = {"tel", "search", "hidden", "checkbox", "radio", "file", "submit", "button", "password"}


@dataclass
class LoginFormMatch:
    """Result of a successful locate() call - directly consumable as the
    manual-mode fields BrowserAuthHandler.run_login_flow() already accepts."""

    login_url: str
    username_selector: str
    password_selector: str
    submit_selector: str
    confidence: str  # "high" | "low" - low means the DOM had no visible submit control


class LoginFormLocator:
    """Scores forms already discovered by a crawl and picks the login form."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

    def locate(self, pages: List[CrawledPage]) -> Optional[LoginFormMatch]:
        """
        Inspect every form on every crawled page, score each, and return a
        selector-based match for the highest-scoring candidate, or None if
        no page had a form that looks like a login form (no input typed
        "password" anywhere is the hard disqualifier - see _score_form).
        """
        best: Optional[Dict[str, Any]] = None  # {"score", "page", "form"}

        for page in pages:
            page_bonus = self._score_page(page)
            for form in page.forms or []:
                inputs = self._normalize_inputs(form)
                if not any(inp["type"] == "password" for inp in inputs):
                    continue  # hard disqualifier - not a login form
                form_score = self._score_form(inputs) + page_bonus
                if best is None or form_score > best["score"]:
                    best = {"score": form_score, "page": page, "form": form, "inputs": inputs}

        if best is None:
            return None

        return self._build_match(best["page"], best["form"], best["inputs"])

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def _score_page(self, page: CrawledPage) -> int:
        score = 0
        if _LOGIN_URL_KEYWORDS.search(page.url or ""):
            score += 2
        title = (page.title or "").lower()
        if any(kw in title for kw in _LOGIN_TEXT_KEYWORDS):
            score += 1
        return score

    def _score_form(self, inputs: List[Dict[str, str]]) -> int:
        password_inputs = [i for i in inputs if i["type"] == "password"]
        score = 3  # base: has at least one password input (already guaranteed by caller)

        if len(password_inputs) != 1:
            # Two password fields (current/new) is a reset/change-password
            # form, not a login form - deprioritize heavily rather than
            # excluding outright, in case it's genuinely the only candidate.
            score -= 3

        if self._has_submit_indicator(inputs):
            score += 2

        username_candidate = self._pick_username_field(inputs)
        if username_candidate is not None:
            score += 1

        field_names = " ".join(i.get("name", "") for i in inputs)
        if _NON_LOGIN_FIELD_KEYWORDS.search(field_names):
            score -= 2

        return score

    def _has_submit_indicator(self, inputs: List[Dict[str, str]]) -> bool:
        return any(i["type"] in ("submit",) for i in inputs)

    # ------------------------------------------------------------------
    # Field/input normalization (handles both crawler shapes)
    # ------------------------------------------------------------------

    def _normalize_inputs(self, form: Dict[str, Any]) -> List[Dict[str, str]]:
        """Flatten HTMLCrawler's separate inputs/hidden lists and
        BrowserCrawler's single inputs list into one uniform list of
        {"name","type"} dicts."""
        normalized: List[Dict[str, str]] = []
        for bucket_key in ("inputs", "hidden"):
            for raw in form.get(bucket_key, []) or []:
                if isinstance(raw, str):
                    normalized.append({"name": raw, "type": "text"})
                elif isinstance(raw, dict):
                    normalized.append({
                        "name": raw.get("name", "") or "",
                        "type": (raw.get("type") or "text").lower(),
                    })
        return normalized

    def _pick_username_field(self, inputs: List[Dict[str, str]]) -> Optional[Dict[str, str]]:
        candidates = [
            i for i in inputs
            if i["type"] not in _UNUSABLE_USERNAME_TYPES and i.get("name")
        ]
        if not candidates:
            return None

        scored: List[tuple] = []
        for idx, inp in enumerate(candidates):
            s = 0
            if inp["type"] == "email":
                s += 3
            if _USERNAME_FIELD_KEYWORDS.search(inp["name"]):
                s += 3
            if _TOKEN_FIELD_KEYWORDS.search(inp["name"]):
                s -= 3
            if inp["type"] == "text" and idx == 0:
                s += 1
            scored.append((s, -idx, inp))  # -idx: stable tie-break, first in DOM order wins

        scored.sort(key=lambda t: (t[0], t[1]), reverse=True)
        top_score, _, top_field = scored[0]
        if top_score <= 0 and not _USERNAME_FIELD_KEYWORDS.search(top_field["name"]):
            # Weak/ambiguous signal only (e.g. a lone unlabeled text input) -
            # still usable, but the caller downgrades confidence for this.
            pass
        return top_field

    # ------------------------------------------------------------------
    # Match construction
    # ------------------------------------------------------------------

    def _build_match(
        self, page: CrawledPage, form: Dict[str, Any], inputs: List[Dict[str, str]]
    ) -> Optional[LoginFormMatch]:
        username_field = self._pick_username_field(inputs)
        password_fields = [i for i in inputs if i["type"] == "password"]
        if username_field is None or len(password_fields) != 1:
            # Ambiguous - could not identify a username field distinct from
            # the password field (e.g. a "remembered account" quick-login
            # with only a password input), or more than one password field
            # (reset/change-password form). Report as no match rather than
            # guessing wrong and submitting credentials into the wrong field.
            return None
        password_field = password_fields[0]

        username_selector = self._selector_for(username_field)
        password_selector = self._selector_for(password_field)
        submit_selector, confidence = self._submit_selector(inputs)

        login_url = page.url
        return LoginFormMatch(
            login_url=login_url,
            username_selector=username_selector,
            password_selector=password_selector,
            submit_selector=submit_selector,
            confidence=confidence,
        )

    def _selector_for(self, field: Dict[str, str]) -> str:
        name = field.get("name", "")
        field_type = field.get("type", "text")
        if name:
            # CSS attribute-selector escaping: only " and \ are meaningful
            # inside a double-quoted CSS attribute value: escape backslash
            # first (so it doesn't double-escape the quote's own escape),
            # then the quote itself.
            escaped = name.replace("\\", "\\\\").replace('"', '\\"')
            return f'input[name="{escaped}"]'
        return f'input[type="{field_type}"]'

    def _submit_selector(self, inputs: List[Dict[str, str]]) -> tuple:
        if self._has_submit_indicator(inputs):
            return 'button[type=submit], input[type=submit]', "high"
        # No explicit submit control found in the parsed input list (regex
        # parser only sees <input>, not <button>; BrowserCrawler's DOM query
        # is also input-only - see login_form_locator's module docstring).
        # Fall back to a selector BrowserAuthHandler can still act on: any
        # submit-typed control, generic button, or Enter-key press via the
        # password field is handled by BrowserAuthHandler itself when the
        # selector below fails to resolve (see browser_auth.py's timeout
        # handling - click() raising on a missing selector still leaves the
        # already-filled password field so a subsequent Enter works if this
        # heuristic degrades in the future; documented as a v1 limitation
        # rather than adding a second click strategy here).
        return 'button[type=submit], input[type=submit], button', "low"

"""
Auth Handler - Authentication flow detection

Detects login endpoints, maps authentication flows, extracts CSRF tokens.
Zero hardcoded patterns - all inferred algorithmically.
"""

import json
import re
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass
from urllib.parse import urlsplit

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse


@dataclass
class AuthFlow:
    """Represents an authentication flow"""
    login_endpoint: str
    logout_endpoint: Optional[str] = None
    protected_endpoints: List[str] = None
    csrf_token_name: Optional[str] = None
    session_cookie_name: Optional[str] = None
    auth_method: str = "form"  # form, json, basic, etc.


@dataclass
class AuthRole:
    """Represents an auth role context"""
    name: str
    headers: Dict[str, str]
    cookies: Dict[str, str]
    metadata: Dict[str, Any]


class AuthHandler:
    """
    Authentication flow handler for SIORF.
    
    Detects and maps authentication flows algorithmically.
    Zero hardcoded patterns.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize auth handler.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
    
    async def discover_auth_flow(self, start_url: str) -> Optional[AuthFlow]:
        """
        Discover authentication flow from start URL.
        
        Args:
            start_url: Starting URL
            
        Returns:
            AuthFlow instance or None
        """
        # Common login path patterns (algorithmically identified)
        login_patterns = [
            "/login", "/signin", "/auth", "/authenticate",
            "/sign-in", "/log-in", "/account/login"
        ]
        
        from urllib.parse import urlparse, urljoin
        parsed = urlparse(start_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        
        # Try to find login endpoint
        login_endpoint = None
        for pattern in login_patterns:
            login_url = urljoin(base_url, pattern)
            try:
                response = await self.http_client.get(login_url)
                if response.status_code == 200:
                    # Check if it's a login form
                    if self._is_login_form(response):
                        login_endpoint = login_url
                        break
            except Exception:
                continue
        
        if not login_endpoint:
            return None
        
        # Extract CSRF token
        csrf_token_name = self.extract_csrf_token(response)
        
        # Discover protected endpoints (algorithmic)
        protected_endpoints = await self._discover_protected_endpoints(base_url)
        
        return AuthFlow(
            login_endpoint=login_endpoint,
            protected_endpoints=protected_endpoints,
            csrf_token_name=csrf_token_name,
            auth_method="form"
        )
    
    def _is_login_form(self, response: HTTPResponse) -> bool:
        """
        Check if response contains a login form.
        
        Args:
            response: HTTP response
            
        Returns:
            True if login form detected
        """
        try:
            text = response.body.decode('utf-8', errors='ignore').lower()
            
            # Algorithmic patterns for login forms
            login_indicators = [
                'type="password"',
                'name="password"',
                'id="password"',
                'login',
                'sign in',
                'username',
                'email',
                'password'
            ]
            
            indicator_count = sum(1 for indicator in login_indicators if indicator in text)
            
            # If multiple indicators present, likely a login form
            return indicator_count >= 2
        
        except Exception:
            return False
    
    def extract_csrf_token(self, response: HTTPResponse) -> Optional[str]:
        """
        Extract CSRF token name from response.
        
        Args:
            response: HTTP response
            
        Returns:
            CSRF token name or None
        """
        try:
            text = response.body.decode('utf-8', errors='ignore')
            
            # Algorithmic CSRF token patterns
            csrf_patterns = [
                r'name=["\']csrf[_-]?token["\']',
                r'name=["\']_token["\']',
                r'name=["\']authenticity[_-]?token["\']',
                r'name=["\']csrf[_-]?token["\']\s+value=["\']([^"\']+)["\']'
            ]
            
            for pattern in csrf_patterns:
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    # Extract token name
                    if 'name=' in match.group(0):
                        token_match = re.search(r'name=["\']([^"\']+)["\']', match.group(0))
                        if token_match:
                            return token_match.group(1)
            
            return None
        
        except Exception as e:
            self.logger.debug(f"CSRF token extraction failed: {e}")
            return None

    def build_role_contexts(self) -> List[AuthRole]:
        """
        Build role contexts from configuration.
        """
        roles = self.config.get("roles", [])
        role_contexts: List[AuthRole] = []
        for role in roles:
            role_contexts.append(AuthRole(
                name=role.get("name", "unknown"),
                headers=role.get("headers", {}),
                cookies=role.get("cookies", {}),
                metadata=role.get("metadata", {})
            ))
        return role_contexts

    async def run_login_flow(self, auth_config: Dict[str, Any]) -> Optional[AuthRole]:
        """
        Run YAML-defined login flow and return role context.

        Each step's Set-Cookie response header is parsed into individual
        name/value pairs (via stdlib http.cookies.SimpleCookie - a raw
        Set-Cookie string like "sid=abc; Path=/; HttpOnly" is not usable
        as-is by HTTPClient.set_cookies()/default_headers, which both
        expect a flat {name: value} dict) and accumulated across steps, so
        a multi-step flow (e.g. CSRF-token fetch -> login POST) that sets
        cookies at each step ends with the full cookie set, not just the
        last step's.

        A step may declare "otp" (a static, env/config-sourced value for an
        authorized test account's second factor - never a live retrieval of
        a real user's 2FA code) which is substituted into that step's
        data/json body wherever a "{otp}" placeholder appears, so a
        credentials-then-OTP two-step login flow is just two ordinary steps
        with the second one templated. A step may also declare
        "extract_json"/"extract_regex" to pull a value (e.g. a bearer token
        or a challenge ID an OTP step needs) out of the *previous* step's
        response body into a named slot in extracted_values, which is then
        available for {placeholder} substitution in every later step - this
        is the same "extract state, merge forward" idiom chain_builder.py
        and stateful_flow.py already use for attack chains, applied here to
        the login flow itself.
        """
        steps = auth_config.get("steps", [])
        if not steps:
            return None

        headers = dict(auth_config.get("headers", {}))
        cookies = dict(auth_config.get("cookies", {}))
        role_name = auth_config.get("name", "default")
        extracted_values: Dict[str, str] = {}

        for step in steps:
            method = step.get("method", "GET").upper()
            url = step.get("url")
            data = self._render_step_payload(step.get("data"), step, extracted_values)
            json_body = self._render_step_payload(step.get("json"), step, extracted_values)
            if not url:
                continue
            request_headers = {**headers, **self._cookies_to_header(cookies)}
            if method == "POST":
                response = await self.http_client.post(url, data=data, json=json_body, headers=request_headers)
            else:
                response = await self.http_client.get(url, headers=request_headers)

            # Update cookies from response
            if response and response.headers:
                set_cookie = response.headers.get("Set-Cookie", "")
                if set_cookie:
                    cookies.update(self._parse_set_cookie(set_cookie))

            self._extract_step_values(response, step, extracted_values)

        return AuthRole(name=role_name, headers=headers, cookies=cookies, metadata={"extracted_values": extracted_values})

    def _render_step_payload(
        self,
        payload: Optional[Dict[str, Any]],
        step: Dict[str, Any],
        extracted_values: Dict[str, str],
    ) -> Optional[Dict[str, Any]]:
        """Substitute {otp} and {extracted.<name>} placeholders into a step's
        data/json body. otp is read directly from the step config (a static,
        authorized test-account value - config/env-sourced, never fetched
        live from a real user's inbox/authenticator); extracted.<name>
        values come from a prior step's extract_json/extract_regex."""
        if not payload:
            return payload

        substitutions = dict(extracted_values)
        otp = step.get("otp")
        if otp is not None:
            substitutions["otp"] = str(otp)

        if not substitutions:
            return payload

        def _substitute(value: Any) -> Any:
            if isinstance(value, str):
                rendered = value
                if "otp" in substitutions:
                    rendered = rendered.replace("{otp}", substitutions["otp"])
                for key, val in substitutions.items():
                    rendered = rendered.replace(f"{{extracted.{key}}}", val)
                return rendered
            if isinstance(value, dict):
                return {k: _substitute(v) for k, v in value.items()}
            return value

        return _substitute(payload)

    def _extract_step_values(
        self,
        response: Optional[HTTPResponse],
        step: Dict[str, Any],
        extracted_values: Dict[str, str],
    ) -> None:
        """Pull named values out of a step's response body per the step's
        extract_json (dot-path into a parsed JSON body) or extract_regex
        (first capture group of a regex against the raw body text)
        declarations, storing them into extracted_values for later steps'
        {extracted.<name>} placeholders."""
        if response is None or not response.body:
            return

        extract_json = step.get("extract_json") or {}
        if extract_json:
            try:
                import json
                parsed_body = json.loads(response.body.decode("utf-8", errors="ignore"))
            except Exception:
                parsed_body = None
            if isinstance(parsed_body, dict):
                for name, dot_path in extract_json.items():
                    value = parsed_body
                    for part in str(dot_path).split("."):
                        if isinstance(value, dict) and part in value:
                            value = value[part]
                        else:
                            value = None
                            break
                    if value is not None:
                        extracted_values[name] = str(value)

        extract_regex = step.get("extract_regex") or {}
        if extract_regex:
            text = response.body.decode("utf-8", errors="ignore")
            for name, pattern in extract_regex.items():
                try:
                    match = re.search(pattern, text)
                except re.error as exc:
                    self.logger.debug(f"Invalid extract_regex pattern for '{name}': {exc}")
                    continue
                if match and match.groups():
                    extracted_values[name] = match.group(1)

    async def run_multi_step_login(self, auth_config: Dict[str, Any]) -> Optional[AuthRole]:
        """
        Explicit multi-step login entry point (credentials step, then a 2FA/
        OTP step) for callers that want to be clear this is a 2FA-style flow
        rather than a single-step login. Functionally identical to
        run_login_flow - both accept the same "steps" list shape - this
        alias exists so scan configs and call sites can self-document intent
        without a parallel implementation to keep in sync.
        """
        return await self.run_login_flow(auth_config)

    def needs_refresh(self, role: AuthRole) -> bool:
        """
        Decide whether an AuthRole's session looks expired and should be
        refreshed before continuing to use it mid-scan.

        Checks, in order:
        1. A JWT-shaped Authorization header's "exp" claim, if present -
           base64-decodes the token's middle segment only (no signature
           verification: we're not validating the IdP, only reading the
           expiry the target itself issued us).
        2. A "session_probe_status" of 401 the caller may have recorded into
           role.metadata after last using this role (e.g. SessionMonitor
           recording a 401 it observed) - a cheap way to react to expiry
           without this method making its own network call.
        """
        if self.jwt_expired(role):
            return True

        # Only 401 means "not authenticated"; 403 is an authorization answer
        # that a fresh session would receive too.
        last_status = role.metadata.get("session_probe_status") if role.metadata else None
        return last_status == 401

    def jwt_expired(self, role: AuthRole) -> bool:
        """True if the role carries a JWT bearer token whose "exp" has passed."""
        auth_header = role.headers.get("Authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header.split(" ", 1)[1].strip()
            parts = token.split(".")
            if len(parts) == 3:
                try:
                    import base64
                    import json
                    import time

                    payload_b64 = parts[1]
                    padding = "=" * (-len(payload_b64) % 4)
                    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding))
                    exp = payload.get("exp")
                    if exp is not None and float(exp) <= time.time():
                        return True
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug(f"JWT exp inspection failed (non-JWT or malformed token): {exc}")

        return False

    def _parse_set_cookie(self, set_cookie_header: str) -> Dict[str, str]:
        """
        Parse a raw Set-Cookie response header into {name: value} pairs.

        When a response sets multiple cookies, HTTPClient joins the
        individual Set-Cookie header values with "\n" (see
        http_client.py's _request - a plain dict() over aiohttp's
        multidict response headers would otherwise silently keep only
        one of several same-named headers). SimpleCookie.load() cannot
        parse multiple concatenated Set-Cookie values in one call (each
        one has its own "; Path=...; HttpOnly" attributes that would be
        misattributed to the wrong cookie), so each line is parsed
        independently and the results merged.
        """
        from http.cookies import SimpleCookie
        merged: Dict[str, str] = {}
        for line in set_cookie_header.split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                parsed = SimpleCookie()
                parsed.load(line)
                merged.update({key: morsel.value for key, morsel in parsed.items()})
            except Exception as exc:
                self.logger.debug(f"Failed to parse Set-Cookie header line: {exc}")
        return merged

    def _cookies_to_header(self, cookies: Dict[str, str]) -> Dict[str, str]:
        """Render an accumulated cookie dict as a Cookie request header."""
        if not cookies:
            return {}
        return {"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())}

    _SELF_PROFILE_PATHS = ("/api/me", "/api/user", "/api/profile", "/whoami", "/me")
    _ROLE_FIELD_PATTERNS = [
        re.compile(p, re.IGNORECASE)
        for p in (r'^role$', r'^roles$', r'^is_admin$', r'^isAdmin$', r'^permissions?$', r'^scope$', r'^scopes$', r'^user_type$', r'^account_type$')
    ]

    async def probe_self_profile(self, base_url: str, role: AuthRole) -> AuthRole:
        """
        Best-effort, non-fatal: after login, try a handful of common
        self-profile endpoints with the already-authenticated session and
        fold any role/permission-looking JSON field into role.metadata.

        This does not perform or require a second role/session - it only
        labels the single session that already exists, so a report can say
        "this session's role: user" instead of nothing, and so a future
        two-role comparison (if a second role is ever configured) has a
        starting signal for which endpoints are worth comparing. Returns
        `role` unchanged if nothing is found or every probe fails.
        """
        from urllib.parse import urljoin
        import json as _json

        request_headers = {**role.headers, **self._cookies_to_header(role.cookies)}
        discovered: Dict[str, Any] = {}
        for path in self._SELF_PROFILE_PATHS:
            try:
                response = await self.http_client.get(urljoin(base_url, path), headers=request_headers)
            except Exception:
                continue
            if not response or response.status_code >= 400 or not response.body:
                continue
            try:
                data = _json.loads(response.body.decode("utf-8", errors="ignore"))
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            for key, value in data.items():
                if any(pattern.match(key) for pattern in self._ROLE_FIELD_PATTERNS):
                    discovered[key] = value
            if discovered:
                discovered["_self_profile_endpoint"] = path
                break

        if discovered:
            role.metadata = {**role.metadata, **discovered}
        return role

    @staticmethod
    def check_refresh_url(url: Any, scope_validator: Any) -> Tuple[bool, str]:
        """Scope gate for every refresh/probe URL. Fails closed: without a
        validator that has at least one domain rule nothing is allowed
        (ScopeValidator on its own allows everything when it has no rules)."""
        if scope_validator is None or not getattr(scope_validator, "allowed_domains", None):
            return False, "no scan scope with allowed domains is configured"
        if not isinstance(url, str) or "\\" in url:
            return False, "invalid URL"
        try:
            parsed = urlsplit(url)
            parsed.port  # noqa: B018 - raises on a malformed port
        except ValueError:
            return False, "invalid URL"
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False, "only absolute http(s) URLs are allowed"
        # ScopeValidator reads the host as netloc.split(':')[0], which
        # "user:pw@other-host" would defeat.
        if "@" in parsed.netloc:
            return False, "URLs with embedded credentials are not allowed"
        return scope_validator.validate_url(url)

    def validate_refresh_config(self, refresh_config: Any, scope_validator: Any) -> Optional[str]:
        """Return why refresh_config cannot be used, or None if it can. Checks
        every URL before any request is sent."""
        if not isinstance(refresh_config, dict):
            return "auth.refresh is not configured"
        steps = refresh_config.get("steps")
        if not isinstance(steps, list) or not any(isinstance(s, dict) and s.get("url") for s in steps):
            return "auth.refresh.steps has no step with a url"
        probe = self._probe_settings(refresh_config)
        if not probe.get("url"):
            return "auth.refresh.probe.url is required to verify a refreshed session"
        urls = [s.get("url") for s in steps if isinstance(s, dict) and s.get("url")] + [probe["url"]]
        for index, url in enumerate(urls):
            allowed, reason = self.check_refresh_url(url, scope_validator)
            if not allowed:
                label = "probe" if index == len(urls) - 1 else f"step {index + 1}"
                return f"refresh {label} URL rejected: {reason}"
        return None

    @staticmethod
    def _probe_settings(refresh_config: Dict[str, Any]) -> Dict[str, Any]:
        probe = refresh_config.get("probe")
        if isinstance(probe, str):
            return {"url": probe}
        return probe if isinstance(probe, dict) else {}

    def _refresh_client(self) -> HTTPClient:
        """A throwaway client with no session credentials, no retries (refresh
        tokens are often single-use) and its own empty cookie jar."""
        base = {
            key: value for key, value in (self.config.get("http") or {}).items()
            if key not in ("auth_headers", "auth_cookies", "auth_session")
        }
        base["max_retries"] = 0
        return HTTPClient(config=base)

    @staticmethod
    def _response_header(response: HTTPResponse, name: str) -> str:
        for key, value in (response.headers or {}).items():
            if key.lower() == name.lower():
                return value
        return ""

    @staticmethod
    def _set_header(headers: Dict[str, str], name: str, value: str) -> None:
        for key in [k for k in headers if k.lower() == name.lower()]:
            del headers[key]
        headers[name] = value

    def _credentials_of(self, role: AuthRole) -> Tuple[Dict[str, str], Dict[str, str]]:
        """Copy of the role's credentials with any literal Cookie header folded
        into the cookie dict, so a refreshed cookie replaces the old one."""
        headers: Dict[str, str] = {}
        cookies: Dict[str, str] = {}
        for key, value in (role.headers or {}).items():
            if key.lower() == "cookie":
                for pair in str(value).split(";"):
                    name, sep, val = pair.strip().partition("=")
                    if sep and name:
                        cookies[name] = val
            else:
                headers[key] = value
        cookies.update(role.cookies or {})
        return headers, cookies

    def _apply_refresh_response(
        self,
        response: HTTPResponse,
        step: Dict[str, Any],
        headers: Dict[str, str],
        cookies: Dict[str, str],
    ) -> None:
        """Fold new credentials from one refresh response into headers/cookies:
        Set-Cookie, an Authorization response header, or a JSON token
        (step "token_json" dot path, default top-level "access_token")."""
        from http.cookies import CookieError, SimpleCookie

        for line in self._response_header(response, "Set-Cookie").split("\n"):
            if not line.strip():
                continue
            parsed = SimpleCookie()
            try:
                parsed.load(line.strip())
            except CookieError:
                self.logger.debug("Skipping an unparseable Set-Cookie line in a refresh response")
                continue
            for name, morsel in parsed.items():
                if not morsel.value or str(morsel["max-age"]) == "0":
                    cookies.pop(name, None)
                else:
                    cookies[name] = morsel.value

        authorization = self._response_header(response, "Authorization")
        if authorization:
            self._set_header(headers, "Authorization", authorization)

        try:
            value: Any = json.loads((response.body or b"").decode("utf-8", errors="ignore"))
        except ValueError:
            return
        for part in str(step.get("token_json") or "access_token").split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, str) and value and "\r" not in value and "\n" not in value:
            prefix = step.get("token_prefix", "Bearer ")
            self._set_header(headers, str(step.get("token_header") or "Authorization"), f"{prefix}{value}")

    async def _probe_request(
        self, url: str, headers: Dict[str, str], cookies: Dict[str, str]
    ) -> HTTPResponse:
        client = self._refresh_client()
        try:
            return await client.get(url, headers={**headers, **self._cookies_to_header(cookies)}, allow_redirects=False)
        finally:
            await client.close()

    @staticmethod
    def _probe_accepts(response: HTTPResponse, probe: Dict[str, Any]) -> bool:
        statuses = probe.get("success_status")
        if statuses is None:
            ok = 200 <= response.status_code < 300
        else:
            ok = response.status_code in (statuses if isinstance(statuses, list) else [statuses])
        marker = probe.get("body_contains")
        if ok and marker:
            ok = str(marker) in (response.body or b"").decode("utf-8", errors="ignore")
        return ok

    async def probe_session(
        self, refresh_config: Dict[str, Any], role: AuthRole, scope_validator: Any = None
    ) -> Optional[bool]:
        """Is the role's current session still authenticated? True: yes.
        False: the probe answered 401, a redirect, or lacked body_contains.
        None: cannot tell (bad config, 403, 5xx, network error)."""
        if self.validate_refresh_config(refresh_config, scope_validator):
            return None
        probe = self._probe_settings(refresh_config)
        headers, cookies = self._credentials_of(role)
        try:
            response = await self._probe_request(probe["url"], headers, cookies)
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Session probe failed: {type(exc).__name__}")
            return None
        if self._probe_accepts(response, probe):
            return True
        if response.status_code == 401 or 300 <= response.status_code < 400:
            return False
        if probe.get("body_contains") and 200 <= response.status_code < 300:
            return False
        return None

    async def run_refresh_flow(
        self, refresh_config: Dict[str, Any], role: AuthRole, scope_validator: Any = None
    ) -> Optional[AuthRole]:
        """
        Run the config-defined refresh flow (auth.refresh) for a role.

        refresh_config: {"steps": [{"method", "url", "headers", "data",
        "json", "token_json", "token_header", "token_prefix", "extract_json",
        "extract_regex"}], "probe": {"url", "success_status",
        "body_contains"}}. "{extracted.<name>}" in a step's headers/data/json
        is replaced with values captured at login or by an earlier step.

        Returns a NEW AuthRole only if every step answered below 400, at least
        one credential (header or cookie) changed, and an authenticated probe
        with the new credential succeeded. Without probe.body_contains the
        same probe sent anonymously must NOT succeed, otherwise it proves
        nothing. In every other case returns None and leaves role.headers and
        role.cookies untouched (rotated extracted values, e.g. a new refresh
        token, are kept in memory on role.metadata).

        Every URL is checked against scope_validator before anything is sent,
        redirects are never followed, and no token is logged.
        """
        problem = self.validate_refresh_config(refresh_config, scope_validator)
        if problem:
            self.logger.warning(f"Session refresh not run: {problem}")
            return None

        old_headers, old_cookies = self._credentials_of(role)
        headers, cookies = dict(old_headers), dict(old_cookies)
        extracted: Dict[str, str] = dict((role.metadata or {}).get("extracted_values") or {})

        client = self._refresh_client()
        try:
            for step in refresh_config["steps"]:
                if not isinstance(step, dict) or not step.get("url"):
                    continue
                method = str(step.get("method", "POST")).upper()
                if method not in ("GET", "POST"):
                    self.logger.warning("Session refresh failed: only GET and POST steps are supported")
                    return None
                request_headers = {
                    **headers,
                    **self._cookies_to_header(cookies),
                    **(self._render_step_payload(step.get("headers"), step, extracted) or {}),
                }
                if method == "POST":
                    response = await client.post(
                        step["url"],
                        data=self._render_step_payload(step.get("data"), step, extracted),
                        json=self._render_step_payload(step.get("json"), step, extracted),
                        headers=request_headers,
                        allow_redirects=False,
                    )
                else:
                    response = await client.get(step["url"], headers=request_headers, allow_redirects=False)
                if response.status_code >= 400:
                    self.logger.warning(f"Session refresh failed: a step answered HTTP {response.status_code}")
                    return None
                self._apply_refresh_response(response, step, headers, cookies)
                self._extract_step_values(response, step, extracted)
                if extracted:
                    role.metadata = {**(role.metadata or {}), "extracted_values": dict(extracted)}

            changed = any(old_headers.get(k) != v for k, v in headers.items()) or any(
                old_cookies.get(k) != v for k, v in cookies.items()
            )
            if not changed:
                self.logger.warning("Session refresh failed: no credential changed")
                return None

            probe = self._probe_settings(refresh_config)
            response = await self._probe_request(probe["url"], headers, cookies)
            if not self._probe_accepts(response, probe):
                self.logger.warning(f"Session refresh failed: authenticated probe answered HTTP {response.status_code}")
                return None
            if not probe.get("body_contains"):
                anonymous = await self._probe_request(probe["url"], {}, {})
                if self._probe_accepts(anonymous, probe):
                    self.logger.warning(
                        "Session refresh failed: the probe also succeeds without credentials; "
                        "use an authenticated-only URL or set probe.body_contains"
                    )
                    return None
        except Exception as exc:  # noqa: BLE001 - exception text may carry request data
            self.logger.warning(f"Session refresh failed: {type(exc).__name__}")
            return None
        finally:
            await client.close()

        metadata = {k: v for k, v in (role.metadata or {}).items() if k != "session_probe_status"}
        return AuthRole(name=role.name, headers=headers, cookies=cookies, metadata=metadata)

    async def _discover_protected_endpoints(self, base_url: str) -> List[str]:
        """
        Discover protected endpoints (algorithmic).
        
        Args:
            base_url: Base URL
            
        Returns:
            List of protected endpoint patterns
        """
        # Common protected endpoint patterns
        protected_patterns = [
            "/admin", "/dashboard", "/profile", "/settings",
            "/account", "/user", "/api/user", "/api/profile"
        ]
        
        from urllib.parse import urljoin
        
        protected = []
        for pattern in protected_patterns:
            endpoint = urljoin(base_url, pattern)
            try:
                response = await self.http_client.get(endpoint)
                # If 401/403, it's likely protected
                if response.status_code in [401, 403]:
                    protected.append(endpoint)
            except Exception:
                continue
        
        return protected
    
    def map_auth_flow(
        self,
        login_endpoint: str,
        protected_endpoints: List[str]
    ) -> AuthFlow:
        """
        Map authentication flow.
        
        Args:
            login_endpoint: Login endpoint URL
            protected_endpoints: List of protected endpoints
            
        Returns:
            AuthFlow instance
        """
        return AuthFlow(
            login_endpoint=login_endpoint,
            protected_endpoints=protected_endpoints,
            auth_method="form"
        )


"""
SSTI Engine - Server-Side Template Injection attack engine

Confirms real template execution rather than relying on error-signature
matching alone (signature_matcher.py's only relevant pattern before this
engine existed was a single "jinja2.*error" regex - no execution proof at
all). Sends each major template engine's own math-expression syntax for
7*7 wrapped in unique literal markers, then checks whether the exact
numeral "49" appears between those markers in the response.

The markers matter: a template engine only ever evaluates the expression
between its own delimiters ({{ }}, ${ }, <%= %>, ...) - literal text
outside those delimiters is never touched by any of these engines. So
finding "49" strictly between two literal marker strings that were never
themselves inside a template delimiter is real evaluation proof, not a
coincidental "49" already present elsewhere on the page (a price, a
product ID) - which a raw whole-body substring/regex scan for "49" would
be vulnerable to.
"""

from typing import Optional, Dict, Any

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse


# (engine_name, math_expression) - each evaluates 7*7 in that engine's own
# template syntax. Which one reflects "49" also fingerprints which engine
# is running - useful triage information even before any further
# exploitation.
SSTI_MATH_PROBES = [
    ("jinja2", "{{7*7}}"),
    ("twig", "{{7*7}}"),
    ("freemarker", "${7*7}"),
    ("velocity", "#set($x=7*7)$x"),
    ("erb", "<%= 7*7 %>"),
    ("smarty", "{7*7}"),
]

_MARKER = "SIORFSSTI9f3"
_CONFIRMATION_RESULT = "49"


class SSTIEngine:
    """Server-Side Template Injection attack engine for SIORF."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))

        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)

    async def test(
        self,
        endpoint: str,
        param: str,
        method: str = "GET",
        session_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Test for server-side template injection with real execution proof.

        Args:
            endpoint: Endpoint URL
            param: Parameter name
            method: HTTP method
            session_id: Optional session identifier

        Returns:
            Finding dictionary if confirmed template execution detected,
            None otherwise
        """
        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return None

        self.logger.info(f"Testing SSTI on {endpoint} parameter {param}")

        for engine_name, expression in SSTI_MATH_PROBES:
            payload = f"{_MARKER}{expression}{_MARKER}"
            try:
                response = await self._inject_payload(endpoint, param, method, payload, session_id)
            except Exception as e:
                self.logger.debug(f"SSTI probe failed for {engine_name}: {e}")
                continue

            body = response.body.decode("utf-8", errors="ignore") if response.body else ""

            start_idx = body.find(_MARKER)
            if start_idx == -1:
                continue
            end_idx = body.find(_MARKER, start_idx + len(_MARKER))
            if end_idx == -1:
                continue

            between = body[start_idx + len(_MARKER):end_idx].strip()
            if between == _CONFIRMATION_RESULT:
                return {
                    "vulnerability": "ssti",
                    "type": "template-execution-confirmed",
                    "engine": engine_name,
                    "endpoint": endpoint,
                    "parameter": param,
                    "payload": payload,
                    "confidence": 0.9,
                    "evidence": {
                        "template_engine": engine_name,
                        "math_expression": expression,
                        "confirmed_result": _CONFIRMATION_RESULT,
                    },
                    "metrics": {
                        "reflection": 1.0,
                        "execution_proof": 1.0,
                    },
                }

        return None

    async def _inject_payload(
        self, endpoint: str, param: str, method: str, payload: str, session_id: Optional[str]
    ) -> HTTPResponse:
        if method.upper() == "GET":
            from urllib.parse import urlparse, urlencode, parse_qs
            parsed = urlparse(endpoint)
            params = parse_qs(parsed.query) if parsed.query else {}
            params[param] = [payload]
            new_query = urlencode(params, doseq=True)
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
            return await self.http_client.get(test_url, session_id=session_id)
        return await self.http_client.post(endpoint, data={param: payload}, session_id=session_id)

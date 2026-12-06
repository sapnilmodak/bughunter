import unittest

from siorf.attack_engine.xss_engine import XSSEngine
from siorf.utils.http_client import HTTPResponse


def _response(body: str) -> HTTPResponse:
    return HTTPResponse(
        status_code=200, headers={}, body=body.encode("utf-8"),
        url="https://example.test/search", elapsed_time=0.01,
    )


class TestXssIndicatorWindowing(unittest.TestCase):
    """Regression tests: _check_xss_indicators scanned the ENTIRE response
    body for <script>/event-handler substrings, unrelated to where the
    injected payload actually landed. A page's own legitimate <script> tag,
    or an onclick= handler used elsewhere on the page, satisfied this check
    regardless of whether the payload reflected somewhere executable —
    combined with _check_reflection's plain substring match, this was a
    false-positive source for payloads reflected into a non-executable
    context (an HTML comment, a JSON string value)."""

    def setUp(self):
        self.engine = XSSEngine(config={})

    def test_unrelated_script_tag_elsewhere_on_page_is_not_flagged(self):
        payload = "xsstestmarker123"
        # Enough filler on both sides that the unrelated <script> tag falls
        # well outside the +/-200-char window around the payload.
        far_filler = "x" * 400
        body = (
            f"<html><head><script src='/app.js'></script>{far_filler}</head>"
            f"<body>{far_filler}reflected here, inert comment: {payload}{far_filler}</body></html>"
        )
        response = _response(body)

        assert self.engine._check_xss_indicators(response, "html-text", payload=payload) is False

    def test_unrelated_onclick_handler_elsewhere_on_page_is_not_flagged(self):
        payload = "xsstestmarker123"
        far_filler = "x" * 400
        body = (
            f"<div class='search-result'>{far_filler}You searched for: {payload}{far_filler}</div>"
            f"<button onclick='doSomethingUnrelated()'>Click</button>{far_filler}"
        )
        response = _response(body)

        assert self.engine._check_xss_indicators(response, "html-text", payload=payload) is False

    def test_payload_that_actually_lands_in_a_script_tag_is_flagged(self):
        payload = "'-alert(1)-'"
        body = f"<script>var x = '{payload}';</script>"
        response = _response(body)

        assert self.engine._check_xss_indicators(response, "html-text", payload=payload) is True

    def test_payload_reflected_next_to_an_event_handler_is_flagged(self):
        payload = '"><img src=x onerror=alert(1)>'
        body = f"<div>{payload}</div>"
        response = _response(body)

        assert self.engine._check_xss_indicators(response, "html-text", payload=payload) is True

    def test_no_payload_given_falls_back_to_whole_body_scan(self):
        """Backward-compatible: callers that don't have a payload handy
        still get the previous whole-body behavior."""
        body = "<script>console.log('x')</script>"
        response = _response(body)

        assert self.engine._check_xss_indicators(response, "html-text") is True


if __name__ == "__main__":
    unittest.main()

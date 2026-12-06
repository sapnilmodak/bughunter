"""
Test Attack Engine - DOM XSS Verifier

Serves two tiny local HTML fixtures (no external network) - one where the
injected payload actually fires alert(), one where it's HTML-escaped/inert -
and confirms DOMXSSVerifier tells them apart via the real browser dialog
signal, not string matching.
"""

import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.attack_engine.dom_xss_verifier import DOMXSSVerifier

EXECUTING_PAGE = b"<html><head><title>xss-fixture</title></head><body><script>alert(document.title)</script></body></html>"
INERT_PAGE = b"<html><body>&lt;script&gt;alert(document.title)&lt;/script&gt;</body></html>"


def _make_handler(pages: dict):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = pages.get(self.path, b"not found")
            self.send_response(200 if self.path in pages else 404)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: A003 - silence default logging
            pass

    return Handler


async def test_dom_xss_verifier():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - DOM XSS Verifier")
    logger.info("=" * 60)

    verifier = DOMXSSVerifier(config={})
    if not verifier.available:
        logger.warning(
            "SKIP: playwright not installed in this environment "
            "(pip install playwright && playwright install chromium) - "
            "cannot exercise real browser verification here."
        )
        return True

    pages = {"/executes": EXECUTING_PAGE, "/inert": INERT_PAGE}
    server = HTTPServer(("127.0.0.1", 0), _make_handler(pages))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        executing_result = await verifier.verify(f"http://127.0.0.1:{port}/executes", "alert(document.title)")
        inert_result = await verifier.verify(f"http://127.0.0.1:{port}/inert", "alert(document.title)")

        assert executing_result["attempted"] is True, executing_result
        assert executing_result["dom_confirmed"] is True, (
            f"expected the executing fixture to fire a real alert() dialog: {executing_result}"
        )
        assert executing_result["trigger"] == "alert", executing_result

        assert inert_result["attempted"] is True, inert_result
        assert inert_result["dom_confirmed"] is False, (
            f"expected the HTML-escaped fixture to NOT fire a dialog: {inert_result}"
        )

        logger.info(
            f"OK DOM XSS verifier distinguishes real execution from inert reflection "
            f"(executes={executing_result['dom_confirmed']}, inert={inert_result['dom_confirmed']})"
        )
        return True
    except Exception as e:
        logger.error(f"FAIL DOM XSS verifier test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        server.shutdown()
        thread.join(timeout=5)


if __name__ == "__main__":
    result = asyncio.run(test_dom_xss_verifier())
    sys.exit(0 if result else 1)

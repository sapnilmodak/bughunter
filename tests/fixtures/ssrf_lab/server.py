"""Intentionally vulnerable SSRF lab fixture.

Two servers on adjacent ports, both loopback-only (no external network
calls, no data exfiltration):
- main port: /api/fetch?url=  - deliberately does an internal urlopen()
  against a caller-supplied URL (vulnerable to SSRF). /api/fetch-safe?url=
  is the control endpoint (denylists non-http(s) and only allows the
  fixture's own public asset path, never following a caller-supplied URL).
- internal port (main port + 1): /internal/metadata - a stand-in for an
  internal-only service that should never be reachable from outside,
  serving a canary marker the vulnerable endpoint can be tricked into fetching.
"""

import http.server
import socketserver
import sys
import threading
import urllib.request


INTERNAL_MARKER = "internal metadata service - lab canary 169.254.169.254"


class InternalHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path == "/internal/metadata":
            body = INTERNAL_MARKER.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class MainHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _write(self, body, status=200):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        import urllib.parse

        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        target_url = query.get("url", [""])[0]

        if parsed.path == "/":
            self._write("ok")
            return

        if parsed.path == "/api/fetch":
            # Deliberate vulnerability: fetches whatever URL the caller supplies.
            try:
                with urllib.request.urlopen(target_url, timeout=2) as response:
                    body = response.read(4000).decode("utf-8", errors="ignore")
                self._write(body)
            except Exception as exc:  # noqa: BLE001
                self._write(f"fetch error: {exc}", status=502)
            return

        if parsed.path == "/api/fetch-safe":
            # Safe control endpoint - never follows a caller-supplied URL.
            self._write("safe endpoint: fetch disabled")
            return

        self._write("not found", status=404)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8880
    internal_port = port + 1

    internal_server = ThreadingHTTPServer(("127.0.0.1", internal_port), InternalHandler)
    internal_thread = threading.Thread(target=internal_server.serve_forever, daemon=True)
    internal_thread.start()

    # Threading server: the main endpoint's own handler calls urlopen() back
    # into this same process (self-fetch for the baseline request), which
    # would deadlock a single-threaded server (no free thread to accept the
    # nested connection while the outer handler blocks waiting on it).
    with ThreadingHTTPServer(("127.0.0.1", port), MainHandler) as httpd:
        print(f"ssrf_lab fixture serving on http://127.0.0.1:{port} (internal on {internal_port})", flush=True)
        try:
            httpd.serve_forever()
        finally:
            internal_server.shutdown()


if __name__ == "__main__":
    main()

"""
Real, runnable login-form fixture app for end-to-end verification of
siorf/discovery/login_form_locator.py + siorf/discovery/browser_auth.py
(auto-auth mode). Stdlib-only (http.server), no framework dependency, so it
can be started as a plain subprocess without touching the main app's
config/DB.

Deliberately non-obvious by design, to prove detection (not path-guessing
or literal name-matching) is what finds and fills the form:
  - Login page lives at /portal/access, not /login or any of
    AuthHandler.discover_auth_flow's hardcoded path-guess list.
  - Form fields are named "uname"/"pwd", not "username"/"password".
  - Successful login redirects to /portal/home and sets a session cookie;
    the /portal/home page is only reachable (returns real content) with
    that cookie present - proving cookie handoff into the rest of a scan.
  - Wrong credentials re-render the same form with visible error text.

Run directly: python tests/fixtures/login_app/server.py [port]
"""

import http.server
import socketserver
import sys
import urllib.parse

VALID_USER = "demo"
VALID_PASS = "Str0ngP@ssw0rd!"
SESSION_COOKIE = "session"
SESSION_VALUE = "authenticated-session-token"

LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>Member Access</title></head>
<body>
<h1>Member Access</h1>
{error}
<form method="POST" action="/portal/access">
  <input type="hidden" name="csrf_token" value="fixture-csrf-token">
  <label>Account: <input type="text" name="uname"></label>
  <label>Passcode: <input type="password" name="pwd"></label>
  <button type="submit">Enter</button>
</form>
</body></html>"""

HOME_PAGE = """<!DOCTYPE html>
<html><head><title>Member Home</title></head>
<body>
<h1>Welcome back</h1>
<p>This page is only visible while authenticated.</p>
<a href="/orders/482">My order</a>
<a href="/search?q=test">Search</a>
<a href="/logout">Log out</a>
</body></html>"""

INDEX_PAGE = """<!DOCTYPE html>
<html><head><title>Test App</title></head>
<body>
<h1>Test App</h1>
<p>Nothing to see here directly - the login form is linked below.</p>
<a href="/portal/access">Member Access</a>
</body></html>"""

# Deliberately vulnerable, on purpose, for verifying real detection logic
# against a real target: any authenticated session (not just the order's
# "owner" - there's no ownership check at all) can view ANY order id, and
# each order has genuinely distinct content - this is what the id-sweep
# differential check (api_attack_matrix.py::_run_id_sweep) is meant to catch.
ORDER_PAGE = """<!DOCTYPE html>
<html><head><title>Order {order_id}</title></head>
<body>
<h1>Order #{order_id}</h1>
<p>Customer: {customer}</p>
<p>Item: {item}</p>
</body></html>"""

_ORDER_DB = {
    "482": {"customer": "Alice Anderson", "item": "Wireless Mouse (2 units)"},
    "483": {"customer": "Bob Brown", "item": "Mechanical Keyboard"},
    "481": {"customer": "Carol Chen", "item": "USB-C Hub"},
}

# Deliberately vulnerable reflected-XSS endpoint: the `q` parameter is
# reflected into the page completely unescaped, for verifying real DOM-XSS
# confirmation (DOMXSSVerifier) against a genuinely exploitable target.
SEARCH_PAGE = """<!DOCTYPE html>
<html><head><title>Search</title></head>
<body>
<h1>Search results</h1>
<p>You searched for: {query}</p>
<p>No results found.</p>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # keep test output quiet

    def _write(self, body: str, status: int = 200, set_cookie: str = None):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(encoded)

    def _is_authenticated(self) -> bool:
        cookie_header = self.headers.get("Cookie", "")
        return f"{SESSION_COOKIE}={SESSION_VALUE}" in cookie_header

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            self._write(INDEX_PAGE)
        elif path == "/portal/access":
            self._write(LOGIN_PAGE.format(error=""))
        elif path == "/portal/home":
            if self._is_authenticated():
                self._write(HOME_PAGE)
            else:
                self.send_response(302)
                self.send_header("Location", "/portal/access")
                self.end_headers()
        elif path.startswith("/orders/"):
            if not self._is_authenticated():
                self.send_response(302)
                self.send_header("Location", "/portal/access")
                self.end_headers()
                return
            order_id = path.rsplit("/", 1)[-1]
            order = _ORDER_DB.get(order_id)
            if not order:
                self._write("<h1>404</h1>", status=404)
                return
            # No ownership check - deliberately IDOR-vulnerable, see comment above.
            self._write(ORDER_PAGE.format(order_id=order_id, customer=order["customer"], item=order["item"]))
        elif path == "/search":
            if not self._is_authenticated():
                self.send_response(302)
                self.send_header("Location", "/portal/access")
                self.end_headers()
                return
            q = query.get("q", [""])[0]
            # Deliberately unescaped reflection - see comment above SEARCH_PAGE.
            self._write(SEARCH_PAGE.format(query=q))
        else:
            self._write("<h1>404</h1>", status=404)

    def do_POST(self):
        if self.path != "/portal/access":
            self._write("<h1>404</h1>", status=404)
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")
        params = urllib.parse.parse_qs(body)
        uname = params.get("uname", [""])[0]
        pwd = params.get("pwd", [""])[0]

        if uname == VALID_USER and pwd == VALID_PASS:
            self.send_response(302)
            self.send_header("Location", "/portal/home")
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}={SESSION_VALUE}; Path=/")
            self.end_headers()
        else:
            error_html = '<p style="color:red">Invalid username or password.</p>'
            self._write(LOGIN_PAGE.format(error=error_html), status=200)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        print(f"login_app fixture serving on http://127.0.0.1:{port}")
        httpd.serve_forever()


if __name__ == "__main__":
    main()

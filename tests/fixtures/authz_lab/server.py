"""Intentionally vulnerable authorization lab fixture.

Users:
- low / lowpass
- high / highpass
- admin / adminpass

The app intentionally exposes cross-tenant records to any authenticated user
so the multi-role authz diff engine has a real target to prove against.
"""

import http.server
import secrets
import socketserver
import sys
import urllib.parse


USERS = {
    "low": {"password": "lowpass", "role": "low", "owner_id": "100"},
    "high": {"password": "highpass", "role": "high", "owner_id": "200"},
    "admin": {"password": "adminpass", "role": "admin", "owner_id": "999"},
}
SESSIONS = {}
REPORTS = {
    "100": {"owner": "low", "title": "Low user payroll"},
    "200": {"owner": "high", "title": "High user acquisition plan"},
    "999": {"owner": "admin", "title": "Admin security roadmap"},
}


def html(title, body):
    return f"<!doctype html><html><head><title>{title}</title></head><body>{body}</body></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _write(self, body, status=200, headers=None):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(encoded)

    def _session(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "lab_session":
                return SESSIONS.get(value)
        return None

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/":
            self._write(html("Authz Lab", '<a href="/login">Login</a>'))
            return
        if path == "/login":
            self._write(html("Login", """
                <form method="POST" action="/login">
                  <input name="username">
                  <input name="password" type="password">
                  <button type="submit">Sign in</button>
                </form>
            """))
            return
        user = self._session()
        if not user:
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
            return
        if path == "/app":
            owner = USERS[user]["owner_id"]
            self._write(html("App", f"""
                <h1>{user} dashboard</h1>
                <a href="/api/reports/{owner}">My report</a>
                <a href="/api/admin/999">Admin report</a>
                <a href="/logout">Logout</a>
            """))
            return
        if path.startswith("/api/reports/") or path.startswith("/api/admin/"):
            report_id = path.rsplit("/", 1)[-1]
            report = REPORTS.get(report_id)
            if not report:
                self._write('{"error":"not found"}', status=404, headers={"Content-Type": "application/json"})
                return
            # Deliberate vulnerability: any authenticated user can read every report.
            self._write(
                f'{{"id":"{report_id}","owner":"{report["owner"]}","title":"{report["title"]}","viewer":"{user}"}}',
                headers={"Content-Type": "application/json"},
            )
            return
        if path == "/logout":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Set-Cookie", "lab_session=; Max-Age=0; Path=/")
            self.end_headers()
            return
        self._write("not found", status=404)

    def do_POST(self):
        if self.path != "/login":
            self._write("not found", status=404)
            return
        length = int(self.headers.get("Content-Length", 0))
        params = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
        username = params.get("username", [""])[0]
        password = params.get("password", [""])[0]
        user = USERS.get(username)
        if user and user["password"] == password:
            token = secrets.token_hex(12)
            SESSIONS[token] = username
            self.send_response(302)
            self.send_header("Location", "/app")
            self.send_header("Set-Cookie", f"lab_session={token}; Path=/")
            self.end_headers()
            return
        self._write("bad login", status=401)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8877
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        print(f"authz_lab fixture serving on http://127.0.0.1:{port}", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()

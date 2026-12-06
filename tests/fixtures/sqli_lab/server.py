"""Intentionally vulnerable SQLi lab fixture.

Two endpoints against an in-memory sqlite3 DB seeded with one row:
- /api/search?q=  - deliberately builds the query via naive string
  formatting (vulnerable to boolean-based SQLi)
- /api/search-safe?q=  - identical data, but parameterized (used as the
  true-negative/false-positive control case)
"""

import http.server
import socketserver
import sqlite3
import sys
import urllib.parse


def _seed_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items (id, name) VALUES (1, 'widget')")
    conn.execute("INSERT INTO items (id, name) VALUES (2, 'gadget')")
    conn.execute("INSERT INTO items (id, name) VALUES (3, 'gizmo')")
    conn.commit()
    return conn


_DB = _seed_db()


def html(title, body):
    return f"<!doctype html><html><head><title>{title}</title></head><body>{body}</body></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _write(self, body, status=200):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        q = query.get("q", [""])[0]

        if path == "/":
            self._write(html("SQLi Lab", "ok"))
            return

        if path == "/api/search":
            # Deliberate vulnerability: naive string-built query.
            sql = f"SELECT id, name FROM items WHERE name = '{q}'"
            try:
                cursor = _DB.execute(sql)
                rows = cursor.fetchall()
                listing = "".join(f"<li>{row[0]}: {row[1]}</li>" for row in rows)
                self._write(html("Search", f"<ul>{listing}</ul>"))
            except sqlite3.Error as exc:
                self._write(html("Search Error", f"<p>SQL error: {exc}</p>"), status=500)
            return

        if path == "/api/search-safe":
            # Safe control endpoint - parameterized, never vulnerable.
            cursor = _DB.execute("SELECT id, name FROM items WHERE name = ?", (q,))
            rows = cursor.fetchall()
            listing = "".join(f"<li>{row[0]}: {row[1]}</li>" for row in rows)
            self._write(html("Search Safe", f"<ul>{listing}</ul>"))
            return

        self._write("not found", status=404)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8878
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        print(f"sqli_lab fixture serving on http://127.0.0.1:{port}", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()

"""Local, intentionally-vulnerable test lab for VulnHunter AI (authorized self-testing only).

Binds to 127.0.0.1 only. Provides deliberately insecure endpoints AND safe control endpoints so
the scanner's true-positive / false-positive / negative handling can be validated. Pure stdlib.

Run:  python -m scripts.testlab.vulnlab  [port]
"""
from __future__ import annotations

import html
import re
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

# In-memory data. "secret_*" strings only ever appear in the owner's private objects.
ORDERS = {
    "1001": {"owner": "alice", "item": "Laptop", "secret": "secret_alice_order_1001"},
    "1002": {"owner": "bob", "item": "Phone", "secret": "secret_bob_order_1002"},
}
SESSIONS = {"alice-token": "alice", "bob-token": "bob"}

# Stored-XSS blog comments. Comments are rendered UNENCODED on /blog (the bug). A provided
# "website" must be a valid http(s) URL or the comment is rejected (400) — this mirrors a real
# comment form and ensures the scanner must inject its marker into the free-text fields, not the
# URL field, for the submission to be accepted.
COMMENTS: list[dict] = []


def _db():
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE products(id INTEGER, name TEXT)")
    c.executemany("INSERT INTO products VALUES(?,?)",
                  [(1, "Laptop"), (2, "Phone"), (3, "Tablet")])
    return c


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "session" and v in SESSIONS:
                    return SESSIONS[v]
        return None

    def do_GET(self):
        u = urlsplit(self.path)
        path, q = u.path, parse_qs(u.query)

        if path == "/":
            return self._send(200, "<html><body><h1>VulnLab</h1>"
                "<a href='/search?q=hello'>search</a> <a href='/item?id=1'>item</a> "
                "<a href='/safe?q=hi'>safe</a> <a href='/orders/1001'>order</a> "
                "<a href='/blog'>blog</a>"
                "<form action='/search' method='get'><input name='q'></form></body></html>")

        # Stored XSS: comments rendered UNENCODED on a separate GET render page.
        if path == "/blog":
            items = "".join(
                f"<div class='comment'><b>{c['name']}</b>: {c['comment']}</div>"
                for c in COMMENTS)
            form = ("<form action='/comment' method='post'>"
                    "<textarea name='comment'></textarea>"
                    "<input type='text' name='name'>"
                    "<input type='text' pattern='(http:|https:).+' name='website'>"
                    "<input type='hidden' name='postId' value='1'>"
                    "<button type='submit'>Post comment</button></form>")
            return self._send(200, f"<html><body><h1>Blog</h1>{items}{form}</body></html>")

        # Reflected XSS: q echoed unescaped
        if path == "/search":
            term = (q.get("q", [""])[0])
            return self._send(200, f"<html><body>Results for: {term}</body></html>")

        # Safe control: q echoed HTML-escaped (must be a negative / false-positive check)
        if path == "/safe":
            term = html.escape(q.get("q", [""])[0])
            return self._send(200, f"<html><body>You searched: {term}</body></html>",
                              headers={"Content-Security-Policy": "default-src 'self'"})

        # SQL injection: id concatenated into query (error-based + boolean)
        if path == "/item":
            pid = q.get("id", ["1"])[0]
            con = _db()
            try:
                rows = con.execute(f"SELECT name FROM products WHERE id = {pid}").fetchall()
                names = ", ".join(r[0] for r in rows) if rows else "none"
                return self._send(200, f"<html><body>Product: {names}</body></html>")
            except sqlite3.Error as e:
                return self._send(200, f"<html><body>DB error: SQLITE_ERROR {e}</body></html>")
            finally:
                con.close()

        # IDOR: returns any order by id, ignoring ownership
        if path.startswith("/orders/"):
            oid = path.split("/orders/", 1)[1]
            user = self._user()
            if user is None:
                return self._send(401, "<html><body>login required</body></html>")
            order = ORDERS.get(oid)
            if not order:
                return self._send(404, "<html><body>not found</body></html>")
            # BUG: no check that order['owner'] == user
            return self._send(200, f"<html><body>Order {oid}: {order['item']} "
                                   f"[{order['secret']}]</body></html>")

        # Properly-authorized control endpoint (negative case for IDOR)
        if path.startswith("/myorders/"):
            oid = path.split("/myorders/", 1)[1]
            user = self._user()
            if user is None:
                return self._send(401, "<html><body>login required</body></html>")
            order = ORDERS.get(oid)
            if not order or order["owner"] != user:
                return self._send(403, "<html><body>forbidden</body></html>")
            return self._send(200, f"<html><body>Order {oid}: {order['item']} "
                                   f"[{order['secret']}]</body></html>")

        return self._send(404, "<html><body>not found</body></html>")

    def do_POST(self):
        u = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        form = parse_qs(body, keep_blank_values=True)

        # Store a blog comment. A non-empty website must be a valid http(s) URL, else reject.
        if u.path == "/comment":
            website = form.get("website", [""])[0]
            if website and not re.match(r"^https?://[^\s<>\"']+$", website):
                return self._send(400, "<html><body>invalid website URL</body></html>")
            COMMENTS.append({"name": form.get("name", ["anon"])[0],
                             "comment": form.get("comment", [""])[0],
                             "website": website})
            return self._send(302, "", headers={"Location": "/blog"})

        return self._send(404, "<html><body>not found</body></html>")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print(f"VulnLab (authorized test target) on http://127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

"""Local demo server with an intentionally weak and a hardened profile.

Run it, then scan it from another terminal:

    python -m examples.fixture_server
    python -m websentry scan http://127.0.0.1:8765/bad
    python -m websentry scan http://127.0.0.1:8765/good
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GOOD_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

BAD_HTML = b"""<!doctype html>
<html><body>
  <h1>Bad profile (for local demos only)</h1>
  <form action="http://example.com/login" method="post"><button>Log in</button></form>
  <script src="http://cdn.example.net/analytics.js"></script>
  <script src="https://cdn.example.net/widget.js"></script>
</body></html>
"""

GOOD_HTML = b"""<!doctype html>
<html><body>
  <h1>Good profile</h1>
  <form action="/login" method="post"><button>Log in</button></form>
  <script src="/static/app.js"></script>
</body></html>
"""


class DemoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def version_string(self):
        path = self.path.split("?", 1)[0]
        return "DemoServer/0.1" if path in ("/", "/bad") else "fixture"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/good":
            self._send(
                200,
                GOOD_HEADERS,
                GOOD_HTML,
                cookies=["session=demo; Secure; HttpOnly; SameSite=Lax"],
            )
        elif path in ("/", "/bad"):
            self._send(
                200,
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "X-Powered-By": "Demo/1.0",
                },
                BAD_HTML,
                cookies=["session=demo123; Path=/"],
            )
        else:
            self._send(404, {"Content-Type": "text/plain"}, b"not found")

    def _send(self, status, headers, body, cookies=()):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description="Local websentry demo server")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), DemoHandler)
    print(f"fixture server on http://127.0.0.1:{args.port} (/bad and /good)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

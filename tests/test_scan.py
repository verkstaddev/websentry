import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from websentry.scan import scan

GOOD_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
}
GOOD_HTML = (
    b"<!doctype html><html><body>"
    b'<form action="/login" method="post"></form>'
    b'<script src="/static/app.js"></script>'
    b"</body></html>"
)
BAD_HTML = (
    b"<!doctype html><html><body>"
    b'<form action="http://example.com/login" method="post"></form>'
    b'<script src="http://cdn.example.net/analytics.js"></script>'
    b'<script src="https://cdn.example.net/extra.js"></script>'
    b"</body></html>"
)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start(responder, ssl_context=None):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def version_string(self):
            return "fixture"

        def do_GET(self):
            responder(self)

    httpd = _Server(("127.0.0.1", 0), Handler)
    if ssl_context is not None:
        httpd.socket = ssl_context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def send(handler, status, headers, body):
    handler.send_response(status)
    for name, value in headers:
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if body:
        handler.wfile.write(body)


class BadSiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def responder(handler):
            send(
                handler,
                200,
                [
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Server", "DemoServer/0.1"),
                    ("X-Powered-By", "Demo/1.0"),
                    ("Set-Cookie", "session=abc123; Path=/"),
                ],
                BAD_HTML,
            )

        cls.server = start(responder)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.report = scan(cls.base + "/")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_findings_cover_every_category(self):
        found = {finding["check_id"] for finding in self.report["findings"]}
        expected = {
            "WS-TLS-001",
            "WS-HDR-001",
            "WS-HDR-005",
            "WS-HDR-006",
            "WS-HDR-007",
            "WS-HDR-008",
            "WS-HDR-009",
            "WS-COOKIE-002",
            "WS-COOKIE-004",
            "WS-CNT-003",
        }
        self.assertEqual(found, expected)
        self.assertEqual(len(self.report["findings"]), 11)
        self.assertNotIn("WS-TLS-002", found)
        self.assertNotIn("WS-HDR-003", found)  # HSTS is only checked on HTTPS
        # Form and mixed-content checks apply to HTTPS pages only.
        self.assertNotIn("WS-CNT-001", found)
        self.assertNotIn("WS-CNT-002", found)

    def test_report_metadata(self):
        self.assertEqual(self.report["tool"], "websentry")
        self.assertEqual(self.report["target"], self.base + "/")
        self.assertEqual(self.report["final_url"], self.base + "/")
        self.assertEqual(self.report["status"], 200)
        self.assertIsNone(self.report["tls"])
        self.assertEqual(self.report["redirect_chain"], [])
        self.assertIn("html", self.report["content_type"])

    def test_findings_are_sorted_by_severity(self):
        ranks = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        severities = [ranks[finding["severity"]] for finding in self.report["findings"]]
        self.assertEqual(severities, sorted(severities, reverse=True))
        self.assertEqual(self.report["findings"][0]["severity"], "high")

    def test_grades(self):
        grade = self.report["grade"]
        self.assertEqual(grade["categories"]["transport"]["score"], 75)
        self.assertEqual(grade["categories"]["headers"]["score"], 36)
        self.assertEqual(grade["categories"]["cookies"]["score"], 83)
        self.assertEqual(grade["categories"]["content"]["score"], 90)
        # Plain HTTP caps the overall grade at F (50/100).
        self.assertEqual(grade["overall"], {"score": 50, "letter": "F"})


class GoodSiteTests(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()

    def serve(self, responder, ssl_context=None):
        server = start(responder, ssl_context)
        self.servers.append(server)
        return server

    def test_clean_http_site_only_fails_the_https_check(self):
        def responder(handler):
            headers = [("Content-Type", "text/html"), *GOOD_HEADERS.items()]
            send(handler, 200, headers, b"<html><body>ok</body></html>")

        server = self.serve(responder)
        report = scan(f"http://127.0.0.1:{server.server_address[1]}/")
        self.assertEqual([f["check_id"] for f in report["findings"]], ["WS-TLS-001"])
        categories = report["grade"]["categories"]
        self.assertEqual(categories["headers"]["score"], 100)
        self.assertEqual(categories["cookies"]["score"], 100)
        self.assertEqual(categories["cookies"]["note"], "no cookies set")
        self.assertEqual(categories["content"]["score"], 100)
        self.assertEqual(report["grade"]["overall"], {"score": 50, "letter": "F"})

    def test_non_html_response_sets_content_note(self):
        def responder(handler):
            send(
                handler,
                200,
                [
                    ("Content-Type", "application/json"),
                    *[(name, value) for name, value in GOOD_HEADERS.items()],
                ],
                b'{"ok": true}',
            )

        server = self.serve(responder)
        report = scan(f"http://127.0.0.1:{server.server_address[1]}/api")
        self.assertEqual(report["grade"]["categories"]["content"]["note"], "document is not HTML")
        self.assertNotIn("WS-CNT-003", {f["check_id"] for f in report["findings"]})

    def test_custom_user_agent_is_forwarded(self):
        seen = []

        def responder(handler):
            seen.append(handler.headers.get("User-Agent"))
            send(handler, 200, [("Content-Type", "text/plain")], b"ok")

        server = self.serve(responder)
        scan(f"http://127.0.0.1:{server.server_address[1]}/", user_agent="my-audit/1.0")
        self.assertEqual(seen, ["my-audit/1.0"])

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required to create a test certificate")
    def test_https_site_with_self_signed_certificate(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = os.path.join(tmp, "cert.pem")
            key = os.path.join(tmp, "key.pem")
            try:
                subprocess.run(
                    [
                        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "30",
                        "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    ],
                    check=True,
                    capture_output=True,
                )
            except subprocess.CalledProcessError as exc:  # pragma: no cover - old openssl
                self.skipTest(f"openssl cannot create a test certificate: {exc}")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)

            def responder(handler):
                headers = [
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Lax"),
                    *[(name, value) for name, value in GOOD_HEADERS.items()],
                ]
                send(handler, 200, headers, GOOD_HTML)

            server = self.serve(responder, context)
            url = f"https://localhost:{server.server_address[1]}/"
            report = scan(url, timeout=5)

            self.assertIsNotNone(report["tls"])
            self.assertFalse(report["tls"]["verified"])
            self.assertIn("self-signed", (report["tls"]["verify_error"] or "").lower())
            self.assertEqual([f["check_id"] for f in report["findings"]], ["WS-TLS-002"])
            headers = report["grade"]["categories"]["headers"]
            cookies = report["grade"]["categories"]["cookies"]
            content = report["grade"]["categories"]["content"]
            self.assertEqual(headers["score"], 100)
            self.assertEqual(cookies["score"], 100)
            self.assertEqual(content["score"], 100)
            # Untrusted certificate caps the overall grade at C.
            self.assertEqual(report["grade"]["overall"], {"score": 75, "letter": "C"})


if __name__ == "__main__":
    unittest.main()

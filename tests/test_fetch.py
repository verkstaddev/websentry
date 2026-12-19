import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from websentry.fetch import FetchError, fetch, inspect_tls, normalize_url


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


def respond(handler, status=200, headers=None, body=b""):
    handler.send_response(status)
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if body:
        handler.wfile.write(body)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_ssl_context(tmpdir):
    cert = os.path.join(tmpdir, "cert.pem")
    key = os.path.join(tmpdir, "key.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "30",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


class NormalizeUrlTests(unittest.TestCase):
    def test_valid_urls_are_stripped(self):
        self.assertEqual(normalize_url("  https://example.com/a  "), "https://example.com/a")
        self.assertEqual(normalize_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")

    def test_invalid_urls_raise_value_error(self):
        for bad in ("", "example.com", "ftp://example.com/x", "javascript:alert(1)", "http://"):
            with self.assertRaises(ValueError, msg=bad):
                normalize_url(bad)


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()

    def serve(self, responder, ssl_context=None):
        server = start(responder, ssl_context)
        self.servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def test_fetch_collects_status_headers_cookies_and_body(self):
        def responder(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html; charset=utf-8")
            handler.send_header("X-Test", "one")
            handler.send_header("Set-Cookie", "a=1; HttpOnly")
            handler.send_header("Set-Cookie", "b=2; Secure")
            body = "<html><body>hello</body></html>".encode()
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        base = self.serve(responder)
        result = fetch(base + "/page")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.final_url, base + "/page")
        self.assertEqual(result.headers["x-test"], "one")
        self.assertEqual(result.headers["content-type"], "text/html; charset=utf-8")
        self.assertEqual(result.set_cookies, ["a=1; HttpOnly", "b=2; Secure"])
        self.assertIn("hello", result.body)
        self.assertEqual(result.redirect_chain, [])

    def test_redirects_are_followed_and_recorded(self):
        def responder(handler):
            if handler.path == "/start":
                handler.send_response(302)
                handler.send_header("Location", "/final")
                handler.send_header("Content-Length", "0")
                handler.end_headers()
            else:
                body = b"final page"
                handler.send_response(200)
                handler.send_header("Content-Type", "text/plain")
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)

        base = self.serve(responder)
        result = fetch(base + "/start")
        self.assertEqual(result.final_url, base + "/final")
        self.assertEqual(result.status, 200)
        self.assertEqual(
            result.redirect_chain,
            [{"status": 302, "from": base + "/start", "to": base + "/final"}],
        )

    def test_http_error_status_is_returned_not_raised(self):
        def responder(handler):
            respond(handler, status=404, headers={"Content-Type": "text/plain"}, body=b"missing")

        base = self.serve(responder)
        result = fetch(base + "/nope")
        self.assertEqual(result.status, 404)
        self.assertIn("missing", result.body)

    def test_custom_user_agent_is_sent(self):
        seen = []

        def responder(handler):
            seen.append(handler.headers.get("User-Agent"))
            handler.send_response(200)
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        base = self.serve(responder)
        fetch(base + "/", user_agent="custom-agent/9.9")
        self.assertEqual(seen, ["custom-agent/9.9"])

    def test_connection_refused_raises_fetch_error(self):
        port = free_port()
        with self.assertRaises(FetchError):
            fetch(f"http://127.0.0.1:{port}/", timeout=2)

    def test_inspect_tls_returns_none_for_http(self):
        self.assertIsNone(inspect_tls("http://example.com/"))

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required to create a test certificate")
    def test_inspect_tls_reports_untrusted_self_signed_certificate(self):
        with tempfile.TemporaryDirectory() as tmp:
            try:
                context = make_ssl_context(tmp)
            except subprocess.CalledProcessError as exc:  # pragma: no cover - old openssl
                self.skipTest(f"openssl cannot create a test certificate: {exc}")
            port = None

            def responder(handler):
                respond(handler, headers={"Content-Type": "text/plain"}, body=b"ok")

            server = start(responder, context)
            self.servers.append(server)
            port = server.server_address[1]
            info = inspect_tls(f"https://localhost:{port}/", timeout=5)
            self.assertIsNotNone(info)
            self.assertFalse(info["verified"])
            self.assertIn("self-signed", (info["verify_error"] or "").lower())
            self.assertTrue((info["version"] or "").startswith("TLS"))
            self.assertIsNone(info["days_left"])


if __name__ == "__main__":
    unittest.main()

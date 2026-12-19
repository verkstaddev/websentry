import io
import json
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from websentry import __version__
from websentry.cli import main

BAD_HTML = (
    b"<html><body>"
    b'<form action="http://example.com/login"></form>'
    b'<script src="http://cdn.example.net/x.js"></script>'
    b"</body></html>"
)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_bad_server():
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def version_string(self):
            return "DemoServer/0.1"

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "session=abc; Path=/")
            self.send_header("Content-Length", str(len(BAD_HTML)))
            self.end_headers()
            self.wfile.write(BAD_HTML)

    server = _Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class BasicsTests(unittest.TestCase):
    def test_version(self):
        code, out, _ = run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"websentry {__version__}")

    def test_help_exits_zero(self):
        code, _, _ = run_cli(["--help"])
        self.assertEqual(code, 0)

    def test_unknown_command_returns_two(self):
        code, _, _ = run_cli(["nope"])
        self.assertEqual(code, 2)


class ScanCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = start_bad_server()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_json_report(self):
        code, out, err = run_cli(["scan", self.url, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["tool"], "websentry")
        self.assertEqual(data["target"], self.url)
        self.assertEqual(data["grade"]["overall"]["letter"], "F")
        found = {f["check_id"] for f in data["findings"]}
        self.assertIn("WS-TLS-001", found)
        self.assertIn("WS-HDR-001", found)
        self.assertIn("WS-COOKIE-002", found)
        self.assertIn("WS-CNT-003", found)

    def test_text_report(self):
        code, out, _ = run_cli(["scan", self.url])
        self.assertEqual(code, 0)
        self.assertIn("websentry 0.1.0 - passive security posture report", out)
        self.assertIn("OVERALL GRADE: F", out)
        self.assertIn("[HIGH] WS-TLS-001  HTTPS not used", out)
        self.assertIn("Category scores", out)
        self.assertIn("findings", out.lower())

    def test_markdown_report_written_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, out, err = run_cli(
                ["scan", self.url, "--format", "markdown", "--out", str(target)]
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn(f"wrote markdown report to {target}", err)
            content = target.read_text(encoding="utf-8")
            self.assertIn("# Web security posture report", content)
            self.assertIn("## Priority fixes", content)

    def test_min_grade(self):
        code, _, _ = run_cli(["scan", self.url, "--min-grade", "F", "--format", "json"])
        self.assertEqual(code, 0)
        code, _, _ = run_cli(["scan", self.url, "--min-grade", "A", "--format", "json"])
        self.assertEqual(code, 1)
        code, _, _ = run_cli(["scan", self.url, "--min-grade", "D", "--format", "json"])
        self.assertEqual(code, 1)

    def test_custom_user_agent_flag(self):
        code, out, _ = run_cli(
            ["scan", self.url, "--user-agent", "audit-bot/2.0", "--format", "json"]
        )
        self.assertEqual(code, 0)
        self.assertIsInstance(json.loads(out), dict)


class ErrorTests(unittest.TestCase):
    def test_invalid_url_scheme_returns_two(self):
        code, _, err = run_cli(["scan", "ftp://example.com/x"])
        self.assertEqual(code, 2)
        self.assertIn("URL must start with http:// or https://", err)

    def test_url_without_scheme_returns_two(self):
        code, _, err = run_cli(["scan", "example.com"])
        self.assertEqual(code, 2)
        self.assertIn("URL must start with", err)

    def test_unreachable_target_returns_two(self):
        port = free_port()
        code, _, err = run_cli(["scan", f"http://127.0.0.1:{port}/", "--timeout", "2"])
        self.assertEqual(code, 2)
        self.assertIn("could not fetch", err)

    def test_non_positive_timeout_returns_two(self):
        code, _, err = run_cli(["scan", "http://127.0.0.1:1/", "--timeout", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--timeout", err)

    def test_unwritable_output_returns_two(self):
        server = start_bad_server()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/"
            code, _, err = run_cli(
                ["scan", url, "--format", "json", "--out", "/no/such/dir/report.json"]
            )
            self.assertEqual(code, 2)
            self.assertIn("cannot write", err)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

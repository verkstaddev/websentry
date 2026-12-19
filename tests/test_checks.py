import unittest

from websentry.checks import (
    analyze_content,
    analyze_cookies,
    analyze_headers,
    analyze_transport,
)

GOOD_HEADERS = {
    "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}


def ids(findings):
    return sorted(f.check_id for f in findings)


class HeaderTests(unittest.TestCase):
    def test_complete_headers_produce_no_findings(self):
        self.assertEqual(analyze_headers(dict(GOOD_HEADERS), True), [])

    def test_all_missing_on_https(self):
        findings = analyze_headers({}, True)
        self.assertEqual(
            ids(findings),
            [
                "WS-HDR-001",
                "WS-HDR-003",
                "WS-HDR-005",
                "WS-HDR-006",
                "WS-HDR-007",
                "WS-HDR-008",
            ],
        )

    def test_hsts_is_not_required_on_plain_http(self):
        headers = dict(GOOD_HEADERS)
        del headers["strict-transport-security"]
        self.assertEqual(analyze_headers(headers, False), [])

    def test_hsts_max_age_boundaries(self):
        headers = dict(GOOD_HEADERS)
        headers["strict-transport-security"] = "max-age=15552000"
        self.assertEqual(analyze_headers(headers, True), [])
        headers["strict-transport-security"] = "max-age=86400"
        self.assertEqual(ids(analyze_headers(headers, True)), ["WS-HDR-004"])
        headers["strict-transport-security"] = "includeSubDomains"
        self.assertEqual(ids(analyze_headers(headers, True)), ["WS-HDR-004"])

    def test_csp_unsafe_inline_in_script_src(self):
        headers = dict(GOOD_HEADERS)
        headers["content-security-policy"] = "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        self.assertEqual(ids(analyze_headers(headers, True)), ["WS-HDR-002"])

    def test_csp_unsafe_eval_in_default_src_when_script_src_absent(self):
        headers = dict(GOOD_HEADERS)
        headers["content-security-policy"] = "default-src 'self' 'unsafe-eval'; frame-ancestors 'none'"
        self.assertEqual(ids(analyze_headers(headers, True)), ["WS-HDR-002"])

    def test_csp_unsafe_inline_in_style_src_is_not_flagged(self):
        headers = dict(GOOD_HEADERS)
        headers["content-security-policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        )
        self.assertEqual(analyze_headers(headers, True), [])

    def test_csp_nonce_is_not_flagged(self):
        headers = dict(GOOD_HEADERS)
        headers["content-security-policy"] = (
            "default-src 'self'; script-src 'self' 'nonce-abc123'; frame-ancestors 'none'"
        )
        self.assertEqual(analyze_headers(headers, True), [])

    def test_x_frame_options_or_frame_ancestors_satisfy_clickjacking_check(self):
        headers = dict(GOOD_HEADERS)
        headers["content-security-policy"] = "default-src 'self'; frame-ancestors 'none'"
        self.assertEqual(analyze_headers(headers, True), [])
        headers["content-security-policy"] = "default-src 'self'"
        headers["x-frame-options"] = "DENY"
        self.assertEqual(analyze_headers(headers, True), [])
        del headers["x-frame-options"]
        self.assertEqual(ids(analyze_headers(headers, True)), ["WS-HDR-006"])

    def test_x_content_type_options_value_is_validated(self):
        headers = dict(GOOD_HEADERS)
        headers["x-content-type-options"] = "sniff"
        self.assertEqual(ids(analyze_headers(headers, True)), ["WS-HDR-005"])

    def test_server_banner_disclosure(self):
        headers = dict(GOOD_HEADERS)
        headers["server"] = "nginx/1.24.0"
        self.assertEqual(ids(analyze_headers(headers, True)), ["WS-HDR-009"])
        headers = dict(GOOD_HEADERS)
        headers["x-powered-by"] = "Express"
        findings = analyze_headers(headers, True)
        self.assertEqual(ids(findings), ["WS-HDR-009"])
        self.assertIn("Express", findings[0].detail)

    def test_server_without_version_is_not_flagged(self):
        headers = dict(GOOD_HEADERS)
        headers["server"] = "cloudflare"
        self.assertEqual(analyze_headers(headers, True), [])


class CookieTests(unittest.TestCase):
    def test_fully_flagged_cookie_passes(self):
        self.assertEqual(analyze_cookies(["session=abc; Secure; HttpOnly; SameSite=Lax"], True), [])

    def test_missing_httponly(self):
        self.assertEqual(ids(analyze_cookies(["session=abc; Secure; SameSite=Lax"], True)), ["WS-COOKIE-002"])

    def test_missing_secure_on_https(self):
        findings = analyze_cookies(["session=abc; HttpOnly; SameSite=Strict"], True)
        self.assertEqual(ids(findings), ["WS-COOKIE-001"])
        self.assertIn("session", findings[0].detail)

    def test_missing_secure_is_not_flagged_on_http(self):
        self.assertEqual(analyze_cookies(["session=abc; HttpOnly; SameSite=Strict"], False), [])

    def test_missing_everything_on_https(self):
        self.assertEqual(
            ids(analyze_cookies(["session=abc"], True)),
            ["WS-COOKIE-001", "WS-COOKIE-002", "WS-COOKIE-004"],
        )

    def test_samesite_none_without_secure(self):
        self.assertEqual(
            ids(analyze_cookies(["prefs=1; HttpOnly; SameSite=None"], False)),
            ["WS-COOKIE-003"],
        )

    def test_samesite_none_with_secure_passes(self):
        self.assertEqual(
            analyze_cookies(["prefs=1; Secure; HttpOnly; SameSite=None"], True), []
        )

    def test_multiple_cookies_are_reported_individually(self):
        findings = analyze_cookies(
            ["a=1; Secure; HttpOnly; SameSite=Lax", "b=2; Secure"], True
        )
        self.assertEqual(ids(findings), ["WS-COOKIE-002", "WS-COOKIE-004"])
        self.assertTrue(all("'b'" in f.detail for f in findings))

    def test_malformed_cookie_header_is_ignored(self):
        self.assertEqual(analyze_cookies(["not-a-cookie", ""], True), [])


GOOD_HTML = (
    '<!doctype html><html><head>'
    '<script src="/static/app.js"></script>'
    '<script src="https://cdn.example.net/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
    '</head><body><form action="https://example.com/login" method="post"></form></body></html>'
)


class ContentTests(unittest.TestCase):
    def test_clean_https_document(self):
        findings, inspected = analyze_content(
            GOOD_HTML, True, "text/html; charset=utf-8", "example.com", "https://example.com/"
        )
        self.assertEqual(findings, [])
        self.assertTrue(inspected)

    def test_insecure_form_action(self):
        html = '<html><body><form action="http://example.com/login"></form></body></html>'
        findings, _ = analyze_content(html, True, "text/html", "example.com", "https://example.com/")
        self.assertEqual(ids(findings), ["WS-CNT-001"])

    def test_mixed_content_script(self):
        html = '<html><body><script src="http://cdn.example.net/app.js"></script></body></html>'
        findings, _ = analyze_content(html, True, "text/html", "example.com", "https://example.com/")
        found = ids(findings)
        self.assertIn("WS-CNT-002", found)
        self.assertIn("WS-CNT-003", found)

    def test_insecure_assets_are_not_flagged_on_plain_http_pages(self):
        html = '<html><body><form action="http://example.com/x"></form><script src="http://cdn.example.net/a.js"></script></body></html>'
        findings, _ = analyze_content(html, False, "text/html", "example.com", "http://example.com/")
        self.assertEqual(ids(findings), ["WS-CNT-003"])

    def test_third_party_script_without_integrity(self):
        html = '<html><head><script src="https://cdn.example.net/lib.js"></script></head></html>'
        findings, _ = analyze_content(html, True, "text/html", "example.com", "https://example.com/")
        self.assertEqual(ids(findings), ["WS-CNT-003"])

    def test_relative_and_same_origin_scripts_are_not_flagged(self):
        html = (
            "<html><head>"
            '<script src="/static/app.js"></script>'
            '<script src="https://example.com/static/app.js"></script>'
            "</head></html>"
        )
        findings, _ = analyze_content(html, True, "text/html", "example.com", "https://example.com/")
        self.assertEqual(findings, [])

    def test_non_html_documents_are_not_inspected(self):
        findings, inspected = analyze_content('{"ok": true}', True, "application/json", "example.com")
        self.assertEqual(findings, [])
        self.assertFalse(inspected)
        findings, inspected = analyze_content("plain text", True, "text/plain", "example.com")
        self.assertEqual(findings, [])
        self.assertFalse(inspected)
        findings, inspected = analyze_content("", True, "text/html", "example.com")
        self.assertEqual(findings, [])
        self.assertFalse(inspected)

    def test_html_body_without_content_type_is_inspected(self):
        findings, inspected = analyze_content(
            "<html><body><form action='http://example.com/login'></form></body></html>",
            True,
            "",
            "example.com",
            "https://example.com/",
        )
        self.assertEqual(ids(findings), ["WS-CNT-001"])
        self.assertTrue(inspected)


class TransportTests(unittest.TestCase):
    def test_plain_http_is_flagged(self):
        findings = analyze_transport(None, "http://example.com/", "http://example.com/", [])
        self.assertEqual(ids(findings), ["WS-TLS-001"])
        self.assertEqual(findings[0].severity, "high")

    def test_verified_tls_with_plenty_of_time(self):
        tls = {"verified": True, "version": "TLSv1.3", "days_left": 90, "verify_error": None}
        self.assertEqual(analyze_transport(tls, "https://example.com/", "https://example.com/", []), [])

    def test_certificate_expiry_thresholds(self):
        def tls_with(days):
            return {"verified": True, "version": "TLSv1.3", "days_left": days, "verify_error": None}

        url = "https://example.com/"
        self.assertEqual(analyze_transport(tls_with(40), url, url, []), [])
        warn = analyze_transport(tls_with(20), url, url, [])
        self.assertEqual([(f.check_id, f.severity) for f in warn], [("WS-TLS-003", "medium")])
        edge = analyze_transport(tls_with(15), url, url, [])
        self.assertEqual([(f.check_id, f.severity) for f in edge], [("WS-TLS-003", "medium")])
        urgent = analyze_transport(tls_with(14), url, url, [])
        self.assertEqual([(f.check_id, f.severity) for f in urgent], [("WS-TLS-003", "high")])

    def test_untrusted_certificate(self):
        tls = {
            "verified": False,
            "version": "TLSv1.3",
            "days_left": None,
            "verify_error": "self-signed certificate",
        }
        findings = analyze_transport(tls, "https://localhost/", "https://localhost/", [])
        self.assertEqual(ids(findings), ["WS-TLS-002"])
        self.assertIn("self-signed certificate", findings[0].detail)

    def test_weak_tls_version(self):
        tls = {"verified": True, "version": "TLSv1.1", "days_left": 90, "verify_error": None}
        findings = analyze_transport(tls, "https://example.com/", "https://example.com/", [])
        self.assertEqual(ids(findings), ["WS-TLS-004"])

    def test_https_to_http_downgrade_is_reported_once(self):
        chain = [
            {
                "status": 301,
                "from": "https://example.com/",
                "to": "http://example.com/",
            }
        ]
        findings = analyze_transport(None, "https://example.com/", "http://example.com/", chain)
        self.assertEqual(ids(findings), ["WS-TLS-005"])

    def test_http_to_https_redirect_is_not_a_downgrade(self):
        chain = [
            {"status": 301, "from": "http://example.com/", "to": "https://example.com/"}
        ]
        tls = {"verified": True, "version": "TLSv1.3", "days_left": 90, "verify_error": None}
        findings = analyze_transport(tls, "http://example.com/", "https://example.com/", chain)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()

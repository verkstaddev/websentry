"""Passive security posture checks.

Every function here is pure: it takes data already collected from the target
(response headers, cookies, HTML, TLS information) and returns findings.
"""

from __future__ import annotations

import re
from datetime import datetime
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

from .models import CHECKS, Finding

HSTS_MIN_MAX_AGE = 15552000  # 180 days
CERT_WARN_DAYS = 30
CERT_URGENT_DAYS = 15
CSP_SCRIPT_DIRECTIVES = ("script-src", "script-src-elem", "default-src")
_WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


def _finding(check_id: str, detail: str, severity: Optional[str] = None) -> Finding:
    check = CHECKS[check_id]
    return Finding(
        check_id=check.check_id,
        title=check.title,
        severity=severity or check.severity,
        category=check.category,
        detail=detail,
        fix=check.fix,
    )


def _parse_csp(value: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, rest = part.partition(" ")
        directives.setdefault(name.lower(), rest.strip().lower())
    return directives


def analyze_headers(headers: dict[str, str], is_https: bool) -> list[Finding]:
    """Check HTTP response headers. ``headers`` must use lower-case names."""
    findings: list[Finding] = []

    csp = headers.get("content-security-policy")
    csp_directives: dict[str, str] = {}
    if not csp:
        findings.append(_finding("WS-HDR-001", "No Content-Security-Policy header was sent."))
    else:
        csp_directives = _parse_csp(csp)
        script_scope = ""
        for name in CSP_SCRIPT_DIRECTIVES:
            if name in csp_directives:
                script_scope = csp_directives[name]
                break
        weak = [token for token in ("'unsafe-inline'", "'unsafe-eval'") if token in script_scope]
        if weak:
            findings.append(
                _finding("WS-HDR-002", f"Script directives allow {' and '.join(weak)}.")
            )

    if is_https:
        hsts = headers.get("strict-transport-security")
        if not hsts:
            findings.append(
                _finding("WS-HDR-003", "Strict-Transport-Security header is missing on an HTTPS response.")
            )
        else:
            match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
            max_age = int(match.group(1)) if match else 0
            if max_age < HSTS_MIN_MAX_AGE:
                findings.append(
                    _finding(
                        "WS-HDR-004",
                        f"Strict-Transport-Security max-age is {max_age} seconds ({max_age // 86400} days); "
                        "at least 180 days is recommended.",
                    )
                )

    xcto = headers.get("x-content-type-options")
    if (xcto or "").strip().lower() != "nosniff":
        detail = (
            "X-Content-Type-Options header is missing."
            if xcto is None
            else f"X-Content-Type-Options is '{xcto}' instead of 'nosniff'."
        )
        findings.append(_finding("WS-HDR-005", detail))

    if "x-frame-options" not in headers and "frame-ancestors" not in csp_directives:
        findings.append(
            _finding(
                "WS-HDR-006",
                "No X-Frame-Options header and no CSP frame-ancestors directive were sent.",
            )
        )

    if "referrer-policy" not in headers:
        findings.append(_finding("WS-HDR-007", "Referrer-Policy header is missing."))
    if "permissions-policy" not in headers:
        findings.append(_finding("WS-HDR-008", "Permissions-Policy header is missing."))

    banners: list[str] = []
    server = headers.get("server")
    if server and re.search(r"\d", server):
        banners.append(f"Server: {server}")
    powered = headers.get("x-powered-by")
    if powered:
        banners.append(f"X-Powered-By: {powered}")
    if banners:
        findings.append(
            _finding("WS-HDR-009", "Response reveals software details (" + "; ".join(banners) + ").")
        )

    return findings


def analyze_cookies(set_cookies: list[str], is_https: bool) -> list[Finding]:
    """Check Set-Cookie attributes for Secure, HttpOnly and SameSite."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(check_id: str, detail: str) -> None:
        key = (check_id, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(_finding(check_id, detail))

    for raw in set_cookies:
        parts = [part.strip() for part in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip() or "(unnamed)"
        attrs: dict[str, Optional[str]] = {}
        for part in parts[1:]:
            if not part:
                continue
            key, sep, value = part.partition("=")
            attrs[key.strip().lower()] = value.strip().lower() if sep else None
        secure = "secure" in attrs
        if is_https and not secure:
            add("WS-COOKIE-001", f"Cookie '{name}' is sent without the Secure attribute.")
        if "httponly" not in attrs:
            add("WS-COOKIE-002", f"Cookie '{name}' is readable by client-side scripts (no HttpOnly).")
        samesite = attrs.get("samesite")
        if samesite == "none" and not secure:
            add(
                "WS-COOKIE-003",
                f"Cookie '{name}' uses SameSite=None without Secure; browsers will reject it.",
            )
        if "samesite" not in attrs:
            add("WS-COOKIE-004", f"Cookie '{name}' does not set SameSite explicitly.")
    return findings


class _HTMLCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Optional[str]]] = []
        self.scripts: list[dict[str, Optional[str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        data = {name.lower(): value for name, value in attrs}
        lowered = tag.lower()
        if lowered == "form":
            self.forms.append(data)
        elif lowered == "script":
            self.scripts.append(data)


def _looks_like_html(html: str, content_type: str) -> bool:
    if not html.strip():
        return False
    if "html" in (content_type or "").lower():
        return True
    head = html[:2000].lower()
    return "<html" in head or "<form" in head or "<script" in head


def analyze_content(
    html: str,
    is_https: bool,
    content_type: str,
    site_host: str,
    base_url: str = "",
) -> tuple[list[Finding], bool]:
    """Inspect the main HTML document. Return ``(findings, inspected)``."""
    if not _looks_like_html(html, content_type):
        return [], False

    collector = _HTMLCollector()
    collector.feed(html)
    collector.close()

    findings: list[Finding] = []
    site = (site_host or "").lower()

    if is_https:
        for form in collector.forms:
            action = (form.get("action") or "").strip()
            if action.lower().startswith("http://"):
                findings.append(
                    _finding("WS-CNT-001", f"A form submits to an insecure URL: {action}")
                )
        for script in collector.scripts:
            src = (script.get("src") or "").strip()
            if src.lower().startswith("http://"):
                findings.append(
                    _finding("WS-CNT-002", f"A script is loaded over plain HTTP: {src}")
                )

    for script in collector.scripts:
        src = (script.get("src") or "").strip()
        if not src:
            continue
        absolute = urljoin(base_url, src) if base_url else src
        parts = urlsplit(absolute)
        host = (parts.hostname or "").lower()
        if parts.scheme in ("http", "https") and host and host != site:
            if not (script.get("integrity") or "").strip():
                label = src if len(src) <= 80 else src[:77] + "..."
                findings.append(
                    _finding(
                        "WS-CNT-003",
                        f"Third-party script has no integrity attribute: {label}",
                    )
                )
    return findings, True


def analyze_transport(
    tls: Optional[dict[str, Any]],
    requested_url: str,
    final_url: str,
    redirect_chain: list[dict[str, Any]],
) -> list[Finding]:
    """Check TLS usage, certificate state and redirect safety."""
    findings: list[Finding] = []
    downgraded = False
    for hop in redirect_chain or []:
        if str(hop.get("from", "")).lower().startswith("https://") and str(
            hop.get("to", "")
        ).lower().startswith("http://"):
            downgraded = True
    if requested_url.lower().startswith("https://") and final_url.lower().startswith("http://"):
        downgraded = True

    if downgraded:
        findings.append(
            _finding("WS-TLS-005", f"An HTTPS request ended on plain HTTP ({final_url}).")
        )
    elif final_url.lower().startswith("http://"):
        findings.append(
            _finding(
                "WS-TLS-001",
                "The site is served over plain HTTP; traffic is not encrypted or integrity-protected.",
            )
        )

    if tls is None:
        return findings

    if not tls.get("verified"):
        reason = tls.get("verify_error") or "unknown reason"
        findings.append(
            _finding("WS-TLS-002", f"TLS certificate verification failed: {reason}.")
        )

    version = tls.get("version") or ""
    if version in _WEAK_TLS_VERSIONS:
        findings.append(
            _finding("WS-TLS-004", f"The server negotiated an obsolete TLS version: {version}.")
        )

    days = tls.get("days_left")
    if tls.get("verified") and isinstance(days, (int, float)):
        if days < CERT_URGENT_DAYS:
            findings.append(
                _finding(
                    "WS-TLS-003",
                    f"The certificate expires in {int(days)} day(s).",
                    severity="high",
                )
            )
        elif days < CERT_WARN_DAYS:
            findings.append(
                _finding(
                    "WS-TLS-003",
                    f"The certificate expires in {int(days)} day(s).",
                    severity="medium",
                )
            )
    return findings

"""Shared data models and the check registry for websentry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
SEVERITY_PENALTY = {"low": 5, "medium": 12, "high": 25, "critical": 45}


@dataclass(frozen=True)
class Check:
    check_id: str
    title: str
    severity: str
    category: str  # transport | headers | cookies | content
    fix: str


CHECKS: dict[str, Check] = {
    # Transport
    "WS-TLS-001": Check(
        "WS-TLS-001",
        "HTTPS not used",
        "high",
        "transport",
        "Serve the site over HTTPS and redirect all HTTP traffic to it.",
    ),
    "WS-TLS-002": Check(
        "WS-TLS-002",
        "Certificate is not trusted",
        "high",
        "transport",
        "Install a certificate from a trusted CA that matches the hostname and is not self-signed or expired.",
    ),
    "WS-TLS-003": Check(
        "WS-TLS-003",
        "Certificate expires soon",
        "medium",
        "transport",
        "Renew the certificate and automate renewal so it cannot expire in production.",
    ),
    "WS-TLS-004": Check(
        "WS-TLS-004",
        "Weak TLS protocol",
        "high",
        "transport",
        "Disable TLS 1.0 and 1.1, and require TLS 1.2 or newer.",
    ),
    "WS-TLS-005": Check(
        "WS-TLS-005",
        "Redirect downgrades HTTPS to HTTP",
        "high",
        "transport",
        "Remove redirects from HTTPS to HTTP; redirect HTTP clients to HTTPS only.",
    ),
    # Headers
    "WS-HDR-001": Check(
        "WS-HDR-001",
        "Missing Content-Security-Policy",
        "high",
        "headers",
        "Add a Content-Security-Policy that restricts where scripts, objects and frames can load from.",
    ),
    "WS-HDR-002": Check(
        "WS-HDR-002",
        "Content-Security-Policy allows unsafe script sources",
        "medium",
        "headers",
        "Remove 'unsafe-inline' and 'unsafe-eval' from script-src and default-src; use nonces or hashes instead.",
    ),
    "WS-HDR-003": Check(
        "WS-HDR-003",
        "Missing Strict-Transport-Security",
        "high",
        "headers",
        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    ),
    "WS-HDR-004": Check(
        "WS-HDR-004",
        "HSTS max-age is too short",
        "medium",
        "headers",
        "Raise max-age to at least 15552000 seconds (180 days); 31536000 is recommended.",
    ),
    "WS-HDR-005": Check(
        "WS-HDR-005",
        "Missing X-Content-Type-Options",
        "medium",
        "headers",
        "Add X-Content-Type-Options: nosniff so browsers do not guess MIME types.",
    ),
    "WS-HDR-006": Check(
        "WS-HDR-006",
        "Missing clickjacking protection",
        "medium",
        "headers",
        "Add X-Frame-Options: DENY (or SAMEORIGIN) or a Content-Security-Policy frame-ancestors directive.",
    ),
    "WS-HDR-007": Check(
        "WS-HDR-007",
        "Missing Referrer-Policy",
        "low",
        "headers",
        "Add Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
    ),
    "WS-HDR-008": Check(
        "WS-HDR-008",
        "Missing Permissions-Policy",
        "low",
        "headers",
        "Add a Permissions-Policy that turns off browser features the site does not use.",
    ),
    "WS-HDR-009": Check(
        "WS-HDR-009",
        "Server banner disclosure",
        "low",
        "headers",
        "Hide or generalize the Server and X-Powered-By headers so software versions are not advertised.",
    ),
    # Cookies
    "WS-COOKIE-001": Check(
        "WS-COOKIE-001",
        "Cookie missing Secure flag",
        "medium",
        "cookies",
        "Add the Secure attribute to every cookie so it is only sent over HTTPS.",
    ),
    "WS-COOKIE-002": Check(
        "WS-COOKIE-002",
        "Cookie missing HttpOnly flag",
        "medium",
        "cookies",
        "Add HttpOnly to cookies that client-side scripts do not need to read.",
    ),
    "WS-COOKIE-003": Check(
        "WS-COOKIE-003",
        "SameSite=None without Secure",
        "high",
        "cookies",
        "Use SameSite=Lax or Strict, or add Secure when SameSite=None is required.",
    ),
    "WS-COOKIE-004": Check(
        "WS-COOKIE-004",
        "Cookie missing SameSite attribute",
        "low",
        "cookies",
        "Set SameSite=Lax (or Strict) explicitly on every cookie.",
    ),
    # Content
    "WS-CNT-001": Check(
        "WS-CNT-001",
        "Insecure form action",
        "high",
        "content",
        "Post forms to HTTPS URLs only.",
    ),
    "WS-CNT-002": Check(
        "WS-CNT-002",
        "Mixed-content script",
        "high",
        "content",
        "Load every script over HTTPS.",
    ),
    "WS-CNT-003": Check(
        "WS-CNT-003",
        "Script missing Subresource Integrity",
        "low",
        "content",
        "Add integrity and crossorigin attributes to third-party scripts, or self-host them.",
    ),
}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    category: str
    detail: str
    fix: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "detail": self.detail,
            "fix": self.fix,
        }

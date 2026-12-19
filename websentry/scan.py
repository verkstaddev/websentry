"""Scan orchestration: fetch, inspect, check and grade one URL."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from urllib.parse import urlsplit

from . import __version__
from .checks import analyze_content, analyze_cookies, analyze_headers, analyze_transport
from .fetch import DEFAULT_USER_AGENT, fetch, inspect_tls, normalize_url
from .grading import calculate_grades
from .models import SEVERITY_RANK


def scan(
    target: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Run every passive check against ``target`` and return a report dict."""
    url = normalize_url(target)
    result = fetch(url, timeout=timeout, user_agent=user_agent)
    final_url = result.final_url
    is_https = final_url.lower().startswith("https://")
    tls = inspect_tls(final_url, timeout=timeout, now=now) if is_https else None

    findings = []
    findings += analyze_headers(result.headers, is_https)
    findings += analyze_cookies(result.set_cookies, is_https)
    site_host = (urlsplit(final_url).hostname or "").lower()
    content_findings, content_inspected = analyze_content(
        result.body, is_https, result.content_type, site_host, base_url=final_url
    )
    findings += content_findings
    findings += analyze_transport(tls, url, final_url, result.redirect_chain)

    notes: dict[str, str] = {}
    if tls is not None:
        version = tls.get("version") or "unknown"
        notes["transport"] = f"TLS {version}" if tls.get("verified") else f"TLS {version}, unverified"
    elif is_https:
        notes["transport"] = "TLS unavailable"
    else:
        notes["transport"] = "plain HTTP"
    notes["cookies"] = "" if result.set_cookies else "no cookies set"
    notes["content"] = "" if content_inspected else "document is not HTML"

    grades = calculate_grades(findings, notes)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.check_id))
    return {
        "tool": "websentry",
        "version": __version__,
        "target": url,
        "final_url": final_url,
        "status": result.status,
        "redirect_chain": result.redirect_chain,
        "tls": tls,
        "content_type": result.content_type,
        "grade": grades,
        "findings": [finding.to_dict() for finding in findings],
    }

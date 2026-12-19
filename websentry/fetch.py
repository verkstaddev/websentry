"""HTTP fetching and TLS inspection helpers (standard library only)."""

from __future__ import annotations

import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

from . import __version__

DEFAULT_USER_AGENT = f"websentry/{__version__} (passive security posture audit)"
MAX_BODY_BYTES = 512 * 1024


class FetchError(Exception):
    """Raised when the target cannot be fetched."""


@dataclass
class FetchResult:
    requested_url: str
    final_url: str
    status: int
    headers: dict[str, str]
    set_cookies: list[str]
    body: str
    content_type: str
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)


class _RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        self.chain: list[dict[str, Any]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = urljoin(req.full_url, newurl)
        self.chain.append({"status": code, "from": req.full_url, "to": target})
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def normalize_url(url: str) -> str:
    """Validate that ``url`` is an absolute http(s) URL and return it stripped."""
    cleaned = (url or "").strip()
    parts = urlsplit(cleaned)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must start with http:// or https:// and include a host name")
    return cleaned


def fetch(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
    max_bytes: int = MAX_BODY_BYTES,
) -> FetchResult:
    """GET ``url`` (following redirects) and record the redirect chain."""
    url = normalize_url(url)
    redirect_handler = _RecordingRedirectHandler()
    opener = urllib.request.build_opener(redirect_handler)
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "identity",
        },
        method="GET",
    )
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLCertVerificationError):
            # The certificate is bad, but the page itself is still worth auditing:
            # retry without verification and let inspect_tls report the problem.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            fallback = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=context), redirect_handler
            )
            try:
                response = fallback.open(request, timeout=timeout)
            except urllib.error.HTTPError as http_exc:
                response = http_exc
            except (urllib.error.URLError, OSError, ValueError) as fallback_exc:
                fallback_reason = getattr(fallback_exc, "reason", fallback_exc)
                raise FetchError(f"could not fetch {url}: {fallback_reason}") from fallback_exc
        else:
            raise FetchError(f"could not fetch {url}: {reason}") from exc

    try:
        status = int(getattr(response, "status", None) or getattr(response, "code", 0) or 0)
        raw_body = response.read(max_bytes)
        headers_obj = response.headers
        set_cookies = list(headers_obj.get_all("Set-Cookie") or []) if headers_obj is not None else []
        headers: dict[str, str] = {}
        if headers_obj is not None:
            for key, value in headers_obj.items():
                name = key.lower()
                if name == "set-cookie":
                    continue
                headers[name] = f"{headers[name]}, {value}" if name in headers else value
        final_url = response.geturl() if hasattr(response, "geturl") else url
    finally:
        try:
            response.close()
        except Exception:  # pragma: no cover - defensive close
            pass

    content_type = headers.get("content-type", "")
    charset = "utf-8"
    match = re.search(r"charset=([\w.-]+)", content_type, re.IGNORECASE)
    if match:
        charset = match.group(1)
    try:
        body = raw_body.decode(charset, errors="replace")
    except LookupError:
        body = raw_body.decode("utf-8", errors="replace")

    return FetchResult(
        requested_url=url,
        final_url=final_url,
        status=status,
        headers=headers,
        set_cookies=set_cookies,
        body=body,
        content_type=content_type,
        redirect_chain=redirect_handler.chain,
    )


def _cert_name(entries: Any) -> str:
    if not entries:
        return ""
    flat: list[str] = []
    for rdn in entries:
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                flat.append(value)
    return ", ".join(flat)


def _parse_cert_time(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _fill_unverified(info: dict[str, Any], host: str, port: int, timeout: float) -> None:
    """Best-effort protocol and cipher read without certificate verification."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                info["version"] = tls_sock.version()
                cipher = tls_sock.cipher()
                info["cipher"] = cipher[0] if cipher else None
    except (ssl.SSLError, OSError):
        pass


def inspect_tls(
    url: str, *, timeout: float = 10.0, now: Optional[datetime] = None
) -> Optional[dict[str, Any]]:
    """Inspect the TLS endpoint of an https:// URL. Returns None for other schemes."""
    parts = urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.hostname:
        return None
    host = parts.hostname
    port = parts.port or 443
    now = now or datetime.now(timezone.utc)
    info: dict[str, Any] = {
        "host": host,
        "port": port,
        "verified": False,
        "verify_error": None,
        "version": None,
        "cipher": None,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "days_left": None,
    }
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                info["verified"] = True
                info["version"] = tls_sock.version()
                cipher = tls_sock.cipher()
                info["cipher"] = cipher[0] if cipher else None
                cert = tls_sock.getpeercert()
                if cert:
                    info["subject"] = _cert_name(cert.get("subject"))
                    info["issuer"] = _cert_name(cert.get("issuer"))
                    not_before = _parse_cert_time(cert.get("notBefore"))
                    not_after = _parse_cert_time(cert.get("notAfter"))
                    if not_before is not None:
                        info["not_before"] = not_before.isoformat()
                    if not_after is not None:
                        info["not_after"] = not_after.isoformat()
                        info["days_left"] = int((not_after - now).total_seconds() // 86400)
    except ssl.SSLCertVerificationError as exc:
        info["verify_error"] = getattr(exc, "verify_message", None) or str(exc)
        _fill_unverified(info, host, port, timeout)
    except (ssl.SSLError, OSError) as exc:
        info["verify_error"] = info["verify_error"] or str(exc)
        _fill_unverified(info, host, port, timeout)
    return info

# websentry

[![CI](https://github.com/auzzybuilds/websentry/actions/workflows/ci.yml/badge.svg)](https://github.com/auzzybuilds/websentry/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![License](https://img.shields.io/badge/license-MIT-blue)

**websentry is a passive HTTP security posture scanner in Python.** Give it a URL you own or are authorized to test. It fetches the page, inspects security headers, cookie flags, TLS, the redirect chain and the main HTML document, then prints a graded (A-F) report with concrete fixes. One pass, read-only, standard library only.

```text
$ python3 -m examples.fixture_server &
$ python3 -m websentry scan http://127.0.0.1:8765/bad
websentry 0.1.0 - passive security posture report
====================================================
target      : http://127.0.0.1:8765/bad
final URL   : http://127.0.0.1:8765/bad
status      : 200
TLS         : not used (plain HTTP)
redirects   : none

OVERALL GRADE: F (50/100)

Category scores
  transport  C   75/100  (plain HTTP)
  headers    F   36/100
  cookies    B   83/100
  content    A   90/100

Findings (11)
----------------------------------------
[HIGH] WS-HDR-001  Missing Content-Security-Policy
  category : headers
  detail   : No Content-Security-Policy header was sent.
  fix      : Add a Content-Security-Policy that restricts where scripts, objects and frames can load from.

[HIGH] WS-TLS-001  HTTPS not used
  category : transport
  detail   : The site is served over plain HTTP; traffic is not encrypted or integrity-protected.
  fix      : Serve the site over HTTPS and redirect all HTTP traffic to it.
```

## Why it exists

Most quick wins in web hardening are missing browser protections: no Content-Security-Policy, cookies without `Secure` or `HttpOnly`, short HSTS, weak TLS, mixed content. websentry checks them in one pass, grades each category and gives one concrete fix per finding, so the report can go straight into a ticket.

## Quick start

Requires Python 3.10 or newer. No third-party packages.

```bash
# Terminal 1: demo server on 127.0.0.1:8765 with /bad and /good profiles
python3 -m examples.fixture_server

# Terminal 2
python3 -m websentry scan http://127.0.0.1:8765/bad
python3 -m websentry scan http://127.0.0.1:8765/good --format json
python3 -m websentry scan https://example.com --format markdown --out report.md
python3 -m websentry scan https://example.com --min-grade B
```

`pip install .` also installs a `websentry` console command. Only scan systems you own or have written permission to test.

## What it checks

| Check | Severity | Condition |
| --- | --- | --- |
| `WS-TLS-001` HTTPS not used | high | the final page is served over plain HTTP |
| `WS-TLS-002` Certificate is not trusted | high | TLS verification fails (self-signed, expired, wrong host name, untrusted CA) |
| `WS-TLS-003` Certificate expires soon | medium (high under 15 days) | verified certificate has fewer than 30 days left |
| `WS-TLS-004` Weak TLS protocol | high | negotiated version is older than TLS 1.2 |
| `WS-TLS-005` Redirect downgrades HTTPS to HTTP | high | a hop or the final URL drops from HTTPS to HTTP |
| `WS-HDR-001` Missing Content-Security-Policy | high | no CSP header |
| `WS-HDR-002` CSP allows unsafe script sources | medium | `'unsafe-inline'` or `'unsafe-eval'` in `script-src`, `script-src-elem` or `default-src` |
| `WS-HDR-003` Missing Strict-Transport-Security | high | HTTPS response without HSTS |
| `WS-HDR-004` HSTS max-age is too short | medium | `max-age` missing or below 15552000 seconds (180 days) |
| `WS-HDR-005` Missing X-Content-Type-Options | medium | header missing or not `nosniff` |
| `WS-HDR-006` Missing clickjacking protection | medium | no `X-Frame-Options` and no CSP `frame-ancestors` |
| `WS-HDR-007` Missing Referrer-Policy | low | header missing |
| `WS-HDR-008` Missing Permissions-Policy | low | header missing |
| `WS-HDR-009` Server banner disclosure | low | `Server` contains a version number or `X-Powered-By` is present |
| `WS-COOKIE-001` Cookie missing Secure flag | medium | HTTPS response sets a cookie without `Secure` |
| `WS-COOKIE-002` Cookie missing HttpOnly flag | medium | cookie without `HttpOnly` |
| `WS-COOKIE-003` SameSite=None without Secure | high | `SameSite=None` and no `Secure` attribute |
| `WS-COOKIE-004` Cookie missing SameSite attribute | low | cookie does not set `SameSite` |
| `WS-CNT-001` Insecure form action | high | HTTPS page with a form whose `action` is `http://` |
| `WS-CNT-002` Mixed-content script | high | HTTPS page loading a script over `http://` |
| `WS-CNT-003` Script missing Subresource Integrity | low | third-party script over http(s) without an `integrity` attribute |

## Grading

- Each category starts at 100. Every finding subtracts 45 (critical), 25 (high), 12 (medium) or 5 (low); a category score cannot go below 0.
- Overall score = 0.30 transport + 0.40 headers + 0.20 cookies + 0.10 content.
- Letter grades: A 90+, B 80+, C 70+, D 60+, F below 60.
- Caps: plain HTTP or an HTTPS-to-HTTP redirect caps the overall score at 50 (F). An untrusted certificate caps it at 75 (C).
- Categories with nothing to inspect say so: `no cookies set` and `document is not HTML` keep a score of 100.

## How it works

```text
target URL
  -> fetch           one GET, redirect chain recorded, body capped at 512 KB
  -> TLS inspect     verified handshake; on failure the verification error is recorded and an unverified read gets protocol/cipher
  -> pure checks     headers, cookies, HTML (forms, scripts, SRI), transport and redirects
  -> grading         category scores, weights and caps
  -> report          text, JSON or Markdown
```

If certificate verification fails, the fetch retries once without verification so the page can still be audited; the certificate problem is still reported as `WS-TLS-002`. All checking logic lives in pure functions (`checks.py`, `grading.py`) that take collected data, so they are tested without network access.

## Measured results (local demos)

| Target | Overall | Findings | Notes |
| --- | --- | --- | --- |
| `http://127.0.0.1:8799/bad` (fixture server) | F (50/100) | 11 | headers F 36, cookies B 83, content A 90, transport C 75 (plain HTTP) |
| `http://127.0.0.1:8799/good` (fixture server) | F (50/100) | 1 | every category scores A 100; only `WS-TLS-001` fires; the F comes from the plain-HTTP cap |
| Test suite | - | - | 78 tests pass locally on Python 3.12 |

CI runs the tests on Python 3.10 and 3.12 and scans the local fixture server.

## Testing

```bash
python3 -m unittest discover -s tests
```

The suite covers every check, grading weights and caps, HTTP redirects and cookies against local servers, and an HTTPS fixture with a temporary self-signed certificate. The two TLS integration tests need an `openssl` binary to create that certificate and are skipped when it is missing.

## Usage reference

| Flag | Values | Notes |
| --- | --- | --- |
| `--format` | `text`, `json`, `markdown` | default `text` |
| `--out FILE` | path | write the report to a file; a one-line status goes to stderr |
| `--timeout SECONDS` | number > 0 | network timeout (default 10) |
| `--min-grade GRADE` | `A` to `F` | exit with code 1 when the overall grade is worse than GRADE |
| `--user-agent VALUE` | string | custom User-Agent header |

Exit codes: `0` scan finished, `1` grade below `--min-grade`, `2` usage error, bad URL, unreachable target or unwritable output.

## Limitations

- Passive single-request audit. It does not test injection, access control, business logic or missing patches. It is not a penetration test.
- Only the main HTML document is inspected; subresources, script-generated headers and rendered DOM are out of scope.
- Certificate subject, issuer and expiry are shown only when verification succeeds; otherwise only the verification error is reported.
- Redirects follow urllib's default limit of 10 hops.
- Grades prioritise fixes; they are not a certification or compliance result.
- Only scan systems you own or have written permission to test.

## Project layout

```text
websentry/
  websentry/    fetch.py, checks.py, grading.py, scan.py, report.py, models.py, cli.py
  tests/        unittest suites for checks, grading, fetch/TLS, scan and CLI
  examples/     fixture_server.py: local /bad and /good demo profiles
  .github/workflows/ci.yml
```

## License

MIT - see [LICENSE](LICENSE).

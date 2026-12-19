"""Command line interface for websentry."""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .fetch import DEFAULT_USER_AGENT, FetchError
from .grading import grade_worse_than
from .report import render_json, render_markdown, render_text
from .scan import scan

_RENDERERS = {"text": render_text, "json": render_json, "markdown": render_markdown}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websentry",
        description="Passive HTTP security posture scanner: grades security headers, cookies, TLS and mixed content.",
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    scan_parser = sub.add_parser("scan", help="scan one URL you own or are authorized to test")
    scan_parser.add_argument("url", metavar="URL", help="http:// or https:// URL of an authorized target")
    scan_parser.add_argument("--format", choices=tuple(_RENDERERS), default="text", help="report format")
    scan_parser.add_argument("--out", metavar="FILE", help="write the report to FILE instead of standard output")
    scan_parser.add_argument(
        "--timeout", type=float, default=10.0, metavar="SECONDS", help="network timeout (default: 10)"
    )
    scan_parser.add_argument(
        "--min-grade",
        choices=("A", "B", "C", "D", "F"),
        default=None,
        metavar="GRADE",
        help="exit with code 1 when the overall grade is worse than this letter",
    )
    scan_parser.add_argument(
        "--user-agent", default=DEFAULT_USER_AGENT, help="User-Agent header sent with requests"
    )

    sub.add_parser("version", help="print the version")
    return parser


def main(
    argv: Optional[Sequence[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if exc.code is not None else 0

    if args.command == "version":
        print(f"websentry {__version__}", file=out)
        return 0

    if args.timeout <= 0:
        print("websentry: --timeout must be greater than 0", file=err)
        return 2

    try:
        data = scan(args.url, timeout=args.timeout, user_agent=args.user_agent)
    except ValueError as exc:
        print(f"websentry: {exc}", file=err)
        return 2
    except FetchError as exc:
        print(f"websentry: {exc}", file=err)
        return 2

    text = _RENDERERS[args.format](data)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            print(f"websentry: cannot write {args.out}: {exc.strerror or exc}", file=err)
            return 2
        overall = data["grade"]["overall"]
        print(
            f"websentry: wrote {args.format} report to {args.out} "
            f"(grade {overall['letter']}, {len(data['findings'])} findings)",
            file=err,
        )
    else:
        out.write(text)

    if args.min_grade:
        grade = data["grade"]["overall"]["letter"]
        if grade_worse_than(grade, args.min_grade):
            return 1
    return 0

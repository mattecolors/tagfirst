from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, report, scan
from .apis import ApiError
from .rules import RULES, SEVERITY_ORDER


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="tagfirst",
        description="Find crypto and length-handling mistakes in embedded C, and show the path to each one.")
    ap.add_argument("paths", nargs="*", type=Path, help="files or folders to scan")
    ap.add_argument("-f", "--format", choices=("text", "json", "sarif", "html"), default="text")
    ap.add_argument("-o", "--output", type=Path, help="write the report here instead of the terminal")
    ap.add_argument("--root", type=Path, default=Path("."),
                    help="folder that file names are relative to, and where tagfirst.toml is read from (default: .)")
    ap.add_argument("--apis", type=Path, action="append", default=[], metavar="TOML",
                    help="extra descriptions of functions, in the format of apis.toml")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths, e.g. '*/lib/*'")
    ap.add_argument("--bundled", action="store_true",
                    help="also analyse copies of known libraries (wolfSSL, mbedTLS, CMSIS, ...) found inside the folder")
    ap.add_argument("--rule", action="append", default=[], choices=sorted(RULES), help="report only this rule")
    ap.add_argument("--min-severity", choices=tuple(SEVERITY_ORDER), default="low")
    ap.add_argument("--since", metavar="REV", help="show only findings that were not there at this git revision")
    ap.add_argument("--baseline", type=Path, help="leave out findings recorded in this file")
    ap.add_argument("--write-baseline", type=Path, metavar="FILE", help="record the current findings and exit")
    ap.add_argument("--checked", action="store_true",
                    help="list what was recognised and judged, including everything that was fine")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--version", action="version", version=f"tagfirst {__version__}")
    return ap


def main(argv: list[str] | None = None) -> int:
    """Exit status: 0 nothing found, 1 findings, 2 could not run."""
    ap = parser()
    args = ap.parse_args(argv)
    if args.list_rules:
        for r in RULES.values():
            print(f"{r.id:<18} {r.severity:<7} CWE-{r.cwe:<5} {r.title}")
        return 0
    if not args.paths:
        ap.error("give at least one file or folder")
    try:
        return run(args)
    except (scan.ScanError, ApiError, OSError) as e:
        print(f"tagfirst: {e}", file=sys.stderr)
        return 2


def run(args) -> int:
    root = args.root.resolve()
    result = scan.scan(args.paths, root, args.apis, args.exclude, args.bundled)
    if args.write_baseline:
        scan.write_baseline(result, args.write_baseline)
        print(f"recorded {len(result.findings)} findings in {args.write_baseline}")
        return 0
    known = scan.read_baseline(args.baseline) if args.baseline else set()
    if args.since:
        known |= scan.known_at(args.since, args.paths, root, args.apis, args.exclude, args.bundled)
    if known:
        scan.drop_known(result, known)
    limit = SEVERITY_ORDER[args.min_severity]
    result.findings = [f for f in result.findings if SEVERITY_ORDER[f.severity] <= limit
                       and (not args.rule or f.rule in args.rule)]
    for w in result.warnings:
        print(f"tagfirst: {w}", file=sys.stderr)

    if args.checked:
        text = report.checked(result)
    elif args.format == "html":
        from .html import to_html
        text = to_html(result, root.name)
    elif args.format == "text":
        color = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = report.terminal(result, color or os.environ.get("FORCE_COLOR") == "1" and args.output is None)
    else:
        text = report.to_json(result) if args.format == "json" else report.to_sarif(result)
    if args.output:
        args.output.write_text(text + "\n")
    else:
        print(text)
    return 1 if result.findings else 0

"""Terminal, JSON and SARIF output."""

from __future__ import annotations

import json
import textwrap
from collections import Counter

from . import __version__
from .rules import RULES, Finding
from .scan import Result, fingerprints

COLORS = {"high": "31;1", "medium": "33;1", "low": "36", "dim": "2", "bold": "1"}
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def terminal(result: Result, color: bool, width: int = 100) -> str:
    def paint(text: str, style: str) -> str:
        return f"\x1b[{COLORS[style]}m{text}\x1b[0m" if color else text

    out = []
    for f in result.findings:
        out.append(f"{paint(f'{f.pos.file}:{f.pos.line}', 'bold')}  {paint(f.severity, f.severity)}  "
                   f"{f.rule}  {paint(f'CWE-{f.cwe}', 'dim')}")
        out += textwrap.wrap(f.message, width - 2, initial_indent="  ", subsequent_indent="  ")
        shown = f.steps or []
        for i, s in enumerate(shown, 1):
            where = f"{s.pos.file}:{s.pos.line}"
            source = _line(result, s.pos.file, s.pos.line)
            out.append(f"    {i}  {paint(where, 'dim')}  {s.note}")
            if source:
                out.append(f"       {paint('|', 'dim')} {source[:width - 9]}")
        out += textwrap.wrap("fix: " + f.info.fix, width - 2, initial_indent="  ", subsequent_indent="       ")
        out.append("")
    counts = {s: sum(f.severity == s for f in result.findings) for s in ("high", "medium", "low")}
    total = len(result.findings)
    summary = f"{total} finding{'s' * (total != 1)}"
    if total:
        summary += " (" + ", ".join(f"{n} {s}" for s, n in counts.items() if n) + ")"
    summary += f" in {result.file_count} files, {result.line_count} lines"
    if result.suppressed:
        summary += f"; {len(result.suppressed)} suppressed"
    if result.known:
        summary += f"; {result.known} already known"
    out.append(summary)
    if result.left_out:
        out += textwrap.wrap("Left out " + ", ".join(f"{n} source files of {lib}" for lib, n in result.left_out.items())
                             + ". Use --bundled to include them.", width)
    out += textwrap.wrap(looked_at(result), width)
    return "\n".join(out)


KINDS = {"input": ("place", "places", "where outside data comes in"), "install": ("install or boot", "installs or boots", ""),
         "check": ("signature or tag check", "signature or tag checks", ""), "encryption": ("encryption", "encryptions", ""),
         "decryption": ("decryption", "decryptions", ""), "random": ("random number call", "random number calls", ""),
         "length": ("length or index from outside", "lengths or indexes from outside", "")}


def looked_at(result: Result) -> str:
    """No findings can mean the code is fine or that nothing in it was understood. Say which."""
    count = Counter(kind for kind, *_ in {r[:3] for r in result.recognised})
    parts = [" ".join(filter(None, (str(count[k]), one if count[k] == 1 else many, rest)))
             for k, (one, many, rest) in KINDS.items() if count[k]]
    if not count["input"]:
        return ("Did not recognise any place where outside data comes in, so most rules had nothing to follow. If this "
                "code reads from a wire or a chip with its own functions, describe them in tagfirst.toml.")
    return "Looked at " + ", ".join(parts) + ". Use --checked to list them."


def checked(result: Result) -> str:
    flagged = {(s.pos.file, s.pos.line) for f in result.findings for s in f.steps} | {
        (f.pos.file, f.pos.line) for f in result.findings}
    out = []
    for kind, (_, many, rest) in KINDS.items():
        rows = {(file, line): what for k, file, line, what in result.recognised if k == kind}
        if rows:
            out.append(f"{many} {rest}".strip().capitalize() + f" ({len(rows)})")
            out += [f"  {'!' if at in flagged else ' '} {at[0]}:{at[1]}  {what}" for at, what in rows.items()]
            out.append("")
    out.append("! marks a line that one of the findings goes through." if flagged else "No findings.")
    return "\n".join(out)


def _line(result: Result, file: str, line: int) -> str:
    lines = result.lines.get(file, [])
    return " ".join(lines[line - 1].split()) if 0 < line <= len(lines) else ""


def as_dict(f: Finding, fingerprint: str) -> dict:
    return {
        "rule": f.rule, "severity": f.severity, "cwe": f.cwe, "file": f.pos.file, "line": f.pos.line,
        "column": f.pos.col, "function": f.function, "message": f.message, "why": f.info.why, "fix": f.info.fix,
        "from_outside": bool(f.data), "fingerprint": fingerprint,
        "steps": [{"file": s.pos.file, "line": s.pos.line, "note": s.note} for s in f.steps]}


def to_json(result: Result) -> str:
    return json.dumps({
        "tool": "tagfirst", "version": __version__, "files": result.file_count, "lines": result.line_count,
        "findings": [as_dict(f, p) for f, p in zip(result.findings, fingerprints(result))],
        "suppressed": [{"rule": f.rule, "file": f.pos.file, "line": f.pos.line, "reason": why}
                       for f, why in result.suppressed],
        "left_out": result.left_out,
        "recognised": [{"kind": k, "file": file, "line": line, "what": what}
                       for k, file, line, what in result.recognised]}, indent=1)


def to_sarif(result: Result) -> str:
    def location(pos, note=None):
        where = {"physicalLocation": {"artifactLocation": {"uri": pos.file, "uriBaseId": "SRCROOT"},
                                      "region": {"startLine": max(pos.line, 1)}}}
        if note:
            where["message"] = {"text": note}
        return where

    rules = [{
        "id": r.id, "shortDescription": {"text": r.title}, "fullDescription": {"text": r.why},
        "help": {"text": r.fix}, "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {"tags": ["security", f"external/cwe/cwe-{r.cwe:03d}"],
                       "security-severity": {"high": "8.0", "medium": "5.5", "low": "3.0"}[r.severity]},
    } for r in RULES.values()]
    index = {r: i for i, r in enumerate(RULES)}
    results = []
    for f, p in zip(result.findings, fingerprints(result)):
        entry = {"ruleId": f.rule, "ruleIndex": index[f.rule], "level": SARIF_LEVEL[f.severity],
                 "message": {"text": f"{f.message}. {f.info.fix}"}, "locations": [location(f.pos)],
                 "partialFingerprints": {"tagfirst/v1": p}}
        if f.steps:
            entry["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": location(s.pos, s.note)} for s in f.steps]}]}]
        results.append(entry)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "tagfirst", "version": __version__, "rules": rules}},
                  "columnKind": "unicodeCodePoints", "results": results}]}, indent=1)

"""Scores tagfirst on the labelled corpus.

A line comment `// expect: rule-id` marks where a finding belongs. A finding on
that line with that rule is a true positive, any other finding is a false
positive, and a label nothing matched is a miss. Functions named ok_* are the
negative cases.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

from tagfirst.apis import Apis
from tagfirst.engine import Engine
from tagfirst.project import Project
from tagfirst.rules import RULES
from tagfirst.scan import scan as run_scan

ROOT = Path(__file__).resolve().parent.parent
LABEL = re.compile(r"//\s*expect:\s*([\w\-, ]+)")


def units(folder: Path) -> list[Path]:
    """Each .c file is its own program; a subfolder is one program of several files."""
    return sorted(p for p in folder.iterdir() if p.is_dir() or p.suffix == ".c")


def labels(folder: Path) -> set[tuple[str, int, str]]:
    found = set()
    for path in sorted(folder.rglob("*.c")):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            m = LABEL.search(line)
            for rule in m.group(1).split(",") if m else ():
                found.add((path.relative_to(ROOT).as_posix(), n, rule.strip()))
    return found


def negatives(folder: Path) -> int:
    return sum(len(re.findall(r"^[\w \*]*\bok_\w+\(", p.read_text(), re.M)) for p in folder.rglob("*.c"))


def scan(folder: Path) -> set[tuple[str, int, str]]:
    found = set()
    for unit in units(folder):
        for f in Engine(Project([unit], root=ROOT), Apis()).run():
            found.add((f.pos.file, f.pos.line, f.rule))
    return found


def range_labels() -> set[tuple[str, int, str]]:
    rows = re.findall(r"^\| (vulnerable/\S+):(\d+) \| ([\w-]+) \|", (ROOT / "range/ANSWERS.md").read_text(), re.M)
    return {(f"range/{file}", int(line), rule) for file, line, rule in rows}


def scan_range(variant: str) -> set[tuple[str, int, str]]:
    base = ROOT / "range"
    result = run_scan([base / variant, base / "common", base / "sim/hal.h"], base)
    return {(f"range/{f.pos.file}", f.pos.line, f.rule) for f in result.findings}


def compare(want: set, got: set) -> dict:
    unknown = {r for _, _, r in want} - set(RULES)
    if unknown:
        raise SystemExit(f"unknown rule in a label: {unknown}")
    rows = {}
    for rule in RULES:
        w, g = {x for x in want if x[2] == rule}, {x for x in got if x[2] == rule}
        rows[rule] = {"tp": len(w & g), "fp": len(g - w), "fn": len(w - g)}
    total = Counter()
    for r in rows.values():
        total.update(r)
    return {"rules": rows, "total": dict(total), "missed": sorted(want - got), "extra": sorted(got - want)}


def score(folder: Path) -> dict:
    return compare(labels(folder), scan(folder)) | {"negatives": negatives(folder)}


def ratio(a: int, b: int) -> str:
    return f"{a / (a + b):.2f}" if a + b else "  - "


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", nargs="?", default="corpus/dev")
    ap.add_argument("--range", action="store_true", help="score the practice firmware against range/ANSWERS.md")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.range:
        result = compare(range_labels(), scan_range("vulnerable"))
        result["fixed_variant_findings"] = sorted(scan_range("fixed"))
    else:
        result = score(ROOT / args.folder)
    if args.json:
        print(json.dumps(result, indent=1))
        return
    print(f"{'rule':<18} {'tp':>3} {'fp':>3} {'fn':>3}  precision  recall")
    for rule, r in [*result["rules"].items(), ("total", result["total"])]:
        print(f"{rule:<18} {r['tp']:>3} {r['fp']:>3} {r['fn']:>3}  {ratio(r['tp'], r['fp']):>9}  {ratio(r['tp'], r['fn']):>6}")
    if args.range:
        print(f"findings on the fixed variant: {len(result['fixed_variant_findings'])}")
    else:
        print(f"negative cases (ok_ functions): {result['negatives']}")
    for name in ("missed", "extra"):
        for file, line, rule in result[name]:
            print(f"{name}: {file}:{line} {rule}")


if __name__ == "__main__":
    main()

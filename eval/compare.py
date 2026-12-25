"""Runs cppcheck and semgrep over the same labelled code and counts by function.

None of these tools agree on which line a bug is on, or what it is called, so the
comparison is generous to all of them: a labelled function counts as found if the
tool says anything at all inside it, and an ok_ function counts against the tool
if it says anything there. tagfirst is scored the same way here.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import score
from score import ROOT
from tagfirst.project import PARSER


def functions(folder: Path) -> list[tuple[str, int, int, str]]:
    """(file, first line, last line, name) for each function."""
    out = []
    for path in sorted(folder.rglob("*.c")):
        for node in PARSER.parse(path.read_bytes()).root_node.children:
            if node.type == "function_definition":
                name = node.child_by_field_name("declarator")
                while name.type != "identifier":
                    name = name.child_by_field_name("declarator")
                out.append((path.relative_to(ROOT).as_posix(), node.start_point[0] + 1, node.end_point[0] + 1, name.text.decode()))
    return out


def cppcheck(folder: Path) -> set[tuple[str, int]]:
    done = subprocess.run(["cppcheck", "--enable=warning,portability", "--inconclusive", "--platform=unix32", "--xml",
                           "--suppress=missingInclude", "--quiet", str(folder)], capture_output=True, text=True)
    found = set()
    for error in ET.fromstring(done.stderr).iter("error"):
        for loc in list(error.iter("location"))[:1]:
            found.add((Path(loc.get("file")).resolve().relative_to(ROOT).as_posix(), int(loc.get("line"))))
    return found


def semgrep(binary: str, config: str, folder: Path) -> set[tuple[str, int]]:
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(folder, Path(tmp) / "code")
        done = subprocess.run([binary, "scan", "--metrics=off", "--json", "--quiet", "--no-git-ignore", "--config", config,
                               str(Path(tmp) / "code")], capture_output=True, text=True)
        results = json.loads(done.stdout)["results"]
        base = Path(tmp).resolve() / "code"
        return {((folder / Path(r["path"]).resolve().relative_to(base)).relative_to(ROOT).as_posix(),
                 r["start"]["line"]) for r in results}


def tally(name: str, found: set[tuple[str, int]], folders: list[Path]) -> None:
    hit = bad = noisy = ok = 0
    for folder in folders:
        want = {(f, n) for f, n, _ in score.labels(folder)}
        for file, a, b, fn in functions(folder):
            said = any(f == file and a <= n <= b for f, n in found)
            if any(f == file and a <= n <= b for f, n in want):
                bad += 1
                hit += said
            elif fn.startswith("ok_"):
                ok += 1
                noisy += said
    print(f"{name:<22} found {hit:>2} of {bad} labelled functions, spoke up on {noisy:>2} of {ok} correct ones")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folders", nargs="*", default=["corpus/dev", "corpus/heldout"])
    ap.add_argument("--semgrep", default="semgrep", help="path to the semgrep program")
    ap.add_argument("--semgrep-config", action="append", metavar="CONFIG",
                    help="rule sets to try, each on its own (default: p/c)")
    args = ap.parse_args()
    for one in args.folders:
        folder = ROOT / one
        print(one)
        tally("tagfirst", {(f, n) for f, n, _ in score.scan(folder)}, [folder])
        if shutil.which("cppcheck"):
            tally("cppcheck", cppcheck(folder), [folder])
        if shutil.which(args.semgrep):
            for config in args.semgrep_config or ["p/c"]:
                tally(f"semgrep {Path(config).name}", semgrep(args.semgrep, config, folder), [folder])


if __name__ == "__main__":
    main()

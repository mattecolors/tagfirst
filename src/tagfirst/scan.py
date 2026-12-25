"""Runs a scan and works out which findings to show: suppressions, baseline, --since."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tarfile
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .apis import Apis
from .engine import Engine
from .project import Project
from .rules import SEVERITY_ORDER, Finding

CONFIG = "tagfirst.toml"
IGNORE = re.compile(r"tagfirst:\s*ignore\[([\w\-, ]+)\]\s*(.*?)\s*(?:\*/)?$")


class ScanError(Exception):
    pass


@dataclass
class Result:
    findings: list[Finding]
    lines: dict[str, list[str]]
    line_count: int
    file_count: int
    suppressed: list[tuple[Finding, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    recognised: list[tuple[str, str, int, str]] = field(default_factory=list)  # kind, file, line, what
    left_out: dict[str, int] = field(default_factory=dict)  # library -> source files not analysed
    known: int = 0  # left out because a baseline or an older revision already had them


def scan(paths: list[Path], root: Path, apis: list[Path] = (), exclude: list[str] = (),
         bundled: bool = False) -> Result:
    for p in paths:
        if not p.exists():
            raise ScanError(f"{p}: no such file or directory")
    extra = list(apis)
    if (root / CONFIG).is_file() and root / CONFIG not in extra:
        extra.insert(0, root / CONFIG)
    project = Project(paths, exclude, root, bundled)
    if not project.lines:
        raise ScanError("no .c or .h files found under " + ", ".join(map(str, paths)))
    result = Result([], project.lines, project.line_count, len(project.lines))
    result.left_out = project.left_out
    engine = Engine(project, Apis(extra))
    for f in engine.run():
        reason = _suppression(f, project.lines.get(f.pos.file, []), result.warnings)
        if reason:
            result.suppressed.append((f, reason))
        else:
            result.findings.append(f)
    result.findings.sort(key=triage_key)
    result.recognised = sorted({(kind, pos.file, pos.line, what) for (kind, pos), what in engine.recognised().items()})
    broken = sorted(((n, file) for file, n in project.parse_errors.items() if file.endswith(".c")), reverse=True)
    if len(broken) > 3:
        places, (n, worst) = sum(n for n, _ in broken), broken[0]
        result.warnings.append(f"{places} places in {len(broken)} files did not parse and were skipped, most in {worst} ({n})")
    else:
        result.warnings += [f"{file}: {n} place{'s' * (n > 1)} did not parse and {'were' if n > 1 else 'was'} skipped"
                            for n, file in broken]
    return result


def triage_key(f: Finding) -> tuple:
    """What an outsider can reach comes first, then severity, then position."""
    return (SEVERITY_ORDER[f.severity], not f.data, f.pos.file, f.pos.line, f.rule)


def _suppression(f: Finding, lines: list[str], warnings: list[str]) -> str | None:
    for n in (f.pos.line, f.pos.line - 1):
        m = IGNORE.search(lines[n - 1]) if 0 < n <= len(lines) else None
        if m is None or f.rule not in [r.strip() for r in m.group(1).split(",")]:
            continue
        if m.group(2):
            return m.group(2)
        warnings.append(f"{f.pos.file}:{n}: ignore comment has no reason, so it does nothing")
    return None


def fingerprints(result: Result) -> list[str]:
    """One stable id per finding. Built from the text of the line and not its number,
    so adding code above a finding does not make it look new."""
    seen: Counter = Counter()
    out = []
    for f in result.findings:
        lines = result.lines.get(f.pos.file, [])
        source = "".join(lines[f.pos.line - 1].split()) if 0 < f.pos.line <= len(lines) else ""
        key = (f.rule, f.pos.file, f.function, source)
        seen[key] += 1
        out.append(hashlib.sha256(repr((*key, seen[key])).encode()).hexdigest()[:16])
    return out


def drop_known(result: Result, known: set[str]) -> None:
    keep = [f for f, p in zip(result.findings, fingerprints(result)) if p not in known]
    result.known = len(result.findings) - len(keep)
    result.findings = keep


def write_baseline(result: Result, path: Path) -> None:
    entries = [{"id": p, "rule": f.rule, "file": f.pos.file, "message": f.message}
               for f, p in zip(result.findings, fingerprints(result))]
    path.write_text(json.dumps({"tagfirst_baseline": 1, "findings": entries}, indent=1) + "\n")


def read_baseline(path: Path) -> set[str]:
    try:
        return {e["id"] for e in json.loads(path.read_text())["findings"]}
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ScanError(f"cannot read baseline {path}: {e}") from None


def known_at(revision: str, paths: list[Path], root: Path, apis: list[Path], exclude: list[str],
             bundled: bool = False) -> set[str]:
    """Fingerprints of what the same scan reports on an older commit."""
    def git(*args: str) -> bytes:
        done = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
        if done.returncode:
            raise ScanError(f"git {args[0]}: {done.stderr.decode().strip()}")
        return done.stdout

    top = Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve()
    commit = git("rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}").decode().strip()
    with tempfile.TemporaryDirectory(prefix="tagfirst-") as tmp:
        archive = Path(tmp) / "old.tar"
        archive.write_bytes(subprocess.run(
            ["git", "-C", str(top), "archive", "--format=tar", commit], capture_output=True, check=True).stdout)
        old = Path(tmp).resolve() / "tree"
        with tarfile.open(archive) as tar:
            tar.extractall(old, filter="data")
        old_root = old / root.resolve().relative_to(top)
        moved = [old / p.resolve().relative_to(top) for p in paths]
        moved = [p for p in moved if p.exists()]
        if not moved:
            return set()
        try:
            return set(fingerprints(scan(moved, old_root, apis, exclude, bundled)))
        except ScanError:
            return set()  # the old revision had no C code here

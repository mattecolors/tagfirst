"""Prints every measured number the README cites, each with the command that makes it.

Run from the repository root in the project's virtualenv:  python eval/numbers.py
"""

import subprocess
import sys
import time
from pathlib import Path

import score
from tagfirst.apis import Apis
from tagfirst.engine import Engine
from tagfirst.project import Project

ROOT = score.ROOT


def line(label, value, how):
    print(f"{label:<42} {value:<26} {how}")


def corpus(folder):
    r = score.score(ROOT / folder)
    t = r["total"]
    prec = t["tp"] / (t["tp"] + t["fp"]) if t["tp"] + t["fp"] else 1.0
    rec = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else 1.0
    return t, prec, rec, r["negatives"]


def main():
    print("# regenerated", time.strftime("%Y-%m-%d"), "\n")

    t, p, r, neg = corpus("corpus/dev")
    line("dev corpus", f"{t['tp']} tp, {t['fp']} fp, {t['fn']} fn", "python eval/score.py")
    line("  precision / recall", f"{p:.2f} / {r:.2f}", "")
    line("  tricky negatives (ok_ cases)", neg, "")

    t, p, r, neg = corpus("corpus/heldout")
    line("heldout corpus (analyzer changed since)", f"{t['tp']} tp, {t['fp']} fp, {t['fn']} fn",
         "python eval/score.py corpus/heldout")
    line("  precision / recall", f"{p:.2f} / {r:.2f}", "")

    t, p, r, neg = corpus("corpus/fresh")
    line("fresh corpus (committed before its first run)", f"{t['tp']} tp, {t['fp']} fp, {t['fn']} fn",
         "python eval/score.py corpus/fresh")
    line("  precision / recall", f"{p:.2f} / {r:.2f}", "")

    for n in ("blind", "blind2", "blind3", "blind4"):
        out = subprocess.run([sys.executable, "eval/score.py", f"corpus/{n}"], cwd=ROOT, capture_output=True, text=True).stdout
        now = next(ln for ln in out.splitlines() if ln.startswith("counting by function")).split(":", 1)[1].strip()
        line(f"{n} (first runs are in the README)", now, f"python eval/score.py corpus/{n}")

    rng = score.compare(score.range_labels(), score.scan_range("vulnerable"))["total"]
    line("practice range vs answer key", f"{rng['tp']}/{rng['tp'] + rng['fn']} bugs, {rng['fp']} fp",
         "python eval/score.py --range")
    line("  findings on the fixed variant", len(score.scan_range("fixed")), "")

    confirm = subprocess.run([sys.executable, "-m", "pytest", "range/attacks", "-q", "--co"],
                             cwd=ROOT, capture_output=True, text=True)
    n = sum(1 for ln in confirm.stdout.splitlines() if "::test_" in ln)
    line("runnable confirmations", f"{n} tests", "pytest range/attacks")

    for name, path, exc in [
            ("MCUboot", "mcuboot/boot", ["*/lib/*"]),
            ("Crazyflie", "crazyflie/src", ["*/lib/*"]),
            ("wolfBoot", "wolfboot", ["*/lib/*", "*/hal/*", "*/test*", "*/tools/*", "*/IDE/*"])]:
        tree = ROOT.parent / "fwscan-ext" / path
        if not tree.exists():
            continue
        start = time.perf_counter()
        project = Project([tree], exclude=exc, root=tree)
        findings = Engine(project, Apis()).run()
        dt = time.perf_counter() - start
        line(f"speed on {name}", f"{project.line_count / dt:.0f} lines/s",
             f"python eval/speed.py ../fwscan-ext/{path}")
        line(f"  size / time / findings", f"{project.line_count} lines, {dt:.0f}s, {len(findings)} findings", "")

    try:
        tri = subprocess.run([sys.executable, "eval/triage.py"], cwd=ROOT, capture_output=True, text=True)
        for ln in tri.stdout.splitlines():
            if ln.startswith("the design"):
                line("triage of public eCTF designs", ln.split(":", 1)[1].strip(), "python eval/triage.py")
    except Exception:
        pass


if __name__ == "__main__":
    main()

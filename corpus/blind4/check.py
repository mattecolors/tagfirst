#!/usr/bin/env python3
"""Consistency check for the labelled set. Exit status 0 when everything holds."""
import collections, glob, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = """nonce-reuse unauth-crypto verify-ignored verify-after-use verify-toctou rollback
unverified-image hardcoded-key weak-kdf timing-compare tainted-length length-overflow signed-length
secret-not-wiped secret-logged weak-rng rng-ignored weak-crypto format-string""".split()
LABEL = re.compile(r"// expect: ([a-z-]+)$")
errors = []


def blank(src):
    """Blank comments, string and char literals; keep offsets and newlines."""
    pat = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)
    return pat.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), src)


def functions(code):
    """Yield (name, first line, last line, body) for each definition at file scope."""
    depth = 0
    for i, ch in enumerate(code):
        if ch == "{":
            if depth == 0:
                start, name = i, None
                before = code[:i].rstrip()
                if before.endswith(")"):
                    j, d = len(before) - 1, 0
                    while True:
                        d += {")": 1, "(": -1}.get(before[j], 0)
                        if d == 0:
                            break
                        j -= 1
                    m = re.search(r"(\w+)\s*$", before[:j])
                    name = m and m.group(1)
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and name:
                yield name, code.count("\n", 0, start) + 1, code.count("\n", 0, i) + 1, code[start:i]
    if depth:
        raise SystemExit("unbalanced braces")


files = sorted(glob.glob(os.path.join(HERE, "*.c")))
per_rule, bad, ok = collections.Counter(), [], []
for path in files:
    base = os.path.basename(path)
    src = open(path).read()
    funcs = list(functions(blank(src)))
    bad += [f[0] for f in funcs if f[0].startswith("bad_")]
    ok += [f[0] for f in funcs if f[0].startswith("ok_")]
    got = collections.Counter()
    for no, line in enumerate(src.split("\n"), 1):
        if "expect:" not in line:
            continue
        m = LABEL.search(line)
        if not m or m.group(1) not in RULES:
            errors.append(f"{base}:{no}: malformed label")
            continue
        rule = m.group(1)
        per_rule[rule] += 1
        owner = [f[0] for f in funcs if f[1] <= no <= f[2]]
        if not owner and rule == "hardcoded-key":
            arr = re.search(r"(\w+)\s*\[", line)
            owner = [f[0] for f in funcs if arr and re.search(r"\b%s\b" % arr.group(1), f[3])]
        if len(owner) != 1 or not owner[0].startswith("bad_"):
            errors.append(f"{base}:{no}: label belongs to {owner or 'nothing'}")
            continue
        got[owner[0]] += 1
    for f in funcs:
        if f[0].startswith("bad_") and got[f[0]] != 1:
            errors.append(f"{base}: {f[0]} has {got[f[0]]} labels")
    if '#include "fw.h"' not in src:
        errors.append(f"{base}: fw.h not included")
    r = subprocess.run(["gcc", "-fsyntax-only", "-std=gnu11", "-w", path], capture_output=True, text=True)
    if r.returncode:
        errors.append(f"{base}: gcc: {r.stderr.strip()}")

for rule in RULES:
    print(f"{rule:18}{per_rule[rule]}")
    if per_rule[rule] != 2:
        errors.append(f"{rule}: {per_rule[rule]} labels, expected 2")
for what, n, want in (("files", len(files), 12), ("bad_", len(set(bad)), 38), ("ok_", len(set(ok)), 38),
                      ("labels", sum(per_rule.values()), 38)):
    print(f"{what:18}{n}")
    if n != want:
        errors.append(f"{what}: {n}, expected {want}")
if len(bad) != len(set(bad)) or len(ok) != len(set(ok)):
    errors.append("duplicate function names")
print("\n".join(errors) if errors else "all checks passed")
sys.exit(bool(errors))

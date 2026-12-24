"""Summarises triage.csv: every finding on public competition designs, judged one at a time by a language model.

The projects are lettered on purpose. The designs were cloned, never built or run,
and no person has checked these verdicts.

  real      the statement is right and the code should change
  harmless  the statement is right but nothing follows from it (test vectors, desktop tools)
  wrong     the statement is not true of the code
"""

import csv
from collections import Counter
from pathlib import Path

rows = list(csv.DictReader((Path(__file__).parent / "triage.csv").open()))


def show(title: str, chosen: list[dict]) -> None:
    n = Counter(r["verdict"] for r in chosen)
    total = len(chosen)
    print(f"{title:<38} {total:>3} findings: {n['real']} real, {n['harmless']} harmless, {n['wrong']} wrong"
          f"  ({100 * n['real'] / total:.0f}% real, {100 * (n['real'] + n['harmless']) / total:.0f}% correct)")


show("everything", rows)
show("the design's own firmware only", [r for r in rows if r["scope"] == "firmware"])
wrong = Counter(r["rule"] for r in rows if r["verdict"] == "wrong")
print("wrong by rule:", ", ".join(f"{rule} {n}" for rule, n in wrong.most_common()))

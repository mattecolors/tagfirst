"""Abstract values and program states.

A value records three separate things about whatever a variable might hold: its
range, where its bytes came from, and what has been done to them. The unusual
part is `cases`. When two paths meet and some variable is 0 on one and -1 on the
other, the join keeps, for each of those constants, what else was true on that
path. Testing the variable later brings those facts back. That is how
`if (check_header(&h) != OK) return;` teaches the caller what the callee checked.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from .ir import Pos, hash_once

Loc = tuple  # (object, field, field, ...)

MAX_CASES = 8
MAX_LOC = 7
NONE: frozenset = frozenset()


@dataclass(frozen=True)
class Step:
    pos: Pos
    note: str


@hash_once
@dataclass(frozen=True)
class Ptr:
    loc: Loc
    off: int | None = 0


@hash_once
@dataclass(frozen=True)
class Origin:
    """Identifies bytes that arrived from outside at one point in the program.

    `site` is the call path that read them. `path` narrows it to a field name or
    a byte offset, so checking a signature over the payload leaves the header
    in the same buffer unverified.
    """
    site: tuple
    path: tuple = ()

    def at(self, part) -> "Origin":
        if len(self.path) >= 4 or part == 0:
            return self
        if part == "?" and self.path and self.path[-1] == "?":
            return self
        return Origin(self.site, self.path + (part,))

    def covers(self, other: "Origin") -> bool:
        if self.site != other.site or len(self.path) > len(other.path):
            return False
        for mine, theirs in zip(self.path, other.path):
            if mine == theirs or mine == "?" or theirs == "?":
                continue
            if isinstance(mine, int) and isinstance(theirs, int) and mine <= theirs:
                continue
            return False
        return True


@hash_once
@dataclass(frozen=True)
class Case:
    lo: int | None
    hi: int | None
    # (location, value on this path, value after the join), both without their own
    # cases. Only applied while the location still holds the joined value, so a
    # later write makes the fact stale instead of wrong.
    facts: tuple = ()


@dataclass(frozen=True)
class Value:
    lo: int | None = None
    hi: int | None = None
    capped: bool = False  # compared against an upper bound the attacker does not pick
    taint: frozenset = NONE  # unauthenticated outside bytes this depends on
    origin: frozenset = NONE  # outside bytes it depends on, authenticated or not
    hashed: frozenset = NONE  # outside bytes summarised by this digest or MAC
    labels: frozenset = NONE
    const: bool = False  # fixed at compile time
    still: bool = False  # may not be known, but nothing in the program ever changes it
    ptrs: frozenset = NONE
    region: str | None = None
    used: frozenset = NONE  # encryptions that already consumed this nonce
    checks: frozenset = NONE  # verification calls whose outcome this carries
    cases: tuple = ()
    lit: bytes | None = field(default=None, compare=False)
    trace: tuple = field(default=(), compare=False)

    def __hash__(self) -> int:
        h = self.__dict__.get("_hash")
        if h is None:
            h = hash((self.lo, self.hi, self.capped, self.taint, self.hashed, self.labels, self.const, self.still,
                      self.ptrs, self.region, self.used, self.checks, self.cases))
            object.__setattr__(self, "_hash", h)
        return h

    def but(self, **changes) -> "Value":
        # dataclasses.replace spends most of its time re-running __init__, and this
        # is the hottest call in the program.
        v = object.__new__(Value)
        d = v.__dict__
        d.update(self.__dict__)
        d.pop("_hash", None)
        d.pop("_sites", None)
        d.update(changes)
        return v

    def bare(self) -> "Value":
        return self.but(cases=()) if self.cases else self

    def add_step(self, pos: Pos, note: str) -> "Value":
        if not (self.taint or self.origin or self.labels or self.const):
            return self
        if self.trace and self.trace[-1].pos.line == pos.line and self.trace[-1].pos.file == pos.file:
            return self
        if len(self.trace) >= 12:
            return self
        return self.but(trace=self.trace + (Step(pos, note),))

    @property
    def sites(self) -> frozenset:
        """Every place outside bytes were read that this value mentions."""
        found = self.__dict__.get("_sites")
        if found is None:
            if not (self.taint or self.origin or self.hashed or self.cases):
                return NONE
            found = {o.site for group in (self.taint, self.origin, self.hashed) for o in group}
            for c in self.cases:
                for where, new, old in c.facts:
                    found |= new.sites | old.sites
                    found.update(x.site for x in where if isinstance(x, Origin))
            found = self.__dict__["_sites"] = frozenset(found)
        return found

    @property
    def exact(self) -> int | None:
        return self.lo if self.lo is not None and self.lo == self.hi else None


UNKNOWN = Value()
ABSENT_FACT = Value(lo=0, hi=0)


def number(v: int, **kw) -> Value:
    return Value(lo=v, hi=v, const=True, **kw)


def low(a, b):
    return None if a is None or b is None else min(a, b)


def high(a, b):
    return None if a is None or b is None else max(a, b)


def join_values(a: Value, b: Value) -> Value:
    if a is b or a == b:
        return a
    # Keep the history of whichever side says more: outside data, then anything not constant.
    says_a = (bool(a.taint), bool(a.trace), not a.const)
    says_b = (bool(b.taint), bool(b.trace), not b.const)
    source = a if says_a >= says_b else b
    v = object.__new__(Value)  # built by hand for the same reason as in but()
    v.__dict__.update(
        lo=low(a.lo, b.lo), hi=high(a.hi, b.hi),
        capped=(a.capped or not a.taint) and (b.capped or not b.taint),
        taint=both(a.taint, b.taint), origin=both(a.origin, b.origin), hashed=both(a.hashed, b.hashed),
        labels=both(a.labels, b.labels), const=a.const and b.const,
        still=(a.const or a.still) and (b.const or b.still), ptrs=both(a.ptrs, b.ptrs),
        region=a.region if a.region == b.region or b.region is None else b.region if a.region is None else None,
        used=both(a.used, b.used), checks=both(a.checks, b.checks), cases=(),
        lit=a.lit if a.lit == b.lit else None, trace=source.trace)
    return v


def both(a: frozenset, b: frozenset) -> frozenset:
    return a if a is b or not b else a | b if a else b


class State:
    """Object name -> {field path -> Value}. Inner dicts are never changed in place."""

    __slots__ = ("objs",)

    def __init__(self, objs=None):
        self.objs: dict[str, dict[tuple, Value]] = objs if objs is not None else {}

    def copy(self) -> "State":
        return State(dict(self.objs))

    def get(self, loc: Loc) -> Value | None:
        cells = self.objs.get(loc[0])
        return cells.get(loc[1:]) if cells else None

    def put(self, loc: Loc, v: Value) -> None:
        cells = dict(self.objs.get(loc[0], ()))
        cells[loc[1:]] = v
        self.objs[loc[0]] = cells

    def replace_tree(self, loc: Loc, v: Value) -> None:
        """Overwrite loc and forget anything recorded about its fields."""
        path = loc[1:]
        n = len(path)
        cells = {p: c for p, c in self.objs.get(loc[0], {}).items() if p[:n] != path}
        cells[path] = v
        self.objs[loc[0]] = cells

    def tree(self, loc: Loc) -> list[tuple[tuple, Value]]:
        path = loc[1:]
        n = len(path)
        return [(p[n:], c) for p, c in self.objs.get(loc[0], {}).items() if p[:n] == path]

    def fact(self, *key) -> bool:
        v = self.get(key)
        return v is not None and v.lo is not None and v.lo >= 1

    def maybe(self, *key) -> Value | None:
        v = self.get(key)
        return v if v is not None and v.hi != 0 else None


def is_fact(obj: str) -> bool:
    return obj[0] == "!"


def _missing(st: State, loc: Loc, other: Value) -> Value:
    """What a side that never recorded loc should contribute to a join."""
    if is_fact(loc[0]):
        return ABSENT_FACT
    from_parent = inherited(st, loc)
    if from_parent is not None:
        return from_parent
    return other.but(lo=None, hi=None, const=False, still=False, cases=(), used=NONE, region=None, lit=None)


def inherited(st: State, loc: Loc) -> Value | None:
    """The value a field takes from the last write that covered its whole parent."""
    for i in range(len(loc) - 1, 0, -1):
        v = st.get(loc[:i])
        if v is not None:
            return narrow(v, loc[i:])
    return None


def narrow(v: Value, parts: tuple) -> Value:
    def deeper(ids):
        for part in parts:
            ids = frozenset(i.at(part) for i in ids)
        return ids
    zero = v.const and v.exact == 0
    return v.but(lo=0 if zero else None, hi=0 if zero else None, capped=False, taint=deeper(v.taint),
                 origin=deeper(v.origin), hashed=deeper(v.hashed), ptrs=NONE, cases=(), checks=NONE,
                 region=v.region, lit=None)


def join_states(a: State | None, b: State | None, keep_cases: bool = True) -> State | None:
    if a is None:
        return b
    if b is None:
        return a
    if a.objs is b.objs:
        return a
    out = dict(a.objs)
    differ: list[tuple[Loc, Value, Value]] = []
    empty: dict = {}
    changed = False
    for obj in [o for o, cells in a.objs.items() if b.objs.get(o) is not cells] + [o for o in b.objs if o not in a.objs]:
        ca, cb = a.objs.get(obj, empty), b.objs.get(obj, empty)
        cells = {}
        moved = obj not in a.objs
        for path in ca if len(ca) == len(cb) and ca.keys() == cb.keys() else ca.keys() | cb.keys():
            va, vb = ca.get(path), cb.get(path)
            if va is vb:
                cells[path] = va
                continue
            if va is None:
                va = _missing(a, (obj, *path), vb)
                moved = True
            elif vb is None:
                vb = _missing(b, (obj, *path), va)
            if va == vb:
                cells[path] = va
            else:
                cells[path] = join_values(va, vb)
                moved = True
                if obj not in ("!le", "!trip", "!sum", "!elem"):
                    differ.append(((obj, *path), va, vb))
        if moved:  # otherwise keep the old dict, so the next join sees at a glance that nothing changed
            out[obj] = cells
            changed = True
    if not changed:
        return a
    joined = State(out)
    if keep_cases and differ:
        _split_cases(joined, differ)
    return joined


_order = lru_cache(maxsize=1 << 16)(repr)  # a fixed order for locations; sorting is not worth a real one


def _split_cases(joined: State, differ) -> None:
    split_on = [d for d in differ if not is_fact(d[0][0]) and _separable(d[1], d[2])]
    if not split_on:
        return
    differ.sort(key=lambda d: _order(d[0]))
    split_on.sort(key=lambda d: _order(d[0]))
    base_a = {loc: va.bare() for loc, va, _ in differ}
    base_b = {loc: vb.bare() for loc, _, vb in differ}
    found = []
    for loc, va, vb in split_on:
        split: dict[tuple, dict] = {}
        for value, base in ((va, base_a), (vb, base_b)):
            for case in value.cases or (Case(value.lo, value.hi),):
                facts = dict(base)
                facts.pop(loc, None)
                for where, new, old in case.facts:
                    if facts.get(where, old) == old:
                        facts[where] = new
                key = (case.lo, case.hi)
                if key not in split:
                    split[key] = facts
                    continue
                merged = split[key]
                for where in list(merged):
                    if where not in facts:
                        del merged[where]
                    elif merged[where] is base_a.get(where) and facts[where] is base_b.get(where):
                        merged[where] = joined.objs[where[0]][where[1:]]  # that join has been done
                    else:
                        merged[where] = join_values(merged[where], facts[where])
        if len(split) > MAX_CASES or len(split) < 2:
            continue
        cases = []
        for (lo, hi), facts in split.items():
            kept = []
            for where, value in facts.items():
                now = joined.get(where)
                if now is None:
                    now = ABSENT_FACT if is_fact(where[0]) else UNKNOWN
                if now is not value and now != value:
                    kept.append((where, value, now))
            cases.append(Case(lo, hi, tuple(sorted(kept, key=lambda f: _order(f[0])))))
        found.append((loc, tuple(sorted(cases, key=lambda c: (c.lo is None, c.lo, c.hi is None, c.hi)))))
    for loc, cases in found:
        joined.put(loc, joined.get(loc).but(cases=cases))


def _separable(va: Value, vb: Value) -> bool:
    if va.ptrs or vb.ptrs:
        return False
    if va.cases or vb.cases:
        return all(v.cases or v.lo is not None for v in (va, vb))
    if None in (va.lo, va.hi, vb.lo, vb.hi):
        return False
    return va.hi < vb.lo or vb.hi < va.lo


def widen(old: State, new: State) -> State:
    """Give up on bounds that are still moving, so loops reach a fixed point."""
    out = {}
    for obj, cells in new.objs.items():
        before = old.objs.get(obj)
        if before is cells or before is None:
            out[obj] = cells
            continue
        result = {}
        for path, v in cells.items():
            was = before.get(path)
            if was is not None and was != v:
                v = v.but(lo=v.lo if was.lo == v.lo else None, hi=v.hi if was.hi == v.hi else None,
                          const=v.const and v.lit is not None, cases=(), ptrs=_forget_offsets(v.ptrs))
            result[path] = v
        out[obj] = result
    return State(out)


def _forget_offsets(ptrs: frozenset) -> frozenset:
    by_loc: dict[Loc, set] = {}
    for p in ptrs:
        by_loc.setdefault(p.loc, set()).add(p.off)
    return frozenset(Ptr(loc, offs.pop() if len(offs) == 1 else None) for loc, offs in by_loc.items())

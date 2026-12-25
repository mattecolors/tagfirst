"""Runs the abstract values through the program.

Each function is solved to a fixed point over its basic blocks. A call runs the
callee with the caller's actual abstract arguments and remembers the outcome, so
a second call that looks the same is a lookup. Nothing about a callee is assumed
beyond what its body does with those arguments.
"""

from __future__ import annotations

import heapq
import sys
from dataclasses import dataclass, field, replace

from . import ir
from .apis import Apis, Spec, words
from .ctype import INT, CType
from .ctype import UNKNOWN as UNKNOWN_TYPE
from .domain import (ABSENT_FACT, MAX_LOC, NONE, UNKNOWN, Case, Loc, Origin, Ptr, State, Step,
                     Value, inherited, is_fact, join_states, join_values, narrow, number, widen)
from .ir import (Addr, Assign, Bin, Branch, Call, Cast, Const, Decl, Deref, Either, Expr, Field,
                 FuncRef, Function, Init, Jump, Pos, Ret, Str, Switch, Un, Var, show)
from .lower import COMPARE, OPAQUE, Lowerer
from .project import Project, fold_binary

MAX_DEPTH = 14
# Functions that take bytes and a count without the bytes being a message to take apart.
NOT_PARSING = frozenset(("encrypt", "enc", "seal", "sign", "hash", "sha256", "digest", "mac", "hmac", "cmac", "crc", "pad", "log",
                         "wipe", "copy", "append", "put", "set", "sha", "aes", "random", "test", "selftest", "init",
                         "send", "tx", "transmit", "encode", "build", "create", "make"))
# How many distinct argument patterns to analyse per function. Small functions get
# more, because read helpers are small, called from everywhere, and must not be missed.
MAX_CONTEXTS, MAX_CONTEXTS_SMALL, SMALL = 6, 40, 12
WIDEN_AFTER = 3
MAX_VISITS = 30
XORED = frozenset(["XOR"])
NEGATED = {"<": ">=", ">=": "<", ">": "<=", "<=": ">", "==": "!=", "!=": "=="}
FLIPPED = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}


@dataclass
class SiteInfo:
    what: str
    pos: Pos
    region: str | None = None
    external: bool = False


@dataclass
class Summary:
    exit: State | None
    findings: list
    kinds: set
    sites: frozenset  # sites that were already known when the function was entered
    fresh: dict | None = None  # per object, the sites the call itself brought in


@dataclass
class Frame:
    fn: Function
    depth: int
    final: bool = False
    findings: list = field(default_factory=list)
    kinds: set = field(default_factory=set)
    exit: State | None = None
    block: int = 0


class Engine:
    def __init__(self, project: Project, apis: Apis):
        from .models import Models
        from .rules import Rules
        self.project = project
        self.apis = apis
        self.layout = project.layout
        self.types: dict[str, CType] = {}
        self.sites: dict[tuple, SiteInfo] = {}
        self.summaries: dict[tuple, dict] = {}
        self.functions: dict[tuple[str, str], Function] = {}
        self.stack: list[Frame] = []
        self.checks: dict[Pos, tuple[str, str, frozenset]] = {}  # verification calls seen: name, where the answer is, data
        self.consumed: set[Pos] = set()  # ...whose outcome something looked at
        self.rng_calls: dict[Pos, str] = {}
        self.together: set[frozenset] = set()  # pairs of locations handed to one helper
        self.declared: dict[str, Pos] = {}
        self.locals_: set[str] = set()
        self.bounded_fields: dict[tuple[str, str], Pos] = {}  # struct fields some branch limits
        self.wiped_by_hand: set[str] = set()  # objects cleared by a volatile store
        self.set_elsewhere: set[str] = set()  # numbers in globals that some code assigns
        self.global_labels: dict[str, set] = {}  # ...and what is known about the values
        self.models = Models(self)
        self.rules = Rules(self)

    @property
    def frame(self) -> Frame:
        return self.stack[-1]

    # Whole program

    def run(self) -> list:
        lowerer = Lowerer(self.project, lambda n: n in self.apis.exact and (
            not n.isupper() or any(s.tag_len is not None for s in self.apis.exact[n])),
                          self.apis.names["asserts"])
        for defs in self.project.functions.values():
            for d in defs:
                self.functions[(d.name, d.file)] = lowerer.lower(d)
        self._reach_cache: dict[str, set[str]] = {}
        self._callees_by_name: dict[str, set[str]] = {}
        for f in self.functions.values():
            self._callees_by_name.setdefault(f.name, set()).update(f.callees)
        self._survey_globals(lowerer)
        called = {c for f in self.functions.values() for c in f.callees}
        order = sorted(self.functions.values(),
                       key=lambda f: (f.name != "main", f.name in called, f.file, f.line))
        findings = []
        for fn in order:
            if (fn.name, fn.file) not in self.summaries:
                findings += self.run_root(fn, fn.name == "main", fn.name in called)
        return self.rules.whole_program(findings)

    def recognised(self) -> dict[tuple[str, Pos], str]:
        """Everything in the program that some rule had an opinion about."""
        inputs = {("input", s.pos): s.what for s in self.sites.values() if s.what not in ("encryption", "checked data")}
        return {**inputs, **self.rules.seen}

    def _survey_globals(self, lowerer: Lowerer) -> None:
        """Which globals each function can reach, and how each global gets written."""
        prefixes = {key: fn.name + "::" for key, fn in self.functions.items()}
        direct, writes = {}, {}
        for key, fn in self.functions.items():
            used = direct[key] = set()
            for b in fn.blocks:
                for ins in b.instrs:
                    self._note_uses(ins, prefixes[key], used, writes)
                tested = b.end.cond if isinstance(b.end, Branch) else b.end.value if isinstance(b.end, Switch) else None
                if tested is not None:
                    used |= _globals_in(tested, prefixes[key])
        changed = True
        while changed:
            changed = False
            for key, fn in self.functions.items():
                for callee in fn.callees:
                    d = self.project.function(callee, fn.file)
                    more = direct[(d.name, d.file)] if d else set()
                    if not more <= direct[key]:
                        direct[key] |= more
                        changed = True
        for key, fn in self.functions.items():
            fn.globals_used = direct[key]

        self.counters = {obj for obj, how in writes.items() if "step" in how and how <= {"step", "const"}}
        numbers = {g.obj for gs in self.project.globals.values() for g in gs if g.type.kind == "int"}
        self.set_elsewhere = {obj for obj, how in writes.items() if "other" in how and obj in numbers}
        self.boot_state, self.any_state = State(), State()
        for g in [g for gs in self.project.globals.values() for g in gs]:
            init, line = None, 0
            if g.init is not None:
                init, line = lowerer.lower_global(g), g.init.start_point[0] + 1
            self._seed_global(g.obj, g.type, init, Pos(g.file, line, 1), g.const, writes.get(g.obj))
        for obj, (v, init, pos) in lowerer.static_locals.items():
            const = v.type.const or (v.type.kind == "array" and v.type.inner.const)
            self._seed_global(obj, v.type, init, pos, const, writes.get(obj))

    def _seed_global(self, obj, t, init, pos, const, writes) -> None:
        if t.kind == "array" and t.count is None and isinstance(init, Init):
            t = CType("array", inner=t.inner, count=len(init.items))
        self.types[obj] = t
        if init is None and const:
            # `static const uint8_t iv[12];` has no initializer, so C fills it with zeros.
            note = (Step(pos, f"{obj.split('::')[-1]} has no initializer, so it is all zero"),)
            for state in (self.boot_state, self.any_state):
                state.objs[obj] = {(): Value(0, 0, const=True, trace=note)}
            return
        for state, known in ((self.boot_state, True), (self.any_state, const or not writes)):
            if not known:
                continue
            state.objs[obj] = {(): Value(0, 0, still=not writes)}
            if init is not None:
                self.initialize((obj,), t, init, state, pos)

    def _note_uses(self, ins, prefix: str, used: set, writes: dict) -> None:
        for e in ir.exprs(ins):
            used |= _globals_in(e, prefix)
        if isinstance(ins, Assign):
            obj = _root_object(ins.dst)
            if obj is None or obj.startswith(prefix):
                return
            how = "other"
            if isinstance(ins.src, Const):
                how = "const"
            elif isinstance(ins.src, Bin) and ins.src.op in "+-" and ins.src.a == ins.dst \
                    and isinstance(ins.src.b, Const):
                how = "step"
            writes.setdefault(obj, set()).add(how)
        elif isinstance(ins, Call):
            spec = self.apis.find(ins.name, len(ins.args)) or self.apis.guess(ins.name)
            for i, a in enumerate(ins.args):
                if not a.type.is_pointer:
                    continue
                if spec is not None and i not in (spec.out, spec.ctx, spec.result) and spec.out != "*":
                    continue
                how = "const" if spec is not None and spec.kind in ("memset", "wipe") else "other"
                for obj in _globals_in(a, prefix):
                    writes.setdefault(obj, set()).add(how)

    def run_root(self, fn: Function, is_main: bool, has_caller: bool) -> list:
        seeded = self.boot_state if is_main else self.any_state
        st = State({k: v for k, v in seeded.objs.items() if k in fn.globals_used})
        for p in fn.params:
            self.types[p.obj] = p.type
            v = UNKNOWN
            if p.type.kind == "ptr":
                target = (p.obj, "*")
                v = Value(ptrs=frozenset([Ptr(target)]))
                if not has_caller and (self._is_handler(fn, p) or (
                        self._is_packet(p) and not self.apis.is_a("sends", fn.name))):
                    pos = Pos(fn.file, fn.line, 1)
                    note = f"{fn.name}() is handed {p.name} from outside"
                    o = self.models.origin((f"{fn.file}:{fn.line}:{p.name}",), f"the {p.name} argument", pos)
                    st.put(target, Value(taint=o, origin=o, trace=(Step(pos, note),)))
            st.put((p.obj,), v)
        self._counts_from_outside(fn, st)
        summary = self.solve(fn, st, 0)
        self.summaries.setdefault((fn.name, fn.file), {})
        return summary.findings

    def _is_handler(self, fn: Function, p: Var) -> bool:
        """on_write(conn, buf, len): a generic pointer with a length, in a function named for receiving."""
        inner = p.type.inner
        if inner is None or not inner.const:
            return False
        receives = bool(words(fn.name) & self.apis.names["receives"])
        if inner.kind == "struct":
            s = self.layout.structs.get(inner.tag)
            fields = {name for name, _ in s.fields} if s is not None else set()
            return receives and (any("payload" in words(name) for name in fields)
                                 or "data" in fields and bool(fields & {"len", "length", "size"}))
        if inner.kind not in ("int", "void"):
            return False
        bluetooth = any(q.type.kind == "ptr" and q.type.inner is not None and q.type.inner.tag == "bt_conn" for q in fn.params)
        text = inner.kind == "int" and inner.bits == 8 and inner.signed  # text ends itself
        counts = [q for q in fn.params if self._is_count(q)]
        if inner.bits == 8 and not text and counts and not words(fn.name) & NOT_PARSING and self._turns_down_short_ones(fn, counts[0]):
            return True
        return self.apis.is_a("payload", p.name) and (text or bool(counts)) and (bluetooth or receives)

    @staticmethod
    def _turns_down_short_ones(fn: Function, count: Var) -> bool:
        """`if (n < 9) return` or `if (n != sizeof m) return` is how code that takes messages apart begins."""
        for b in fn.blocks:
            c = b.end.cond if isinstance(b.end, Branch) else None
            if not isinstance(c, Bin) or c.op not in ("<", "<=", ">", ">=", "!=", "=="):
                continue
            a, x, op = _uncast(c.a), _uncast(c.b), c.op
            if x == count:
                a, x, op = x, a, {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, op)
            if a == count and isinstance(x, Const) and x.value > 1 and op in ("<", "<=", ">=", "!=", "=="):
                return True
        return False

    @staticmethod
    def _is_count(p: Var) -> bool:
        from .rules import LENGTH
        return p.type.kind == "int" and (bool(words(p.name) & LENGTH) or p.name.lower().endswith("len"))

    def _counts_from_outside(self, fn: Function, st: State) -> None:
        """The length that comes with a packet is as much the sender's choice as the bytes are."""
        packets = [v for p in fn.params if p.type.kind == "ptr" and (v := st.get((p.obj, "*"))) is not None and v.taint]
        for p in fn.params if packets else ():
            if self._is_count(p):
                pos = Pos(fn.file, fn.line, 1)
                o = self.models.origin((f"{fn.file}:{fn.line}:{p.name}",), f"the {p.name} argument", pos)
                v = Value(taint=o, origin=o, labels=frozenset(["GIVEN"]), trace=(
                    Step(pos, f"{fn.name}() is handed {p.name} from outside"),))
                st.put((p.obj,), self.convert(v, p.type))

    def _is_packet(self, p: Var) -> bool:
        inner = p.type.inner
        return inner is not None and inner.kind in ("int", "struct", "void") and (
            self.apis.is_a("packet", p.name) or (inner.kind == "struct" and (
                self.apis.is_a("packet", inner.tag)
                or inner.const and self.apis.is_a("packet", self.project.struct_names.get(inner.tag, "")))))

    def related(self, a: str, b: str) -> bool:
        """True if one function is the other or calls it. Two unrelated callers of one
        read helper see the same read site, but a bug in one says nothing about the other."""
        return a == b or b in self._calls(a) or a in self._calls(b)

    def _calls(self, name: str) -> set[str]:
        if name not in self._reach_cache:
            seen, todo = set(), [name]
            by_name = self._callees_by_name
            while todo:
                for c in by_name.get(todo.pop(), ()):
                    if c not in seen:
                        seen.add(c)
                        todo.append(c)
            self._reach_cache[name] = seen
        return self._reach_cache[name]

    # One function

    def solve(self, fn: Function, entry: State, depth: int) -> Summary:
        frame = Frame(fn, depth)
        self.stack.append(frame)
        known = frozenset().union(*map(_sites, entry.objs.values()))
        rank = {b: i for i, b in enumerate(fn.order)}
        states: dict[int, State] = {0: entry}
        visits: dict[int, int] = {}
        queue, queued = [0], {0}
        while queue:
            b = fn.order[heapq.heappop(queue)]
            queued.discard(b)
            for succ, out in self.transfer(fn.blocks[b], states[b].copy()):
                for gone in fn.blocks[succ].dead:
                    out.objs.pop(gone, None)
                old = states.get(succ)
                n = visits[succ] = visits.get(succ, 0) + 1
                settle = n > WIDEN_AFTER and succ in fn.loop_heads
                new = join_states(old, out, keep_cases=not settle)
                if old is not None:
                    if settle:
                        new = widen(old, new)
                    if new is old or new.objs == old.objs or n > MAX_VISITS:
                        continue
                states[succ] = new
                if succ not in queued:
                    queued.add(succ)
                    heapq.heappush(queue, rank[succ])
        # Rules only run now. Mid-iteration states are missing paths, and a rule such
        # as "this nonce is always the same" would fire on what later turns out untrue.
        frame.final = True
        ends = []
        for b in fn.order:
            if b in states:
                st = states[b].copy()
                self.transfer(fn.blocks[b], st)
                ends.append(st)
        self.rules.function_done(frame, ends)
        self.stack.pop()
        return Summary(frame.exit, frame.findings, frame.kinds, known)

    def transfer(self, block: ir.Block, st: State) -> list[tuple[int, State]]:
        """Run one block, updating st, and return the state for each successor."""
        frame = self.frame
        frame.block = block.id
        for ins in block.instrs:
            if isinstance(ins, Assign):
                self.assign(ins, st)
            elif isinstance(ins, Decl):
                self.types[ins.var.obj] = ins.var.type
                self.declared[ins.var.obj] = ins.pos
                self.locals_.add(ins.var.obj.split("#")[0])
                st.objs[ins.var.obj] = {(): UNKNOWN}
            elif isinstance(ins, Call):
                after = self.call(ins, st)
                if after is None:
                    return []
                st.objs = after.objs
            elif isinstance(ins, Ret):
                self.leave(ins, st)
                return []
        end = block.end
        if end is None:
            self.leave(None, st)
            return []
        if isinstance(end, Jump):
            return [(end.to, st)]
        if isinstance(end, Either):
            return [(b, st.copy()) for b in end.to]
        if isinstance(end, Branch):
            self._position = end.pos
            v = self.eval(end.cond, st)
            self.consumed |= v.checks
            if v.checks:
                st.put(("!tested",), number(1))
            if frame.final:
                self.rules.branch(end, st)
            out = []
            for truth, target in ((True, end.then), (False, end.other)):
                s = self.refine(end.cond, truth, st)
                if s is not None:
                    if block.id in frame.fn.loop_heads:
                        self._trip(end.cond, block.id, truth, st, s)
                    out.append((target, s))
            return out
        v = self.eval(end.value, st)
        self.consumed |= v.checks
        out = []
        for label, target in end.cases:
            s = st if label is None else self.refine(Bin("==", end.value, label, type=INT), True, st)
            if s is not None:
                out.append((target, s.copy()))
        return out

    def _trip(self, cond: Expr, head: int, inside: bool, before: State, st: State) -> None:
        """Remember, inside a loop, that an unchecked outside value decides when it stops."""
        key = ("!trip", self.frame.fn.name, head)
        st.put(key, ABSENT_FACT)
        if not inside:
            return
        sides = [cond.a, cond.b] if isinstance(cond, Bin) and cond.op in COMPARE else [cond]
        for side in sides:
            v = self.eval(side, before)
            if v.taint and not v.ptrs and (not v.capped or v.labels & {"SIGN", "UNDER", "WRAP"}):
                # `while (n--)` tests a copy from before the subtraction, so that one is no mistake.
                odd = {"GIVEN"} if isinstance(side, Var) and side.name[0] == "$" else {"SIGN", "UNDER", "WRAP", "GIVEN"}
                st.put(key, Value(1, 1, taint=v.taint, labels=v.labels & odd, trace=v.trace, region=show(side)))
                self.rules.trips[key[1:]] = side

    def leave(self, ins: Ret | None, st: State) -> None:
        frame = self.frame
        if ins is not None and ins.value is not None:
            v = self.eval(ins.value, st)
            if frame.fn.ret.kind == "int":
                v = self.convert(v, frame.fn.ret)
            if frame.depth == 0:
                self.consumed |= v.checks
            st.put((f"{frame.fn.name}::$ret",), v)
        if frame.final:
            self.rules.leaving(frame, ins, st)
            frame.exit = join_states(frame.exit, st.copy())

    # Values

    def eval(self, e: Expr, st: State) -> Value:
        if isinstance(e, (Var, Field, Deref)):
            return self.load(e, st)
        if isinstance(e, Const):
            v = e.__dict__.get("_value")
            if v is None:
                v = e.__dict__["_value"] = number(e.value, region=e.name if ir.names_an_address(e) else None)
            return v
        if isinstance(e, Str):
            return Value(ptrs=frozenset([Ptr(("$str", e.text))]))
        if isinstance(e, FuncRef):
            return Value(ptrs=frozenset([Ptr(("&fn", e.name))]))
        if isinstance(e, Addr) and isinstance(e.of, Deref) and e.of.index is not None and e.of.ptr.type.is_pointer:
            at, i = self.eval(e.of.ptr, st), self.eval(e.of.index, st)
            if at.ptrs and i.taint:  # &buf[n] is buf + n
                return self._pointer_math(Bin("+", e.of.ptr, e.of.index, type=e.of.ptr.type), at, i)
        if isinstance(e, Addr):
            places = self.places(e.of, st)
            region = next((loc[0][1:] for loc, _ in places if loc[0][0] == "@"), None)
            return Value(ptrs=frozenset(Ptr(loc) for loc, _ in places), region=region)
        if isinstance(e, Cast):
            v = self.eval(e.a, st)
            return self.convert(v, e.type) if e.type.kind == "int" else v
        if isinstance(e, Un):
            return self._unary(e, st)
        if isinstance(e, Bin):
            return self._binary(e, st)
        return UNKNOWN

    def load(self, e: Expr, st: State) -> Value:
        t = e.type
        places = self.places(e, st)
        if t.kind == "array":
            region = next((loc[0][1:] for loc, _ in places if loc[0][0] == "@"), None)
            return Value(ptrs=frozenset(Ptr(loc) for loc, _ in places), region=region)
        out = None
        element = show(e.index) if isinstance(e, Deref) and e.index is not None and "!elem" in st.objs else None
        for loc, _ in places:
            v = self.read(loc, t, st, e)
            known = st.get(("!elem", loc, element)) if element is not None else None
            if known is not None:
                v = v.but(lo=v.lo if known.lo is None else high_of(v.lo, known.lo),
                          hi=v.hi if known.hi is None else low_of(v.hi, known.hi), capped=v.capped or known.capped, labels=v.labels | known.labels, cases=())
            out = v if out is None else join_values(out, v)
        if out is None:
            out = UNKNOWN
        if isinstance(e, Deref) and e.index is not None and self.frame.final:
            i = self.eval(e.index, st)
            if i.taint:
                self.rules.index(e, i, st, write=False)
        if out.origin and isinstance(e, (Var, Field)) and self.apis.is_a("version", e.name):
            out = out.but(labels=out.labels | {"VERSION"})
        return self.convert(out, t) if t.kind == "int" else out

    def read(self, loc: Loc, t: CType, st: State, e: Expr | None = None) -> Value:
        if t.kind == "struct":
            return self.content(Ptr(loc), st)
        clock = loc[0][0] == "@" and isinstance(e, Field) and self.apis.mmio_clock(loc[0][1:], e.name)
        v = st.get(loc) if not clock else None
        if v is None and not clock:
            v = inherited(st, loc)
        if v is None:
            v = self._default(loc, e)
        elif t.kind == "int" and v.lo is not None and v.exact != 0:
            own = self.type_at(loc)
            if own is not None and own.kind == "array" and own.inner.bits != t.bits:
                v = v.but(lo=None, hi=None, cases=())  # bytes read back as a wider integer
        v = self._still_tainted(v, st)
        if loc[0] in self.counters:
            v = v.but(labels=v.labels | {"RAMCTR"})
        if t.is_pointer and not v.ptrs and v.region is None and len(loc) < MAX_LOC and not v.const:
            v = v.but(ptrs=frozenset([Ptr((*loc, "*"))]))
        return v

    def _default(self, loc: Loc, e: Expr | None) -> Value:
        obj = loc[0]
        if obj == "$str":
            return Value(const=True, lit=loc[1].encode("latin-1", "replace"))
        if isinstance(e, Field):
            base = next((n for n in ir.names_in(e.base)), "") or (obj[1:] if obj[0] == "@" else "")
            if self.apis.mmio_clock(base, e.name):
                return Value(labels=frozenset(["TIME"]), trace=(Step(self.position, f"timer register {base}->{e.name}"),))
            if self.apis.mmio_source(base, e.name):
                return self.models.fresh(f"{base}->{e.name}", self.position)
        if obj[0] == "@":
            v = self.region_content(obj[1:], self.position)
            return narrow(v, loc[1:]) if len(loc) > 1 else v
        if obj in self.set_elsewhere:
            return Value(labels=frozenset([f"={obj}"]))  # see Rules.whole_program
        return UNKNOWN

    def region_content(self, region: str, pos: Pos | None) -> Value:
        """What a named flash region holds before this program has written to it."""
        external = self.apis.region_is("external", region)
        if self.apis.region_is("identity", region):
            return Value(labels=frozenset(["UID"]), region=region)
        if external or self.apis.region_is("staging", region):
            # On-chip flash gives the same bytes every time it is read. An external
            # chip can be swapped or emulated, so each read of it is new data.
            site = None if external and pos is not None else ("@" + region,)
            v = self.models.fresh(f"flash at {region}", pos or self.position, region, external, site)
            return v.but(labels=v.labels | {"FROMFLASH"})
        return Value(labels=frozenset(["STORED"]), region=region)

    @property
    def position(self) -> Pos:
        return self._position

    _position = Pos("", 0, 0)

    def cleaned(self, st: State) -> list[Origin]:
        cells = st.objs.get("!clean")
        return [p[0] for p, v in cells.items() if v.lo == 1] if cells else []

    def _still_tainted(self, v: Value, st: State) -> Value:
        if v.taint and "!clean" in st.objs:
            ok = self.cleaned(st)
            left = frozenset(o for o in v.taint if not any(c.covers(o) for c in ok))
            if len(left) != len(v.taint):
                return v.but(taint=left)
        return v

    def content(self, p: Ptr, st: State) -> Value:
        """One value standing for all the bytes a pointer leads to."""
        cells = st.tree(p.loc)
        out = None
        for _, v in cells:
            out = v if out is None else join_values(out, v)
        if not any(path == () for path, _ in cells):
            whole = inherited(st, p.loc)
            if whole is None and out is None:
                whole = self._default(p.loc, None)
            if whole is not None:
                out = whole if out is None else join_values(out, whole)
        if p.off != 0:
            part = "?" if p.off is None else p.off
            out = out.but(taint=frozenset(o.at(part) for o in out.taint),
                          origin=frozenset(o.at(part) for o in out.origin))
        if p.loc[0] in self.counters:
            out = out.but(labels=out.labels | {"RAMCTR"})
        return self._still_tainted(out, st)

    def pointee(self, v: Value, st: State) -> Value:
        """Contents behind a pointer value, or the value itself if it is not one."""
        out = None
        for p in self.targets(v):
            c = self.content(p, st)
            out = c if out is None else join_values(out, c)
        return v if out is None else out

    def targets(self, v: Value) -> list[Ptr]:
        if v.ptrs:
            return [p for p in v.ptrs if p.loc[0] != "&fn"]
        if v.region:
            return [Ptr(("@" + v.region,), 0 if v.exact is not None else None)]
        return []

    def places(self, e: Expr, st: State) -> list[tuple[Loc, bool]]:
        """Where an lvalue may live, and whether writing it certainly replaces the old value."""
        if isinstance(e, Var):
            return [((e.obj,), True)]
        if isinstance(e, Field):
            if e.arrow:
                at = self.targets(self.eval(e.base, st))
                owner = e.base.type.inner if e.base.type.is_pointer else None
                # A header laid over the middle of a buffer keeps its place in it, so that
                # what a signature covers can still be compared.
                base = [((*p.loc, p.off) if p.off else p.loc, len(at) == 1 and p.off is not None) for p in at]
            else:
                owner = e.base.type
                base = self.places(e.base, st)
            s = self.layout.structs.get(owner.tag) if owner is not None and owner.kind == "struct" else None
            if s is not None and s.union:
                return base  # members of a union share their bytes
            return [((*loc, e.name), strong) for loc, strong in base if len(loc) < MAX_LOC + 2]
        if isinstance(e, Deref):
            at = self.targets(self.eval(e.ptr, st))
            out = []
            for p in at:
                t = self.type_at(p.loc)
                one = e.index is None and p.off == 0 and (
                    e.type.kind in ("struct", "ptr") or (t is not None and t.kind == "int" and p.loc[-1] != "*")
                    or (p.loc[-1] == "*" and e.type.kind == "int" and e.type.bits > 8))
                out.append((p.loc, len(at) == 1 and one))
            return out
        if isinstance(e, Cast):
            return self.places(e.a, st)
        return []

    def type_at(self, loc: Loc) -> CType | None:
        t = self.types.get(loc[0])
        for part in loc[1:]:
            if t is None:
                return None
            if part == "*":
                t = t.inner
                continue
            if isinstance(part, int):
                return None
            if t.kind in ("array", "ptr"):
                t = t.inner
            t = self.layout.field(t, part)
        return t if t is not UNKNOWN_TYPE else None

    def whole(self, p: Ptr) -> int | None:
        """Size of the object p points into, if it is known."""
        t = self.type_at(p.loc)
        if t is None or (p.loc[-1] == "*" and t.kind != "struct"):
            return None  # a bare pointer parameter says nothing about how much is behind it
        if len(p.loc) > 1 and t.kind != "array" and p.loc[-1] != "*":
            # memcpy(&pkt.header, ...) usually means "from header onwards".
            owner = self.type_at(p.loc[:-1])
            owner = owner.inner if owner is not None and owner.kind in ("array", "ptr") else owner
            if owner is None or owner.kind != "struct":
                return None
            size, at = self.layout.size(owner), self.layout.offset(owner, p.loc[-1])
            return None if size is None or at is None else size - at
        return self.layout.size(t)

    def room(self, p: Ptr) -> int | None:
        size = self.whole(p)
        return None if size is None or p.off is None else max(size - p.off, 0)

    # Integer arithmetic

    def convert(self, v: Value, t: CType) -> Value:
        if t.kind != "int" or v.ptrs:
            return v
        lo, hi = t.range
        if v.exact is not None and v.exact >= OPAQUE:
            return v
        if v.lo is None or v.hi is None:
            return v.but(lo=lo if v.lo is None else max(v.lo, lo), hi=hi if v.hi is None else min(v.hi, hi))
        if lo <= v.lo and v.hi <= hi:
            return v

        def wrapped(x: int) -> int:
            x %= 1 << t.bits
            return x - (1 << t.bits) if t.signed and x > hi else x

        if v.exact is not None:
            return v.but(lo=wrapped(v.exact), hi=wrapped(v.exact))
        if v.cases and all(c.lo is not None and c.lo == c.hi for c in v.cases):
            moved = tuple(Case(wrapped(c.lo), wrapped(c.lo), c.facts) for c in v.cases)
            return v.but(lo=min(c.lo for c in moved), hi=max(c.hi for c in moved), cases=moved)
        labels = v.labels
        if v.taint and v.lo < 0 and not t.signed:
            labels = labels | ({"UNDER"} if "SUB" in labels else {"SIGN"})
        return v.but(lo=lo, hi=hi, labels=labels, cases=())

    def _unary(self, e: Un, st: State) -> Value:
        v = self.eval(e.a, st)
        if e.op == "!":
            return self._compare_value("==", v, number(0))
        if e.op == "-" and v.lo is not None and v.hi is not None and v.hi < OPAQUE:
            cases = tuple(Case(-c.hi, -c.lo, c.facts) for c in v.cases if c.lo is not None and c.hi is not None)
            v = v.but(lo=-v.hi, hi=-v.lo, cases=cases if len(cases) == len(v.cases) else ())
        else:
            v = v.but(lo=None, hi=None, cases=())
        return self.convert(v, e.type)

    def _binary(self, e: Bin, st: State) -> Value:
        a, b = self.eval(e.a, st), self.eval(e.b, st)
        if e.op in COMPARE:
            if e.op in ("==", "!=") and b.exact == 0 and "XOR" in a.labels and a.hashed:
                return self._no_difference(e, a, st)
            return self._compare_value(e.op, a, b)
        if e.type.is_pointer or a.ptrs or b.ptrs:
            return self._pointer_math(e, a, b)
        base = Value(
            capped=(a.capped or not a.taint) and (b.capped or not b.taint),
            taint=a.taint | b.taint, origin=a.origin | b.origin, hashed=a.hashed | b.hashed,
            labels=a.labels | b.labels | (XORED if e.op == "^" and "MAC" in a.labels | b.labels else NONE),
            const=a.const and b.const, checks=a.checks | b.checks,
            region=_join_region(a, b), trace=(a if a.taint or not b.taint else b).trace)
        if e.op == "min":
            tops = [x.hi for x in (a, b) if x.hi is not None and x.hi < OPAQUE]
            limited = any(x.capped or not x.taint for x in (a, b))
            return self.convert(base.but(
                lo=low_of(a.lo, b.lo) if None not in (a.lo, b.lo) else None, hi=min(tops, default=None), capped=limited,
                labels=base.labels - {"WRAP", "UNDER", "SUB"} if limited else base.labels), e.type)
        if a.exact is not None and b.exact is not None and max(a.exact, b.exact) < OPAQUE:
            x = fold_binary(e.op, a.exact, b.exact)
            if x is not None:
                return self.convert(base.but(lo=x, hi=x), e.type)
        cases = self._map_cases(e.op, a, b)
        if e.op == "-":
            pa, pb = self.places(e.a, st), self.places(e.b, st)
            if len(pa) == len(pb) == 1 and st.fact("!le", pb[0][0], pa[0][0]):
                # What is left of a after taking b out of it lies between 0 and a, whoever chose b.
                return self.convert(base.but(
                    lo=0, hi=a.hi, taint=a.taint, capped=a.capped or not a.taint, trace=a.trace,
                    labels=base.labels - {"SUB", "UNDER", "SIGN", "WRAP"}), e.type)
        if None in (a.lo, a.hi, b.lo, b.hi) or max(a.hi, b.hi) >= OPAQUE:
            return base.but(cases=cases)
        lo, hi, label = self._arith(e, a, b, st)
        if label == "WRAP":
            return base.but(lo=e.type.range[0], hi=e.type.range[1], capped=False, labels=base.labels | {"WRAP"})
        v = base.but(lo=lo, hi=hi, cases=cases, labels=base.labels | {label} if label else base.labels)
        if e.op == "&" and (a.const or b.const) or e.op == "%" and b.const:
            v = v.but(capped=True)
        return self.convert(v, e.type)

    def _arith(self, e: Bin, a: Value, b: Value, st: State) -> tuple[int, int, str | None]:
        op, top = e.op, e.type.range[1]
        can_wrap = e.type.kind == "int" and not e.type.signed and any(v.taint and not v.capped for v in (a, b))
        if op == "+":
            return a.lo + b.lo, a.hi + b.hi, "WRAP" if can_wrap and a.hi + b.hi > top else None
        if op == "-":
            lo, hi = a.lo - b.hi, a.hi - b.lo
            if lo < 0 <= a.lo:
                return (lo, hi, "SUB") if self._may_underflow(e, a, b, st) else (0, max(hi, 0), None)
            return lo, hi, None
        if op == "*":
            ends = [x * y for x in (a.lo, a.hi) for y in (b.lo, b.hi)]
            return min(ends), max(ends), "WRAP" if can_wrap and max(ends) > top else None
        nonneg = a.lo >= 0 and b.lo >= 0
        if op == "<<" and nonneg and b.hi < 64:
            return a.lo << b.lo, min(a.hi << b.hi, top), None
        if op == ">>" and nonneg and b.lo < 64:
            return a.lo >> min(b.hi, 64), a.hi >> b.lo, None
        if op == "/" and nonneg:
            return a.lo // max(b.hi, 1), a.hi // max(b.lo, 1), None
        if op == "%" and nonneg:
            return 0, min(a.hi, max(b.hi - 1, 0)), None
        if op == "&" and (a.lo >= 0 or b.lo >= 0):
            return 0, min(x.hi for x in (a, b) if x.lo >= 0), None
        if op in ("|", "^") and nonneg:
            return 0 if op == "^" else max(a.lo, b.lo), (1 << max(a.hi, b.hi).bit_length()) - 1, None
        return *e.type.range, None

    def _may_underflow(self, e: Bin, a: Value, b: Value, st: State) -> bool:
        if not (a.taint or b.taint):
            return False
        # `left -= chunk`, where chunk was clamped to left, is fine but ranges cannot
        # see why. Only a subtrahend that did not come from the same bytes counts.
        if not b.const and b.taint <= a.taint:
            return False
        pa, pb = self.places(e.a, st), self.places(e.b, st)
        return not (len(pa) == 1 and len(pb) == 1 and st.fact("!le", pb[0][0], pa[0][0]))

    def _pointer_math(self, e: Bin, a: Value, b: Value) -> Value:
        if e.op == "-" and a.ptrs and b.ptrs:
            return UNKNOWN
        p, i, pt = (a, b, e.a.type) if a.ptrs or not b.ptrs else (b, a, e.b.type)
        step = self.layout.size(pt.inner) if pt.is_pointer and pt.inner is not None else 1
        moved = set()
        for q in p.ptrs:
            off = None
            if q.off is not None and i.exact is not None and i.exact < OPAQUE and step is not None:
                off = q.off + (i.exact if e.op == "+" else -i.exact) * step
            moved.add(Ptr(q.loc, off))
        moved = frozenset(moved)
        if not i.taint:
            return p.but(ptrs=moved, const=False, cases=(), lo=None, hi=None)
        return p.but(ptrs=moved, const=False, cases=(), lo=i.lo, hi=i.hi, capped=i.capped,
                     taint=p.taint | i.taint, origin=p.origin | i.origin, trace=i.trace,
                     labels=p.labels | (i.labels & {"WRAP", "UNDER"}))

    def _no_difference(self, e: Bin, a: Value, st: State) -> Value:
        """`diff |= mac[i] ^ given[i]` over the tag, and now `diff == 0`: a comparison written out by hand."""
        ins = Call(None, "comparison", None, [], self._position)
        return self.models.outcome(ins, a.hashed, 1 if e.op == "==" else 0, st, a)

    def _compare_value(self, op: str, a: Value, b: Value) -> Value:
        out = Value(checks=a.checks | b.checks, cases=self._map_cases(op, a, b))
        if out.cases and all(c.lo == c.hi for c in out.cases):
            return out.but(lo=min(c.lo for c in out.cases), hi=max(c.hi for c in out.cases))
        r = decide(op, a, b)
        return out.but(lo=0, hi=1, cases=()) if r is None else out.but(lo=int(r), hi=int(r), cases=())

    def _map_cases(self, op: str, a: Value, b: Value) -> tuple:
        """Push an operation through each remembered case, as in `ok = (ret == 0)`."""
        if not a.cases and not b.cases:
            return ()
        out: dict = {}
        for ca in a.cases or (Case(a.lo, a.hi),):
            for cb in b.cases or (Case(b.lo, b.hi),):
                va, vb = Value(ca.lo, ca.hi), Value(cb.lo, cb.hi)
                if op in COMPARE:
                    r = decide(op, va, vb)
                    key = (0, 1) if r is None else (int(r), int(r))
                elif va.exact is not None and vb.exact is not None:
                    x = fold_binary(op, va.exact, vb.exact)
                    key = (x, x)
                elif op == "|" and ((va.lo or 0) >= 1 or (vb.lo or 0) >= 1):
                    key = (1, None)
                else:
                    return ()
                facts = {f[0]: f for f in (*ca.facts, *cb.facts)}
                if key in out:
                    facts = {k: f for k, f in out[key].items() if facts.get(k) == f}
                out[key] = facts
        if not 2 <= len(out) <= 8:
            return ()
        return tuple(Case(lo, hi, tuple(facts.values())) for (lo, hi), facts in out.items())

    # Branch conditions

    def refine(self, e: Expr, truth: bool, st: State) -> State | None:
        """The state on one side of a branch, or None if that side cannot be taken."""
        if isinstance(e, Un) and e.op == "!":
            return self.refine(e.a, not truth, st)
        if isinstance(e, Cast) and e.type.kind == "int":
            return self.refine(e.a, truth, st)
        if isinstance(e, Bin) and e.op in COMPARE:
            return self._assume(e.a, e.op if truth else NEGATED[e.op], e.b, st)
        return self._assume(e, "!=" if truth else "==", ir.ZERO, st)

    def _assume(self, a: Expr, op: str, b: Expr, st: State) -> State | None:
        va, vb = self.eval(a, st), self.eval(b, st)
        if decide(op, va, vb) is False:
            return None
        out = st.copy()
        if "XOR" in va.labels and va.hashed and vb.exact == 0 and op in ("==", "!="):
            if op == "==":
                for o in va.hashed:
                    out.put(("!clean", o), number(1))
                    out.put(("!verified", o), Value(1, 1))
            out.put(("!tested",), number(1))
        self._bound(a, op, vb, out)
        self._bound(b, FLIPPED[op], va, out)
        pa, pb = self.places(a, st), self.places(b, st)
        if len(pa) == 1 and len(pb) == 1:
            if op in ("<", "<=", "=="):
                out.put(("!le", pa[0][0], pb[0][0]), number(1))
            if op in (">", ">=", "=="):
                out.put(("!le", pb[0][0], pa[0][0]), number(1))
        if op in ("<", "<=", ">", ">="):
            small, large = (a, b) if op in ("<", "<=") else (b, a)
            left = self.parts(small, st)
            if isinstance(_uncast(large), Bin) and _uncast(large).op == "-":
                left = left + self.parts(_uncast(large).b, st)  # n <= SIZE - off
            for i, x in enumerate(left):
                for y in left[i + 1:]:
                    out.put(("!sum", x, y), number(1))
        self.rules.assumed(a, op, b, va, vb, out)
        self.sweep(out)
        return out

    def parts(self, e: Expr | None, st: State) -> list[Loc]:
        """The variables added up in an expression, by where they live."""
        e = _uncast(e)
        if isinstance(e, Bin) and e.op == "+":
            return self.parts(e.a, st) + self.parts(e.b, st)
        if isinstance(e, Addr) and isinstance(e.of, Deref):
            return self.parts(e.of.index, st)
        if not isinstance(e, (Var, Field, Deref)) or e.type.kind != "int":
            return []
        at = self.places(e, st)
        return [at[0][0]] if len(at) == 1 else []

    def compared_together(self, x: Loc, y: Loc, st: State) -> bool:
        return st.fact("!sum", x, y) or st.fact("!sum", y, x) or frozenset((x, y)) in self.together

    def _bound(self, e: Expr, op: str, other: Value, st: State) -> None:
        """Record in st what `e op other` being true says about the variable inside e."""
        while True:
            if isinstance(e, Cast) and e.type.kind == "int" and e.a.type.kind == "int":
                inner = self.eval(e.a, st)
                if not e.type.signed and e.a.type.signed and op in ("<", "<=", "==") and other.hi is not None \
                        and other.hi <= e.a.type.range[1] and (other.capped or not other.taint):
                    # (unsigned)n < 32 also rules out negative n.
                    self._bound(e.a, ">=", number(0), st)
                    e = e.a
                    continue
                if inner.lo is None or inner.hi is None or inner.hi > e.type.range[1] \
                        or (inner.lo < 0 and not e.type.signed):
                    return
                e = e.a
            elif isinstance(e, Bin) and e.op in "+-" and isinstance(e.b, Const) and e.b.value < OPAQUE \
                    and not e.type.is_pointer:
                k = e.b.value if e.op == "+" else -e.b.value
                if "WRAP" in self.eval(e, st).labels or (k < 0 and op not in ("<", "<=", "==")):
                    return
                if other.hi is not None and other.hi < OPAQUE:
                    other = other.but(lo=None if other.lo is None else other.lo - k, hi=other.hi - k)
                if k < 0 and not e.type.signed:
                    # Had x been below k, x - k would have wrapped to something huge
                    # and failed this test.
                    self._bound(e.a, ">=", number(-k), st)
                e = e.a
            elif isinstance(e, Bin) and e.op == "+" and not e.type.is_pointer and op in ("<", "<=", "==") \
                    and other.hi is not None and other.hi < OPAQUE and (other.capped or not other.taint):
                # a + b <= n and neither is negative, so each of them is at most n.
                one, two = self.eval(e.a, st), self.eval(e.b, st)
                if "WRAP" not in self.eval(e, st).labels and min(one.lo if one.lo is not None else -1,
                                                                 two.lo if two.lo is not None else -1) >= 0:
                    self._bound(e.a, op, number(other.hi - two.lo), st)
                    self._bound(e.b, op, number(other.hi - one.lo), st)
                return
            else:
                break
        if not isinstance(e, (Var, Field, Deref)) or e.type.is_pointer:
            return
        places = self.places(e, st)
        if len(places) != 1 or places[0][0][0] == "$str":
            return
        loc = places[0][0]
        v = self.read(loc, e.type, st, e)
        if v.exact is None or v.exact < OPAQUE:
            v = self.convert(v, e.type)
        lo, hi = v.lo, v.hi
        if other.exact is None or other.exact < OPAQUE:
            if op in ("<", "<=", "==") and other.hi is not None:
                hi = low_of(hi, other.hi - (op == "<"))
            if op in (">", ">=", "==") and other.lo is not None:
                lo = high_of(lo, other.lo + (op == ">"))
            if op == "!=" and other.exact is not None:
                lo = lo + 1 if lo == other.exact else lo
                hi = hi - 1 if hi == other.exact else hi
        new = v.but(lo=lo, hi=hi)
        if op in ("<", "<=", "=="):
            if not other.taint or other.capped:
                new = new.but(capped=True)
                if hi == v.hi and (other.exact is None or other.exact >= OPAQUE):
                    new = new.but(labels=new.labels | {"VAGUE"})  # limited, but we cannot tell to what
                if v.taint and isinstance(e, Field):
                    self.bounded_fields.setdefault(self.field_key(e), self._position)
                if lo is not None and lo >= 0:
                    new = new.but(labels=new.labels - {"UNDER", "WRAP", "SUB", "SIGN"})
                if other.taint and self._counts_up(v, op) and not isinstance(e, Field):
                    # `i < n` with a limited n: i is chosen from outside too, within that limit.
                    new = new.but(taint=other.taint, origin=v.origin | other.origin, trace=other.trace,
                                  labels=new.labels | (other.labels & {"WRAP", "UNDER", "SIGN", "VAGUE", "GIVEN"}))
            elif self._counts_up(v, op):
                # An index that runs up to an outside value is itself chosen from outside.
                new = new.but(taint=other.taint, capped=False, origin=v.origin | other.origin, trace=other.trace,
                              labels=v.labels | (other.labels & {"WRAP", "UNDER", "SIGN", "GIVEN"}))
        if op in (">", ">=") and lo is not None and lo >= 0:
            new = new.but(labels=new.labels - {"SUB"})
        if op == "==" and other.taint:
            # As good as the other one is. TIED: whatever limits that one together with something else counts too.
            new = new.but(labels=new.labels | ({"TIED"} if other.capped else {"VAGUE"}))
        if isinstance(e, Deref) and e.index is not None:
            # One element was tested. The rest of the array is as it was.
            st.put(("!elem", loc, show(e.index)), Value(new.lo, new.hi, capped=new.capped, labels=new.labels & {"VAGUE", "TIED"}))
            return
        if op == "!=" and other.exact == 0 and not v.cases and e.type.kind == "int" and e.type.signed \
                and (v.lo is None or v.lo <= e.type.range[0]) and (v.hi is None or v.hi >= e.type.range[1]):
            new = new.but(lo=e.type.range[0], hi=e.type.range[1], cases=(Case(e.type.range[0], -1), Case(1, e.type.range[1])))
            st.put(loc, new)
            return
        if v.cases:
            keep = [c for c in v.cases if decide(op, Value(c.lo, c.hi), other) is not False]
            if keep:
                self.apply_cases(keep, st)
                if len(keep) < len(v.cases) and all(c.lo is not None and c.hi is not None for c in keep):
                    new = new.but(lo=min(c.lo for c in keep), hi=max(c.hi for c in keep))
                new = new.but(cases=tuple(keep) if len(keep) > 1 else ())
        if new.region and new.region[0] == "#" and new.capped and new.hi is not None:
            for p in self.models.measured[new.region]:
                st.put(("!short", *p.loc), Value(0, new.hi, still=True))
        st.put(loc, new)

    def _counts_up(self, v: Value, op: str) -> bool:
        """The loop test `i < n`, where i is not from outside but n is."""
        return not v.origin and v.exact is None and op != "==" and self.frame.block in self.frame.fn.loop_heads

    @staticmethod
    def field_key(e: Field) -> tuple[str, str]:
        owner = e.base.type.inner if e.arrow and e.base.type.is_pointer else e.base.type
        return owner.tag if owner is not None else "", e.name

    def apply_cases(self, cases: list[Case], st: State) -> None:
        merged: dict[Loc, list] = {}
        for c in cases:
            for where, new, old in c.facts:
                merged.setdefault(where, []).append((new, old))
        for where, pairs in merged.items():
            now = st.get(where)
            if now is None:
                now = ABSENT_FACT if is_fact(where[0]) else UNKNOWN
            now = now.bare()
            # The fact is still valid as long as nothing has overwritten the location
            # since it was recorded. Provenance (taint, const, pointers) settles that;
            # the range is what the fact refines, so it is compared loosely.
            if any(_overwritten(old, now) for _, old in pairs):
                continue
            value = pairs[0][0]
            for new, _ in pairs[1:]:
                value = join_values(value, new)
            if len(pairs) < len(cases):
                value = join_values(value, now)
            # Keep the live value's provenance and only take the refined range.
            if not is_fact(where[0]):
                value = now.but(lo=value.lo, hi=value.hi, capped=value.capped or now.capped, cases=())
            if value != now:
                st.put(where, value)

    def sweep(self, st: State) -> None:
        """Drop taint that a successful check has just covered."""
        ok = self.cleaned(st)
        if not ok:
            return
        for obj, cells in list(st.objs.items()):
            changed = None
            for path, v in cells.items():
                if v.taint:
                    left = frozenset(o for o in v.taint if not any(c.covers(o) for c in ok))
                    if len(left) != len(v.taint):
                        changed = changed or dict(cells)
                        changed[path] = v.but(taint=left)
            if changed:
                st.objs[obj] = changed

    # Writes

    def assign(self, ins: Assign, st: State) -> None:
        dst = ins.dst
        self._position = ins.pos
        if isinstance(ins.src, Init) or (isinstance(ins.src, Str) and dst.type.kind == "array"):
            for loc, _ in self.places(dst, st):
                self.types.setdefault(loc[0], dst.type)
                self.initialize(loc, dst.type, ins.src, st, ins.pos)
            return
        if dst.type.kind == "struct" and isinstance(ins.src, (Var, Field, Deref)):
            for d, strong in self.places(dst, st):
                for s, _ in self.places(ins.src, st):
                    self.copy_tree(d, s, strong, st)
            return
        v = self.eval(ins.src, st)
        if v.taint and not isinstance(ins.src, Var):
            temp = isinstance(dst, Var) and dst.name.startswith("$")
            v = v.add_step(ins.pos, show(ins.src) if temp else f"{show(dst)} = {show(ins.src)}")
        if dst.type.kind == "int":
            v = self.convert(v, dst.type)
        local = isinstance(dst, Var) and dst.obj.startswith(self.frame.fn.name + "::")
        if not local:
            self.consumed |= v.checks
            if isinstance(dst, Var) and dst.obj in self.set_elsewhere:
                self.global_labels.setdefault(dst.obj, set()).update(v.labels)
        stepping = isinstance(ins.src, Bin) and ins.src.a == dst  # x += n, a running position
        if "WRAP" in v.labels and (stepping or not local):
            v = v.but(labels=v.labels - {"WRAP"})
        if self.frame.final:
            self.rules.store(ins, v, st)
            if v.cases and isinstance(dst, Var) and (ins.pos, dst.obj) in self.frame.fn.unread:
                self.rules.unread(ins, v, st)
        if isinstance(dst, Deref) and (v.origin or v.taint):
            at = self.eval(dst.ptr, st)
            if at.region and self.apis.region_is("boot", at.region):
                self.models.program(ins, at.region, v, st, dst.ptr)
                return
        self.store(dst, v, st)

    def store(self, dst: Expr, v: Value, st: State) -> None:
        for loc, strong in self.places(dst, st):
            self.forget_order(loc, st)
            if loc[0] in ("$str", "&fn"):
                continue
            if strong:
                st.replace_tree(loc, v)
            elif v.exact == 0 and _volatile(dst):
                st.replace_tree(loc, Value(0, 0, const=True))
                self.wiped_by_hand.add(loc[0])
            else:
                old = st.get(loc)
                if old is None:
                    old = inherited(st, loc) or self._default(loc, None)
                st.put(loc, join_values(old, v).but(used=NONE, cases=(), lit=None))

    def forget_order(self, loc: Loc, st: State) -> None:
        for fact in ("!le", "!sum"):
            cells = st.objs.get(fact)
            if cells and any(loc in p for p in cells):
                st.objs[fact] = {p: v for p, v in cells.items() if loc not in p}
        cells = st.objs.get("!elem")
        if cells:
            st.objs["!elem"] = {p: v for p, v in cells.items() if p[0] != loc}

    def initialize(self, loc: Loc, t: CType, init: Expr, st: State, pos: Pos) -> None:
        note = (Step(pos, f"{loc[-1].split('::')[-1]} is initialised with fixed bytes"),)
        if isinstance(init, Str) and t.kind == "array":
            st.replace_tree(loc, Value(const=True, lit=init.text.encode("latin-1", "replace"), trace=note))
            return
        if not isinstance(init, Init):
            v = self._constant(init, st)
            st.replace_tree(loc, self.convert(v, t) if t.kind == "int" else v)
            return
        if t.kind == "struct":
            st.replace_tree(loc, Value(0, 0, const=True, trace=note))
            for name, item in init.items:
                if name:
                    self.initialize((*loc, name), self.layout.field(t, name), item, st, pos)
            return
        values = [self._constant(i, st) for i in _flatten(init)]
        out = Value(0, 0, const=True) if not values or (t.count or 0) > len(values) else None
        for v in values:
            out = v if out is None else join_values(out, v)
        lit = None
        if values and all(v.exact is not None and 0 <= v.exact < 256 for v in values):
            lit = bytes(v.exact for v in values)
        st.replace_tree(loc, out.but(lit=lit, trace=out.trace or note, cases=()))

    def _constant(self, e: Expr, st: State) -> Value:
        if self.stack:
            return self.eval(e, st)
        self.stack.append(Frame(Function("<init>", "", 0, [], INT), 0))
        try:
            return self.eval(e, st)
        finally:
            self.stack.pop()

    def copy_tree(self, dst: Loc, src: Loc, strong: bool, st: State) -> None:
        self.forget_order(dst, st)
        if not strong:
            old = st.get(dst) or UNKNOWN
            st.put(dst, join_values(old, self.content(Ptr(src), st)).but(used=NONE, cases=()))
            return
        cells = st.tree(src)
        whole = st.get(src)
        if whole is None:
            whole = inherited(st, src) or self._default(src, None)
        st.replace_tree(dst, self._still_tainted(whole, st))
        for path, v in cells:
            if path:
                st.put((*dst, *path), v)

    # Calls

    def call(self, ins: Call, st: State) -> State | None:
        self._position = ins.pos
        args = [self.eval(a, st) for a in ins.args]
        if any(v.checks for v in args):
            st.put(("!tested",), number(1))  # by whatever is being called
        if self.frame.final and ins.name:
            self.rules.ecb_by_name(ins, args)
        generic = ins.target is not None and "_" not in ins.name  # ops->read is not read()
        spec = self.apis.find(ins.name, len(args)) if ins.name and not generic else None
        if spec is not None:
            return self.models.apply(spec, ins, args, st)
        if ins.target is not None:
            return self._indirect(ins, args, st)
        d = self.project.function(ins.name, self.frame.fn.file)
        if d is None:
            guess = self.apis.guess(ins.name)
            if guess is not None and not (guess.kind == "verify" and self._is_macro(ins.name)):
                return self.models.apply(guess, ins, args, st)
            return self.unknown_call(ins, args, st)
        fn = self.functions[(d.name, d.file)]
        if fn.clears is not None and fn.clears[0] < len(args):
            at, kept = fn.clears
            return self.models.apply(Spec(kind="wipe", names=(), out=at) if kept else
                                     Spec(kind="memset", names=(), out=at), ins, args, st)
        return self.invoke(fn, ins, args, st)

    def _is_macro(self, name: str) -> bool:
        """A macro we failed to expand may well test the result inside itself."""
        m = self.project.macro(name, self.frame.fn.file)
        return name.isupper() or (m is not None and m.params is not None)

    def _indirect(self, ins: Call, args: list[Value], st: State) -> State | None:
        v = self.eval(ins.target, st)
        known = [self.project.function(p.loc[1], self.frame.fn.file) for p in v.ptrs if p.loc[0] == "&fn"]
        known = [d for d in known if d is not None]
        if known and len(known) <= 8:
            out = None
            for d in sorted(known, key=lambda d: d.name):
                out = join_states(out, self.invoke(self.functions[(d.name, d.file)], ins, args, st.copy()))
            return out
        data = isinstance(ins.target, Cast) and any(
            (t := self.type_at(p.loc)) is not None and t.kind in ("array", "int") for p in v.ptrs)
        if data or v.region or v.taint or (v.exact is not None and v.exact >= 0x100):
            return self.models.boot(ins, v, st)
        if v.ptrs and self.pointee(v, st).taint:
            return self.models.boot(ins, v, st)  # calling into a buffer filled from outside
        guess = self.apis.guess(ins.name) if ins.name else None
        slot = _uncast(ins.target)
        slot = slot.ptr if isinstance(slot, Deref) and slot.index is None else slot
        if guess is None and isinstance(slot, Field):
            # flash->ops.write(...): the table and the slot together say what it does.
            tag = self.field_key(slot)[0]
            ins = replace(ins, name="_".join((self.project.struct_names.get(tag, tag), *reversed(ir.names_in(slot)))))
            guess = self.apis.guess(ins.name)
            if guess is not None and guess.kind == "flash_read" and not guess.external:
                guess = Spec({**guess, "external": True})  # reads through a driver come from another chip
        if guess is not None:
            return self.models.apply(guess, ins, args, st)
        return self.unknown_call(ins, args, st)

    def unknown_call(self, ins: Call, args: list[Value], st: State) -> State:
        if self.frame.final:
            self.rules.handed_on(ins, args, st)
            at = self.project.formats.get(ins.name)
            if at is not None and at < len(args):
                self.rules.formatted(ins, ins.args[at], args[at], st, last=at + 1 == len(args))
            for i, v in enumerate(args[1:], 1):
                if v.taint and "UNDER" in v.labels and args[i - 1].ptrs:
                    self.rules.length(ins, None, None, v, ins.args[i], st, src=args[i - 1], src_expr=ins.args[i - 1])
        for a, v in zip(ins.args, args):
            self.consumed |= v.checks
            if a.type.inner is not None and a.type.inner.const:
                continue
            for p in self.targets(v):
                self.touch(p, st)
        self.result(ins, UNKNOWN, st)
        return st

    def touch(self, p: Ptr, st: State) -> None:
        """Something we cannot see may have written here."""
        cells = st.objs.get(p.loc[0])
        if not cells or p.loc[0][0] in "@$&":
            return
        n = len(p.loc) - 1
        st.objs[p.loc[0]] = {
            path: v.but(lo=None, hi=None, const=False, still=False, used=NONE, cases=(), lit=None, region=None)
            if path[:n] == p.loc[1:] else v for path, v in cells.items()}

    def result(self, ins: Call, v: Value, st: State) -> None:
        if ins.dst is not None:
            st.put((ins.dst.obj,), v)

    def invoke(self, fn: Function, ins: Call, args: list[Value], st: State) -> State | None:
        frame = self.frame
        cache = self.summaries.setdefault((fn.name, fn.file), {})
        if frame.depth >= MAX_DEPTH or any(f.fn is fn for f in self.stack):
            return self.unknown_call(ins, args, st)
        for v in args:
            self.consumed |= v.checks
        if fn.ret.kind != "void" and len(args) > 1:
            # A helper that takes both numbers may well be the one comparing their sum.
            at = [loc for a in ins.args for loc in self.parts(a, st)[:1]]
            self.together |= {frozenset((x, y)) for x in at for y in at if x != y}
        entry = self._entry_state(fn, ins, args, st)
        key = frozenset((obj, frozenset(c.items())) for obj, c in entry.objs.items())
        summary = cache.get(key)
        if summary is None:
            if len(cache) >= (MAX_CONTEXTS_SMALL if len(fn.blocks) <= SMALL else MAX_CONTEXTS):
                guess = self.apis.guess(fn.name)
                if guess is not None:
                    return self.models.apply(guess, ins, args, st)
                return self.unknown_call(ins, args, st)
            summary = cache[key] = self.solve(fn, entry, frame.depth + 1)
        frame.kinds |= summary.kinds
        if frame.final:
            frame.findings += [self.rules.lift(f, fn, ins) if f.passed else self.rules.led_here(f, fn, ins)
                               for f in summary.findings]
        if summary.exit is None:
            return None
        self._position = ins.pos
        out = self._merge_exit(fn, ins, args, summary, st)
        guess = self.apis.guess(fn.name)
        if guess is None or (guess.kind in ("verify", "compare") and fn.ret.kind == "void"):
            return out
        return self.models.fill_in(guess, summary, ins, args, out)

    def _entry_state(self, fn: Function, ins: Call, args: list[Value], st: State) -> State:
        """The part of the caller's state the callee can see. This is the memo key, so
        leaving out what it cannot touch is what makes calls share results."""
        entry = State()
        todo = [obj for obj in st.objs if (is_fact(obj) and obj not in ("!le", "!trip", "!sum", "!elem")) or obj[0] == "@"]
        todo += [obj for obj in fn.globals_used if obj in st.objs]
        for p, v in zip(fn.params, args):
            self.types[p.obj] = p.type
            if p.type.kind == "int":
                v = self.convert(v, p.type)
                v = v.but(labels=v.labels - {"WRAP"}) if "WRAP" in v.labels else v
            if v.taint:
                v = v.add_step(ins.pos, f"passed to {fn.name}() as {p.name}")
            if v.origin and self.apis.is_a("version", p.name):
                v = v.but(labels=v.labels | {"VERSION"})
            entry.objs[p.obj] = {(): v}
            todo += [q.loc[0] for q in v.ptrs]
            todo += [f[0][0] for c in v.cases for f in c.facts]
        while todo:
            obj = todo.pop()
            if obj in entry.objs or obj not in st.objs:
                continue
            entry.objs[obj] = st.objs[obj]
            for v in st.objs[obj].values():
                todo += [q.loc[0] for q in v.ptrs]
        return entry

    def _merge_exit(self, fn: Function, ins: Call, args: list[Value], summary: Summary, st: State) -> State:
        exit = self._rename_sites(summary, ins.pos)
        local = fn.name + "::"
        out = st.copy()
        flashed = exit.objs.get("!flashed")
        if flashed:
            exit = exit.copy()
            exit.objs["!flashed"] = {self._from_here(k, fn, ins): v for k, v in flashed.items()}
        for obj, cells in exit.objs.items():
            if not obj.startswith(local) and obj not in ("!le", "!trip", "!sum", "!elem"):
                out.objs[obj] = cells
        if "!le" in out.objs:
            same = {obj for obj, cells in out.objs.items() if st.objs.get(obj) is cells}
            out.objs["!le"] = {p: v for p, v in out.objs["!le"].items() if p[0][0] in same and p[1][0] in same}
        # A check the callee made on a by-value argument is a check on the caller's variable.
        moved: dict[Loc, tuple[Loc, Value]] = {}
        for p, a, before in zip(fn.params, ins.args, args):
            while isinstance(a, Cast):
                a = a.a
            after = exit.get((p.obj,))
            if after is None or p.obj in fn.params_assigned or p.type.kind != "int" \
                    or not isinstance(a, (Var, Field, Deref)):
                continue
            places = self.places(a, st)
            if len(places) != 1:
                continue
            loc = places[0][0]
            mine = self.convert(self.read(loc, a.type, out, a), a.type)
            tight = _tighten(mine, after)
            moved[(p.obj,)] = (loc, tight)
            if tight != mine or st.get(loc) is None:
                out.put(loc, tight)
        ret = exit.get((local + "$ret",)) or UNKNOWN
        if ret.cases:
            cases = []
            for c in ret.cases:
                facts = []
                for where, new, old in c.facts:
                    if where in moved:
                        loc, mine = moved[where]
                        facts.append((loc, _tighten(mine, new).bare(), mine.bare()))
                    elif not where[0].startswith(local):
                        facts.append((where, new, old))
                cases.append(Case(c.lo, c.hi, tuple(facts)))
            ret = ret.but(cases=tuple(cases))
        self.result(ins, self.rules.returned(fn, ins, ret, summary.kinds), out)
        self.sweep(out)
        return out

    def _from_here(self, key: Loc, fn: Function, ins: Call) -> Loc:
        """A flash write whose address the caller chose counts as done at the call, as in Rules.lift."""
        if len(key) == 1:
            return key
        i = next((i for i, p in enumerate(fn.params) if p.obj == key[1]), None)
        return (ins.pos, *self.rules.passed_in(ins.args[i])) if i is not None and i < len(ins.args) else key

    def _rename_sites(self, summary: Summary, pos: Pos) -> State:
        """Two calls to the same read helper bring in different bytes, so tell them apart."""
        if summary.fresh is None:
            summary.fresh = {}
            for obj, cells in summary.exit.objs.items():
                new = {s for s in _sites(cells) - summary.sites if not str(s[0]).startswith("@")}
                if new:
                    summary.fresh[obj] = new
        if not summary.fresh:
            return summary.exit
        names = {}
        for s in set().union(*summary.fresh.values()):
            names[s] = (pos, *s)[:5]
            self.sites.setdefault(names[s], self.sites[s])
        renewed = set(names.values())  # an earlier check on an earlier read does not carry over

        def ids(group):
            return frozenset(Origin(names.get(o.site, o.site), o.path) for o in group) if group else group

        def value(v: Value) -> Value:
            if v.sites.isdisjoint(names):
                return v
            return v.but(taint=ids(v.taint), origin=ids(v.origin), hashed=ids(v.hashed), cases=tuple(
                Case(c.lo, c.hi, tuple((where(w), value(n), value(o)) for w, n, o in c.facts)) for c in v.cases))

        def where(loc: Loc) -> Loc:
            return tuple(Origin(names.get(x.site, x.site), x.path) if isinstance(x, Origin) else x for x in loc)

        return State({obj: {where(p): value(v) for p, v in cells.items()
                            if obj != "!clean" or p[0].site not in renewed}
                      if obj in summary.fresh or obj == "!clean" else cells
                      for obj, cells in summary.exit.objs.items()})


def _uncast(e):
    while isinstance(e, Cast):
        e = e.a
    return e


def _overwritten(old: Value, now: Value) -> bool:
    """True if `now` is a different value than when `old` was recorded, not just a
    narrower range of the same one. Range is what the fact refines, so it is ignored;
    provenance changing means the location was written since."""
    if old is ABSENT_FACT:
        return now != old
    return (old.taint, old.const, old.region, old.ptrs, old.labels - {"VAGUE"}) != \
           (now.taint, now.const, now.region, now.ptrs, now.labels - {"VAGUE"})


def low_of(a: int | None, b: int) -> int:
    return b if a is None else min(a, b)


def high_of(a: int | None, b: int) -> int:
    return b if a is None else max(a, b)


def _join_region(a: Value, b: Value) -> str | None:
    if "#" in (a.region or "") + (b.region or ""):
        return None  # a string length stops being one once something is added to it
    if not (a.region and b.region) or a.region == b.region:
        return a.region or b.region
    if b.region in a.region or a.region.count("+") >= 2:
        return a.region
    return f"{a.region}+{b.region}"


def _volatile(dst: Expr) -> bool:
    return isinstance(dst, Deref) and (dst.type.volatile or (
        dst.ptr.type.inner is not None and dst.ptr.type.inner.volatile))


def _tighten(v: Value, by: Value) -> Value:
    lo = by.lo if v.lo is None else v.lo if by.lo is None else max(v.lo, by.lo)
    hi = by.hi if v.hi is None else v.hi if by.hi is None else min(v.hi, by.hi)
    return v.but(lo=lo, hi=hi, capped=v.capped or by.capped, taint=v.taint & by.taint,
                 labels=v.labels - ({"UNDER", "WRAP", "SUB", "SIGN"} - by.labels))


def decide(op: str, a: Value, b: Value) -> bool | None:
    """True or False if the ranges settle the comparison, None if they do not."""
    for x, y in ((a, b), (b, a)):
        if x.ptrs and y.exact == 0 and op in ("==", "!="):
            # The address of a real object is never null.
            named = all(p.loc[-1] != "*" and not p.loc[0].startswith("heap:") for p in x.ptrs)
            return op == "!=" if named else None
    if a.exact is not None and b.exact is not None:
        named = (a.exact >= OPAQUE) + (b.exact >= OPAQUE)
        if named == 0 or (named == 2 and op in ("==", "!=")):
            return bool(fold_binary(op, a.exact, b.exact))
        return None
    if None in (a.lo, a.hi, b.lo, b.hi):
        if a.lo is not None and a.lo > 0 and b.exact == 0 and op in ("==", "!="):
            return op == "!="
        return None
    if max(a.hi, b.hi) >= OPAQUE:
        return None
    if op in (">", ">="):
        return decide(FLIPPED[op], b, a)
    if op == "<":
        return True if a.hi < b.lo else False if a.lo >= b.hi else None
    if op == "<=":
        return True if a.hi <= b.lo else False if a.lo > b.hi else None
    if a.hi < b.lo or b.hi < a.lo:
        return op == "!="
    return None


def _globals_in(e: Expr, prefix: str) -> set[str]:
    return {x.obj for x in ir.walk(e) if isinstance(x, Var) and not x.obj.startswith(prefix)}


def _root_object(e: Expr) -> str | None:
    while not isinstance(e, Var):
        if isinstance(e, Field):
            e = e.base
        elif isinstance(e, Deref):
            e = e.ptr
        elif isinstance(e, (Cast, Bin)):
            e = e.a
        elif isinstance(e, Addr):
            e = e.of
        else:
            return None
    return e.obj


def _flatten(init: Init):
    for _, item in init.items:
        if isinstance(item, Init):
            yield from _flatten(item)
        else:
            yield item


def _sites(cells: dict) -> set:
    """Every read site that one object's values or fields mention."""
    out = set()
    for path, v in cells.items():
        if v.sites:
            out |= v.sites
        for part in path:
            if isinstance(part, Origin):
                out.add(part.site)
    return out


sys.setrecursionlimit(10000)

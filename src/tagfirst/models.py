"""What each kind of API call in apis.toml does to the program state."""

from __future__ import annotations

from .apis import Spec, words
from .ctype import CType
from .domain import (ABSENT_FACT, NONE, UNKNOWN, Case, Origin, Ptr, State, Step, Value,
                     join_values, number)
from . import ir
from .ir import Call, Pos, show

FAIL_NONZERO = (Case(-(1 << 31), -1), Case(1, (1 << 31) - 1))
POSITIONS = ("out", "in", "ctx", "msg", "a", "b", "addr", "len", "result")
# A guess from the name alone is dropped when the body turned out to contain one of these.
SEEN_INSTEAD = {
    "source": {"source"},
    "verify": {"verify", "compare", "decrypt"},
    "flash_read": {"flash_read", "copy"},
    "flash_write": {"flash_write", "copy"},
    "rng": {"rng", "weak_rng"},
    "compare": {"compare"},
    "send": {"send"},
    "key_load": {"kdf", "hash", "hash_final", "mac", "mac_final", "key_load", "rng", "copy", "flash_read"},
}


DECRYPTING = frozenset(("decrypt", "dec", "decipher", "unseal", "decode"))


IDENTITY = frozenset(("eui64", "eui", "uid", "serial", "bdaddr", "devaddr", "deviceid"))


class Models:
    def __init__(self, engine):
        self.engine = engine
        self.heap: dict[tuple, frozenset] = {}
        self.measured: dict[str, frozenset] = {}  # which string a length came from
        self.iv_from: dict[tuple, tuple] = {}

    # Data from outside

    def origin(self, site: tuple, what: str, pos: Pos, region=None, external=False) -> frozenset:
        from .engine import SiteInfo
        self.engine.sites.setdefault(site, SiteInfo(what, pos, region, external))
        return frozenset([Origin(site)])

    def fresh(self, what: str, pos: Pos, region=None, external=False, site=None) -> Value:
        if self.engine.stack:
            self.engine.frame.kinds.add("source")
        ids = self.origin(site or (pos,), what, pos, region, external)
        return Value(taint=ids, origin=ids, region=region, trace=(Step(pos, f"read from {what}"),))

    @staticmethod
    def renew(v: Value, st: State) -> None:
        """New bytes at an old site: whatever was verified before no longer applies."""
        cells = st.objs.get("!clean")
        if cells:
            sites = {o.site for o in v.taint}
            if any(p[0].site in sites for p in cells):
                st.objs["!clean"] = {p: c for p, c in cells.items() if p[0].site not in sites}

    # Memory effects

    def fill(self, target: Value, v: Value, st: State, size: Value | None = None) -> None:
        """Write v over what target points at. size is the byte count, when the call has one."""
        e = self.engine
        at = e.targets(target)
        for p in at:
            if p.loc[0] == "$str":
                continue
            e.forget_order(p.loc, st)
            whole = e.whole(p)
            short = size is not None and size.exact is not None and whole is not None and size.exact < whole
            if len(at) == 1 and p.off == 0 and not short:
                st.replace_tree(p.loc, v)
            else:
                old = e.content(p, st) if st.objs.get(p.loc[0]) else UNKNOWN
                st.put(p.loc, join_values(old, v).but(used=NONE, cases=(), lit=None))

    def label_target(self, target: Value, label: str, st: State) -> None:
        for p in self.engine.targets(target):
            cell = st.get(p.loc)
            if cell is not None and not cell.const and p.loc[0][0] not in "@$&":
                st.put(p.loc, cell.but(labels=cell.labels | {label}))

    # Dispatch

    def apply(self, spec: Spec, ins: Call, args: list[Value], st: State) -> State | None:
        e = self.engine
        if any(isinstance(spec.get(k), int) and spec[k] >= len(args) for k in POSITIONS):
            return e.unknown_call(ins, args, st)  # same name, different function
        e.frame.kinds.add(spec.kind)
        for v in args:
            if spec.kind not in ("log", "pass"):
                e.consumed |= v.checks
        if spec.kind not in ("log", "pure", "pass", "compare"):
            told = {x for x in spec.values() if isinstance(x, int)}
            for i, (a, v) in enumerate(zip(ins.args, args)):  # f_read(file, buf, n, &got) also sets got
                if i not in told and v.ptrs and a.type.inner is not None and a.type.inner.kind == "int" and not a.type.inner.const:
                    for p in v.ptrs:
                        t = e.type_at(p.loc)
                        if t is not None and t.kind == "int":
                            e.touch(p, st)
        if spec.weak:
            e.rules.weak(ins, spec.weak)
        e.rules.tag_length(ins, self.arg(args, spec.tag_len), self.arg(ins.args, spec.tag_len))
        return getattr(self, "do_" + spec.kind)(spec, ins, args, st)

    def fill_in(self, guess: Spec, summary, ins: Call, args: list[Value], st: State) -> State | None:
        """The body of a function did not show the effect its name promises, usually
        because it pokes registers. Apply what the name suggests on top."""
        if summary.kinds & SEEN_INSTEAD.get(guess.kind, set()):
            return st
        return self.apply(guess, ins, args, st)

    @staticmethod
    def arg(args: list[Value], i) -> Value | None:
        return args[i] if isinstance(i, int) and i < len(args) else None

    def ret(self, ins: Call, v: Value, st: State) -> State:
        self.engine.result(ins, v, st)
        return st

    def pointers(self, ins: Call, writable: bool = True) -> list[int]:
        """Pointer arguments that could receive data; device handles are left out."""
        found = []
        for i, a in enumerate(ins.args):
            t = a.type
            if not t.is_pointer or (writable and t.inner is not None and t.inner.const):
                continue
            found.append(i)
        if len(found) > 1 and ins.args[found[0]].type.inner is not None \
                and ins.args[found[0]].type.inner.kind in ("struct", "unknown"):
            found = found[1:]
        return found

    @staticmethod
    def count_of(ins: Call, skip=(), after: int | None = None) -> int | None:
        """The number that says how many bytes: the one next to the buffer, else the last one."""
        ints = [i for i, a in enumerate(ins.args) if a.type.kind == "int" and i not in skip]
        if after is not None and after + 1 in ints:
            return after + 1
        return ints[-1] if ints else None

    # Sources and flash

    def do_source(self, spec, ins, args, st):
        e = self.engine
        outs = [spec.out] if isinstance(spec.out, int) else self.pointers(ins) if spec.out == "*" else []
        length = spec.len if spec.len is not None else self.count_of(ins, after=outs[0]) if outs and spec.out == "*" else None
        what = f"{spec.what or 'outside'} by {ins.name}()"
        for i in outs:
            if i < len(args):
                size = self.arg(args, length)
                e.rules.length(ins, args[i], ins.args[i], size, ins.args[length] if size else None, st)
                v = self.fresh(what, ins.pos)
                self.renew(v, st)
                self.fill(args[i], v, st, size)
        if outs:
            return self.ret(ins, UNKNOWN, st)
        v = self.fresh(what, ins.pos)
        self.renew(v, st)
        return self.ret(ins, v, st)

    def _flash_args(self, spec, ins, args, data: str):
        addr, buf, size = spec.addr, spec.get(data), spec.len
        if addr is None:
            addr = next((i for i, v in enumerate(args) if v.region and v.region[0] != "#"), None)
            if addr is None:
                addr = next((i for i, a in enumerate(ins.args) if a.type.kind == "int"), 0)
            ptrs = [i for i in self.pointers(ins, writable=data == "out") if i != addr]
            buf = ptrs[-1] if ptrs else None
            size = self.count_of(ins, skip=(addr,), after=buf)
        return addr, buf, size

    def _region(self, spec, args, addr) -> str:
        v = self.arg(args, addr)
        if v is not None and v.region and v.region[0] != "#":
            return v.region
        return "external flash" if spec.external else "?"

    def do_flash_read(self, spec, ins, args, st):
        e = self.engine
        addr, out, length = self._flash_args(spec, ins, args, "out")
        region = self._region(spec, args, addr)
        external = spec.external or e.apis.region_is("external", region)
        known = st.objs.get("@" + region)
        if external:
            v = self.fresh(f"external flash by {ins.name}()", ins.pos, region, True)
            self.renew(v, st)
        elif known:
            v = e.content(Ptr(("@" + region,)), st)
            v = v.but(labels=v.labels | {"FROMFLASH"}).add_step(ins.pos, f"read back from flash at {region}")
        else:
            v = e._still_tainted(e.region_content(region, None), st)
            v = v.but(labels=v.labels | {"FROMFLASH"})
        if out is None:
            return self.ret(ins, v, st)
        size = self.arg(args, length)
        e.rules.length(ins, args[out], ins.args[out], size, ins.args[length] if size else None, st)
        self.fill(args[out], v.but(lo=None, hi=None, cases=(), region=None), st, size)
        return self.ret(ins, UNKNOWN, st)

    def do_flash_write(self, spec, ins, args, st):
        addr, buf, _ = self._flash_args(spec, ins, args, "in")
        src = self.arg(args, buf)
        data = self.engine.pointee(src, st) if src is not None else UNKNOWN
        self.program(ins, self._region(spec, args, addr), data, st, self.arg(ins.args, addr))
        return self.ret(ins, UNKNOWN, st)

    def do_stage(self, spec, ins, args, st):
        if spec["in"] == "*":
            ptrs = self.pointers(ins, writable=False)
            if not ptrs:
                return self.engine.unknown_call(ins, args, st)
            spec = Spec({**spec, "in": ptrs[-1]})
        """Written to the slot that does not run yet. It counts once something makes it run."""
        data = self.engine.pointee(args[spec["in"]], st)
        self.engine.rules.staged(ins, data, st)
        old = st.get(("!staged",))
        st.put(("!staged",), data.but(lo=1, hi=1, cases=(), const=False) if old is None else
               join_values(old, data).but(lo=1, hi=1, cases=()))
        return self.ret(ins, UNKNOWN, st)

    def do_activate(self, spec, ins, args, st):
        self.engine.rules.activate(ins, st)
        return self.ret(ins, UNKNOWN, st)

    def program(self, ins, region: str, data: Value, st: State, addr=None) -> None:
        """Flash at region now holds data, from any call or memcpy that puts it there."""
        e = self.engine
        self.engine.frame.kinds.add("flash_write")
        e.rules.flash_write(ins, region, data, st, addr)
        if region == "?":
            return  # an address we cannot name must not mix with other unnamed ones
        if st.fact("!vercheck"):
            data = data.but(labels=data.labels | {"VERCHECKED"})
        cell = ("@" + region,)
        cells = st.objs.get("!clean")
        if data.taint and cells:
            st.objs["!clean"] = {p: c for p, c in cells.items() if p[0].site != cell}
        old = st.get(cell)
        new = data.but(lo=None, hi=None, cases=(), const=False, used=NONE, region=region, lit=None)
        st.put(cell, new if old is None else join_values(old, new))

    # Ciphers

    def _nonce_and_key(self, spec, ins, args, st, encrypting: bool) -> None:
        e = self.engine
        key, nonce = self.arg(args, spec.key), self.arg(args, spec.nonce)
        if key is not None:
            e.rules.key(ins, ins.args[spec.key], e.pointee(key, st), st)
            self.label_target(key, "SECRET", st)
        if nonce is None or not (nonce.ptrs or nonce.region):
            return
        owner = self.arg(args, spec.key if spec.key is not None else spec.ctx)
        who = min((p.loc for p in e.targets(owner)), default=None, key=repr) if owner is not None else None
        v = e.pointee(nonce, st)
        e.rules.nonce(ins, ins.args[spec.nonce], v, who, encrypting)
        if not encrypting:
            return
        for p in e.targets(nonce):
            if spec.updates_nonce:
                e.touch(p, st)
                continue
            for path, cell in st.tree(p.loc):
                st.put((*p.loc, *path), cell.but(used=cell.used | {(ins.pos, who)}))

    def do_set_key(self, spec, ins, args, st):
        if spec.key is None and self._around() & DECRYPTING:
            return self.ret(ins, UNKNOWN, st)  # the nonce is whatever the other side chose
        self._nonce_and_key(spec, ins, args, st, encrypting=False)
        if spec.key is not None and spec.ctx is not None:
            self.fill(args[spec.ctx], Value(labels=frozenset(["KEYED"])), st)
        nonce = self.arg(args, spec.nonce)
        if nonce is not None and nonce.ptrs and spec.ctx is not None:
            # Whether this repeats a nonce depends on what the context does next.
            for p in self.engine.targets(args[spec.ctx]):
                self.iv_from[p.loc] = self.engine.frame.fn.name, ins.args[spec.nonce]
                st.put((*p.loc, "$iv"), Value(ptrs=nonce.ptrs, region=show(ins.args[spec.nonce]).lstrip("&")))
                counter = self.arg(args, spec.counter)
                if counter is not None and counter.exact is None:
                    st.put((*p.loc, "$iv"), UNKNOWN)  # seeking within one keystream
        return self.ret(ins, UNKNOWN, st)

    def _nonce_in_context(self, spec, ins, args, st) -> None:
        """The first encryption after a set-IV call is the one that spends the nonce."""
        e = self.engine
        for p in e.targets(args[spec.ctx]) if spec.nonce is None and spec.ctx is not None else ():
            loc = (*p.loc, "$iv")
            iv = st.get(loc)
            if iv is None or not iv.ptrs:
                continue
            for q in sorted(iv.ptrs, key=repr):
                where, expr = self.iv_from.get(p.loc, ("", None))
                e.rules.nonce(ins, None, e.content(q, st), p.loc, True, name=iv.region or "",
                              blame=expr if where == e.frame.fn.name else None)
                for path, cell in st.tree(q.loc):
                    st.put((*q.loc, *path), cell.but(used=cell.used | {(ins.pos, p.loc)}))
            st.put(loc, UNKNOWN)

    def do_encrypt(self, spec, ins, args, st):
        self.engine.rules.saw("encryption", ins.pos, f"{ins.name}()")
        self._nonce_and_key(spec, ins, args, st, encrypting=True)
        self._nonce_in_context(spec, ins, args, st)
        self._output_length(spec, ins, args, st)
        ids = self.origin((ins.pos, "ciphertext"), "encryption", ins.pos)
        labels = NONE if spec.aead or spec.tagged else frozenset(["CIPHER"])
        note = (Step(ins.pos, f"encrypted by {ins.name}() with no tag"),)
        self.fill(args[spec.out], Value(origin=ids, labels=labels, trace=note), st)
        return self.ret(ins, UNKNOWN, st)

    def do_decrypt(self, spec, ins, args, st):
        e = self.engine
        e.rules.saw("decryption", ins.pos, f"{ins.name}()")
        # A plain counter mode often starts at zero under a key that is used once.
        at = self.arg(args, spec.nonce)
        e.rules.maybe_once = not spec.aead and at is not None and e.pointee(at, st).exact == 0
        self._nonce_and_key(spec, ins, args, st, encrypting=False)
        e.rules.maybe_once = False
        self._output_length(spec, ins, args, st)
        data = e.pointee(args[spec["in"]], st)
        out = Value(taint=data.taint, origin=data.origin, hashed=NONE, labels=frozenset(["PLAIN"]),
                    trace=data.trace).add_step(ins.pos, f"decrypted by {ins.name}()")
        self.fill(args[spec.out], out, st)
        if spec.tagged:
            self._tag_later(spec, ins, args, data, st)
        if not spec.aead:
            return self.ret(ins, UNKNOWN, st)
        ids = data.taint
        aad = self.arg(args, spec.aad)
        if aad is not None:
            ids = ids | e.pointee(aad, st).taint
        return self.ret(ins, self.outcome(ins, ids, spec.ok, st, data), st)

    def _tag_later(self, spec, ins, args, data: Value, st: State) -> None:
        """Streaming AEAD: the tag is checked by another call, through the context or by hand."""
        if spec.ctx is not None:
            old = self.engine.pointee(args[spec.ctx], st)
            self.fill(args[spec.ctx], old.but(hashed=old.hashed | data.taint | data.hashed, cases=()), st)
        if spec.tag is not None:
            self.fill(args[spec.tag], Value(hashed=data.taint | data.hashed, labels=frozenset(["MAC"]), trace=(
                Step(ins.pos, f"tag computed by {ins.name}()"),)), st)

    def _around(self) -> frozenset:
        return frozenset().union(*(words(f.fn.name) for f in self.engine.stack))

    def do_stream(self, spec, ins, args, st):
        """CTR encrypts and decrypts with the same call. Go by the names around it first,
        then by the data: what came from outside or from storage is being decrypted."""
        data = self.engine.pointee(args[spec["in"]], st)
        which = self.arg(args, spec.encrypts)
        named = ir.names_in(ins.args[spec.encrypts])[:1] if which is not None else []
        if named and "DECRYPT" in named[0].upper():
            return self.do_decrypt(spec, ins, args, st)
        if named and "ENCRYPT" in named[0].upper():
            return self.do_encrypt(spec, ins, args, st)
        if which is not None and which.exact is not None:
            return (self.do_encrypt if which.exact else self.do_decrypt)(spec, ins, args, st)
        around = self._around()
        if around & DECRYPTING:
            decrypting = True
        elif around & ({"encrypt", "enc", "seal"} | self.engine.apis.names["sends"]):
            decrypting = False
        else:
            decrypting = data.origin or data.labels & {"FROMFLASH", "STORED"}
        return (self.do_decrypt if decrypting else self.do_encrypt)(spec, ins, args, st)

    def _output_length(self, spec, ins, args, st) -> None:
        size = self.arg(args, spec.len)
        if size is not None and spec.tag_inside and size.hi is not None:
            size = size.but(hi=max(size.hi - 16, 0), cases=())  # what comes out is shorter by the tag
        if size is not None:
            self.engine.rules.length(ins, args[spec.out], ins.args[spec.out], size, ins.args[spec.len], st)

    # Digests. A digest remembers which outside bytes went into it, so that checking
    # the digest counts as checking those bytes.

    def _guessable(self, ins: Call, spec: Spec) -> bool:
        return any(self.engine.apis.is_a("low_entropy", n) for n in ir.names_in(ins.args[spec["in"]]))

    @staticmethod
    def _absorb(v: Value, guessable: bool = False) -> Value:
        guessable = guessable and not v.const
        weak = guessable or v.const or v.labels & {"UID", "TIME", "PIN", "WEAKRNG"} or (v.taint and "SECRET" not in v.labels)
        return Value(hashed=v.taint | v.hashed, origin=v.origin, trace=v.trace,
                     labels=(v.labels & {"FROMFLASH", "UID", "PIN", "MACCTX"}) | {"WEAKIN" if weak else "STRONGIN"}
                     | ({"PIN"} if guessable else NONE) | ({"SECRETIN"} if "SECRET" in v.labels or "RNG" in v.labels else NONE))

    def do_hash(self, spec, ins, args, st):
        data = self._absorb(self.engine.pointee(args[spec["in"]], st), self._guessable(ins, spec))
        digest = self._digest(data, ins)
        if spec.collides:
            digest = digest.but(labels=digest.labels | {"WEAKHASH"})
        self.fill(args[spec.out], digest, st)
        return self.ret(ins, UNKNOWN, st)

    def do_hash_update(self, spec, ins, args, st):
        e = self.engine
        data = self._absorb(e.pointee(args[spec["in"]], st), self._guessable(ins, spec))
        old = e.pointee(args[spec.ctx], st)
        out = Value(hashed=old.hashed | data.hashed, origin=old.origin | data.origin,
                    labels=old.labels | data.labels, trace=old.trace or data.trace)
        if any("::" in p.loc[0] and p.loc[0].split("::")[0] not in {f.fn.name for f in e.stack}
               for p in e.targets(args[spec.ctx])):
            e.rules.kept_hash |= {o.site for o in data.hashed}
        self.fill(args[spec.ctx], out, st)
        return self.ret(ins, UNKNOWN, st)

    def do_hash_final(self, spec, ins, args, st):
        digest = self._digest(self.engine.pointee(args[spec.ctx], st), ins)
        if spec.collides:
            digest = digest.but(labels=digest.labels | {"WEAKHASH"})
        self.fill(args[spec.out], digest, st)
        self.fill(args[spec.ctx], UNKNOWN, st)
        return self.ret(ins, UNKNOWN, st)

    @staticmethod
    def _digest(data: Value, ins: Call) -> Value:
        labels = data.labels & {"FROMFLASH"}
        if "KEYED" in data.labels:
            labels |= {"MAC"}
        else:
            labels |= {"HASH"}
            # A salt makes each device's table different. It does not make a PIN longer.
            if "WEAKIN" in data.labels and "STRONGIN" not in data.labels \
                    or "PIN" in data.labels and "SECRETIN" not in data.labels:
                labels |= {"WEAKKDF"}
        return Value(hashed=data.hashed, labels=labels, trace=(*data.trace, Step(ins.pos, f"{ins.name}() output")))

    def do_mac(self, spec, ins, args, st):
        e = self.engine
        if spec.out == "*":
            outs = self.pointers(ins)
            ins_ = [i for i, a in enumerate(ins.args) if a.type.is_pointer and i not in outs]
            if not outs or not ins_:
                return e.unknown_call(ins, args, st)
            spec = Spec({**spec, "out": outs[-1], "in": ins_[-1]})
        self._nonce_and_key(spec, ins, args, st, encrypting=False)
        raw = e.pointee(args[spec["in"]], st)
        data = self._absorb(raw)
        for o in raw.origin:
            st.put(("!maced", o.site), number(1))
        self.fill(args[spec.out], self._digest(data.but(labels=data.labels | {"KEYED"}), ins), st)
        return self.ret(ins, UNKNOWN, st)

    def do_mac_update(self, spec, ins, args, st):
        for o in self.engine.pointee(args[spec["in"]], st).origin:
            st.put(("!maced", o.site), number(1))
        return self.do_hash_update(spec, ins, args, st)

    def do_mac_final(self, spec, ins, args, st):
        ctx = self.engine.pointee(args[spec.ctx], st)
        self.fill(args[spec.out], self._digest(ctx.but(labels=ctx.labels | {"KEYED"}), ins), st)
        return self.ret(ins, UNKNOWN, st)

    # Checks

    def outcome(self, ins: Call, ids: frozenset, ok, st: State, data: Value, answer: str = "") -> Value:
        """The result of a check: when it equals ok, the bytes in ids are authentic."""
        e = self.engine
        if not ids:
            # Nothing known to be untrusted, but callers still need to be able to
            # tell the outcomes apart.
            ids = self.origin((ins.pos, "checked"), "checked data", ins.pos)
        e.checks[ins.pos] = (ins.name, answer, ids)
        e.rules.verifying(ins, ids, data, st)
        facts = []
        for o in ids:
            old = st.get(("!clean", o)) or ABSENT_FACT
            if old != number(1):
                facts.append((("!clean", o), number(1), old))
            st.put(("!verified", o), Value(1, 1, checks=frozenset([ins.pos])))
        st.put(("!tested",), ABSENT_FACT)
        facts = tuple(facts)
        checks = frozenset([ins.pos])
        if ok == "unknown":
            e.rules.either_way[ins.pos] = facts
            return Value(checks=checks)
        passed = Case(ok, ok, facts)
        failed = FAIL_NONZERO if ok == 0 else (Case(0, 0),)
        cases = (passed, *failed)
        return Value(lo=min(c.lo for c in cases), hi=max(c.hi for c in cases), cases=cases, checks=checks)

    def do_verify(self, spec, ins, args, st):
        e = self.engine
        e.rules.saw("check", ins.pos, f"{ins.name}()")
        self._nonce_and_key(Spec(key=spec.key), ins, args, st, encrypting=False)
        which = range(len(args)) if spec.msg == "*" else [spec.msg]
        data = UNKNOWN
        for i in which:
            v = e.pointee(args[i], st) if i < len(args) and (args[i].ptrs or args[i].region) else UNKNOWN
            data = join_values(data, v) if data is not UNKNOWN else v
        ids = data.taint | data.hashed
        if not ids and not data.origin and spec.msg != "*" and not data.labels:
            ids = self.origin((ins.pos, "checked"), "checked data", ins.pos)
            for p in e.targets(args[spec.msg]):
                if "::" in p.loc[0] and e.whole(p):
                    was = e.content(p, st)
                    st.put(p.loc, was.but(taint=ids, origin=ids, const=False, still=False, lo=None, hi=None, cases=()))
        if "WEAKHASH" in data.labels:
            e.rules.weak(ins, "checks a hash with known collisions", ins.args[spec.msg] if spec.msg != "*" else None)
        if spec.result is None:
            return self.ret(ins, self.outcome(ins, ids, spec.ok, st, data), st)
        answer = show(ins.args[spec.result]).lstrip("&")
        self.fill(args[spec.result], self.outcome(ins, ids, spec.result_ok, st, data, answer), st)
        return self.ret(ins, UNKNOWN, st)

    def do_compare(self, spec, ins, args, st):
        e = self.engine
        a, b = e.pointee(args[spec.a], st), e.pointee(args[spec.b], st)
        e.rules.compare(spec, ins, a, b, (args[spec.a].region, args[spec.b].region))
        ids = NONE
        for mine, other in ((a, b), (b, a)):
            if "MAC" in mine.labels or ("HASH" in mine.labels and not other.taint):
                ids = ids | mine.hashed
        if "WEAKHASH" in a.labels | b.labels and ids:
            e.rules.weak(ins, "decides on a hash with known collisions")
        if "MAC" in a.labels | b.labels:
            e.rules.tag_length(ins, self.arg(args, spec.len), self.arg(ins.args, spec.len))
        if ids or "MAC" in a.labels | b.labels:
            e.rules.saw("check", ins.pos, f"{ins.name}() on a computed tag or digest")
            data = a if a.hashed else b
            return self.ret(ins, self.outcome(ins, ids, spec.get("ok", 0), st, data), st)
        return self.ret(ins, UNKNOWN, st)

    # Keys and randomness

    def do_kdf(self, spec, ins, args, st):
        e = self.engine
        secret = e.pointee(args[spec["in"]], st)
        e.rules.key(ins, ins.args[spec["in"]], secret, st, through_kdf=True)
        rounds = self.arg(args, spec.iterations)
        if rounds is not None:
            e.rules.iterations(ins, rounds, ins.args[spec.iterations])
        self.fill(args[spec.out], Value(labels=frozenset(["SECRET"]), trace=(
            Step(ins.pos, f"key derived by {ins.name}()"),)), st)
        return self.ret(ins, UNKNOWN, st)

    def _produce(self, label: str, note: str):
        def run(spec, ins, args, st):
            v = Value(labels=frozenset([label]), trace=(Step(ins.pos, note.format(ins.name)),))
            outs = [spec.out] if isinstance(spec.out, int) else self.pointers(ins) if spec.out == "*" else []
            for i in outs:
                if i < len(args):
                    self.fill(args[i], v, st)
            return self.ret(ins, UNKNOWN if outs else v, st)
        return run

    def do_rng(self, spec, ins, args, st):
        self.engine.rules.saw("random", ins.pos, f"{ins.name}()")
        after = self._produce("RNG", "random bytes from {}()")(spec, ins, args, st)
        if spec.can_fail:
            self.engine.rng_calls[ins.pos] = ins.name
            return self.ret(ins, Value(checks=frozenset([ins.pos])), after)
        return after

    def do_block(self, spec, ins, args, st):
        """One block through the bare cipher, the building block of every mode."""
        self.engine.rules.block_by_block(ins, args[spec["in"]], args[spec.out])
        self.fill(args[spec.out], UNKNOWN, st)
        return self.ret(ins, UNKNOWN, st)

    def do_seed(self, spec, ins, args, st):
        """A generator is as unpredictable as what it was started with."""
        v = self.engine.pointee(args[spec["in"]], st)
        if not args[spec["in"]].ptrs:
            return self.ret(ins, UNKNOWN, st)
        if v.labels & {"TIME", "WEAKRNG", "UID"} and not v.labels & {"RNG", "SECRET", "STORED", "FROMFLASH"} or v.const:
            self.engine.rules.weak_seed(ins, ins.args[spec["in"]], v)
        return self.ret(ins, UNKNOWN, st)

    @property
    def do_stored(self):
        return self._produce("STORED", "read from settings by {}()")

    def do_cost(self, spec, ins, args, st):
        rounds = self.arg(args, spec.iterations)
        if rounds is not None:
            self.engine.rules.iterations(ins, rounds, ins.args[spec.iterations])
        return self.ret(ins, UNKNOWN, st)

    def do_find(self, spec, ins, args, st):
        """strchr and friends return a pointer somewhere into the buffer they were given."""
        v = args[spec["in"]]
        return self.ret(ins, v.but(ptrs=frozenset(Ptr(p.loc) if p.off is None else Ptr(p.loc, None) for p in v.ptrs),
                                   region=None, lo=None, hi=None, cases=()), st)

    @property
    def do_weak_rng(self):
        return self._produce("WEAKRNG", "{}() is a predictable generator")

    @property
    def do_time(self):
        return self._produce("TIME", "clock value from {}()")

    @property
    def do_uid(self):
        return self._produce("UID", "chip serial number from {}()")

    @property
    def do_key_load(self):
        return self._produce("SECRET", "key from {}()")

    # C library

    def do_wipe(self, spec, ins, args, st):
        for i in self.pointers(ins) if spec.out == "*" else [spec.out]:
            for p in self.engine.targets(args[i]):
                st.replace_tree(p.loc, Value(0, 0))
        return self.ret(ins, UNKNOWN, st)

    def do_memset(self, spec, ins, args, st):
        e = self.engine
        size = self.arg(args, spec.len)
        e.rules.length(ins, args[spec.out], ins.args[spec.out], size, ins.args[spec.len] if size else None, st)
        value = self.arg(args, spec.value) or number(0)
        was = e.pointee(args[spec.out], st).labels
        was_secret = "SECRET" in was or "PLAIN" in was and bool(
            words(next(iter(ir.names_in(ins.args[spec.out])), "")) & {"seed", "mnemonic", "secret", "key"})
        v = Value(value.lo, value.hi, const=value.const, taint=value.taint,
                  labels=frozenset(["MEMSET"]) if was_secret else NONE,
                  trace=(Step(ins.pos, f"{show(ins.args[spec.out])} is filled with a fixed byte"),))
        self.fill(args[spec.out], v, st, size)
        return self.ret(ins, args[spec.out], st)

    def do_copy(self, spec, ins, args, st):
        e = self.engine
        dst, src = args[spec.out], args[spec["in"]]
        size = self.arg(args, spec.len)
        if size is not None:
            e.rules.length(ins, dst, ins.args[spec.out], size, ins.args[spec.len], st,
                           src=src, src_expr=ins.args[spec["in"]])
        self.move(ins, ins.args[spec.out], dst, src, size, st, ins.args[spec["in"]])
        return self.ret(ins, dst, st)

    def move(self, ins, dst_expr, dst: Value, src: Value, size: Value | None, st: State,
             src_expr=None) -> None:
        e = self.engine
        to, frm = e.targets(dst), e.targets(src)
        if to and to[0].loc[0][0] == "@":
            self.program(ins, to[0].loc[0][1:], e.pointee(src, st), st)
            return
        if len(to) == len(frm) == 1 and to[0].off == frm[0].off == 0:
            a, b = e.type_at(to[0].loc), e.type_at(frm[0].loc)
            if a is not None and b is not None and a.kind == b.kind == "struct" and a.tag == b.tag:
                e.copy_tree(to[0].loc, frm[0].loc, True, st)
                return
        v = e.pointee(src, st) if frm else UNKNOWN
        if not frm and src_expr is not None and words(next(iter(ir.names_in(src_expr)), "")) & IDENTITY:
            v = Value(still=True)  # different in every device, but always the same in this one
        if len(frm) == 1 and frm[0].loc[0][0] == "@" and st.objs.get(frm[0].loc[0]):
            v = v.but(labels=v.labels | {"FROMFLASH"})
        if not self._same_scalar(to, frm) and not (v.const and v.exact is not None):
            v = v.but(lo=None, hi=None)
        name = show(dst_expr).lstrip("&")
        e.rules.copied(ins, dst_expr, v)
        self.fill(dst, v.but(cases=(), region=None).add_step(ins.pos, f"copied into {name}"), st, size)

    def _same_scalar(self, to: list[Ptr], frm: list[Ptr]) -> bool:
        kinds = [self.engine.type_at(p.loc) for p in (*to, *frm)]
        return bool(kinds) and all(isinstance(t, CType) and t.kind == "int" for t in kinds) \
            and len({t.bits for t in kinds}) == 1

    def do_strcopy(self, spec, ins, args, st):
        e = self.engine
        src = e.pointee(args[spec["in"]], st)
        e.rules.string_copy(ins, args[spec.out], args[spec["in"]], src, st)
        self.move(ins, ins.args[spec.out], args[spec.out], args[spec["in"]], None, st)
        return self.ret(ins, args[spec.out], st)

    def do_hex(self, spec, ins, args, st):
        src = ins.args[spec["in"]]
        v = self.engine.pointee(args[spec["in"]], st)
        if self.engine.apis.secret_name(next(iter(ir.names_in(src)), "")):
            v = v.but(labels=v.labels | {"SECRET"})
        self.fill(args[spec.out], v.but(cases=(), region=None).add_step(ins.pos, f"{show(src).lstrip('&')} written out as text"), st)
        return self.ret(ins, args[spec.out], st)

    def do_sprint(self, spec, ins, args, st):
        e = self.engine
        if e.frame.final:
            e.rules.formatted(ins, ins.args[spec.format], args[spec.format], st, last=spec.format + 1 == len(args))
            for v in args[spec.format + 1:]:
                e.rules.copied(ins, ins.args[spec.out], v)
            if spec.unbounded:
                for v in args[spec.format + 1:]:
                    if v.ptrs:
                        e.rules.string_copy(ins, args[spec.out], v, e.pointee(v, st), st)
        return e.unknown_call(ins, args, st)

    def do_parse(self, spec, ins, args, st):
        """A number read out of text is as trustworthy as the text."""
        text = self.engine.pointee(args[spec["in"]], st)
        v = Value(taint=text.taint, origin=text.origin, trace=text.trace).add_step(ins.pos, f"parsed by {ins.name}()")
        return self.ret(ins, v, st)

    def do_strlen(self, spec, ins, args, st):
        src = self.engine.pointee(args[spec["in"]], st)
        room = [self.engine.whole(p) for p in self.engine.targets(args[spec["in"]])]
        hi = max(room) if room and None not in room else None
        mark = f"#strlen {len(self.measured)}"
        self.measured[mark] = args[spec["in"]].ptrs
        return self.ret(ins, Value(0, hi, capped=hi is not None, taint=src.taint, origin=src.origin,
                                   trace=src.trace, region=mark), st)

    def do_alloc(self, spec, ins, args, st):
        size = args[spec.len]
        self.engine.rules.allocation(ins, size, ins.args[spec.len])
        loc = (f"heap:{ins.pos.file}:{ins.pos.line}",)
        count = size.exact if size.exact is not None and size.exact < 1 << 31 else None
        self.engine.types[loc[0]] = CType("array", inner=CType("int", 8, False), count=count)
        self.heap[loc] = size.taint
        st.objs[loc[0]] = {(): UNKNOWN}
        return self.ret(ins, Value(ptrs=frozenset([Ptr(loc)])), st)

    def do_send(self, spec, ins, args, st):
        e = self.engine
        i = spec.get("in")
        if i is None:
            ptrs = self.pointers(ins, writable=False)
            # publish(client, topic, data, len): the payload is the one with a length behind it
            i = next((p for p in ptrs if p + 1 < len(args) and ins.args[p + 1].type.kind == "int"), ptrs[0] if ptrs else None)
        if i is None:
            for a, v in zip(ins.args, args):
                e.rules.sending(ins, v, st)
            return self.ret(ins, UNKNOWN, st)
        length = spec.len if spec.len is not None else self.count_of(ins, after=i)
        size = self.arg(args, length)
        if size is not None:
            e.rules.length(ins, None, None, size, ins.args[length], st, src=args[i], src_expr=ins.args[i])
        e.rules.sending(ins, e.pointee(args[i], st), st)
        return self.ret(ins, UNKNOWN, st)

    def do_log(self, spec, ins, args, st):
        e = self.engine
        if e.frame.final:
            at = spec.format if spec.format is not None else e.project.formats.get(ins.name)
            if self.arg(args, at) is not None:
                e.rules.formatted(ins, ins.args[at], args[at], st, last=at + 1 == len(args))
            for a, v in zip(ins.args, args):
                e.rules.logging(ins, a, v, st)
        return self.ret(ins, UNKNOWN, st)

    def do_boot(self, spec, ins, args, st):
        at = spec.addr is not None and args
        return self.boot(ins, args[spec.addr] if at else UNKNOWN, st, ins.args[spec.addr] if at else None)

    def boot(self, ins, target: Value, st: State, addr=None) -> State:
        self.engine.frame.kinds.add("boot")
        self.engine.rules.boot(ins, target, st, addr)
        return self.ret(ins, UNKNOWN, st)

    def do_halt(self, spec, ins, args, st):
        return None

    def do_pass(self, spec, ins, args, st):
        v = args[spec["in"]]
        return self.ret(ins, v.but(lo=None, hi=None, capped=False, cases=(), region=None), st)

    def do_pure(self, spec, ins, args, st):
        return self.ret(ins, UNKNOWN, st)

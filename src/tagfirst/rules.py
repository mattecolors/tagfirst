"""The checks themselves. The engine and models call in here at the moments that matter."""

from __future__ import annotations

import math
from collections import Counter
import re
from functools import cached_property
from dataclasses import dataclass, field, replace

from . import ir
from .apis import words
from .domain import NONE, State, Step, Value, number
from .ir import Assign, Bin, Call, Cast, Const, Deref, Expr, Pos, Str, show
from .lower import COMPARE, OPAQUE


@dataclass(frozen=True)
class Rule:
    id: str
    cwe: int
    severity: str  # high, medium, low
    title: str
    why: str
    fix: str


RULES = {r.id: r for r in [
    Rule("nonce-reuse", 323, "high", "Nonce or IV repeats under the same key",
         "Two messages encrypted with the same key and nonce share a keystream. XOR of the ciphertexts is XOR of the plaintexts, and for GCM or Poly1305 the forgery key leaks as well.",
         "Give every message its own nonce: a counter kept in flash and advanced before use, or 12 random bytes from the TRNG, sent alongside the ciphertext."),
    Rule("unauth-crypto", 353, "high", "Encrypted data is trusted or sent without authentication",
         "CTR, CBC and plain ChaCha20 hide data but do not protect it. Flipping a ciphertext bit flips the same plaintext bit, so an attacker can edit what the firmware acts on.",
         "Use an AEAD (AES-GCM, AES-CCM, ChaCha20-Poly1305), or MAC the ciphertext and check the MAC before touching the plaintext."),
    Rule("unverified-image", 347, "high", "Data from outside is installed or executed without a passing signature check",
         "Whoever can write to the update channel can run their own code on the device.",
         "Verify a signature or MAC over the whole image and everything that describes it, and return on failure before this point."),
    Rule("verify-ignored", 252, "high", "Result of a signature or MAC check is never used",
         "The check runs, but a forged image continues down the same path as a genuine one.",
         "Test the result and stop on anything other than success. If the library reports the answer through an out argument, test that too."),
    Rule("verify-after-use", 696, "high", "Image is written over before it has been checked",
         "By the time the check fails the old image is gone. A reset between the write and the check leaves the unchecked image installed.",
         "Check first and write second, or write to a staging slot and copy only after the check passes."),
    Rule("verify-toctou", 367, "high", "Checked copy and used copy are read separately",
         "The data is verified from one read of external memory and then used from another. Anyone on that bus can answer the two reads differently.",
         "Read once into internal RAM, verify that copy, and use that same copy."),
    Rule("rollback", 1328, "medium", "Update can be installed without a working version check",
         "An old release with a known hole still carries a valid signature. Without a check it can be put back.",
         "Compare a version covered by the signature with a stored minimum, reject anything lower, and raise the minimum after a successful install."),
    Rule("hardcoded-key", 321, "high", "Secret key is compiled into the firmware",
         "Anyone who reads one device's flash, or a leaked binary, has the key for all of them.",
         "Provision keys per device at build or manufacture and keep them out of the source tree. For verifying updates use a public-key signature, so the device holds nothing secret."),
    Rule("weak-kdf", 916, "medium", "Key is derived from something guessable",
         "A single hash of a PIN, serial number or constant can be searched offline at billions of guesses per second.",
         "Start from a random key, or use PBKDF2 with a high iteration count, a per-device salt and an attempt limit."),
    Rule("timing-compare", 208, "medium", "Secret compared with an early-exit comparison",
         "memcmp and strcmp stop at the first wrong byte, so response time tells an attacker how much of a guess was right.",
         "Use a comparison that always reads every byte, such as mbedtls_ct_memcmp or wolfCrypt's ConstantCompare."),
    Rule("tainted-length", 787, "high", "Length from outside is used without a sufficient bound",
         "The sender picks how many bytes are copied. A larger value than the buffer holds overwrites what sits after it, usually the return address.",
         "Reject the message if the length is greater than the size of the destination, before the first byte is copied."),
    Rule("length-overflow", 190, "high", "Length arithmetic can wrap around",
         "32-bit arithmetic wraps silently, so a huge length can turn into a small one that passes the check.",
         "Compare without adding: `len > MAX - offset` instead of `len + offset > MAX`. Before subtracting, check that the length is at least that large."),
    Rule("signed-length", 195, "high", "Length from outside is checked as a signed number",
         "A negative value passes `len > MAX` and becomes a very large size_t when it reaches the copy.",
         "Use an unsigned type for lengths, or reject negative values too."),
    Rule("secret-not-wiped", 226, "low", "Key material is left in RAM",
         "The bytes stay on the stack after the function returns, where a debug port, crash dump or over-read can pick them up.",
         "Clear the buffer on every return path with a function the compiler may not remove (mbedtls_platform_zeroize, wc_ForceZero, explicit_bzero)."),
    Rule("secret-logged", 532, "medium", "Secret is printed",
         "Debug output goes to the same UART an attacker has clipped onto.",
         "Remove the print, or print a truncated hash if you need to tell keys apart."),
    Rule("weak-rng", 338, "high", "Security value comes from a predictable generator",
         "rand() and clock values can be reproduced by anyone who knows roughly when the device booted.",
         "Use the chip's TRNG, or a DRBG seeded from it."),
    Rule("rng-ignored", 252, "medium", "Failure of the random generator goes unnoticed",
         "Hardware generators fail: the clock is off, the health test trips. The buffer then keeps whatever was in it, often zeros, and is used as if it were random.",
         "Test the return code and stop if it reports failure."),
    Rule("weak-crypto", 327, "medium", "Broken or weakened cryptography",
         "The algorithm, or the way it is used here, no longer gives the protection the rest of the design relies on.",
         "Use AES-GCM, AES-CCM or ChaCha20-Poly1305 for data, SHA-256 or better for hashes, and keep tags at 12 bytes or more."),
    Rule("format-string", 134, "high", "Outside data is used as a format string",
         "A % in the message makes the function read arguments that were never passed, and %n writes to memory.",
         "Pass a fixed format and give the data as an argument: printf(\"%s\", text)."),
]}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
MIN_ITERATIONS = 10_000
TEST_CODE = re.compile(r"(^|[/_\-])(tests?|unittests?|testing|fuzz)([/_.\-]|$)", re.I)
PASSWORD = frozenset(("password", "passwd", "passphrase", "passcode", "pwd", "pin"))
MIN_TAG = 8
ABOUT = frozenset(("file", "filename", "path", "type", "sz", "size", "len", "n", "num", "count", "slot", "id"))
# Functions that look at data to decide whether it is any good, or get rid of it.
JUDGES = frozenset(("crc", "crc16", "crc32", "check", "verify", "validate", "valid", "hash", "sha", "sha256", "mac", "hmac", "cmac",
                     "compare", "cmp", "unpad", "strip", "decrypt", "clear", "wipe", "zero", "free", "release", "debug",
                     "copy", "move", "append", "reverse", "swap", "lookup", "find", "search"))
CLOCKISH = frozenset(("time", "start", "started", "last", "expiry", "expires", "deadline", "timeout", "tick", "ticks", "ms", "session"))
CODE = frozenset(("update", "firmware", "image", "install", "fw", "app", "upgrade", "ota", "bootloader", "package"))
NOT_CODE = frozenset(("cfg", "config", "configuration", "settings", "setting", "param", "params", "log", "logs", "key", "keys",
                      "ver", "version", "counter", "cal", "calibration", "nvs", "user", "cert"))
LENGTH = frozenset(("len", "length", "size", "sz", "n", "nbytes", "count", "cnt", "offset", "off"))
ACTS = {"flash_write", "boot", "send", "log"}


@dataclass
class Finding:
    rule: str
    pos: Pos
    function: str
    message: str
    steps: list[Step]
    cwe: int = 0
    extra: dict = field(default_factory=dict)
    # Innermost read sites of the data involved, used to spot two reports of one bug.
    data: frozenset = NONE
    severity: str = ""
    # Parameters that carry the mistake. A helper that copies what it is told to is not
    # where to look; the call that told it is.
    passed: tuple = ()

    def __post_init__(self) -> None:
        self.severity = self.severity or RULES[self.rule].severity

    @property
    def info(self) -> Rule:
        return RULES[self.rule]


class Rules:
    def __init__(self, engine):
        self.e = engine
        self.either_way: dict[Pos, tuple] = {}
        self.key_sinks: set[str] = set()
        self.verified_later: set[Pos] = set()
        self.seen: dict[tuple[str, Pos], str] = {}
        self.maybe_once = False
        self.kept_hash: set[tuple] = set()  # reads that went into a hash which outlives the call
        self.field_tops: dict[tuple, int | None] = {}  # the largest value each function stores in a field
        self.trips: dict[tuple[str, int], Expr] = {}  # what decides how often a loop runs

    # Reporting

    def report(self, rule: str, pos: Pos, message: str, value: Value | None = None,
               note: str = "", cwe: int = 0, data: frozenset = NONE, blame: tuple = (),
               severity: str = "", **extra) -> None:
        frame = self.e.frame
        if not frame.final:
            return
        steps = list(value.trace) if value is not None else []
        if note:
            steps.append(Step(pos, note))
        frame.findings.append(Finding(rule, pos, frame.fn.name, message, steps, cwe or RULES[rule].cwe,
                                      extra, frozenset(o.site[-1] for o in data), severity, passed=self.passed_in(*blame)))

    def passed_in(self, *exprs) -> tuple:
        """The parameters behind these expressions, or nothing if any of them is not from a parameter."""
        fn = self.e.frame.fn
        params = {p.obj for p in fn.params}
        out = []
        for e in exprs:
            obj = ir.handed_in(e) if e is not None else None
            obj = obj if obj in params else fn.aliases.get(obj)
            if not obj:
                return ()
            out.append(obj)
        return tuple(dict.fromkeys(out))

    def led_here(self, f: Finding, fn: ir.Function, ins: Call) -> Finding:
        """Add the calls that led to a finding about what a whole path does or leaves out."""
        if f.rule not in ("rollback", "unverified-image", "verify-toctou", "verify-after-use") or f.extra.get("led", 0) >= 3:
            return f
        if any(s.pos == ins.pos for s in f.steps):
            return f
        return replace(f, extra={**f.extra, "led": f.extra.get("led", 0) + 1},
                       steps=[Step(ins.pos, f"{self.e.frame.fn.name}() calls {fn.name}()"), *f.steps])

    def lift(self, f: Finding, fn: ir.Function, ins: Call) -> Finding:
        """The same finding, seen from the call that handed over the bad value."""
        index = {p.obj: i for i, p in enumerate(fn.params)}
        args = [ins.args[index[p]] for p in f.passed if index.get(p, 99) < len(ins.args)]
        if len(args) != len(f.passed):
            return f
        message = f.message
        for p, a in zip(f.passed, args):
            message = re.sub(rf"\b{re.escape(p.rsplit('::', 1)[-1])}\b", lambda _, a=a: show(a).lstrip("&"), message, count=1)
        through = f"through {fn.name}()"
        if "through " not in message:
            message += f", {through}"
        return replace(f, pos=ins.pos, function=self.e.frame.fn.name, message=message, extra=dict(f.extra),
                       passed=self.passed_in(*args), steps=[*f.steps, Step(ins.pos, f"{fn.name}() is called here")]
                       if not any(s.pos.line == ins.pos.line and s.pos.file == ins.pos.file for s in f.steps) else f.steps)

    def saw(self, kind: str, pos: Pos, what: str) -> None:
        """Remember that something worth judging was recognised here, whatever the verdict."""
        if self.e.frame.final:
            self.seen.setdefault((kind, pos), what)

    @staticmethod
    def _from_outside(v: Value) -> bool:
        """Leaves out the marker that tracks our own ciphertext."""
        return any(o.site[-1] != "ciphertext" for o in v.origin)

    def _where_from(self, v: Value) -> str:
        names = sorted({self.e.sites[o.site].what for o in v.taint or v.origin if o.site in self.e.sites})
        return names[0] if names else "outside"

    # Nonces and keys

    def nonce(self, ins: Call, expr: Expr | None, v: Value, owner, encrypting: bool, name: str = "",
              blame: Expr | None = None) -> None:
        blame = blame or self._filled_from(expr) or expr
        name = name or (show(expr).lstrip("&") if expr is not None else "the nonce set earlier")
        same_key = [p for p, k in v.used if k == owner or k is None or owner is None]
        if v.const:
            if self.maybe_once:
                self.report("nonce-reuse", ins.pos, f"{name} is all zero, which is only safe if no two messages share this key",
                            v, f"used as the nonce in {ins.name}()", check="nonce", blame=(blame,), severity="medium")
                return
            what = "all zero" if v.exact == 0 else "a compile-time constant"
            self.report("nonce-reuse", ins.pos, f"{name} is {what}, so every message uses the same nonce", v,
                        f"used as the nonce in {ins.name}()", check="nonce", blame=(blame,))
        elif v.still:
            self.report("nonce-reuse", ins.pos, f"{name} is put together only from things that never change", v,
                        f"used as the nonce in {ins.name}()", check="nonce", blame=(blame,))
        elif same_key and encrypting:
            first = min(same_key, key=lambda p: (p.file, p.line))
            again = "each time round the loop" if first == ins.pos else f"already used at line {first.line}"
            self.report("nonce-reuse", ins.pos, f"{name} is not changed between encryptions ({again})", v,
                        f"used as the nonce in {ins.name}()", check="nonce", blame=(blame,))
        elif encrypting and "RAMCTR" in v.labels and not v.labels & {"RNG", "STORED", "FROMFLASH"}:
            self.report("nonce-reuse", ins.pos, f"{name} is built from a counter that restarts at every boot", v,
                        f"used as the nonce in {ins.name}()", check="nonce", blame=(blame,),
                        beside=frozenset(x for x in v.labels if x[0] == "="))
        elif v.labels & {"WEAKRNG", "TIME"} and not v.labels & {"RNG"}:
            self._weak_random(ins.pos, name, v)

    def _filled_from(self, expr: Expr | None) -> Expr | None:
        """The parameter that was copied into a local buffer: send(counter) puts counter into iv."""
        fn = self.e.frame.fn
        obj = _root(expr.of if isinstance(expr, ir.Addr) else expr) if expr is not None else None
        if obj is None or not obj.startswith(fn.name + "::") or not fn.params:
            return None
        params = {p.obj: p for p in fn.params}
        for b in fn.blocks:
            for i in b.instrs:
                if isinstance(i, Assign):
                    dst, src = i.dst, i.src
                elif isinstance(i, Call) and len(i.args) > 1 and (self.e.apis.find(i.name, len(i.args)) or {}).get("kind") == "copy":
                    dst, src = i.args[0], i.args[1]
                else:
                    continue
                if _root(dst.of if isinstance(dst, ir.Addr) else dst) == obj:
                    for x in ir.walk(src):
                        if isinstance(x, ir.Var) and x.obj in params and x.type.kind == "int":
                            return x
        return None

    def _weak_random(self, pos: Pos, name: str, v: Value) -> None:
        here = self.e.frame.fn.name
        at = next((s.pos for s in v.trace if _enclosing(self.e, s.pos) == here), pos)
        self.report("weak-rng", at, f"{name} is filled from a predictable source", v, f"used for {name}")

    def key(self, ins: Call, expr: Expr, v: Value, st: State, through_kdf: bool = False) -> None:
        name = show(expr).lstrip("&")
        for p in self.e.targets(self.e.eval(expr, st)):
            self.key_sinks.add(p.loc[0])
        if v.const and not (v.exact == 0 and v.trace and "filled with a fixed byte" in v.trace[0].note):
            at = v.trace[0].pos if v.trace and v.trace[0].pos.line else ins.pos
            v = v.but(trace=(*v.trace, Step(ins.pos, f"used as the key in {ins.name}()")))
            self.report("hardcoded-key", at, f"{name} is a constant in the source and is used as a key", v)
        elif through_kdf:
            return
        elif v.labels & {"WEAKRNG", "TIME"}:
            self._weak_random(ins.pos, name, v)
        elif (self.e.apis.find(self.e.frame.fn.name, len(self.e.frame.fn.params)) or {}).get("kind") == "kdf":
            return  # the inside of a password hash is where a weak key is supposed to go
        elif v.labels & {"WEAKKDF", "UID"} or any(self.e.apis.is_a("low_entropy", n) for n in ir.names_in(expr)):
            self.report("weak-kdf", ins.pos, f"{name} comes from data that can be guessed or looked up", v,
                        f"used as the key in {ins.name}()", blame=(expr,))

    def iterations(self, ins: Call, v: Value, expr: Expr) -> None:
        if v.exact is not None and v.exact < MIN_ITERATIONS:
            self.report("weak-kdf", ins.pos, f"PBKDF2 runs only {v.exact} iterations", v,
                        f"{ins.name}() with a low iteration count", blame=(expr,))

    # Verification order

    def verifying(self, ins: Call, ids: frozenset, data: Value, st: State) -> None:
        sites = {o.site for o in ids}
        for (pos, *_), cell in (st.objs.get("!flashed") or {}).items():
            if cell.hi == 0 or not sites & {o.site for o in cell.taint}:
                continue
            self.verified_later.add(pos)
            if "FROMFLASH" not in data.labels:
                late = Step(ins.pos, f"{ins.name}() only checks it here")
                self.report("verify-after-use", pos, f"{cell.region or 'flash'} is programmed before {ins.name}() has run",
                            Value(taint=cell.taint, trace=(*cell.trace, late)), check="tamper", data=cell.taint)

    def _reread(self, v: Value, st: State) -> str | None:
        """Region name, if a different read of the same external memory was the one verified."""
        sites = {p[0].site for p in st.objs.get("!verified") or {}}
        checked = {self.e.sites[s].region for s in sites if s in self.e.sites}
        mapped = next((r for r in checked if self.e.apis.region_is("external", r)), None)  # the same chip, seen as memory
        for o in v.taint:
            info = self.e.sites.get(o.site)
            if o.site in sites:
                continue  # this very read was checked; that nobody looked at the answer is another matter
            if info and info.region and info.external and (info.region in checked or mapped and info.region == "external flash"):
                return info.region
        return None

    def _sounds_like_code(self, addr: Expr | None) -> bool:
        """The address has no name, so go by what the variables and the functions around it are called."""
        named = frozenset().union(*map(words, ir.names_in(addr))) if addr is not None else NONE
        around = frozenset().union(*(words(f.fn.name) for f in self.e.stack))
        if named & CODE:
            return not named & NOT_CODE
        return bool(around & CODE) and not (named | around) & NOT_CODE

    def flash_write(self, ins: Call, region: str, data: Value, st: State, addr: Expr | None = None) -> None:
        apis = self.e.apis
        if apis.region_is("staging", region):
            return
        installs = apis.region_is("boot", region) or (region == "?" and self._sounds_like_code(addr))
        where = "flash" if region == "?" else region
        if installs and self._from_outside(data):
            self.saw("install", ins.pos, f"{where} is programmed by {_by(ins)}")
        if data.taint:
            if installs or "PLAIN" in data.labels:
                st.put(("!flashed", ins.pos, *self.passed_in(addr)), Value(1, 1, taint=data.taint, region=where, trace=(
                    *data.trace, Step(ins.pos, f"programmed into {where} by {_by(ins)}"))))
            region_again = self._reread(data, st)
            if region_again and installs:
                self.report("verify-toctou", ins.pos, f"{where} is filled from a second read of {region_again}, not the "
                            "one that was verified", data, f"programmed into {where}", check="toctou", data=data.taint, blame=(addr,))
            elif "PLAIN" in data.labels:
                self.report("unauth-crypto", ins.pos, f"decrypted data is stored in {where} with no check on it", data,
                            f"programmed into {where}", check="tamper", data=data.taint, flash=True, blame=(addr,))
            elif installs and self._checked_in_a_later_call(data):
                self.report("verify-after-use", ins.pos, f"{where} is programmed piece by piece, and the check over all of it only "
                            "comes in a later call", data, f"programmed into {where}", check="tamper", data=data.taint, blame=(addr,))
            elif installs:
                self.report("unverified-image", ins.pos, f"{where} is programmed with data from "
                            f"{self._where_from(data)} that no check has passed", data, f"programmed into {where}",
                            check="tamper", data=data.taint, flash=True, blame=(addr,))
        elif installs and self._from_outside(data):
            self.version(ins, data, st, f"{where} is programmed", addr)

    def _checked_in_a_later_call(self, data: Value) -> bool:
        """on_block(p, n) { hash_update(&ota.sha, p, n); flash_write(at, p, n); }  with the signature tested at the end."""
        return bool(self.kept_hash & {o.site for o in data.taint}) and self._checks_somewhere

    @cached_property
    def _checks_somewhere(self) -> bool:
        calls = {i.name for f in self.e.functions.values() for b in f.blocks for i in b.instrs if isinstance(i, Call) and i.name}
        return any(any(s.kind == "verify" for s in self.e.apis.exact.get(c, ()))
                   or (self.e.apis.guess(c) or {}).get("kind") == "verify" for c in calls)

    def staged(self, ins: Call, data: Value, st: State) -> None:
        again = self._reread(data, st) if data.taint else None
        if again:
            self.report("verify-toctou", ins.pos, f"{ins.name}() writes a second read of {again}, not the one that was verified",
                        data, "written here", check="toctou", data=data.taint)

    def activate(self, ins: Call, st: State) -> None:
        """From here on the device runs the other image. Was it checked, and is it newer?"""
        image = st.get(("!staged",))
        checked = bool(st.objs.get("!verified"))
        if image is not None and image.taint and not checked:
            self.report("unverified-image", ins.pos, f"{ins.name}() switches to an image from {self._where_from(image)} that no "
                        "check has passed", image, "the device runs it from here on", check="tamper", data=image.taint)
        elif (image is not None and image.origin) or checked:
            self.saw("install", ins.pos, f"{ins.name}() switches to the new image")
            if st.fact("!vercmp"):
                return
            self.version(ins, image or Value(), st, f"{ins.name}() switches to the new image")

    def copied(self, ins: Call, dst: Expr, v: Value) -> None:
        name = next(iter(ir.names_in(dst)), "")
        if words(name) <= {"out", "buf", "dst", "p", "s", "str"} and "WEAKRNG" in v.labels:
            name = self.e.frame.fn.name  # char *session_cookie(char *out)
        if self.e.frame.final and v.labels & {"WEAKRNG", "TIME"} and not v.labels & {"RNG", "STORED", "SECRET", "FROMFLASH"} \
                and self.e.apis.is_a("security_value", name) and not self.e.apis.is_a("not_secret", name) \
                and ("WEAKRNG" in v.labels or not words(name) & CLOCKISH) and not self.e.apis.is_a("nonce_like", name):
            self._weak_random(ins.pos, name, v)

    def boot(self, ins: Call, target: Value, st: State, addr: Expr | None = None) -> None:
        if target.taint:
            self.report("unverified-image", ins.pos, "jump target comes from outside", target, "control transfers here",
                        check="tamper", data=target.taint, blame=(addr,))
            return
        image = self.e.pointee(target, st)
        if image is target:
            return
        if self._from_outside(image):
            self.saw("install", ins.pos, f"an image is started by {ins.name}()")
        if target.region and st.objs.get("@" + target.region) and self.e.apis.region_is("boot", target.region):
            return  # judged when it was programmed
        if image.taint:
            region_again = self._reread(image, st)
            if region_again:
                self.report("verify-toctou", ins.pos, f"boots a second read of {region_again}, not the one that was "
                            "verified", image, "control transfers here", check="toctou", data=image.taint, blame=(addr,))
            else:
                self.report("unverified-image", ins.pos, f"boots an image from {self._where_from(image)} on a path "
                            "where no check has passed", image, "control transfers here", check="tamper", data=image.taint,
                            blame=(addr,))
        elif self._from_outside(image) and "VERCHECKED" not in image.labels and (target.region or any(
                self.e.sites[o.site].region for o in image.origin if o.site in self.e.sites)):
            self.version(ins, image, st, "the image is booted", addr)

    def version(self, ins: Call, data: Value, st: State, what: str, by: Expr | None = None) -> None:
        fact = st.get(("!vercheck",))
        if fact is not None and fact.lo == 1:
            if fact.taint:
                self.report("rollback", ins.pos, f"{what} after a version check on a field the signature does not cover",
                            Value(taint=fact.taint, trace=fact.trace), what, check="rollback", blame=(by,))
            return
        if fact is not None and fact.hi == 1:
            message = f"{what} on a path that skips the version comparison"
        else:
            message = f"{what} and nothing has compared its version with the installed one"
        self.report("rollback", ins.pos, message, data, what, check="rollback", blame=(by,))

    def _versionish(self, e: Expr) -> bool:
        return any(self.e.apis.is_a("version", n) for n in ir.names_in(e))

    def assumed(self, a: Expr, op: str, b: Expr, va: Value, vb: Value, st: State) -> None:
        """Called with the state on the side of a branch where `a op b` holds."""
        if op != "!=" and not (_root(a) and _root(a) == _root(b)) and any(self._versionish(x) for x in (a, b)) \
                and 0 not in (va.exact, vb.exact):
            st.put(("!vercmp",), Value(1, 1))
        for x, y, ex, ey, good in ((va, vb, a, b, (">", ">=", "==")), (vb, va, b, a, ("<", "<=", "=="))):
            if op in good and "VERSION" in x.labels and x.origin and y.exact != 0 \
                    and not (_root(ex) and _root(ex) == _root(ey)):
                note = Step(self.e.position, f"{show(ex)} is compared with {show(ey)}")
                st.put(("!vercheck",), Value(1, 1, taint=x.taint, trace=(*x.trace, note)))
        for x, y in ((va, vb), (vb, va)):
            if "WRAP" in x.labels and x.taint and not y.taint:
                limit = y.exact if y.exact is not None and y.exact < OPAQUE else None
                st.put(("!wrapcheck", limit), Value(1, 1, taint=x.taint))
        for pos in va.checks | vb.checks:
            for where, new, _ in self.either_way.get(pos, ()):
                st.put(where, new)

    def branch(self, end: ir.Branch, st: State) -> None:
        c = end.cond
        if not isinstance(c, Bin) or c.op not in COMPARE:
            return
        for mine, other in ((c.a, c.b), (c.b, c.a)):
            v, limit = self.e.eval(mine, st), self.e.eval(other, st)
            if limit.taint or c.op in ("==", "!=") or (limit.exact is not None and limit.exact < 16):
                continue
            if v.taint and "WRAP" in v.labels:
                self.report("length-overflow", end.pos, f"{show(mine)} can wrap past 2^32 and pass this check", v,
                            f"compared here: {show(c)}", check="length", data=v.taint)

    def returned(self, fn: ir.Function, ins: Call, ret: Value, kinds: set = frozenset()) -> Value:
        """A project function that reports whether a check passed is itself a check."""
        def clears(case):
            return any(w[0] == "!clean" and n.lo == 1 for w, n, _ in case.facts)
        passed_on = frozenset(ret.checks & self.e.rng_calls.keys())
        self.e.consumed |= passed_on
        ret = ret.but(checks=ret.checks - passed_on)
        if kinds & ACTS:
            # It installed, booted, answered or logged by itself, so it already dealt with a
            # failed check. Its caller may ignore the status it passes on.
            self.e.consumed |= ret.checks
            return ret.but(checks=NONE)
        known = {clears(c) for c in ret.cases}
        if len(known) == 2 or ret.checks:
            ids = frozenset(w[1] for c in ret.cases for w, n, _ in c.facts if w[0] == "!clean")
            self.e.checks.setdefault(ins.pos, (fn.name, "", ids))
            self.e.consumed |= ret.checks
            return ret.but(checks=frozenset([ins.pos]))
        return ret

    # Secrets

    def compare(self, spec, ins: Call, a: Value, b: Value, regions: tuple = ()) -> None:
        if spec.ct:
            return
        ea, eb = ins.args[spec.a], ins.args[spec.b]
        apis = self.e.apis
        literal = isinstance(ea, Str) or isinstance(eb, Str)
        if "HASH" in a.labels | b.labels and "MAC" not in a.labels | b.labels:
            return  # a digest of public data is not a secret
        reason = None
        if "MAC" in a.labels | b.labels:
            reason = "a computed MAC"
        elif "SECRET" in a.labels | b.labels:
            reason = "key material"
        elif any(r and apis.is_a("secret", r) and not {"public", "pub"} & words(r) for r in regions):
            reason = next(r for r in regions if r and apis.is_a("secret", r))
        elif not literal and not a.const and not b.const:
            for e in (ea, eb):
                name = next(iter(ir.names_in(e)), "")
                if _dictionary_key(e, name):
                    continue
                if apis.secret_name(name) or apis.mac_name(name):
                    reason = name
        elif literal and (a.taint or b.taint):
            text, other = (ea, eb) if isinstance(ea, Str) else (eb, ea)
            if PASSWORD & words(next(iter(ir.names_in(other)), "")) or (
                    PASSWORD & words(self.e.frame.fn.name) and len(text.text) >= 8):
                reason = "a password"
        if reason:
            self.report("timing-compare", ins.pos, f"{ins.name}() on {reason} stops at the first mismatch",
                        a if a.trace else b, f"{ins.name}({show(ea)}, {show(eb)})")

    def logging(self, ins: Call, e: Expr, v: Value, st: State) -> None:
        if isinstance(e, (Str, Const)):
            return
        data = self.e.pointee(v, st)
        name = next(iter(ir.names_in(e)), "")
        named = self.e.apis.secret_name(name) and not data.const and not _dictionary_key(e, name)
        if name.lower() in ("pass", "pwd") and e.type.kind in ("ptr", "array") and not data.const:
            named = True
        if not named and name and (words(name) & ABOUT or e.type.kind == "int" and not self.e.apis.is_a("secret", name)
                                   and isinstance(e, (ir.Var, ir.Field))):
            return  # key_type, n_keys, keyFile
        if not named and not data.const and data.labels & {"MAC", "RNG", "HASH"}:
            root = _root(e.of if isinstance(e, ir.Addr) else e)
            named = root in self.key_sinks  # printed here, used as a key elsewhere
        if "SECRET" in data.labels or named:
            self.report("secret-logged", ins.pos, f"{show(e).lstrip('&')} is written to the debug output", data,
                        f"printed by {ins.name}()", blame=(e,))

    def sending(self, ins: Call, data: Value, st: State) -> None:
        if "CIPHER" in data.labels:
            sites = [o.site for o in data.origin]
            if not any(st.fact("!maced", s) for s in sites):
                st.put(("!sent", ins.pos), Value(1, 1, origin=data.origin, labels=frozenset(["CIPHER"]), trace=(
                    *data.trace, Step(ins.pos, f"sent by {ins.name}()"))))

    def leaving(self, frame, ins, st: State) -> None:
        local = frame.fn.name + "::"
        for p in frame.fn.params if len(self.e.stack) == 1 else ():
            made = st.get((p.obj, "*")) if p.type.kind == "ptr" and self.e.apis.secret_name(p.name) else None
            if made is not None and "WEAKKDF" in made.labels and made.trace:
                self.report("weak-kdf", made.trace[-1].pos, f"{p.name} comes from data that can be guessed or looked up", made)
        for obj, cells in st.objs.items():
            t = self.e.types.get(obj)
            if not obj.startswith(local) or t is None or t.kind not in ("array", "struct") or "$" in obj \
                    or obj in self.e.wiped_by_hand:
                continue
            name = obj[len(local):].split("#")[0]
            pos = self.e.declared.get(obj)
            if pos is None or not self.e.layout.holds_bytes(t):
                continue  # a struct of pointers and sizes has no key bytes in it
            for v in cells.values():
                secret = "SECRET" in v.labels or "PLAIN" in v.labels and words(name) & {"seed", "mnemonic", "secret", "key"} or (obj in self.key_sinks and v.labels & {"MAC", "RNG", "HASH"})
                if secret and not v.const and not v.labels & {"UID", "TIME"}:
                    self.report("secret-not-wiped", pos, f"{name} still holds key material when {frame.fn.name}() returns",
                                v.but(trace=(*v.trace, Step(ins.pos, "returns here"))) if ins is not None else v,
                                check="wipe")
                    break
                if "MEMSET" in v.labels and v.const:
                    self.report("secret-not-wiped", pos, f"{name} is cleared with memset just before it goes out of scope, "
                                "which the compiler may remove", v, "", cwe=14)
                    break

    # Lengths

    def length(self, ins: Call, dst: Value | None, dst_expr: Expr | None, size: Value | None, size_expr: Expr | None,
               st: State, src: Value | None = None, src_expr: Expr | None = None) -> None:
        if size is None or not self.e.frame.final:
            return
        if dst is not None and dst.taint and dst.ptrs:
            a, b = self.e.parts(dst_expr, st), self.e.parts(size_expr, st)
            if not any(self.e.compared_together(x, y, st) for x in a for y in b):
                self._offset(ins, dst, dst_expr)
                if a and b:
                    self._apart(ins, dst, size, size_expr)
        if size.origin:
            self.saw("length", ins.pos, f"{show(size_expr)} bytes in {ins.name}()")
        if not size.taint:
            return
        name = show(size_expr)
        bare = _strip(size_expr)
        blame = (size_expr, dst_expr) if dst is not None else (size_expr, src_expr)
        extra = {"check": "length", "data": size.taint, "blame": blame}
        if isinstance(bare, ir.Field):
            extra["field"] = self.e.field_key(bare)
        rooms = [self.e.room(p) for p in self.e.targets(dst)] if dst is not None else []
        heap = [self.e.models.heap.get(p.loc) for p in self.e.targets(dst)] if dst is not None else []
        if heap and all(h is not None and size.taint <= h for h in heap):
            return
        room = min(rooms) if rooms and None not in rooms else None
        if room is None and rooms and dst.taint and size.hi is not None \
                and not size.capped and "VAGUE" not in size.labels:
            whole = [self.e.whole(p) for p in self.e.targets(dst)]  # the start moves, but the end does not
            if None not in whole and size.hi > min(whole):
                room = min(whole)
        for (limit,), seen in (st.objs.get("!wrapcheck") or {}).items():
            # The check that wraps has been reported. This use is the same bug, unless
            # the check would have been too loose even without wrapping.
            if size.taint <= seen.taint and (limit is None or room is None or limit <= room):
                return
        if "GIVEN" in size.labels and room is None and not size.labels & {"UNDER", "WRAP"}:
            return  # the caller's own count for the caller's own buffer
        note = f"{ins.name}() uses {name} as its byte count"
        if "UNDER" in size.labels:
            self.report("length-overflow", ins.pos, f"{name} is the result of a subtraction that can go below zero", size,
                        note, cwe=191, **extra)
            return
        if "WRAP" in size.labels:
            self.report("length-overflow", ins.pos, f"{name} is computed with arithmetic that can wrap", size, note,
                        **extra)
            return
        signed = size.lo is not None and size.lo < 0 or "SIGN" in size.labels
        fits = size.hi is not None and room is not None and size.hi <= room
        if signed and (size.capped or fits or "SIGN" in size.labels):
            self.report("signed-length", ins.pos, f"{name} can be negative here and is converted to a large unsigned size",
                        size, note, **extra)
            return
        target = show(dst_expr).lstrip("&") if dst_expr is not None else ""
        if dst is not None and not fits:
            if room is not None:
                if "VAGUE" in size.labels:
                    return
                limit = "no upper bound" if not size.capped else f"allowed up to {size.hi}"
                if not size.capped or (size.hi is not None and size.hi > room):
                    self.report("tainted-length", ins.pos, f"{name} has {limit} but {target} has room for {room} bytes",
                                size, note, **extra)
                    return
            elif not size.capped and (size.hi is None or size.hi >= 256):
                self.report("tainted-length", ins.pos, f"{name} is never checked before {ins.name}() writes to {target}",
                            size, note, **extra)
                return
        if src is not None:
            have = [self.e.room(p) for p in self.e.targets(src)]
            if have and None not in have and size.hi is not None and size.hi > min(have):
                if "VAGUE" in size.labels:
                    return
                self.report("tainted-length", ins.pos, f"{name} can reach past the end of {show(src_expr).lstrip('&')}, "
                            f"which is {min(have)} bytes, and copy out what follows", size, note, cwe=126,
                            **{**extra, "blame": (size_expr, src_expr)})

    def _apart(self, ins, dst: Value, size: Value, size_expr) -> None:
        """Offset and length each have a limit, but nothing limits their sum."""
        whole = [self.e.whole(p) for p in self.e.targets(dst)]
        if not size.taint or None in whole or not whole or not (dst.capped and size.capped) \
                or None in (dst.hi, size.hi) or (dst.labels | size.labels) & {"VAGUE", "TIED"}:
            return
        if dst.hi > min(whole) or size.hi > min(whole) or dst.hi + size.hi <= min(whole):
            return  # too big alone is reported elsewhere
        self.report("tainted-length", ins.pos, f"offset and {show(size_expr)} are each limited, but together they reach "
                    f"{dst.hi + size.hi} in a buffer of {min(whole)} bytes", size, f"{ins.name}() writes there",
                    check="length", data=size.taint | dst.taint)

    def _offset(self, ins, dst: Value, expr: Expr) -> None:
        heap = [self.e.models.heap.get(p.loc) for p in self.e.targets(dst)]
        if heap and all(h is not None and dst.taint <= h for h in heap):
            return  # allocated for this many
        sizes = [self.e.whole(p) for p in self.e.targets(dst)]
        if dst.capped and (dst.hi is None or None in sizes or dst.hi <= min(sizes, default=0)):
            return
        if None in sizes and (dst.capped or (dst.hi or 0) < 256):
            return
        rule = "length-overflow" if dst.labels & {"WRAP", "UNDER"} else "tainted-length"
        self.report(rule, ins.pos, f"{show(expr)} points wherever the sender chooses", dst,
                    f"{ins.name}() writes there", check="length", data=dst.taint, blame=(expr,))

    def index(self, e: Deref, i: Value, st: State, write: bool) -> None:
        pt = e.ptr.type
        step = self.e.layout.size(pt.inner) if pt.is_pointer and pt.inner is not None else None
        sizes = [self.e.whole(p) for p in self.e.targets(self.e.eval(e.ptr, st))]
        if not sizes or step is None:
            return
        name = show(e.index)
        if "GIVEN" in i.labels and None in sizes:
            return
        self.saw("length", self.e.position, f"{show(e)} indexed by {name}")
        if None in sizes:
            if not write or i.capped or (i.hi is not None and i.hi < 256):
                return
            what = "with no bound"
        else:
            count = min(sizes) // step
            if i.hi is not None and i.hi < count and (i.lo or 0) >= 0:
                return
            if "VAGUE" in i.labels and not i.labels & {"SIGN", "UNDER", "WRAP"}:
                return
            what = f"but the array has {count} elements"
        signed_only = i.capped and i.lo is not None and i.lo < 0 and None not in sizes and i.hi < count
        rule = "signed-length" if signed_only or "SIGN" in i.labels else \
            "length-overflow" if i.labels & {"UNDER", "WRAP"} else "tainted-length"
        if rule != "tainted-length" and not signed_only:
            what += ", and its limit can " + ("be negative" if rule == "signed-length" else "wrap around")
        self.report(rule, self.e.position,
                    f"{name} indexes {show(e.ptr)} {what}", i, f"{show(e)} is {'written' if write else 'read'}",
                    cwe=0 if rule != "tainted-length" else 787 if write else 125, check="length", data=i.taint)

    def store(self, ins: Assign, v: Value, st: State) -> None:
        dst = ins.dst
        if isinstance(dst, ir.Field):
            at, top = (self.e.frame.fn.name, self.e.field_key(dst)), v.hi if v.hi is not None else dst.type.range[1]
            self.field_tops[at] = max(top, self.field_tops.get(at, 0))
        inner = dst.base if isinstance(dst, ir.Field) else None
        while inner is not None:  # table[slot].field = ...
            if isinstance(inner, Deref) and inner.index is not None:
                i = self.e.eval(inner.index, st)
                if i.taint:
                    self.index(inner, i, st, write=True)
            inner = inner.base if isinstance(inner, ir.Field) else None
        if isinstance(dst, Deref):
            i = self.e.eval(dst.index, st) if dst.index is not None else None
            if i is not None and i.taint:
                self.index(dst, i, st, write=True)
            elif i is None or i.exact is None:
                self._bumped(ins, dst, i, st)
                if i is not None and v.taint:
                    self._until_told(ins, dst, i, v, st)
        name = next(iter(ir.names_in(dst)), "")
        if isinstance(dst, ir.Field) and dst.type.is_pointer and v.ptrs and self.e.apis.secret_name(name):
            data = self.e.pointee(v, st)
            if data.const and data.exact != 0:  # config.pKey = key
                self.key(Call(None, f"{show(dst)} =", None, [ins.src], ins.pos), ins.src, data, st)
        clock = "TIME" in v.labels and not v.labels & {"RNG", "STORED", "SECRET"} and not words(name) & CLOCKISH
        paired = "WEAKRNG" in v.labels and "code" in words(name) and words(name) & {"pair", "pairing", "unlock", "access", "login", "auth"}
        if paired or ("WEAKRNG" in v.labels or clock) and self.e.apis.is_a("security_value", name) \
                and (words(name) >= {"session", "id"} or not self.e.apis.is_a("not_secret", name)):
            self._weak_random(ins.pos, show(dst), v)
        if v.taint and "PLAIN" in v.labels and (_is_global(dst, self.e.frame.fn.name) or isinstance(dst, Deref)
                                                and _is_global(_strip(dst.ptr), self.e.frame.fn.name)):
            self.report("unauth-crypto", ins.pos, f"{show(dst)} is set from decrypted data that nothing has authenticated",
                        v, "takes effect here", check="tamper", data=v.taint)

    def _bumped(self, ins: Assign, dst: Deref, i: Value | None, st: State) -> None:
        """`*p++ = byte` in a loop whose trip count came from outside."""
        ptrs = self.e.targets(self.e.eval(dst.ptr, st))
        if not ptrs or (i is None and all(p.off is not None for p in ptrs)) or (i is not None and i.capped):
            return
        mine = self.e.frame.fn.name
        for (fn, _), trip in (st.objs.get("!trip") or {}).items():
            if fn != mine or not trip.taint or trip.lo != 1:
                continue
            if "GIVEN" in trip.labels and None in [self.e.whole(p) for p in ptrs]:
                continue
            rule = "signed-length" if "SIGN" in trip.labels else \
                "length-overflow" if trip.labels & {"UNDER", "WRAP"} else "tainted-length"
            self.report(rule, ins.pos, f"{trip.region} decides how many bytes are stored through "
                        f"{show(dst.ptr)} and is never checked", trip, f"{show(dst)} is written", check="length",
                        data=trip.taint, blame=(dst.ptr, self.trips.get((fn, _))))
            return

    def _until_told(self, ins: Assign, dst: Deref, i: Value, v: Value, st: State) -> None:
        """`buf[i++] = byte` in a loop that ends when the sender says so, not when buf is full."""
        name = show(dst.index).strip("+-() ")
        if "VAGUE" in i.labels or f"{self.e.frame.fn.name}::{name}".split("#")[0] not in self.e.locals_:
            return  # a position kept in a global or a parameter may be limited elsewhere
        pt = dst.ptr.type
        step = self.e.layout.size(pt.inner) if pt.is_pointer and pt.inner is not None else None
        sizes = [self.e.whole(p) for p in self.e.targets(self.e.eval(dst.ptr, st))]
        if not sizes or None in sizes or not step or (i.hi is not None and i.hi < min(sizes) // step):
            return
        self.report("tainted-length", ins.pos, f"{show(dst.index)} keeps growing until the sender stops, but "
                    f"{show(dst.ptr)} has {min(sizes) // step} elements", v, f"{show(dst)} is written",
                    check="length", data=v.taint)

    def formatted(self, ins: Call, e: Expr, v: Value, st: State, last: bool = False) -> None:
        if isinstance(_strip(e), Str) or not self._interprets(ins):
            return
        text = self.e.pointee(v, st)
        if text.taint:
            self.report("format-string", ins.pos, f"{show(e)} comes from {self._where_from(text)} and is used as the "
                        f"format of {ins.name}()", text, f"{ins.name}() interprets it", data=text.taint, blame=(e,))
            return
        fn = self.e.frame.fn
        root = _root(e.of if isinstance(e, ir.Addr) else e)
        given = next((p for p in fn.params if p.obj == root), None)
        if not last or text.const or text.lit is not None or fn.name in self.e.project.formats or root is None:
            return
        if given is not None:
            if len(self.e.stack) == 1 and not words(given.name) & {"fmt", "format"}:
                self.report("format-string", ins.pos, f"{show(e)} is whatever the caller of {fn.name}() passes in, and it is used "
                            f"as the format of {ins.name}()", text, f"{ins.name}() interprets it", severity="medium")
        elif self.e.types.get(root) is not None and self.e.types[root].kind == "array":
            self.report("format-string", ins.pos, f"{show(e)} is text put together at run time and is used as the format of "
                        f"{ins.name}()", text, f"{ins.name}() interprets it", severity="medium")

    def _interprets(self, ins: Call) -> bool:
        """A project can have its own print_error(msg) that sends the text as it is."""
        name, project = ins.name, self.e.project
        own = project.macro(name, self.e.frame.fn.file)
        if own is not None and own.params:
            return own.params[-1] == "..."
        return name not in project.functions or name in project.formats

    def weak(self, ins: Call, what: str, blame: Expr | None = None) -> None:
        self.report("weak-crypto", ins.pos, f"{ins.name}() {what}", blame=(blame,))

    def ecb_by_name(self, ins: Call, args: list[Value]) -> None:
        """run_cipher(CRYP_AES_ECB, key, NULL, in, out, len): the mode is picked by a constant."""
        mode = next((a.name for a in ins.args if isinstance(a, Const) and "ECB" in a.name.upper().split("_")), None)
        if mode is None:
            return
        unit = max((a.type.inner.bits // 8 for a in ins.args if a.type.is_pointer and a.type.inner is not None
                    and a.type.inner.kind == "int"), default=1)
        # One block at a time is how the other modes are built, and a key length is not a data length.
        sizes = [v.exact for a, v in zip(ins.args, args) if a.type.kind == "int" and getattr(a, "name", "") != mode]
        if any(n is None or n * unit > 16 and (len(sizes) == 1 or unit > 1 or n not in (24, 32, 128, 192, 256)) for n in sizes):
            self.weak(ins, f"is told to use {mode}, so equal blocks of data give equal blocks of ciphertext")

    def unread(self, ins: Assign, v: Value, st: State) -> None:
        """ok = verify(...) ? 0 : 4;  ok = next_step();"""
        if v.checks:
            return  # a result nobody tests is reported where it was thrown away
        ids = {w[1] for c in v.cases for w, n, _ in c.facts if w[0] == "!clean" and n.lo == 1}
        for o in ids:
            for pos in (st.get(("!verified", o)) or Value()).checks:
                if pos in self.e.checks:
                    self.report("verify-ignored", pos, f"{self.e.checks[pos][0]}() puts its answer in {show(ins.dst)}, which is "
                                "overwritten before anything looks at it", v, "never read")
                    return

    def tag_length(self, ins: Call, v: Value | None, expr: Expr | None = None) -> None:
        if v is not None and v.exact is not None and 0 < v.exact < MIN_TAG:
            self.report("weak-crypto", ins.pos, f"the tag is cut to {v.exact} bytes, short enough to guess",
                        blame=(expr,))

    def string_copy(self, ins: Call, dst: Value, src_ptr: Value, src: Value, st: State) -> None:
        have = [self.e.whole(p) for p in self.e.targets(src_ptr)]
        room = [self.e.room(p) for p in self.e.targets(dst)]
        short = [st.get(("!short", *p.loc)) for p in self.e.targets(src_ptr)]
        if short and room and None not in short and None not in room and max(s.hi for s in short) < min(room):
            return  # strlen() of it was checked
        if have and room and None not in have and None not in room and max(have) <= min(room):
            return
        if src.taint and dst.ptrs:
            self.report("tainted-length", ins.pos, f"{ins.name}() copies outside data until it finds a zero byte", src,
                        f"{ins.name}() has no length argument", check="length", data=src.taint)

    def weak_seed(self, ins: Call, expr: Expr, v: Value) -> None:
        self.report("weak-rng", ins.pos, f"{ins.name}() is seeded with {show(expr).lstrip('&')}, which can be predicted", v,
                    "seeds the generator")

    def block_by_block(self, ins: Call, src: Value, dst: Value) -> None:
        """The bare cipher in a loop that walks over both buffers is ECB. In CTR the input
        stays put, in CBC-MAC the output does."""
        def moves(v):
            return bool(v.ptrs) and any(p.off is None for p in v.ptrs)
        if self.e.frame.final and _in_loop(self.e.frame.fn, self.e.frame.block) and moves(src) and moves(dst):
            self.weak(ins, "is applied to each block on its own, which is ECB: equal blocks stay equal")

    def handed_on(self, ins: Call, args: list[Value], st: State) -> None:
        """Data goes to code outside the program between the check and the test of its result."""
        if not ins.name or self.e.apis.guess(ins.name) is not None \
                or self.e.project.function(ins.name, self.e.frame.fn.file) is not None:
            return
        if not words(ins.name) & JUDGES:
            for a, v in zip(ins.args, args):
                data = self.e.pointee(v, st)
                if "PLAIN" in data.labels and data.taint and (v.ptrs or data.labels & {"PLAIN"}):
                    self.report("unauth-crypto", ins.pos, f"{show(a)} was decrypted but nothing has authenticated it, and "
                                f"{ins.name}() acts on it", data, f"given to {ins.name}()", check="tamper", data=data.taint)
                    return
        waiting = st.objs.get("!verified")
        looked = st.get(("!tested",))
        if not waiting or looked is None or looked.hi == 1:  # tested on at least some of the ways here
            return
        for a, v in zip(ins.args, args):
            if not v.ptrs:
                continue
            data = self.e.pointee(v, st)
            for (o,), cell in (waiting or {}).items():
                if o in data.taint and o not in self.e.cleaned(st):
                    for pos in sorted(cell.checks, key=lambda p: (p.file, p.line)):
                        if pos in self.e.checks:
                            name = self.e.checks[pos][0]
                            self.report("verify-ignored", pos, f"{show(a)} is passed to {ins.name}() before the result of "
                                        f"{name}() is looked at", data, f"checked by {name}()", check="tamper", data=data.taint)
                            return

    def allocation(self, ins: Call, size: Value, expr: Expr) -> None:
        if size.taint and size.labels & {"WRAP", "UNDER"}:
            self.report("length-overflow", ins.pos, f"{show(expr)} can wrap, giving a buffer smaller than the data", size,
                        f"allocated by {ins.name}()", check="length", data=size.taint)

    # End of function, end of program

    def function_done(self, frame, states: list[State]) -> None:
        self._early_exit_compare(frame.fn, states)
        self._one_byte_at_a_time(frame.fn)
        reported = set()
        for st in states:
            for (pos, *_), cell in (st.objs.get("!sent") or {}).items():
                sites = {o.site for o in cell.origin}
                if cell.hi != 1 or pos in reported or frame.depth and frame.exit is not None:
                    continue
                if any(s.fact("!maced", x) for s in states for x in sites):
                    continue
                reported.add(pos)
                made = sorted({s[0] for s in sites if s[-1] == "ciphertext"}, key=lambda p: (p.file, p.line))
                known = {s.pos.line for s in cell.trace}
                cell = cell.but(trace=(*(Step(p, "encrypted here with no tag") for p in made if p.line not in known), *cell.trace))
                self.report("unauth-crypto", pos, "ciphertext is sent without a MAC or tag", cell)

    def _one_byte_at_a_time(self, fn: ir.Function) -> None:
        """A parser called once per byte: `f->buf[f->pos++] = c` until `f->pos == f->len`.
        No single call goes round a loop, so look at what limits pos and what limits len."""
        key = self.e.field_key
        limits: dict[tuple, list] = {}
        for b in fn.blocks:
            c = getattr(b.end, "cond", None)
            if isinstance(c, Bin) and c.op in COMPARE:
                for x, y in ((_strip(c.a), _strip(c.b)), (_strip(c.b), _strip(c.a))):
                    if isinstance(x, ir.Field):
                        limits.setdefault(key(x), []).append(y)
        for b in fn.blocks:
            copies = {}
            for i in b.instrs:
                if not isinstance(i, Assign):
                    continue
                if isinstance(i.dst, ir.Var) and isinstance(i.src, ir.Field):
                    copies[i.dst] = i.src
                at = copies.get(i.dst.index, i.dst.index) if isinstance(i.dst, Deref) else None
                if not isinstance(at, ir.Field) or isinstance(i.src, Const) or i.dst.ptr.type.kind != "array":
                    continue
                room, until = i.dst.ptr.type.count, limits.get(key(at), [])
                if not room or not until or not all(isinstance(u, ir.Field) for u in until) \
                        or key(at) in self.e.bounded_fields:
                    continue
                for u in until:
                    top = self.field_tops.get((fn.name, key(u)), 0)
                    if key(u) not in self.e.bounded_fields and (top is None or top > room):
                        self.report("tainted-length", i.pos, f"{show(at)} counts up to {show(u)}, which is taken from the "
                                    f"input as it is, but {show(i.dst.ptr)} has {room} elements", None,
                                    f"{show(i.dst)} is written", check="length")
                        return

    def _early_exit_compare(self, fn: ir.Function, states: list[State]) -> None:
        """for (...) if (a[i] != b[i]) return 0; on a secret, written by hand."""
        by_block = dict(zip([b for b in fn.order], states)) if len(states) == len(fn.order) else {}
        for b in fn.blocks:
            c = getattr(b.end, "cond", None)
            if not (isinstance(c, Bin) and c.op in ("!=", "==") and b.id in by_block and _in_loop(fn, b.id)):
                continue
            sides = [_strip(c.a), _strip(c.b)]
            if not all(isinstance(s, Deref) for s in sides):
                continue
            mismatch = b.end.then if c.op == "!=" else b.end.other
            if _stays_in_loop(fn, mismatch):
                continue
            st = by_block[b.id]
            values = [self.e.pointee(self.e.eval(s.ptr, st), st) for s in sides]
            labels = values[0].labels | values[1].labels
            names = [show(s.ptr) if n[0] == "$" else n for s in sides for n in ir.names_in(s.ptr)[:1]]
            apis = self.e.apis
            if labels & {"MAC", "SECRET"} or ("HASH" not in labels and any(
                    apis.secret_name(n) or apis.mac_name(n) for n in names)):
                self.report("timing-compare", b.end.pos, f"loop comparing {names[0] if names else 'a secret'} returns at "
                            "the first mismatch", values[0] if values[0].trace else values[1], show(c))

    def whole_program(self, findings: list[Finding]) -> list[Finding]:
        e = self.e
        ignored = []
        for pos, name in e.rng_calls.items():
            if pos not in e.consumed:
                ignored.append(Finding("rng-ignored", pos, _enclosing(e, pos), f"the result of {name}() is not tested",
                                       [Step(pos, f"{name}() can fail and leave the buffer unchanged")], 252))
        for pos, (name, answer, ids) in e.checks.items():
            if pos in e.consumed:
                continue
            if answer:
                message = f"{name}() puts its verdict in {answer}, and nothing reads {answer} afterwards"
            else:
                message = f"the result of {name}() is not tested"
            ignored.append(Finding("verify-ignored", pos, _enclosing(e, pos), message,
                                   [Step(pos, f"{name}() result goes unused")], 252, {"check": "tamper"},
                                   frozenset(o.site[-1] for o in ids)))
        findings = findings + ignored + self._constants_never_used()
        for f in findings:
            if f.rule == "verify-after-use":
                f.function = _enclosing(e, f.pos)  # where it is written, not where it is checked
        root_causes = [f for f in findings if f.rule in ("verify-ignored", "verify-after-use")]
        # A counter that starts over at boot is fine beside a number that does not.
        lasting = {f"={obj}" for obj, ls in e.global_labels.items() if ls & {"STORED", "FROMFLASH", "RNG"}}
        findings = [f for f in findings if not f.extra.pop("beside", NONE) & lasting]
        twice = {f.pos for f in findings if f.rule == "verify-after-use"}
        findings = [f for f in findings if f.rule != "verify-toctou" or f.pos not in twice]
        # Starting what was just programmed unchecked is the same bug a second time.
        programmed = [f for f in findings if f.rule == "unverified-image" and f.extra.get("flash")]
        findings = [f for f in findings if f.rule != "unverified-image" or f.extra.get("flash")
                    or not any(f.data & p.data and e.related(f.function, p.function) for p in programmed)]
        for f in findings:
            where = e.bounded_fields.get(f.extra.pop("field", None))
            if where is not None and _enclosing(e, where) != f.function:
                f.severity = "low"
                f.message += f" (it is limited at {where.file.split('/')[-1]}:{where.line}, but not on every path to here)"
        best: dict[tuple, Finding] = {}
        for f in findings:
            if f.extra.get("flash") and f.pos in self.verified_later:
                continue
            if f.rule in ("unverified-image", "unauth-crypto") and f.data and any(
                    f.data <= r.data and e.related(f.function, r.function) for r in root_causes):
                continue
            if f.rule in ("tainted-length", "length-overflow", "signed-length") and f.data:
                # One unchecked length can reach several copies in a function; report it once.
                key = (f.rule, f.pos.file, f.function, f.data)
            elif f.rule == "rollback":
                key = (f.rule, f.pos.file, f.function)
            else:
                key = (f.rule, f.pos.file, f.pos.line)
            if TEST_CODE.search(f.pos.file) and f.severity != "low":
                f.severity = "low"
                f.message += " (test code)"
            old = best.get(key)
            if old is None or (f.pos.line < old.pos.line if key[0] in ("tainted-length", "length-overflow", "signed-length")
                               else len({s.pos.file for s in f.steps}) > len({s.pos.file for s in old.steps})):
                best[key] = f
        once = {(f.rule, f.pos.file, f.pos.line): f for f in reversed(best.values())}
        return sorted(once.values(), key=lambda f: (f.pos.file, f.pos.line, f.rule))

    def _constants_never_used(self) -> list[Finding]:
        """Key-looking tables whose use we cannot see: by name and by how random they look."""
        out = []
        for g in (g for gs in self.e.project.globals.values() for g in gs):
            cells = self.e.boot_state.objs.get(g.obj)
            if g.obj in self.key_sinks or not cells or not self.e.apis.secret_name(g.name):
                continue
            v = cells.get(())
            if v is None or v.lit is None or len(v.lit) < 16 or entropy(v.lit) < 3.0:
                continue
            pos = v.trace[0].pos if v.trace else Pos(g.file, 1, 1)
            out.append(Finding("hardcoded-key", pos, "", f"{g.name} holds {len(v.lit)} random-looking bytes and is named "
                               "like a key", list(v.trace), 321))
        return out

def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte."""
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values())

def _dictionary_key(e: Expr, name: str) -> bool:
    """`const char *key` looks something up; `const uint8_t *key` encrypts."""
    t = e.type.inner if e.type.is_pointer else None
    return name.lower() in ("key", "keys", "token", "tag") and t is not None and t.kind == "int" \
        and t.bits == 8 and t.signed


def _by(ins: Call | Assign) -> str:
    return f"{ins.name}()" if isinstance(ins, Call) else f"a store through {show(ins.dst.ptr)}"

def _strip(e: Expr) -> Expr:
    while isinstance(e, Cast):
        e = e.a
    return e

def _root(e: Expr) -> str | None:
    from .engine import _root_object
    return _root_object(e)

def _is_global(e: Expr, fn: str) -> bool:
    while isinstance(e, ir.Field) and not e.arrow:
        e = e.base
    return isinstance(e, ir.Var) and not e.obj.startswith(fn + "::")

def _reach(fn: ir.Function, start: int) -> set[int]:
    seen, todo = set(), [start]
    while todo:
        b = todo.pop()
        if b not in seen:
            seen.add(b)
            todo += fn.blocks[b].successors()
    return seen

def _in_loop(fn: ir.Function, block: int) -> bool:
    return any(block in _reach(fn, s) for s in fn.blocks[block].successors())

def _stays_in_loop(fn: ir.Function, block: int) -> bool:
    return bool(_reach(fn, block) & fn.loop_heads)

def _enclosing(engine, pos: Pos) -> str:
    inside = [f for f in engine.functions.values() if f.file == pos.file and f.line <= pos.line]
    return max(inside, key=lambda f: f.line).name if inside else ""

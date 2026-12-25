"""C types, just enough of them: widths, signedness, array lengths, struct layout.

Sizes are for a 32-bit target (int, long, size_t and pointers are 4 bytes),
which is what Cortex-M and most RISC-V microcontrollers use.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class CType:
    kind: str  # int, float, void, ptr, array, struct, func, unknown
    bits: int = 32
    signed: bool = True
    tag: str = ""
    inner: "CType | None" = None
    count: int | None = None
    const: bool = False
    volatile: bool = False

    @property
    def is_pointer(self) -> bool:
        return self.kind in ("ptr", "array")

    @property
    def range(self) -> tuple[int, int]:
        if self.kind != "int":
            return (-(1 << 31), (1 << 32) - 1)
        if self.signed:
            return (-(1 << (self.bits - 1)), (1 << (self.bits - 1)) - 1)
        return (0, (1 << self.bits) - 1)


@dataclass
class Struct:
    fields: list[tuple[str, CType]] = field(default_factory=list)
    packed: bool = False
    union: bool = False


INT = CType("int")
U32 = CType("int", 32, False)
CHAR = CType("int", 8, True)
VOID = CType("void")
UNKNOWN = CType("unknown")

_NAMED = {
    "char": (8, True), "short": (16, True), "int": (32, True), "long": (32, True),
    "signed": (32, True), "unsigned": (32, False), "_Bool": (8, False), "bool": (8, False),
    "size_t": (32, False), "ssize_t": (32, True), "ptrdiff_t": (32, True),
    "uintptr_t": (32, False), "intptr_t": (32, True), "off_t": (32, True), "time_t": (32, True),
    "byte": (8, False), "word32": (32, False), "word16": (16, False), "word64": (64, False),
    "u8": (8, False), "u16": (16, False), "u32": (32, False), "u64": (64, False),
}
for _bits in (8, 16, 32, 64):
    for _form in ("int{}_t", "int_fast{}_t", "int_least{}_t"):
        _NAMED[_form.format(_bits)] = (_bits, True)
        _NAMED["u" + _form.format(_bits)] = (_bits, False)


def named_type(text: str) -> CType | None:
    """Built-in and stdint names, including `unsigned long long` style lists."""
    words = text.split()
    if text in _NAMED:
        bits, signed = _NAMED[text]
        return CType("int", bits, signed)
    if text == "void":
        return VOID
    if text in ("float", "double", "long double"):
        return CType("float", 64 if "double" in text else 32)
    if words and all(w in ("unsigned", "signed", "long", "short", "char", "int") for w in words):
        signed = "unsigned" not in words
        if "char" in words:
            bits = 8
        elif "short" in words:
            bits = 16
        elif words.count("long") >= 2:
            bits = 64
        else:
            bits = 32
        return CType("int", bits, signed)
    return None


class Layout:
    def __init__(self) -> None:
        self.structs: dict[str, Struct] = {}

    def align(self, t: CType) -> int:
        if t.kind == "array":
            return self.align(t.inner)
        if t.kind == "struct":
            s = self.structs.get(t.tag)
            if s is None or s.packed:
                return 1
            return max([self.align(ft) for _, ft in s.fields] or [1])
        return min(self.size(t) or 1, 8)

    def holds_bytes(self, t: CType, depth: int = 0) -> bool:
        """False for a struct made only of pointers and single numbers."""
        if t.kind == "array":
            return t.inner.kind != "ptr"
        if t.kind != "struct":
            return False
        s = self.structs.get(t.tag)
        return s is None or not s.fields or depth > 4 or any(self.holds_bytes(ft, depth + 1) for _, ft in s.fields)

    def size(self, t: CType) -> int | None:
        if t.kind in ("int", "float"):
            return t.bits // 8
        if t.kind in ("ptr", "func"):
            return 4
        if t.kind == "array":
            each = self.size(t.inner)
            return None if each is None or t.count is None else each * t.count
        if t.kind == "struct":
            s = self.structs.get(t.tag)
            if s is None or not s.fields:
                return None
            total = 0
            for _, ft in s.fields:
                n = self.size(ft)
                if n is None:
                    # A flexible array member adds nothing to sizeof.
                    if ft.kind == "array" and ft.count is None:
                        n = 0
                    else:
                        return None
                if s.union:
                    total = max(total, n)
                    continue
                if not s.packed:
                    a = self.align(ft)
                    total = (total + a - 1) // a * a
                total += n
            if not s.packed:
                a = self.align(t)
                total = (total + a - 1) // a * a
            return total
        return None

    def offset(self, t: CType, name: str) -> int | None:
        """Byte offset of a named field, or None if anything before it has no known size."""
        s = self.structs.get(t.tag)
        if s is None or s.union:
            return 0 if s else None
        at = 0
        for fname, ft in s.fields:
            if not s.packed:
                a = self.align(ft)
                at = (at + a - 1) // a * a
            if fname == name:
                return at
            n = self.size(ft)
            if n is None:
                return None
            at += n
        return None

    def field(self, t: CType, name: str) -> CType:
        s = self.structs.get(t.tag) if t.kind == "struct" else None
        if s:
            for fname, ft in s.fields:
                if fname == name:
                    return ft
                if fname.startswith("<anon") and self.field(ft, name) is not UNKNOWN:
                    return self.field(ft, name)
        return UNKNOWN

"""The intermediate form the analysis runs on.

A function body becomes a graph of basic blocks. Instructions are only Assign,
Call, Decl and Ret; every side effect inside an expression has been pulled out
into its own instruction, so expressions are pure.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .ctype import CType, INT, UNKNOWN


def hash_once(cls):
    """Keep a frozen object's hash after working it out. These are looked up millions of times."""
    work_out = cls.__hash__

    def __hash__(self):
        d = self.__dict__
        h = d.get("_hash")
        if h is None:
            h = d["_hash"] = work_out(self)
        return h
    cls.__hash__ = __hash__
    return cls


@hash_once
@dataclass(frozen=True)
class Pos:
    file: str
    line: int
    col: int


@dataclass(frozen=True)
class Expr:
    type: CType = field(default=UNKNOWN, kw_only=True, compare=False)


@dataclass(frozen=True)
class Const(Expr):
    value: int
    name: str = ""  # macro or enum constant it was spelled as


@dataclass(frozen=True)
class Str(Expr):
    text: str


@dataclass(frozen=True)
class Var(Expr):
    obj: str
    name: str
    text: str = field(default="", compare=False)  # source text, for temporaries


@dataclass(frozen=True)
class FuncRef(Expr):
    name: str


@dataclass(frozen=True)
class Field(Expr):
    base: Expr  # an lvalue, or a pointer when arrow is set
    name: str
    arrow: bool


@dataclass(frozen=True)
class Deref(Expr):
    ptr: Expr
    index: Expr | None = None  # p[i] is Deref(p, i)


@dataclass(frozen=True)
class Addr(Expr):
    of: Expr


@dataclass(frozen=True)
class Bin(Expr):
    op: str
    a: Expr
    b: Expr


@dataclass(frozen=True)
class Un(Expr):
    op: str
    a: Expr


@dataclass(frozen=True)
class Cast(Expr):
    a: Expr


@dataclass(frozen=True)
class Init(Expr):
    items: tuple  # of (designator | None, Expr)


ZERO = Const(0, type=INT)


@dataclass
class Assign:
    dst: Expr
    src: Expr
    pos: Pos


@dataclass
class Call:
    dst: Var | None
    name: str  # empty for a call through a pointer
    target: Expr | None
    args: list[Expr]
    pos: Pos
    discarded: bool = False


@dataclass
class Decl:
    var: Var
    pos: Pos


@dataclass
class Ret:
    value: Expr | None
    pos: Pos


@dataclass
class Jump:
    to: int


@dataclass
class Branch:
    cond: Expr
    then: int
    other: int
    pos: Pos


@dataclass
class Switch:
    value: Expr
    cases: list[tuple[Expr | None, int]]
    pos: Pos


@dataclass
class Either:
    """`#if` arms: the build picks one, so the analysis has to consider all."""
    to: list[int]


@dataclass
class Block:
    id: int
    instrs: list = field(default_factory=list)
    end: object = None  # Jump, Branch, Switch, Either, or None for "leaves the function"
    dead: list[str] = field(default_factory=list)  # plain locals nothing reads from here on

    def successors(self) -> list[int]:
        e = self.end
        if isinstance(e, Jump):
            return [e.to]
        if isinstance(e, Branch):
            return [e.then, e.other]
        if isinstance(e, Switch):
            return [b for _, b in e.cases]
        if isinstance(e, Either):
            return list(e.to)
        return []


@dataclass
class Function:
    name: str
    file: str
    line: int
    params: list[Var]
    ret: CType
    static: bool = False
    blocks: list[Block] = field(default_factory=list)
    order: list[int] = field(default_factory=list)  # reverse postorder
    loop_heads: set[int] = field(default_factory=set)
    globals_used: set[str] = field(default_factory=set)
    callees: set[str] = field(default_factory=set)
    params_assigned: set[str] = field(default_factory=set)
    aliases: dict[str, str] = field(default_factory=dict)  # local -> the parameter it is another name for
    has_asm: bool = False
    unread: set[tuple] = field(default_factory=set)  # (position, variable) of assignments overwritten before anyone looks
    clears: tuple[int, bool] | None = None  # which parameter it fills with zeros, and if the compiler must keep that


def walk(e):
    """Every sub-expression of e, e included."""
    yield e
    if isinstance(e, Field):
        yield from walk(e.base)
    elif isinstance(e, Deref):
        yield from walk(e.ptr)
        if e.index is not None:
            yield from walk(e.index)
    elif isinstance(e, Addr):
        yield from walk(e.of)
    elif isinstance(e, Bin):
        yield from walk(e.a)
        yield from walk(e.b)
    elif isinstance(e, (Un, Cast)):
        yield from walk(e.a)
    elif isinstance(e, Init):
        for _, item in e.items:
            yield from walk(item)


def exprs(ins) -> list[Expr]:
    if isinstance(ins, Assign):
        return [ins.dst, ins.src]
    if isinstance(ins, Call):
        return [*ins.args, *(x for x in (ins.target, ins.dst) if x is not None)]
    if isinstance(ins, Ret) and ins.value is not None:
        return [ins.value]
    return []


def block_exprs(b: Block):
    for ins in b.instrs:
        yield from exprs(ins)
    if isinstance(b.end, Branch):
        yield b.end.cond
    elif isinstance(b.end, Switch):
        yield b.end.value


def names_in(e) -> list[str]:
    """Identifiers a reader would see in e, outermost field first."""
    out = []
    for x in walk(e):
        if isinstance(x, (Var, Field)) or (isinstance(x, Const) and x.name):
            out.append(x.name)
    return out


def handed_in(e) -> str | None:
    """The variable whose value e is, give or take an offset or a cast."""
    while True:
        if isinstance(e, Cast):
            e = e.a
        elif isinstance(e, Bin) and e.op in ("+", "-"):
            e = e.b if isinstance(e.a, Const) or e.b.type.is_pointer and not isinstance(e.b, Const) else e.a
        elif isinstance(e, Addr) and isinstance(e.of, Deref):
            e = e.of.ptr
        else:
            return e.obj if isinstance(e, Var) else None


def show(e) -> str:
    if isinstance(e, Const):
        return e.name or str(e.value)
    if isinstance(e, Str):
        return '"%s"' % (e.text[:24])
    if isinstance(e, Var):
        return e.text or e.name
    if isinstance(e, FuncRef):
        return e.name
    if isinstance(e, Field):
        return f"{show(e.base)}{'->' if e.arrow else '.'}{e.name}"
    if isinstance(e, Deref):
        return f"{show(e.ptr)}[{show(e.index)}]" if e.index is not None else f"*{show(e.ptr)}"
    if isinstance(e, Addr):
        return f"&{show(e.of)}"
    if isinstance(e, Bin) and e.op == "min":
        return f"min({show(e.a)}, {show(e.b)})"
    if isinstance(e, Bin):
        return f"{show(e.a)} {e.op} {show(e.b)}"
    if isinstance(e, Un):
        return f"{e.op}{show(e.a)}"
    if isinstance(e, Cast):
        return show(e.a)
    return "{...}"


def names_an_address(c: Const) -> bool:
    """A named constant big enough to be a place in memory, and not called a size."""
    low = c.name.lower()
    return bool(low) and c.value >= 0x1000 and not any(w in low for w in (
        "size", "len", "mask", "count", "max", "freq", "baud", "timeout", "magic"))

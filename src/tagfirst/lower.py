"""Turns a parsed function into basic blocks of simple instructions."""

from __future__ import annotations

import re
import zlib

from tree_sitter import Node

from . import ir
from .ctype import CHAR, INT, U32, UNKNOWN, VOID, CType
from .ir import (Addr, Assign, Bin, Block, Branch, Call, Cast, Const, Decl, Deref, Either, Expr,
                 Field, FuncRef, Function, Init, Jump, Pos, Ret, Str, Switch, Un, Var)
from .project import (FuncDef, Project, fold_binary, fold_unary, is_zero_condition, parse_char,
                      parse_number, parse_snippet, parse_string, text)

# A named constant whose value is not in the tree still has to compare equal to
# itself and differ from the others, so it gets a stand-in value far outside any
# range a 32-bit program can hold.
OPAQUE = 1 << 40
COMPARE = {"==", "!=", "<", ">", "<=", ">="}
MAX_MACRO_DEPTH = 8


def opaque(name: str) -> Const:
    return Const(OPAQUE + zlib.crc32(name.encode()), name, type=INT)


def binary_type(op: str, a: CType, b: CType) -> CType:
    if op in COMPARE or op in ("&&", "||"):
        return INT
    if a.is_pointer:
        return U32 if b.is_pointer else (CType("ptr", inner=a.inner) if a.kind == "array" else a)
    if b.is_pointer:
        return CType("ptr", inner=b.inner) if b.kind == "array" else b
    if a.kind != "int" or b.kind != "int":
        return UNKNOWN
    if op in ("<<", ">>"):
        return a if a.bits >= 32 else INT
    bits = max(32, a.bits, b.bits)
    unsigned = any(t.bits == bits and not t.signed for t in (a, b))
    return CType("int", bits, not unsigned)


class Lowerer:
    def __init__(self, project: Project, keep_macros=lambda name: False, asserts=frozenset()):
        self.project = project
        self.asserts = asserts
        self.keep_macro = keep_macros  # function-like macros the API model knows by name
        self.snippets: dict[str, Node | None] = {}
        self.static_locals: dict[str, tuple] = {}

    def lower(self, d: FuncDef) -> Function:
        self.file = d.file
        self.scopes: list[dict[str, Var]] = [{}]
        self.names: dict[str, int] = {}
        self.temps = 0
        self.blocks: list[Block] = []
        self.breaks: list[int] = []
        self.continues: list[int] = []
        self.labels: dict[str, int] = {}
        self.pinned: Pos | None = None  # call site, while inside a macro body
        self.expanding: list[str] = []
        self.fname = d.name

        node = d.node
        declarator = node.child_by_field_name("declarator")
        while declarator.type != "function_declarator":
            nxt = declarator.child_by_field_name("declarator")
            if nxt is None:
                break
            declarator = nxt
        ret = self.project.base_type(node, d.file)
        if node.child_by_field_name("declarator").type == "pointer_declarator":
            ret = CType("ptr", inner=ret)
        params = []
        plist = declarator.child_by_field_name("parameters")
        for p in plist.children if plist is not None else ():
            if p.type != "parameter_declaration":
                continue
            base = self.project.base_type(p, d.file)
            name, t = self.project.declarator(p.child_by_field_name("declarator"), base, d.file)
            if t.kind == "array":
                t = CType("ptr", inner=t.inner)
            elif t.kind == "func":
                t = CType("ptr", inner=t)
            if name or t.kind != "void":
                params.append(self.declare(name or f"arg{len(params)}", t))

        self.fn = Function(d.name, d.file, node.start_point[0] + 1, params, ret, d.static)
        self.cur = self.new_block()
        body = node.child_by_field_name("body")
        if body is not None:
            self.statement(body)
        self.fn.blocks = self.blocks
        self.finish()
        return self.fn

    # Graph helpers

    def new_block(self) -> Block:
        b = Block(len(self.blocks))
        self.blocks.append(b)
        return b

    def emit(self, instr) -> None:
        self.cur.instrs.append(instr)

    def goto(self, target: Block) -> None:
        if self.cur.end is None and not self.closed(self.cur):
            self.cur.end = Jump(target.id)

    @staticmethod
    def closed(b: Block) -> bool:
        return bool(b.instrs) and isinstance(b.instrs[-1], Ret)

    def finish(self) -> None:
        seen, order, on_stack, heads = set(), [], set(), set()
        stack = [(0, iter(self.blocks[0].successors()))]
        seen.add(0)
        on_stack.add(0)
        while stack:
            b, it = stack[-1]
            for s in it:
                if s in on_stack:
                    heads.add(s)
                if s not in seen:
                    seen.add(s)
                    on_stack.add(s)
                    stack.append((s, iter(self.blocks[s].successors())))
                    break
            else:
                stack.pop()
                on_stack.discard(b)
                order.append(b)
        self.fn.order = order[::-1]
        self.fn.loop_heads = heads
        self.find_dead()
        self.find_aliases()
        self.fn.clears = self.find_clearing()

    def find_aliases(self) -> None:
        params = {p.obj for p in self.fn.params}
        sources: dict[str, list] = {}
        for b in self.blocks:
            for ins in b.instrs:
                if isinstance(ins, Assign) and isinstance(ins.dst, Var):
                    sources.setdefault(ins.dst.obj, []).append(ins.src)
        for obj, found in sources.items():
            # `p++` is not a new source; it still walks over what the caller passed.
            found = {ir.handed_in(e) for e in found} - {obj}
            if len(found) == 1 and obj not in params:
                self.fn.aliases[obj] = found.pop()
        for obj in list(self.fn.aliases):
            at, hops = obj, 0
            while at in self.fn.aliases and hops < 8:
                at, hops = self.fn.aliases[at], hops + 1
            if at in params:
                self.fn.aliases[obj] = at
            else:
                self.fn.aliases[obj] = ""

    def find_clearing(self) -> tuple[int, bool] | None:
        """Recognise a function that does nothing but write zeros through one pointer parameter."""
        order = [p.obj for p in self.fn.params]
        found = set()
        for b in self.blocks:
            for ins in b.instrs:
                if isinstance(ins, Call):
                    return None
                if not isinstance(ins, Assign) or isinstance(ins.dst, Var):
                    continue
                if not (isinstance(ins.dst, Deref) and isinstance(ins.src, Const) and ins.src.value == 0):
                    return None
                obj = ir.handed_in(ins.dst.ptr)
                at = self._behind_temp(obj, order)
                if at is None:
                    return None
                inner = ins.dst.ptr.type.inner
                found.add((at, bool(inner is not None and inner.volatile)))
        return found.pop() if len(found) == 1 and self.fn.loop_heads else None

    def _behind_temp(self, obj: str | None, params: list[str]) -> int | None:
        obj = obj if obj in params else self.fn.aliases.get(obj)
        return params.index(obj) if obj in params else None

    def find_dead(self) -> None:
        """Work out, for each block, which numbers and pointers are never read again.
        Dropping them keeps the states small, and two paths that differ only in a
        variable nobody looks at any more count as the same. Arrays and structs stay,
        because leaving a key in one is itself a finding."""
        plain, taken = set(), set()
        reads: list[set[str]] = []
        writes: list[set[str]] = []
        for b in self.blocks:
            r, w = set(), set()
            for ins in b.instrs:
                target = ins.dst if isinstance(ins, (Assign, Call)) else ins.var if isinstance(ins, ir.Decl) else None
                if isinstance(ins, ir.Decl) or isinstance(target, Var) and target.name[0] == "$":
                    if target.type.kind in ("int", "ptr"):
                        plain.add(target.obj)
                for e in ir.exprs(ins):
                    if e is not target or not isinstance(e, Var):
                        self._read(e, r, w, taken)
                if isinstance(target, Var):
                    w.add(target.obj)
            tested = b.end.cond if isinstance(b.end, Branch) else b.end.value if isinstance(b.end, Switch) else None
            if tested is not None:
                self._read(tested, r, w, taken)
            reads.append(r)
            writes.append(w)
        plain -= taken
        live = [r & plain for r in reads]
        moving = True
        while moving:
            moving = False
            for b in reversed(self.fn.order):
                now = set(live[b])
                for s in self.blocks[b].successors():
                    now |= live[s] - writes[b]
                if len(now) != len(live[b]):
                    live[b] = now
                    moving = True
        for b in self.blocks:
            b.dead = sorted(plain - live[b.id])
            after = set().union(*(live[s] for s in b.successors()))
            tested = b.end.cond if isinstance(b.end, Branch) else b.end.value if isinstance(b.end, Switch) else None
            for e in [tested] if tested is not None else []:
                after |= {v.obj for v in ir.walk(e) if isinstance(v, Var)}
            for ins in reversed(b.instrs):
                target = ins.dst if isinstance(ins, (Assign, Call)) else None
                if isinstance(target, Var) and target.obj in plain:
                    if isinstance(ins, Assign) and target.obj not in after and target.name[0] != "$":
                        self.fn.unread.add((ins.pos, target.obj))
                    after.discard(target.obj)
                for e in ir.exprs(ins):
                    if e is not target:
                        after |= {v.obj for v in ir.walk(e) if isinstance(v, Var)}

    @staticmethod
    def _read(e, reads: set, written: set, taken: set) -> None:
        for x in ir.walk(e):
            if isinstance(x, Var) and x.obj not in written:
                reads.add(x.obj)
            elif isinstance(x, Addr):
                inner = x.of
                while isinstance(inner, Field) and not inner.arrow:
                    inner = inner.base
                if isinstance(inner, Var):
                    taken.add(inner.obj)

    def pos(self, node: Node) -> Pos:
        if self.pinned:
            return self.pinned
        row, col = node.start_point
        return Pos(self.file, row + 1, col + 1)

    def declare(self, name: str, t: CType) -> Var:
        old = self.scopes[-1].get(name)
        if old is not None and old.type == t and old.obj.startswith(self.fname + "::"):
            return old  # the same variable declared in both arms of an #if
        n = self.names.get(name, 0)
        self.names[name] = n + 1
        obj = f"{self.fname}::{name}" + (f"#{n + 1}" if n else "")
        v = Var(obj, name, type=t)
        self.scopes[-1][name] = v
        return v

    def temp(self, n: Node, t: CType = INT) -> Var:
        self.temps += 1
        source = " ".join(text(n).split())
        return Var(f"{self.fname}::${self.temps}", f"${self.temps}",
                   source if len(source) <= 48 else source[:45] + "...", type=t)

    # Statements

    def statement(self, n: Node) -> None:
        kind = n.type
        if kind == "compound_statement":
            self.scopes.append({})
            self.statements(n.children)
            self.scopes.pop()
        elif kind == "expression_statement":
            if n.named_children:
                self.effect(n.named_children[0])
        elif kind == "declaration":
            self.declaration(n)
        elif kind == "return_statement":
            value = n.named_children[0] if n.named_children else None
            e = self.expr(value) if value is not None and value.type != "comment" else None
            self.emit(Ret(e, self.pos(n)))
            self.cur = self.new_block()
        elif kind == "if_statement":
            self.if_statement(n)
        elif kind in ("while_statement", "do_statement", "for_statement"):
            self.loop(n)
        elif kind == "switch_statement":
            self.switch(n)
        elif kind == "break_statement":
            if self.breaks:
                self.goto(self.blocks[self.breaks[-1]])
            self.cur = self.new_block()
        elif kind == "continue_statement":
            if self.continues:
                self.goto(self.blocks[self.continues[-1]])
            self.cur = self.new_block()
        elif kind == "goto_statement":
            self.goto(self.label(text(n.child_by_field_name("label"))))
            self.cur = self.new_block()
        elif kind == "labeled_statement":
            target = self.label(text(n.child_by_field_name("label")))
            self.goto(target)
            self.cur = target
            self.statements(n.named_children[1:])
        elif kind == "case_statement":
            self.statements(n.named_children)
        elif kind in ("preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef"):
            self.conditional_build(n)
        elif kind in ("preproc_else", "ERROR", "else_clause", "attributed_statement"):
            self.statements(n.children)
        elif kind == "preproc_def" or kind == "preproc_function_def":
            self.project._add_macro(n, self.file)

    def statements(self, nodes) -> None:
        for n in nodes:
            self.statement(n)

    def label(self, name: str) -> Block:
        if name not in self.labels:
            self.labels[name] = self.new_block().id
        return self.blocks[self.labels[name]]

    def conditional_build(self, n: Node) -> None:
        other = n.child_by_field_name("alternative")
        skip = {n.child_by_field_name("condition"), n.child_by_field_name("name"), other}
        body = [c for c in n.children if c not in skip]
        if is_zero_condition(n):
            if other is not None:
                self.statement(other)
            return
        arms = [self.new_block(), self.new_block()]
        after = self.new_block()
        if not self.closed(self.cur) and self.cur.end is None:
            self.cur.end = Either([b.id for b in arms])
        self.cur = arms[0]
        self.statements(body)
        self.goto(after)
        self.cur = arms[1]
        if other is not None:
            self.statement(other)
        self.goto(after)
        self.cur = after

    def if_statement(self, n: Node) -> None:
        then, other, after = self.new_block(), self.new_block(), self.new_block()
        self.condition(n.child_by_field_name("condition"), then, other)
        self.cur = then
        self.statement(n.child_by_field_name("consequence"))
        self.goto(after)
        self.cur = other
        alt = n.child_by_field_name("alternative")
        if alt is not None:
            self.statement(alt)
        self.goto(after)
        self.cur = after

    def loop(self, n: Node) -> None:
        self.scopes.append({})
        init = n.child_by_field_name("initializer")
        if init is not None:
            if init.type == "declaration":
                self.declaration(init)
            else:
                self.effect(init)
        head, body, step, after = (self.new_block() for _ in range(4))
        cond = n.child_by_field_name("condition")
        self.goto(body if n.type == "do_statement" else head)
        self.cur = head
        if cond is not None:
            self.condition(cond, body, after)
        else:
            self.goto(body)
        self.breaks.append(after.id)
        self.continues.append(step.id)
        self.cur = body
        self.statement(n.child_by_field_name("body"))
        self.goto(step)
        self.cur = step
        update = n.child_by_field_name("update")
        if update is not None:
            self.effect(update)
        self.goto(head)
        self.breaks.pop()
        self.continues.pop()
        self.cur = after
        self.scopes.pop()

    def switch(self, n: Node) -> None:
        value = self.expr(n.child_by_field_name("condition"))
        after = self.new_block()
        end = Switch(value, [], self.pos(n))
        if self.cur.end is None:
            self.cur.end = end
        self.breaks.append(after.id)
        self.scopes.append({})
        self.cur = self.new_block()  # code before the first case is unreachable
        has_default = False
        for child in self.flatten(n.child_by_field_name("body")):
            if child.type != "case_statement":
                self.statement(child)
                continue
            target = self.new_block()
            self.goto(target)
            self.cur = target
            label = child.child_by_field_name("value")
            has_default |= label is None
            end.cases.append((self.expr(label) if label is not None else None, target.id))
            self.statements(c for c in child.named_children if c != label)
        self.goto(after)
        if not has_default:
            end.cases.append((None, after.id))
        self.scopes.pop()
        self.breaks.pop()
        self.cur = after

    def flatten(self, body: Node):
        # `#ifdef` around a case label: treat every arm as present.
        for c in body.named_children:
            if c.type.startswith("preproc_") and c.type not in ("preproc_def", "preproc_function_def"):
                yield from self.flatten(c)
            else:
                yield c

    def declaration(self, n: Node) -> None:
        base = self.project.base_type(n, self.file)
        static = self.project._has_storage(n, "static")
        for decl in n.children_by_field_name("declarator"):
            value = None
            if decl.type == "init_declarator":
                value = decl.child_by_field_name("value")
                decl = decl.child_by_field_name("declarator")
            name, t = self.project.declarator(decl, base, self.file)
            if not name or t.kind == "func":
                continue
            init = self.initializer(value, t) if value is not None else None
            if t.kind == "array" and t.count is None and init is not None:
                n_items = len(init.items) if isinstance(init, Init) else \
                    len(init.text) + 1 if isinstance(init, Str) else None
                t = CType("array", inner=t.inner, count=n_items)
            v = self.declare(name, t)
            name_pos = self.pos(decl)
            if static:
                # Keeps its value between calls, so it is a global with a private name.
                obj = f"{self.file}::{self.fname}.{name}"
                v = Var(obj, name, type=t)
                self.scopes[-1][name] = v
                self.static_locals.setdefault(obj, (v, init, self.pos(n)))
                continue
            self.emit(Decl(v, name_pos))
            if init is not None:
                self.emit(Assign(v, init, self.pos(n)))

    def lower_global(self, g) -> Expr:
        self.file, self.fname, self.scopes = g.file, "<init>", [{}]
        self.pinned, self.expanding, self.temps = None, [], 0
        self.blocks, self.names = [], {}
        self.cur = self.new_block()
        return self.initializer(g.init, g.type)

    def initializer(self, n: Node, t: CType) -> Expr:
        if n.type == "identifier":
            m = self.project.macro(text(n), self.file)
            if m and m.params is None and m.body.startswith("{"):
                root = self.snippet(f"int x[] = {m.body};")
                if root is not None:
                    n = root.children[0].child_by_field_name("declarator").child_by_field_name("value")
        if n.type != "initializer_list":
            return self.expr(n)
        items = []
        for c in n.named_children:
            if c.type == "comment":
                continue
            where = None
            if c.type == "initializer_pair":
                d = c.child_by_field_name("designator")
                if d is not None and d.type == "field_designator":
                    where = text(d.named_children[0])
                c = c.child_by_field_name("value")
            elem = UNKNOWN
            if t.kind == "array":
                elem = t.inner
            elif t.kind == "struct":
                s = self.project.layout.structs.get(t.tag)
                if where is None and s and len(items) < len(s.fields):
                    where = s.fields[len(items)][0]
                if where:
                    elem = self.project.layout.field(t, where)
            items.append((where, self.initializer(c, elem)))
        return Init(tuple(items), type=t)

    # Conditions become control flow, so `a && b` and `a || b` get their own edges.

    def condition(self, n: Node | None, yes: Block, no: Block) -> None:
        if n is None:
            self.goto(no)
            return
        if n.type == "parenthesized_expression" and len(n.named_children) == 1:
            return self.condition(n.named_children[0], yes, no)
        if n.type == "unary_expression" and text(n.child_by_field_name("operator")) == "!":
            return self.condition(n.child_by_field_name("argument"), no, yes)
        if n.type == "binary_expression":
            op = text(n.child_by_field_name("operator"))
            if op in ("&&", "||"):
                mid = self.new_block()
                first = (mid, no) if op == "&&" else (yes, mid)
                self.condition(n.child_by_field_name("left"), *first)
                self.cur = mid
                return self.condition(n.child_by_field_name("right"), yes, no)
            if op in COMPARE:
                a, b = self.expr(n.child_by_field_name("left")), self.expr(n.child_by_field_name("right"))
                return self.branch_on(self.binary(op, a, b), n, yes, no)
        expanded = self.macro_expression(n) if n.type == "call_expression" else None
        if expanded is not None:
            node, m, outer = expanded
            self.enter(m, outer)
            self.condition(node, yes, no)
            self.leave(outer)
            return
        self.branch_on(self.expr(n), n, yes, no)

    def branch_on(self, e: Expr, n: Node, yes: Block, no: Block) -> None:
        if isinstance(e, Const) and e.value < OPAQUE:
            self.goto(yes if e.value else no)
        elif self.cur.end is None and not self.closed(self.cur):
            self.cur.end = Branch(e, yes.id, no.id, self.pos(n))

    # Expressions

    def effect(self, n: Node) -> None:
        """An expression whose value nobody uses."""
        while n.type == "parenthesized_expression" and n.named_children:
            n = n.named_children[0]
        if n.type == "cast_expression":  # (void)f();
            return self.effect(n.child_by_field_name("value"))
        if n.type == "comma_expression":
            self.effect(n.child_by_field_name("left"))
            return self.effect(n.child_by_field_name("right"))
        if n.type == "call_expression":
            if self.assertion(n) or self.macro_statement(n):
                return
            self.call(n, discarded=True)
            return
        if n.type == "identifier":
            m = self.project.macro(text(n), self.file)
            if m and m.params is None and m.body and m.name not in self.expanding:
                return self.expand_statements(m, m.body, self.pos(n))
        self.expr(n, unused=True)

    def assertion(self, n: Node) -> bool:
        if text(n.child_by_field_name("function")) not in self.asserts:
            return False
        args = n.child_by_field_name("arguments").named_children
        if not args:
            return False
        ok, stop = self.new_block(), self.new_block()
        self.condition(args[0], ok, stop)
        self.cur = ok
        return True

    def expr(self, n: Node, unused: bool = False) -> Expr:
        kind = n.type
        method = getattr(self, "x_" + kind, None)
        if method is not None:
            return method(n, unused) if kind == "update_expression" else method(n)
        for c in n.named_children:
            if c.type != "comment":
                self.expr(c)
        return Const(OPAQUE + 1, "?", type=UNKNOWN)

    def x_number_literal(self, n: Node) -> Expr:
        s = text(n)
        v = parse_number(s)
        if v is None:
            return opaque(s)
        t = U32 if "u" in s.lower().lstrip("0x") or v > 0x7FFFFFFF else INT
        return Const(v, type=t)

    def x_char_literal(self, n: Node) -> Expr:
        return Const(parse_char(text(n)), type=INT)

    def x_string_literal(self, n: Node) -> Expr:
        return Str(parse_string(text(n)[text(n).find('"') + 1:-1]), type=CType("ptr", inner=CHAR))

    def x_concatenated_string(self, n: Node) -> Expr:
        parts = [self.expr(c) for c in n.named_children if c.type == "string_literal"]
        return Str("".join(p.text for p in parts), type=CType("ptr", inner=CHAR))

    def x_true(self, n: Node) -> Expr:
        return Const(1, type=INT)

    def x_false(self, n: Node) -> Expr:
        return Const(0, type=INT)

    def x_null(self, n: Node) -> Expr:
        return Const(0, type=CType("ptr", inner=VOID))

    def x_parenthesized_expression(self, n: Node) -> Expr:
        inner = [c for c in n.named_children if c.type != "comment"]
        return self.expr(inner[0]) if inner else ir.ZERO

    def x_identifier(self, n: Node) -> Expr:
        name = text(n)
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        m = self.project.macro(name, self.file)
        if m and m.params is None and name not in self.expanding:
            return self.expand_constant(m)
        if name in self.project.enums:
            v = self.project.enums[name]
            return opaque(name) if v is None else Const(v, name, type=INT)
        g = self.project.global_(name, self.file)
        if g:
            return Var(g.obj, name, type=g.type)
        if name in self.project.functions:
            return FuncRef(name, type=CType("func"))
        if re.fullmatch(r"_*[A-Z][A-Z0-9_]*", name):
            return opaque(name)
        return Var(f"::{name}", name, type=UNKNOWN)

    def expand_constant(self, m) -> Expr:
        if not m.body:
            return opaque(m.name)
        if m.name in ("NULL",):
            return Const(0, type=CType("ptr", inner=VOID))
        root = self.snippet(f"int x = {m.body};") if len(self.expanding) < MAX_MACRO_DEPTH else None
        value = None
        if root is not None and root.children[0].type == "declaration":
            d = root.children[0].child_by_field_name("declarator")
            value = d.child_by_field_name("value") if d is not None else None
        if value is None or value.type == "initializer_list":
            return opaque(m.name)
        outer = self.pinned
        self.enter(m, outer or Pos(self.file, 0, 0))
        e = self.expr(value)
        self.leave(outer)
        return self.rename(e, m.name)

    def rename(self, e: Expr, name: str) -> Expr:
        if isinstance(e, Const):
            return Const(e.value, name, type=e.type)
        if isinstance(e, Cast):
            return Cast(self.rename(e.a, name), type=e.type)
        if isinstance(e, Bin):
            a, b = self.rename(e.a, name), self.rename(e.b, name)
            if isinstance(a, Const) and isinstance(b, Const) and max(a.value, b.value) < OPAQUE:
                v = fold_binary(e.op, a.value, b.value)
                return e if v is None else Const(v, name, type=e.type)
        return e

    def x_sizeof_expression(self, n: Node) -> Expr:
        t = None
        value = n.child_by_field_name("value")
        inner = value
        while inner is not None and inner.type == "parenthesized_expression" and inner.named_children:
            inner = inner.named_children[0]
        if inner is not None and not (inner.type == "identifier" and text(inner) in self.project.typedefs):
            saved, self.cur = self.cur, Block(-1)  # operand is not evaluated
            t = self.expr(inner).type
            self.cur = saved
        else:
            t = self.project.sizeof_type(n, self.file)
        size = self.project.layout.size(t) if t is not None else None
        label = " ".join(text(n).split())
        if size is None:
            return Const(OPAQUE + zlib.crc32(label.encode()), label, type=U32)
        return Const(size, label, type=U32)

    def x_offsetof_expression(self, n: Node) -> Expr:
        t = self.project.type_descriptor(n.child_by_field_name("type"), self.file)
        at = self.project.layout.offset(t, text(n.child_by_field_name("member"))) if t.kind == "struct" \
            and not any(c.type == "ERROR" for c in n.children) else None
        return opaque(text(n)) if at is None else Const(at, " ".join(text(n).split()), type=U32)

    def x_alignof_expression(self, n: Node) -> Expr:
        return opaque(text(n))

    def x_cast_expression(self, n: Node) -> Expr:
        t = self.project.type_descriptor(n.child_by_field_name("type"), self.file)
        return Cast(self.expr(n.child_by_field_name("value")), type=t)

    def x_compound_literal_expression(self, n: Node) -> Expr:
        t = self.project.type_descriptor(n.child_by_field_name("type"), self.file)
        init = self.initializer(n.child_by_field_name("value"), t)
        if t.kind == "array" and t.count is None and isinstance(init, Init):
            t = CType("array", inner=t.inner, count=len(init.items))
        v = self.temp(n, t)
        self.emit(Assign(v, init, self.pos(n)))
        return v

    def x_field_expression(self, n: Node) -> Expr:
        base = self.expr(n.child_by_field_name("argument"))
        name = text(n.child_by_field_name("field"))
        arrow = text(n.child_by_field_name("operator")) == "->"
        t = base.type.inner if arrow and base.type.is_pointer else base.type
        return Field(base, name, arrow, type=self.project.layout.field(t, name) if t else UNKNOWN)

    def x_subscript_expression(self, n: Node) -> Expr:
        base = self.expr(n.child_by_field_name("argument"))
        index = self.expr(n.child_by_field_name("index"))
        t = base.type.inner if base.type.is_pointer else UNKNOWN
        return Deref(base, index, type=t or UNKNOWN)

    def x_pointer_expression(self, n: Node) -> Expr:
        arg = self.expr(n.child_by_field_name("argument"))
        if text(n.child_by_field_name("operator")) == "&":
            if isinstance(arg, Deref) and arg.index is None:
                return arg.ptr
            if isinstance(arg, Deref):
                return Bin("+", arg.ptr, arg.index, type=binary_type("+", arg.ptr.type, INT))
            if isinstance(arg, FuncRef):
                return arg
            return Addr(arg, type=CType("ptr", inner=arg.type))
        if isinstance(arg, Addr):
            return arg.of
        if isinstance(arg, FuncRef):
            return arg
        return Deref(arg, type=(arg.type.inner if arg.type.is_pointer else None) or UNKNOWN)

    def x_unary_expression(self, n: Node) -> Expr:
        op = text(n.child_by_field_name("operator"))
        a = self.expr(n.child_by_field_name("argument"))
        if isinstance(a, Const) and a.value < OPAQUE:
            return Const(fold_unary(op, a.value), type=INT if op == "!" else a.type)
        return Un(op, a, type=INT if op == "!" else a.type)

    def x_binary_expression(self, n: Node) -> Expr:
        op = text(n.child_by_field_name("operator"))
        if op in ("&&", "||") or op in ("<", ">", "<=", ">="):
            # Going through a branch lets `return version > installed;` tell the
            # caller what was true, not just 0 or 1.
            return self.materialize(n)
        a = self.expr(n.child_by_field_name("left"))
        b = self.expr(n.child_by_field_name("right"))
        return self.binary(op, a, b)

    def binary(self, op: str, a: Expr, b: Expr) -> Expr:
        t = binary_type(op, a.type, b.type)
        if isinstance(a, Const) and isinstance(b, Const) and max(a.value, b.value) < OPAQUE \
                and not ir.names_an_address(a) and not ir.names_an_address(b):
            v = fold_binary(op, a.value, b.value)
            if v is not None:
                return Const(v, type=t)
        return Bin(op, a, b, type=t)

    def materialize(self, n: Node) -> Expr:
        """A condition used as a value: 1 on one edge, 0 on the other."""
        yes, no, after = self.new_block(), self.new_block(), self.new_block()
        t = self.temp(n)
        self.condition(n, yes, no)
        for block, value in ((yes, 1), (no, 0)):
            self.cur = block
            self.emit(Assign(t, Const(value, type=INT), self.pos(n)))
            self.goto(after)
        self.cur = after
        return t

    def _smaller_of(self, n: Node) -> Expr | None:
        """`a < b ? a : b`, usually from a MIN macro."""
        def bare(x):
            while x is not None and x.type == "parenthesized_expression":
                x = x.named_children[0]
            return x
        c, yes, no = (bare(n.child_by_field_name(f)) for f in ("condition", "consequence", "alternative"))
        if c is None or yes is None or no is None or c.type != "binary_expression":
            return None
        op = text(c.child_by_field_name("operator"))
        one, two = bare(c.child_by_field_name("left")), bare(c.child_by_field_name("right"))
        same = ["".join(text(x).split()) for x in (one, two, yes, no)]
        if op in (">", ">="):
            same[:2] = same[1::-1]
            one, two = two, one
        if op not in ("<", "<=", ">", ">=") or same[:2] != same[2:]:
            return None
        a, b = self.expr(one), self.expr(two)
        return Bin("min", a, b, type=binary_type("+", a.type, b.type))

    def x_conditional_expression(self, n: Node) -> Expr:
        smaller = self._smaller_of(n)
        if smaller is not None:
            return smaller
        yes, no, after = self.new_block(), self.new_block(), self.new_block()
        self.condition(n.child_by_field_name("condition"), yes, no)
        self.cur = yes
        a_node = n.child_by_field_name("consequence")
        a = self.expr(a_node) if a_node is not None else ir.ZERO
        end_a = self.cur
        self.cur = no
        b = self.expr(n.child_by_field_name("alternative"))
        t = self.temp(n, a.type if a.type.is_pointer else binary_type("+", a.type, b.type))
        self.emit(Assign(t, b, self.pos(n)))
        self.goto(after)
        self.cur = end_a
        self.emit(Assign(t, a, self.pos(n)))
        self.goto(after)
        self.cur = after
        return t

    def x_comma_expression(self, n: Node) -> Expr:
        self.effect(n.child_by_field_name("left"))
        return self.expr(n.child_by_field_name("right"))

    def x_assignment_expression(self, n: Node) -> Expr:
        op = text(n.child_by_field_name("operator"))
        src = self.expr(n.child_by_field_name("right"))
        dst = self.expr(n.child_by_field_name("left"))
        if op != "=":
            src = self.binary(op[:-1], dst, src)
        self.assign(dst, src, n)
        return dst

    def x_update_expression(self, n: Node, unused: bool = False) -> Expr:
        dst = self.expr(n.child_by_field_name("argument"))
        op = "+" if "++" in text(n.child_by_field_name("operator")) else "-"
        postfix = n.children[0].type not in ("++", "--")
        old = dst
        if postfix and not unused:
            old = self.temp(n, dst.type)
            self.emit(Assign(old, dst, self.pos(n)))
        self.assign(dst, self.binary(op, dst, Const(1, type=INT)), n)
        return old

    def assign(self, dst: Expr, src: Expr, n: Node) -> None:
        if isinstance(dst, Var) and dst in self.fn.params:
            self.fn.params_assigned.add(dst.obj)
        self.emit(Assign(dst, src, self.pos(n)))

    def x_gnu_asm_expression(self, n: Node) -> Expr:
        self.fn.has_asm = True
        operands = []
        for part in ("input_operands",):
            node = n.child_by_field_name(part)
            for op in node.named_children if node is not None else ():
                v = op.child_by_field_name("value")
                if v is not None:
                    operands.append(self.expr(v))
        code = text(n.child_by_field_name("assembly_code"))
        self.emit(Call(None, "__asm__", None, [Str(code, type=CType("ptr", inner=CHAR)), *operands], self.pos(n)))
        return ir.ZERO

    def x_call_expression(self, n: Node) -> Expr:
        expanded = self.macro_expression(n)
        if expanded is not None:
            node, m, outer = expanded
            self.enter(m, outer)
            e = self.expr(node)
            self.leave(outer)
            return e
        return self.call(n, discarded=False)

    def call(self, n: Node, discarded: bool) -> Expr:
        fn = n.child_by_field_name("function")
        args = [self.expr(a) for a in n.child_by_field_name("arguments").named_children
                if a.type != "comment"]
        name, target = "", None
        while fn.type == "parenthesized_expression" and len(fn.named_children) == 1:
            fn = fn.named_children[0]
        if fn.type == "identifier" and not any(text(fn) in s for s in self.scopes):
            name = self.resolve_alias(text(fn))
            g = self.project.global_(name, self.file)
            if g and name not in self.project.functions:
                target = Var(g.obj, name, type=g.type)
        else:
            target = self.expr(fn)
            if isinstance(target, FuncRef):
                name, target = target.name, None
            elif isinstance(target, Field):
                name = target.name
        d = self.project.function(name, self.file) if name and target is None else None
        ret = UNKNOWN
        if d is not None:
            self.fn.callees.add(name)
            ret = self.project.base_type(d.node, d.file)
            if d.node.child_by_field_name("declarator").type == "pointer_declarator":
                ret = CType("ptr", inner=ret)
        dst = self.temp(n, ret)
        self.emit(Call(dst, name, target, args, self.pos(n), discarded))
        return dst

    def resolve_alias(self, name: str) -> str:
        for _ in range(4):
            m = self.project.macro(name, self.file)
            if not m or m.params is not None or not re.fullmatch(r"[A-Za-z_]\w*", m.body) or m.body == name:
                break
            name = m.body
        return name

    # Macros. A call to a function-like macro is replaced by its body with the
    # argument text put in, the way the preprocessor would, then parsed again.

    def snippet(self, code: str) -> Node | None:
        if code not in self.snippets:
            self.snippets[code] = parse_snippet(code)
        return self.snippets[code]

    def enter(self, m, where: Pos) -> None:
        self.expanding.append(m.name)
        self.pinned = where

    def leave(self, outer: Pos | None) -> None:
        self.expanding.pop()
        self.pinned = outer if self.expanding else None

    def substitute(self, n: Node):
        fn = n.child_by_field_name("function")
        if fn.type != "identifier":
            return None
        name = text(fn)
        m = self.project.macro(name, self.file)
        if (m is None or m.params is None or not m.body or name in self.expanding or "##" in m.body
                or len(self.expanding) >= MAX_MACRO_DEPTH or self.keep_macro(name)
                or name in self.project.functions):
            return None
        args = [text(a) for a in n.child_by_field_name("arguments").named_children if a.type != "comment"]
        table = dict(zip(m.params, args))
        if m.params and m.params[-1] == "...":
            table["__VA_ARGS__"] = ", ".join(args[len(m.params) - 1:]) or "0"
        body = re.sub(r"[A-Za-z_]\w*", lambda w: table.get(w.group(0), w.group(0)), m.body)
        return m, body

    def macro_expression(self, n: Node):
        found = self.substitute(n)
        if found is None:
            return None
        m, body = found
        root = self.snippet(f"int x = {body};")
        if root is None or root.children[0].type != "declaration":
            return None
        d = root.children[0].child_by_field_name("declarator")
        value = d.child_by_field_name("value") if d is not None and d.type == "init_declarator" else None
        if value is None:
            return None
        return value, m, self.pos(n)

    def macro_statement(self, n: Node) -> bool:
        found = self.substitute(n)
        if found is None:
            return False
        m, body = found
        return self.expand_statements(m, body, self.pos(n)) is not False

    def expand_statements(self, m, body: str, where: Pos):
        root = self.snippet("void f(void) { %s; }" % body.rstrip(";"))
        if root is None:
            return False
        outer = self.pinned
        self.enter(m, where)
        self.statement(root.children[0].child_by_field_name("body"))
        self.leave(outer)

"""Reads a source tree and builds the symbol tables shared by every file.

Nothing is preprocessed. Firmware trees rarely build outside their own
toolchain, so includes are not followed; every .c and .h under the given paths
is parsed and names are looked up in the same file first, then anywhere.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

import tree_sitter_c
from tree_sitter import Language, Node, Parser

from .ctype import INT, UNKNOWN, CType, Layout, Struct, named_type

PARSER = Parser(Language(tree_sitter_c.language()))
CONTAINERS = {
    "translation_unit", "preproc_ifdef", "preproc_if", "preproc_else", "preproc_elif",
    "preproc_elifdef", "linkage_specification", "declaration_list", "ERROR",
}
# Macros that expand to nothing useful but stop the grammar from seeing a declaration.
NOISE = re.compile(
    rb"\b(__packed|__weak|__WEAK|__STATIC_INLINE|__STATIC_FORCEINLINE|WOLFSSL_API|WOLFSSL_LOCAL"
    rb"|__ramfunc|RAMFUNCTION|IRAM_ATTR|MBEDTLS_CHECK_RETURN_CRITICAL|PACKED|__IO|__IM|__OM|__IOM)\b"
)
ATTRIBUTE = re.compile(rb"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)")
NOISE_WITH = {b"__STATIC_INLINE": b"static", b"__STATIC_FORCEINLINE": b"static",
              b"__IO": b"volatile", b"__IM": b"volatile", b"__OM": b"volatile", b"__IOM": b"volatile"}


@dataclass
class Macro:
    name: str
    params: list[str] | None
    body: str
    file: str


@dataclass
class Global:
    name: str
    obj: str
    type: CType
    init: Node | None
    file: str
    const: bool


@dataclass
class FuncDef:
    name: str
    file: str
    node: Node
    static: bool


def text(node: Node | None) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def parse_snippet(code: str) -> Node | None:
    root = PARSER.parse(code.encode()).root_node
    return None if root.has_error else root


def is_zero_condition(node: Node) -> bool:
    return node.type == "preproc_if" and text(node.child_by_field_name("condition")).strip() == "0"


def _blank_noise(data: bytes) -> bytes:
    # Same length out as in, so line and column numbers survive.
    def sub(m: re.Match) -> bytes:
        word = m.group(1)
        return NOISE_WITH.get(word, b"").ljust(len(word))[:len(word)]

    def attribute(m: re.Match) -> bytes:
        keep = b"packed" in m.group(0)
        return m.group(0) if keep else re.sub(rb"[^\n]", b" ", m.group(0))
    return ATTRIBUTE.sub(attribute, NOISE.sub(sub, data))


# Libraries that projects carry a copy of. What their public functions do is in
# apis.toml, so their own source has nothing to add except time and other people's
# findings. Headers are still read, for the types, macros and sizes.
LIBRARIES = re.compile(r"(wolfssl|wolfcrypt|mbedtls|tf-psa-crypto|tinycrypt|bearssl|monocypher|libsodium|micro-?ecc|"
                       r"libtomcrypt|tweetnacl|cmsis|tivaware|freertos|freertos-kernel|lwip|stm32\w+_hal_driver)"
                       r"([-_. ]?v?\d[\w.\-]*|-(?:master|main|stable))?", re.I)


def _library(path: Path) -> str | None:
    """The library a file belongs to, going by the folders between it and what was asked for."""
    for part in (*path.parts[:-1], path.stem):
        m = LIBRARIES.fullmatch(part)
        if m:
            return m.group(1)
    return None


class Project:
    def __init__(self, paths: list[Path], exclude: list[str] = (), root: Path | None = None,
                 bundled: bool = True):
        self.root = (root or Path.cwd()).resolve()
        self.layout = Layout()
        self.macros: dict[str, list[Macro]] = {}
        self.typedefs: dict[str, CType] = {}
        self.struct_names: dict[str, str] = {}  # tag -> typedef name, which is what people read
        self.enums: dict[str, int | None] = {}
        self.globals: dict[str, list[Global]] = {}
        self.functions: dict[str, list[FuncDef]] = {}
        self.formats: dict[str, int] = {}  # name -> position of the format, for printf-like functions
        self.lines: dict[str, list[str]] = {}
        self.line_count = 0
        self.parse_errors: dict[str, int] = {}
        self.left_out: dict[str, int] = {}  # source files skipped, by library
        self._bundled = bundled
        self._types_only: set[str] = set()  # headers of those libraries
        self._anon = 0
        self._trees = []
        for path in self._collect(paths, exclude):
            self._load(path)

    def _collect(self, paths, exclude):
        found = []
        for p in paths:
            p = Path(p)
            candidates = [p] if p.is_file() else sorted(
                q for q in p.rglob("*") if q.suffix in (".c", ".h") and q.is_file())
            for q in candidates:
                rel = self.relative(q)
                if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch("/" + rel, pat) for pat in exclude):
                    continue
                library = None if self._bundled or p == q else _library(q.relative_to(p))
                if library and q.suffix == ".h":
                    self._types_only.add(rel)
                elif library:
                    self.left_out[library] = self.left_out.get(library, 0) + 1
                    continue
                found.append(q)
        # Headers first, so that types and macros exist before the code that uses them.
        return sorted(dict.fromkeys(found), key=lambda q: (q.suffix != ".h", str(q)))

    def relative(self, path: Path) -> str:
        path = Path(path).resolve()
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()

    def _load(self, path: Path) -> None:
        name = self.relative(path)
        raw = path.read_bytes()
        if b"\0" in raw[:4096]:
            return
        source = raw.decode("utf-8", "replace")
        self.lines[name] = source.splitlines()
        self.line_count += len(self.lines[name])
        tree = PARSER.parse(_blank_noise(source.encode()))
        self._trees.append(tree)
        self._scan(tree.root_node, name)

    def _scan(self, node: Node, file: str) -> None:
        for child in node.children:
            kind = child.type
            if kind == "ERROR":
                self.parse_errors[file] = self.parse_errors.get(file, 0) + 1
            if kind in ("preproc_def", "preproc_function_def"):
                self._add_macro(child, file)
            elif kind in ("function_definition", "declaration") and file in self._types_only:
                continue
            elif kind == "function_definition":
                self._add_function(child, file)
            elif kind == "type_definition":
                self._add_typedef(child, file)
            elif kind == "declaration":
                self._add_globals(child, file)
            elif kind in ("struct_specifier", "union_specifier", "enum_specifier"):
                self.type_of_specifier(child, file)
            elif kind in CONTAINERS:
                if is_zero_condition(child):
                    other = child.child_by_field_name("alternative")
                    if other is not None:
                        self._scan(other, file)
                    continue
                self._scan(child, file)

    def _add_macro(self, node: Node, file: str) -> None:
        name = text(node.child_by_field_name("name"))
        value = node.child_by_field_name("value")
        body = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text(value).replace("\\\n", " "), flags=re.S).strip()
        params = node.child_by_field_name("parameters")
        names = None
        if params is not None:
            names = [text(c) for c in params.children if c.type in ("identifier", "...")]
        self.macros.setdefault(name, []).append(Macro(name, names, body, file))

    def macro(self, name: str, file: str) -> Macro | None:
        options = self.macros.get(name)
        if not options:
            return None
        for m in options:
            if m.file == file:
                return m
        return next((m for m in options if m.body), options[0])

    def _add_function(self, node: Node, file: str) -> None:
        name, _ = self.declarator(node.child_by_field_name("declarator"), INT, file)
        self._note_format(name, node.child_by_field_name("declarator"), file)
        if name:
            self.functions.setdefault(name, []).append(
                FuncDef(name, file, node, self._has_storage(node, "static")))

    def _note_format(self, name: str, node: Node | None, file: str) -> None:
        """void log_line(int level, const char *fmt, ...) takes a format just before the dots."""
        while node is not None and node.type != "function_declarator":
            node = node.child_by_field_name("declarator")
        plist = node.child_by_field_name("parameters") if node is not None else None
        if plist is None or plist.child_count < 5 or plist.children[-2].type not in ("variadic_parameter", "..."):
            return
        named = [p for p in plist.children if p.type == "parameter_declaration"]
        t = self.declarator(named[-1].child_by_field_name("declarator"), self.base_type(named[-1], file), file)[1]
        if t.kind == "ptr" and t.inner.kind == "int" and t.inner.bits == 8:
            self.formats[name] = len(named) - 1

    def function(self, name: str, file: str) -> FuncDef | None:
        options = self.functions.get(name)
        if not options:
            return None
        for f in options:
            if f.file == file:
                return f
        # A `static inline` in a header is there for whoever includes it.
        return next((f for f in options if not f.static or f.file.endswith(".h")), None)

    @staticmethod
    def _has_storage(node: Node, word: str) -> bool:
        return any(c.type == "storage_class_specifier" and text(c) == word for c in node.children)

    @staticmethod
    def _qualified(node: Node, word: str) -> bool:
        return any(c.type == "type_qualifier" and text(c) == word for c in node.children)

    def _add_typedef(self, node: Node, file: str) -> None:
        base = self.base_type(node, file)
        for decl in node.children_by_field_name("declarator"):
            name, t = self.declarator(decl, base, file)
            if name and t.kind != "unknown":
                self.typedefs[name] = t
                if t.kind == "struct":
                    self.struct_names.setdefault(t.tag, name)

    def _add_globals(self, node: Node, file: str) -> None:
        base = self.base_type(node, file)
        for decl in node.children_by_field_name("declarator"):
            if decl.type in ("function_declarator", "pointer_declarator"):
                self._note_format(self.declarator(decl, base, file)[0], decl, file)
        if self._has_storage(node, "extern"):
            return
        static = self._has_storage(node, "static")
        for decl in node.children_by_field_name("declarator"):
            init = None
            if decl.type == "init_declarator":
                init = decl.child_by_field_name("value")
                decl = decl.child_by_field_name("declarator")
            name, t = self.declarator(decl, base, file)
            if not name or t.kind == "func":
                continue
            obj = f"{file}::{name}" if static else f"::{name}"
            const = t.const or (t.kind == "array" and t.inner.const)
            g = Global(name, obj, t, init, file, const)
            options = self.globals.setdefault(name, [])
            same = next((o for o in options if o.obj == obj), None)
            if same is None:
                options.append(g)
            elif init is not None:
                options[options.index(same)] = g

    def global_(self, name: str, file: str) -> Global | None:
        options = self.globals.get(name)
        if not options:
            return None
        for g in options:
            if g.file == file:
                return g
        return next((g for g in options if g.obj.startswith("::")), None)

    # Types

    def base_type(self, node: Node, file: str) -> CType:
        spec = node.child_by_field_name("type")
        t = self.type_of_specifier(spec, file) if spec is not None else INT
        const, volatile = self._qualified(node, "const"), self._qualified(node, "volatile")
        if const or volatile:
            t = CType(t.kind, t.bits, t.signed, t.tag, t.inner, t.count,
                      const or t.const, volatile or t.volatile)
        return t

    def type_of_specifier(self, spec: Node, file: str) -> CType:
        kind = spec.type
        if kind in ("primitive_type", "sized_type_specifier"):
            return named_type(" ".join(text(spec).split())) or UNKNOWN
        if kind == "type_identifier":
            name = text(spec)
            if name in self.typedefs:
                return self.typedefs[name]
            m = self.macro(name, file)
            if m and m.params is None and m.body and m.body != name:
                return self.typedefs.get(m.body) or named_type(m.body) or UNKNOWN
            return named_type(name) or UNKNOWN
        if kind in ("struct_specifier", "union_specifier"):
            tag = text(spec.child_by_field_name("name"))
            if not tag:
                self._anon += 1
                tag = f"<anon{self._anon}>"
            body = spec.child_by_field_name("body")
            if body is not None:
                self._add_struct(tag, spec, body, file)
            return CType("struct", tag=tag)
        if kind == "enum_specifier":
            body = spec.child_by_field_name("body")
            if body is not None:
                self._add_enum(body, file)
            return INT
        return UNKNOWN

    def _add_struct(self, tag: str, spec: Node, body: Node, file: str) -> None:
        s = Struct(packed="packed" in "".join(
            text(c) for c in spec.children if c.type == "attribute_specifier"),
            union=spec.type == "union_specifier")
        self._struct_fields(body, s, file)
        old = self.layout.structs.get(tag)
        if old is None or len(s.fields) >= len(old.fields):
            self.layout.structs[tag] = s

    def _struct_fields(self, body: Node, s: Struct, file: str) -> None:
        for child in body.children:
            if child.type == "field_declaration":
                base = self.base_type(child, file)
                decls = child.children_by_field_name("declarator")
                if not decls and base.kind == "struct":
                    s.fields.append((f"<anon:{base.tag}>", base))
                for decl in decls:
                    name, t = self.declarator(decl, base, file)
                    if name:
                        s.fields.append((name, t))
            elif child.type in CONTAINERS:
                self._struct_fields(child, s, file)

    def _add_enum(self, body: Node, file: str) -> None:
        value: int | None = -1
        for child in body.children:
            if child.type != "enumerator":
                continue
            explicit = child.child_by_field_name("value")
            if explicit is not None:
                value = self.const_eval(explicit, file)
            elif value is not None:
                value += 1
            self.enums[text(child.child_by_field_name("name"))] = value

    def declarator(self, node: Node | None, base: CType, file: str) -> tuple[str, CType]:
        """Name and full type for a declarator wrapped around a base type."""
        if node is None:
            return "", base
        kind = node.type
        if kind in ("identifier", "field_identifier", "type_identifier", "primitive_type"):
            return text(node), base
        inner = node.child_by_field_name("declarator")
        if kind in ("pointer_declarator", "abstract_pointer_declarator"):
            t = CType("ptr", inner=base, const=self._qualified(node, "const"),
                      volatile=self._qualified(node, "volatile"))
            return self.declarator(inner, t, file)
        if kind in ("array_declarator", "abstract_array_declarator"):
            size = node.child_by_field_name("size")
            count = self.const_eval(size, file) if size is not None else None
            return self.declarator(inner, CType("array", inner=base, count=count), file)
        if kind in ("function_declarator", "abstract_function_declarator"):
            return self.declarator(inner, CType("func", inner=base), file)
        if kind == "init_declarator":
            return self.declarator(inner, base, file)
        if inner is None:
            inner = next((c for c in node.children if "declarator" in c.type
                          or c.type in ("identifier", "field_identifier")), None)
        return self.declarator(inner, base, file)

    def type_descriptor(self, node: Node, file: str) -> CType:
        base = self.base_type(node, file)
        return self.declarator(node.child_by_field_name("declarator"), base, file)[1]

    # Constant expressions needed before any function is lowered: array sizes, enum values.

    def const_eval(self, node: Node | None, file: str, depth: int = 0) -> int | None:
        if node is None or depth > 12:
            return None
        kind = node.type
        if kind == "number_literal":
            return parse_number(text(node))
        if kind == "char_literal":
            return parse_char(text(node))
        if kind in ("true", "false"):
            return int(kind == "true")
        if kind == "parenthesized_expression":
            return self.const_eval(node.named_children[0], file, depth) if node.named_children else None
        if kind == "cast_expression":
            return self.const_eval(node.child_by_field_name("value"), file, depth)
        if kind == "identifier":
            name = text(node)
            if name in self.enums:
                return self.enums[name]
            m = self.macro(name, file)
            if m is None or m.params is not None or not m.body:
                return None
            root = parse_snippet(f"int x = {m.body};")
            if root is None:
                return None
            decl = root.children[0].child_by_field_name("declarator")
            return self.const_eval(decl.child_by_field_name("value"), m.file, depth + 1)
        if kind == "sizeof_expression":
            t = self.sizeof_type(node, file)
            return self.layout.size(t) if t else None
        if kind == "unary_expression":
            v = self.const_eval(node.child_by_field_name("argument"), file, depth)
            return None if v is None else fold_unary(text(node.child_by_field_name("operator")), v)
        if kind == "binary_expression":
            a = self.const_eval(node.child_by_field_name("left"), file, depth)
            b = self.const_eval(node.child_by_field_name("right"), file, depth)
            if a is None or b is None:
                return None
            return fold_binary(text(node.child_by_field_name("operator")), a, b)
        return None

    def sizeof_type(self, node: Node, file: str) -> CType | None:
        """Type named by a sizeof, or None if its operand is an expression."""
        t = node.child_by_field_name("type")
        if t is not None:
            return self.type_descriptor(t, file)
        value = node.child_by_field_name("value")
        while value is not None and value.type == "parenthesized_expression" and value.named_children:
            value = value.named_children[0]
        if value is not None and value.type == "identifier":
            name = text(value)
            if name in self.typedefs:
                return self.typedefs[name]
            g = self.global_(name, file)
            if g:
                return g.type
        return None


def parse_number(s: str) -> int | None:
    s = s.replace("'", "").rstrip("uUlLzZ")
    try:
        if s[:2] in ("0x", "0X", "0b", "0B"):
            return int(s, 0)
        if len(s) > 1 and s[0] == "0" and s.isdigit():
            return int(s, 8)
        return int(s)
    except ValueError:
        try:
            return int(float(s.rstrip("fF")))
        except (ValueError, OverflowError):
            return None


ESCAPES = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, "'": 39, '"': 34, "a": 7, "b": 8, "f": 12, "v": 11}


def parse_char(s: str) -> int:
    s = s[s.find("'") + 1:-1]
    if not s.startswith("\\"):
        return ord(s[0]) if s else 0
    if s[1:2] == "x":
        return int(s[2:] or "0", 16)
    if s[1:].isdigit():
        return int(s[1:], 8)
    return ESCAPES.get(s[1:2], 0)


def parse_string(s: str) -> str:
    def sub(m: re.Match) -> str:
        e = m.group(1)
        if e[0] == "x":
            return chr(int(e[1:], 16) & 0xFF)
        if e.isdigit():
            return chr(int(e, 8) & 0xFF)
        return chr(ESCAPES.get(e, ord(e[0])))
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", sub, s)


def fold_unary(op: str, v: int) -> int:
    return {"-": -v, "~": ~v, "!": int(not v), "+": v}.get(op, v)


def fold_binary(op: str, a: int, b: int) -> int | None:
    try:
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            return int(a / b) if abs(a) < 1 << 50 else a // b
        if op == "%":
            return a % b
        if op == "<<":
            return a << b if 0 <= b < 64 else None
        if op == ">>":
            return a >> b if 0 <= b < 64 else None
        if op == "&":
            return a & b
        if op == "|":
            return a | b
        if op == "^":
            return a ^ b
        return int({"==": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b,
                    "&&": bool(a and b), "||": bool(a or b)}[op])
    except (ZeroDivisionError, KeyError):
        return None

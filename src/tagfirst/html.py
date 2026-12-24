"""A single HTML file with the path of each finding drawn over the source."""

from __future__ import annotations

from html import escape

from tree_sitter import Node

from .project import PARSER
from .rules import Finding, Step
from .scan import Result

KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "return", "break", "continue", "goto", "sizeof",
    "static", "const", "volatile", "extern", "struct", "union", "enum", "typedef", "#include", "#define", "#if",
    "#ifdef", "#ifndef", "#else", "#elif", "#endif", "primitive_type",
}
CONTEXT = 2

CSS = """
:root { --paper:#fff; --ink:#1d2125; --soft:#5c656e; --line:#dcdfe3; --code:#f7f8f9; --path:#b3261e; --hit:#fdf0ee;
  --word:#0b57a4; --text:#2f6b2f; --note:#7a828a; }
@media (prefers-color-scheme: dark) { :root { --paper:#16181b; --ink:#e4e6e8; --soft:#9aa3ab; --line:#33383d;
  --code:#1c1f23; --path:#f0857b; --hit:#33211f; --word:#86b7ee; --text:#93c493; --note:#868e96; } }
* { box-sizing:border-box }
body { margin:0; background:var(--paper); color:var(--ink); font:16px/1.5 system-ui, "Segoe UI", Roboto, "Helvetica Neue", sans-serif }
code, .code, .where { font-family:ui-monospace, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace; font-variant-ligatures:none }
header { padding:28px 32px 20px; border-bottom:1px solid var(--line) }
h1 { font-size:22px; font-weight:600; margin:0 0 4px } header p { margin:0; color:var(--soft) }
.page { display:grid; grid-template-columns:300px minmax(0,1fr) }
nav { border-right:1px solid var(--line); padding:20px 0; position:sticky; top:0; align-self:start; max-height:100vh; overflow:auto; font-size:14px }
nav h2 { font-size:13px; font-weight:600; color:var(--soft); margin:14px 24px 4px } nav h2:first-child { margin-top:0 }
nav a { display:block; padding:6px 24px; color:inherit; text-decoration:none; line-height:1.35 }
nav a:hover { background:var(--code) } nav span { display:block; color:var(--soft); font-size:13px }
main { padding:8px 40px 64px; max-width:1080px }
article { padding:28px 0 32px; border-bottom:1px solid var(--line) } article:last-child { border:0 }
article h2 { font-size:19px; line-height:1.35; font-weight:600; margin:0 0 6px; overflow-wrap:anywhere }
.meta { color:var(--soft); font-size:14px; margin:0 0 14px } .where { color:var(--ink); font-size:13.5px }
article > p { max-width:70ch; margin:0 0 14px }
figure { margin:0 0 14px; border:1px solid var(--line); border-radius:4px; overflow:hidden }
figcaption { font-size:13px; color:var(--soft); padding:6px 12px; border-bottom:1px solid var(--line) }
.code { background:var(--code); overflow-x:auto; font-size:13px; line-height:20px; padding:8px 0 }
.row { display:grid; grid-template-columns:34px 48px max-content; min-width:100% }
.row > pre { margin:0; padding-right:16px; font:inherit; white-space:pre; tab-size:4 }
.num { color:var(--note); text-align:right; padding-right:14px; user-select:none }
.rail { position:relative }
.rail.on::before { content:""; position:absolute; left:16px; top:0; bottom:0; border-left:2px solid var(--path) }
.rail.first::before { top:10px } .rail.last::before { bottom:calc(100% - 10px) }
.rail.first.last::before { display:none }
.rail b { position:absolute; left:8px; top:1px; width:18px; height:18px; border-radius:9px; background:var(--path); color:var(--paper);
  font:600 11px/18px system-ui, sans-serif; text-align:center }
.step { background:var(--hit) }
.said > pre { font-family:system-ui, "Segoe UI", sans-serif; color:var(--path); padding-bottom:4px }
.gap { color:var(--note) }
.w { color:var(--word) } .s { color:var(--text) } .c { color:var(--note) }
@media (max-width:860px) { .page { grid-template-columns:minmax(0,1fr) } nav { position:static; max-height:none; border-right:0; border-bottom:1px solid var(--line) }
  main { padding:0 16px 40px } header { padding:20px 16px } }
@media print { nav { display:none } .page { display:block } article { break-inside:avoid } }
"""


def to_html(result: Result, name: str) -> str:
    painter = Painter(result.lines)
    counts = [(s, sum(f.severity == s for f in result.findings)) for s in ("high", "medium", "low")]
    total = len(result.findings)
    summary = f"{total} finding{'s' * (total != 1)}"
    if total:
        summary += ": " + ", ".join(f"{n} {s}" for s, n in counts if n)
    summary += f". {result.file_count} files, {result.line_count:,} lines read."
    if result.suppressed:
        summary += f" {len(result.suppressed)} suppressed in the source."
    if result.known:
        summary += f" {result.known} already known and not shown."

    index, articles, last = [], [], None
    for n, f in enumerate(result.findings, 1):
        if f.severity != last:
            index.append(f"<h2>{f.severity.capitalize()}</h2>")
            last = f.severity
        index.append(f'<a href="#f{n}">{escape(f.info.title)}<span class="where">{escape(f.pos.file)}:{f.pos.line}</span></a>')
        articles.append(_article(n, f, painter))
    body = "".join(articles) or "<article><p>Nothing to report.</p></article>"
    return (
        f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>tagfirst: {escape(name)}</title>'
        f"<style>{CSS}</style></head><body><header><h1>{escape(name)}</h1><p>{summary}</p></header>"
        f'<div class="page"><nav>{"".join(index)}</nav><main>{body}</main></div></body></html>')


def _article(n: int, f: Finding, painter: "Painter") -> str:
    message = f.message[0].upper() + f.message[1:] if " " in f.message.split("_")[0] else f.message
    out = [f'<article id="f{n}"><h2>{escape(message)}</h2>',
           f'<p class="meta"><span class="where">{escape(f.pos.file)}:{f.pos.line}</span> &nbsp; {f.severity}, '
           f"{f.rule}, CWE-{f.cwe}{f', in {escape(f.function)}()' if f.function else ''}</p>",
           f"<p>{escape(f.info.why)}</p>"]
    steps = list(enumerate(f.steps or [Step(f.pos, "here")], 1))
    for group in _runs(steps):
        out.append(painter.figure(group))
    out.append(f"<p>Fix: {escape(f.info.fix)}</p></article>")
    return "".join(out)


def _runs(steps):
    """Split the path so that each excerpt reads downwards in one file."""
    group = []
    for item in steps:
        pos = item[1].pos
        if group and (pos.file != group[-1][1].pos.file or pos.line < group[-1][1].pos.line):
            yield group
            group = []
        group.append(item)
    if group:
        yield group


class Painter:
    def __init__(self, lines: dict[str, list[str]]):
        self.lines = lines
        self.painted: dict[str, list[str]] = {}

    def figure(self, group) -> str:
        file = group[0][1].pos.file
        source = self.paint(file)
        at: dict[int, list] = {}
        for n, step in group:
            at.setdefault(min(max(step.pos.line, 1), len(source)), []).append((n, step.note))
        first, last = min(at), max(at)
        shown = sorted({k for line in at for k in range(line - CONTEXT, line + CONTEXT + 1) if 1 <= k <= len(source)})
        rows, before = [], None
        for line in shown:
            inside = first < line <= last
            if before is not None and line > before + 1:
                rail = "rail on" if inside else "rail"
                rows.append(f'<div class="row gap"><i class="{rail}"></i><span class="num">&#8943;</span><pre></pre></div>')
            before = line
            if line not in at:
                rail = "rail on" if first < line < last else "rail"
                rows.append(f'<div class="row"><i class="{rail}"></i><span class="num">{line}</span><pre>{source[line - 1]}</pre></div>')
                continue
            notes = at[line]
            ends = " first" * (line == first) + " last" * (line == last)
            rows.append(f'<div class="row step"><i class="rail on{ends}"><b>{notes[0][0]}</b></i>'
                        f'<span class="num">{line}</span><pre>{source[line - 1]}</pre></div>')
            said = "; ".join(f"{n}. {escape(t)}" if len(notes) > 1 else escape(t) for n, t in notes)
            rail = "rail on" if line != last else "rail"
            rows.append(f'<div class="row step said"><i class="{rail}"></i><span class="num"></span><pre>{said}</pre></div>')
        return f'<figure><figcaption class="where">{escape(file)}</figcaption><div class="code">{"".join(rows)}</div></figure>'

    def paint(self, file: str) -> list[str]:
        """The file as HTML lines, with comments, strings and keywords marked."""
        if file in self.painted:
            return self.painted[file]
        source = self.lines.get(file) or [""]
        spans: dict[int, list[tuple[int, int, str]]] = {}

        def visit(node: Node) -> None:
            kind = "c" if node.type == "comment" else "s" if node.type in ("string_literal", "char_literal", "system_lib_string") \
                else "w" if node.type in KEYWORDS else ""
            if kind:
                (r0, c0), (r1, c1) = node.start_point, node.end_point
                for r in range(r0, min(r1, len(source) - 1) + 1):
                    spans.setdefault(r, []).append((c0 if r == r0 else 0, c1 if r == r1 else 1 << 30, kind))
                return
            for child in node.children:
                visit(child)

        visit(PARSER.parse("\n".join(source).encode()).root_node)
        out = []
        for r, line in enumerate(source):
            raw, at, html = line.encode(), 0, ""
            for a, b, kind in spans.get(r, ()):
                html += escape(raw[at:a].decode("utf-8", "replace"))
                html += f'<span class="{kind}">{escape(raw[a:b].decode("utf-8", "replace"))}</span>'
                at = min(b, len(raw))
            out.append(html + escape(raw[at:].decode("utf-8", "replace")))
        self.painted[file] = out
        return out

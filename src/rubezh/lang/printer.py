"""Каноническая печать набора правил .rbz (rbz list ruleset и хранение применённого текста)."""
from __future__ import annotations

from typing import Callable

from .ast import ChainDecl, SetDecl, Table, Value


def _dur(sec: float) -> str:
    sec = int(sec)
    out = ""
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if sec >= n:
            out += f"{sec // n}{unit}"
            sec %= n
    return out or "0s"


def _val(v: Value) -> str:
    if v.kind == "range":
        return f"{v.v[0]}-{v.v[1]}"
    return str(v.v)


def fmt_set(s: SetDecl) -> list[str]:
    out = [f"\tset {s.name} {{", f"\t\ttype {s.type}"]
    if s.flags:
        out.append(f"\t\tflags {', '.join(s.flags)}")
    if s.timeout:
        out.append(f"\t\ttimeout {_dur(s.timeout)}")
    if s.elements:
        els = [_val(e.value) + (f" timeout {_dur(e.timeout)}" if e.timeout else "") for e in s.elements]
        out.append(f"\t\telements = {{ {', '.join(els)} }}")
    out.append("\t}")
    return out


def fmt_chain(c: ChainDecl, annotate: Callable | None = None, handles: bool = False) -> list[str]:
    out = [f"\tchain {c.name} {{"]
    if c.hook:
        head = f"\t\ttype {c.type or 'filter'} hook {c.hook} priority {c.priority};"
        if c.policy:
            head += f" policy {c.policy};"
        out.append(head)
    for r in c.rules:
        line = f"\t\t{r.text}"
        tail = annotate(c, r) if annotate else ""
        if handles:
            tail = (tail + " " if tail else "") + f"# handle {r.handle}"
        out.append(line + (f" {tail}" if tail else ""))
    out.append("\t}")
    return out


def fmt_table(t: Table, annotate: Callable | None = None, handles: bool = False) -> str:
    out = [f"table {t.family} {t.name} {{"]
    for s in t.sets.values():
        out += fmt_set(s)
    for c in t.chains.values():
        if len(out) > 1:
            out.append("")
        out += fmt_chain(c, annotate, handles)
    out.append("}")
    return "\n".join(out) + "\n"

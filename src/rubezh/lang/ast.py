"""Синтаксическое дерево .rbz."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Pos:
    line: int = 0
    col: int = 0


@dataclass
class Value:
    """kind: single (v), range (v=(lo, hi)), set (v=[Value…]), ref (v=имя набора), list (v=[слова])"""
    kind: str
    v: object
    pos: Pos = field(default_factory=Pos)


@dataclass
class Match:
    sel: tuple[str, ...]          # ("ip", "saddr"), ("tcp", "dport"), ("ct", "state"), ("iif",)
    op: str                       # == != < <= > >=
    value: Value
    mask: Value | None = None     # tcp flags & (маска) == значение
    pos: Pos = field(default_factory=Pos)


@dataclass
class Stmt:
    """counter; log(prefix); limit(rate, unit, burst, over, per); verdict(kind, target)"""
    kind: str
    args: dict = field(default_factory=dict)
    pos: Pos = field(default_factory=Pos)


@dataclass
class RuleNode:
    items: list                   # Match | Stmt по порядку
    text: str = ""
    pos: Pos = field(default_factory=Pos)
    handle: int = 0


@dataclass
class Elem:
    value: Value
    timeout: float = 0            # секунды; 0 — бессрочно


@dataclass
class SetDecl:
    name: str
    type: str = ""
    flags: list[str] = field(default_factory=list)
    elements: list[Elem] = field(default_factory=list)
    timeout: float = 0
    pos: Pos = field(default_factory=Pos)


@dataclass
class ChainDecl:
    name: str
    type: str = ""
    hook: str | None = None
    priority: int = 0
    policy: str | None = None
    rules: list[RuleNode] = field(default_factory=list)
    pos: Pos = field(default_factory=Pos)


@dataclass
class Table:
    family: str
    name: str
    sets: dict[str, SetDecl] = field(default_factory=dict)
    chains: dict[str, ChainDecl] = field(default_factory=dict)
    pos: Pos = field(default_factory=Pos)

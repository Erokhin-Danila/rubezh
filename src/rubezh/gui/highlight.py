"""Подсветка синтаксиса правил (.rbz): ключевые слова, вердикты цветами, строки, комментарии, числа."""
from __future__ import annotations

import re

from PyQt6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat

from .theme import COLORS, VERDICT_COLORS

STRUCTURE = ("table", "chain", "set", "hook", "policy", "priority", "type", "flags", "elements")
MATCH = ("iifname", "oifname", "ip", "ip6", "tcp", "udp", "icmp", "icmpv6", "ct", "meta", "limit", "app", "counter",
         "comment", "saddr", "daddr", "sport", "dport", "state", "jump", "goto", "return", "prefix", "rate")
VERDICTS = ("accept", "drop", "reject", "ask", "log")


def _fmt(color: str, bold: bool = False, italic: bool = False) -> QTextCharFormat:
    f = QTextCharFormat()
    f.setForeground(QColor(color))
    if bold:
        f.setFontWeight(QFont.Weight.Bold)
    f.setFontItalic(italic)
    return f


class RulesHighlighter(QSyntaxHighlighter):
    def __init__(self, document):
        super().__init__(document)
        word = lambda names: re.compile(r"\b(?:" + "|".join(names) + r")\b")   # noqa: E731
        self.rules = [
            (re.compile(r"\b\d[\d./:]*\b|\b0x[0-9a-fA-F]+\b"), _fmt("#D7B27A")),
            (word(MATCH), _fmt(COLORS["muted2"])),
            (word(STRUCTURE), _fmt(COLORS["text"], bold=True)),
        ]
        for v in VERDICTS:
            self.rules.append((re.compile(rf"\b{v}\b"),
                               _fmt(VERDICT_COLORS["warn" if v == "log" else v], bold=True)))
        self.string = _fmt("#8FD19E")
        self.comment = _fmt("#6B7A8C", italic=True)
        self.string_re = re.compile(r'"(?:[^"\\]|\\.)*"?')

    def highlightBlock(self, text: str) -> None:
        for rx, f in self.rules:
            for m in rx.finditer(text):
                self.setFormat(m.start(), m.end() - m.start(), f)
        for m in self.string_re.finditer(text):
            self.setFormat(m.start(), m.end() - m.start(), self.string)
        cut = _comment_start(text)
        if cut >= 0:
            self.setFormat(cut, len(text) - cut, self.comment)


def _comment_start(text: str) -> int:
    """Позиция «#», не внутри строки в кавычках; -1, если комментария нет."""
    inside = False
    i = 0
    while i < len(text):
        c = text[i]
        if inside:
            if c == "\\":
                i += 1
            elif c == '"':
                inside = False
        elif c == '"':
            inside = True
        elif c == "#":
            return i
        i += 1
    return -1

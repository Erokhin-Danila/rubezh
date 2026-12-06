"""Лексер .rbz. Конец строки значим: он разделяет правила, как в nftables."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .errors import RbzError

# порядок важен: адрес раньше числа и слова
_SPEC = [
    ("WS", r"[ \t\r]+|\\\n"),                     # «\» в конце строки — перенос
    ("COMMENT", r"#[^\n]*"),
    ("NL", r"\n"),
    ("STRING", r'"(?:[^"\\\n]|\\.)*"'),
    ("ADDR6", r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F.]*(?:/\d{1,3})?"),
    ("ADDR4", r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?"),
    ("NUMBER", r"0x[0-9a-fA-F]+|\d+"),
    ("WORD", r"[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*"),
    ("OP", r"==|!=|<=|>=|[<>{}();,@$/&|=*-]"),
]
_RX = re.compile("|".join(f"(?P<{n}>{p})" for n, p in _SPEC))


@dataclass
class Tok:
    kind: str        # WORD NUMBER STRING ADDR OP NL EOF
    value: object
    line: int
    col: int
    pos: int         # смещение в тексте (для восстановления текста правила)
    end: int

    def __repr__(self) -> str:
        return f"{self.kind}:{self.value!r}@{self.line}:{self.col}"


def tokenize(text: str, src: str = "") -> list[Tok]:
    out: list[Tok] = []
    pos, line, lstart = 0, 1, 0
    while pos < len(text):
        m = _RX.match(text, pos)
        if not m:
            raise RbzError(f"непонятный символ «{text[pos]}»", line, pos - lstart + 1, src)
        kind, raw = m.lastgroup, m.group()
        col = pos - lstart + 1
        if kind in ("ADDR4", "ADDR6"):
            try:
                val = ipaddress.ip_network(raw, strict=False) if "/" in raw else ipaddress.ip_address(raw)
            except ValueError:
                raise RbzError(f"неверный адрес «{raw}»", line, col, src) from None
            out.append(Tok("ADDR", val, line, col, pos, m.end()))
        elif kind == "NUMBER":
            out.append(Tok("NUMBER", int(raw, 0), line, col, pos, m.end()))
        elif kind == "STRING":
            out.append(Tok("STRING", raw[1:-1].replace('\\"', '"'), line, col, pos, m.end()))
        elif kind in ("WORD", "OP"):
            out.append(Tok(kind, raw, line, col, pos, m.end()))
        elif kind == "NL":
            out.append(Tok("NL", "\n", line, col, pos, m.end()))
        if "\n" in raw:
            line += raw.count("\n")
            lstart = pos + raw.rindex("\n") + 1
        pos = m.end()
    out.append(Tok("EOF", None, line, pos - lstart + 1, pos, pos))
    return out

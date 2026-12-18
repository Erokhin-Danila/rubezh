"""Парсер .rbz — рекурсивный спуск (раздел 5.2 архитектуры).

    файл      := { define | table }
    define    := "define" ИМЯ "=" значение
    table     := "table" семейство ИМЯ "{" { set | chain } "}"
    set       := "set" ИМЯ "{" { type T | flags F{,F} | timeout D | elements = "{" элемент{,элемент} "}" } "}"
    chain     := "chain" ИМЯ "{" [ [type filter] hook H [priority N] ; [policy P ;] ] { правило } "}"
    правило   := { условие | оператор } (конец строки | ";" | "}")
    условие   := селектор [ == | != | < | <= | > | >= ] значение
    значение  := одиночное | lo "-" hi | "{" … "}" | "@"набор | слово{,слово}
"""
from __future__ import annotations

import re

from .ast import Elem, Match, Pos, RuleNode, SetDecl, ChainDecl, Stmt, Table, Value
from .errors import RbzError
from .lexer import Tok, tokenize

CMP_OPS = ("==", "!=", "<", "<=", ">", ">=")
VERDICT_WORDS = ("accept", "drop", "reject", "continue", "return", "jump", "goto", "ask")
# селекторы: первое слово → допустимые вторые слова (None — селектор из одного слова)
SELECTORS = {
    "ip": ("saddr", "daddr", "protocol"),
    "ip6": ("saddr", "daddr", "nexthdr"),
    "tcp": ("sport", "dport", "flags"),
    "udp": ("sport", "dport"),
    "icmp": ("type", "code"),
    "icmpv6": ("type", "code"),
    "ct": ("state",),
    "meta": ("l4proto", "mark", "length", "iif", "oif", "iifname", "oifname"),
    "iif": None, "oif": None, "iifname": None, "oifname": None,
    "domain": None,         # имя сайта (этап 18): domain "vk.com" | domain @set | domain listed
}
APP_SELECTORS = ("path", "user", "group", "pid", "name", "unknown")
_DUR = re.compile(r"(\d+)([smhd])")
_DUR_MULT = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class Parser:
    def __init__(self, text: str, src: str = ""):
        self.text, self.src = text, src
        self.toks = self._expand_defines(tokenize(text, src))
        self.i = 0

    # ---------- служебное ----------
    def err(self, msg: str, t: Tok | None = None) -> RbzError:
        t = t or self.peek()
        return RbzError(msg, t.line, t.col, self.src)

    def peek(self, k: int = 0) -> Tok:
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def next(self) -> Tok:
        t = self.peek()
        self.i += 1
        return t

    def at(self, *vals) -> bool:
        t = self.peek()
        return t.kind in ("WORD", "OP") and t.value in vals

    def accept(self, *vals) -> Tok | None:
        return self.next() if self.at(*vals) else None

    def expect(self, *vals) -> Tok:
        if not self.at(*vals):
            got = self._show(self.peek())
            raise self.err(f"ожидалось {' или '.join(repr(v) for v in vals)}, а встретилось {got}")
        return self.next()

    def word(self, what: str = "имя") -> str:
        t = self.peek()
        if t.kind not in ("WORD", "STRING"):
            raise self.err(f"ожидалось {what}, а встретилось {self._show(t)}")
        return self.next().value

    def skip_nl(self, semi: bool = True) -> None:
        while self.peek().kind == "NL" or (semi and self.at(";")):
            self.i += 1

    @staticmethod
    def _show(t: Tok) -> str:
        return {"NL": "конец строки", "EOF": "конец файла"}.get(t.kind, f"«{t.value}»")

    def _expand_defines(self, toks: list[Tok]) -> list[Tok]:
        defs: dict[str, list[Tok]] = {}
        out: list[Tok] = []
        i = 0
        while i < len(toks):
            t = toks[i]
            if t.kind == "WORD" and t.value == "define" and (not out or out[-1].kind == "NL"):
                if toks[i + 1].kind != "WORD" or toks[i + 2].value != "=":
                    raise RbzError("define: ожидалось «define имя = значение»", t.line, t.col, self.src)
                name = toks[i + 1].value
                j = i + 3
                while toks[j].kind not in ("NL", "EOF"):
                    j += 1
                defs[name] = self._subst(toks[i + 3:j], defs)
                if not defs[name]:
                    raise RbzError(f"define {name}: пустое значение", t.line, t.col, self.src)
                i = j
                continue
            out.append(t)
            i += 1
        return self._subst(out, defs)

    def _subst(self, toks: list[Tok], defs: dict) -> list[Tok]:
        out = []
        i = 0
        while i < len(toks):
            t = toks[i]
            if t.kind == "OP" and t.value == "$":
                n = toks[i + 1] if i + 1 < len(toks) else t
                if n.kind != "WORD" or n.value not in defs:
                    raise RbzError(f"неизвестная переменная ${n.value}", n.line, n.col, self.src)
                out.extend(defs[n.value])
                i += 2
                continue
            out.append(t)
            i += 1
        return out

    # ---------- верхний уровень ----------
    def parse(self) -> Table:
        table = None
        self.skip_nl()
        while self.peek().kind != "EOF":
            t = self.expect("table")
            if table is not None:
                raise self.err("в файле допускается одна таблица", t)
            table = self.table(t)
            self.skip_nl()
        if table is None:
            raise RbzError("нет таблицы: ожидалось «table inet имя { … }»", 1, 1, self.src)
        return table

    def table(self, start: Tok) -> Table:
        fam = self.word("семейство (inet)")
        if fam != "inet":
            raise self.err(f"семейство «{fam}» не поддерживается: «Рубеж» обрабатывает IPv4 и IPv6 вместе — "
                           f"используйте table inet", start)
        tb = Table(fam, self.word("имя таблицы"), pos=Pos(start.line, start.col))
        self.expect("{")
        self.skip_nl()
        while not self.accept("}"):
            t = self.peek()
            if self.accept("set"):
                s = self.set_decl(t)
                if s.name in tb.sets:
                    raise self.err(f"набор {s.name} объявлен повторно", t)
                tb.sets[s.name] = s
            elif self.accept("chain"):
                c = self.chain(t)
                if c.name in tb.chains:
                    raise self.err(f"цепочка {c.name} объявлена повторно", t)
                tb.chains[c.name] = c
            else:
                raise self.err(f"ожидалось set, chain или «}}», а встретилось {self._show(t)}")
            self.skip_nl()
        return tb

    # ---------- наборы ----------
    def set_decl(self, start: Tok) -> SetDecl:
        s = SetDecl(self.word("имя набора"), pos=Pos(start.line, start.col))
        self.expect("{")
        self.skip_nl()
        while not self.accept("}"):
            t = self.peek()
            if self.accept("type"):
                s.type = self.word("тип набора")
            elif self.accept("flags"):
                s.flags.append(self.word("флаг"))
                while self.accept(","):
                    s.flags.append(self.word("флаг"))
            elif self.accept("timeout"):
                s.timeout = self.duration()
            elif self.accept("comment"):
                self.word("комментарий")
            elif self.accept("elements"):
                self.expect("=")
                self.expect("{")
                self.skip_nl(semi=False)
                while not self.accept("}"):
                    v = self.single_or_range()
                    to = self.duration() if self.accept("timeout") else 0
                    s.elements.append(Elem(v, to))
                    self.skip_nl(semi=False)
                    if not self.accept(","):
                        self.skip_nl(semi=False)
                        self.expect("}")
                        break
                    self.skip_nl(semi=False)
            else:
                raise self.err(f"в наборе ожидалось type, flags, timeout или elements, а встретилось {self._show(t)}")
            self.skip_nl()
        if not s.type:
            raise self.err(f"набор {s.name}: не указан type", start)
        return s

    def duration(self) -> float:
        t = self.next()
        raw = self.text[t.pos:t.end]
        while self.peek().kind in ("NUMBER", "WORD") and self.peek().pos == self.toks[self.i - 1].end:
            raw += self.text[self.peek().pos:self.next().end]
        parts = _DUR.findall(raw)
        if not parts or "".join(a + b for a, b in parts) != raw:
            raise self.err(f"срок «{raw}»: ожидается вида 30s, 10m, 2h, 1d", t)
        return sum(int(a) * _DUR_MULT[b] for a, b in parts)

    # ---------- цепочки ----------
    def chain(self, start: Tok) -> ChainDecl:
        c = ChainDecl(self.word("имя цепочки"), pos=Pos(start.line, start.col))
        self.expect("{")
        while True:
            self.skip_nl()
            if self.accept("}"):
                break
            if self.accept("type"):
                c.type = self.word("тип цепочки")
                continue
            if self.accept("hook"):
                c.hook = self.word("хук")
                continue
            if self.accept("priority"):
                neg = self.accept("-")
                t = self.next()
                if t.kind != "NUMBER":
                    raise self.err("priority: ожидалось число", t)
                c.priority = -t.value if neg else t.value
                continue
            if self.accept("policy"):
                c.policy = self.word("политика")
                continue
            c.rules.append(self.rule())
        return c

    def rule(self) -> RuleNode:
        first = self.peek()
        start = self.i
        items: list = []
        while self.peek().kind not in ("NL", "EOF") and not self.at(";", "}"):
            items.append(self.item())
        # текст правила — из токенов (с подставленными define), пробелы сохраняются там, где были
        text, prev = "", None
        for t in self.toks[start:self.i]:
            raw = self.text[t.pos:t.end]
            text += raw if prev is not None and t.pos == prev.end else (" " + raw if text else raw)
            prev = t
        return RuleNode(items, text, Pos(first.line, first.col))

    def item(self):
        t = self.peek()
        if t.kind != "WORD":
            raise self.err(f"ожидалось условие или действие, а встретилось {self._show(t)}")
        w = t.value
        pos = Pos(t.line, t.col)
        if w in SELECTORS:
            self.next()
            second = SELECTORS[w]
            sel: tuple[str, ...] = (w,)
            if second is not None:
                s2 = self.peek()
                if s2.kind != "WORD" or s2.value not in second:
                    raise self.err(f"после «{w}» ожидалось {', '.join(second)}", s2)
                sel = (w, self.next().value)
            return self.match(sel, pos)
        if w == "app":
            self.next()
            s2 = self.peek()
            if s2.kind != "WORD" or s2.value not in APP_SELECTORS:
                raise self.err(f"после «app» ожидалось {', '.join(APP_SELECTORS)}", s2)
            self.next()
            if s2.value == "unknown":
                return Match(("app", "unknown"), "==", Value("single", 1, pos), pos=pos)
            return self.match(("app", s2.value), pos)
        self.next()
        if w == "counter":
            return Stmt("counter", pos=pos)
        if w == "log":
            args = {"prefix": ""}
            while self.at("prefix", "level"):
                k = self.next().value
                args[k] = self.word("значение")
            return Stmt("log", args, pos)
        if w == "limit":
            return self.limit(pos)
        if w in ("jump", "goto"):
            return Stmt("verdict", {"kind": w, "target": self.word("имя цепочки")}, pos)
        if w in VERDICT_WORDS:
            return Stmt("verdict", {"kind": w}, pos)
        raise self.err(f"неизвестное слово «{w}»", t)

    def limit(self, pos: Pos) -> Stmt:
        self.expect("rate")
        over = bool(self.accept("over"))
        t = self.next()
        if t.kind != "NUMBER":
            raise self.err("limit rate: ожидалось число", t)
        self.expect("/")
        unit = self.expect("second", "minute", "hour").value
        args = {"rate": t.value, "unit": unit, "over": over, "burst": 0, "per": None}
        while True:
            if self.accept("burst"):
                b = self.next()
                if b.kind != "NUMBER":
                    raise self.err("burst: ожидалось число", b)
                args["burst"] = b.value
                self.accept("packets")
            elif self.accept("per"):
                args["per"] = self.expect("saddr").value
            else:
                break
        return Stmt("limit", args, pos)

    def match(self, sel: tuple[str, ...], pos: Pos) -> Match:
        mask = None
        if sel == ("tcp", "flags") and self.accept("&"):
            mask = self.word_list(paren=True)
        op = self.next().value if self.at(*CMP_OPS) else "=="
        return Match(sel, op, self.value(), mask, pos)

    def word_list(self, paren: bool = False) -> Value:
        t = self.peek()
        opened = paren and self.accept("(")
        words = [self.word("значение")]
        while self.at(",", "|"):
            self.next()
            words.append(self.word("значение"))
        if opened:
            self.expect(")")
        return Value("list", words, Pos(t.line, t.col))

    def value(self) -> Value:
        t = self.peek()
        p = Pos(t.line, t.col)
        if self.accept("{"):
            items = []
            self.skip_nl(semi=False)
            while not self.accept("}"):
                items.append(self.single_or_range())
                self.skip_nl(semi=False)
                if not self.accept(","):
                    self.skip_nl(semi=False)
                    self.expect("}")
                    break
                self.skip_nl(semi=False)
            if not items:
                raise self.err("пустой набор значений", t)
            return Value("set", items, p)
        if self.accept("@"):
            return Value("ref", self.word("имя набора"), p)
        if t.kind == "WORD" and self.peek(1).kind == "OP" and self.peek(1).value in (",", "|"):
            return self.word_list()
        return self.single_or_range()

    def single_or_range(self) -> Value:
        t = self.next()
        p = Pos(t.line, t.col)
        if t.kind not in ("NUMBER", "ADDR", "WORD", "STRING"):
            raise self.err(f"ожидалось значение, а встретилось {self._show(t)}", t)
        if t.kind == "NUMBER" and self.at("-") and self.peek(1).kind == "NUMBER":
            self.next()
            hi = self.next().value
            if hi < t.value:
                raise self.err(f"диапазон {t.value}-{hi}: начало больше конца", t)
            return Value("range", (t.value, hi), p)
        return Value("single", t.value, p)


def parse(text: str, src: str = "") -> Table:
    return Parser(text, src).parse()

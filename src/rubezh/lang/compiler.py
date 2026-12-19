"""Семантический анализ .rbz и перевод в IR (раздел 5.2 архитектуры).

Проверки: типы (адрес ≠ порт), семейство адреса, ссылки на наборы и цепочки, циклы jump,
допустимость выражений в хуке, порядок «условия → вердикт». Неявные зависимости
(«tcp dport» ⇒ l4proto tcp, «ip saddr» ⇒ IPv4) добавляются здесь.
"""
from __future__ import annotations

import grp
import ipaddress
import os
import pwd
import socket
from dataclasses import dataclass, field
from typing import Callable

from .. import codegen, ir
from .ast import ChainDecl, Match, Pos, RuleNode, SetDecl, Stmt, Table, Value
from .errors import RbzError
from .parser import parse

SET_TYPES = ("ipv4_addr", "ipv6_addr", "inet_service", "domain")
APP_CHAIN = "@app"           # служебная цепочка хука connect: правила «app …» из output
# что можно проверять в момент connect()/sendmsg(): пакета ещё нет, известны только адрес и порт назначения
APP_OK_FIELDS = ir.APP_FIELDS | {"family", "l4proto", "daddr", "dport"}


def kernel_dev(st_dev: int) -> int:
    """st_dev пользовательского пространства → dev_t ядра (MAJOR << 20 | MINOR), как в s_dev."""
    return (os.major(st_dev) << 20) | os.minor(st_dev)
BASE_HOOKS = ("input", "forward", "output")
POLICIES = ("accept", "drop")
FLAG_OPS = {"==", "!="}


@dataclass
class EarlyConfig:
    """Ранняя цепочка (hook ingress) → настройки XDP."""
    present: bool = False
    blacklist: list[tuple[object, float]] = field(default_factory=list)   # (сеть, срок в секундах)
    syn_rate: int = 0
    syn_burst: int = 0


@dataclass
class Compiled:
    table: Table
    ruleset: ir.Ruleset
    early: EarlyConfig
    source: str
    managed: str = ""             # этап 20: текст блока решений, слитого с правилами (Manager.compile)


def default_ifindex(name: str) -> int:
    try:
        return socket.if_nametoindex(name)
    except OSError:
        raise KeyError(name) from None


class Compiler:
    def __init__(self, table: Table, src: str = "", ifindex: Callable[[str], int] = default_ifindex):
        self.t, self.src, self.ifindex = table, src, ifindex
        self.rs = ir.Ruleset()
        self.early = EarlyConfig()
        self.anon = 0

    def err(self, msg: str, pos: Pos | None) -> RbzError:
        return RbzError(msg, pos.line if pos else 0, pos.col if pos else 0, self.src)

    # ---------- верхний уровень ----------
    def run(self) -> ir.Ruleset:
        for s in self.t.sets.values():
            self.set_decl(s)
        for c in self.t.chains.values():
            self.chain_head(c)
        for c in self.t.chains.values():
            if c.hook == "ingress":
                self.early_chain(c)
                continue
            ch = self.rs.chains[c.name]
            for r in c.rules:
                rule = self.rule(r, c)
                if self.is_app(rule):
                    self.app_rule(rule, r, c)
                else:
                    if rule.verdict and rule.verdict.kind == "ask" and c.hook not in ("input", "forward"):
                        raise self.err("ask без «app …» допустим только в цепочках input и forward "
                                       "(решение запоминается для источника и порта)", r.pos)
                    ch.rules.append(rule)
        self.check_loops()
        return self.rs

    @staticmethod
    def is_app(rule: ir.Rule) -> bool:
        return any(getattr(e, "field", None) in ir.APP_FIELDS for e in rule.exprs)

    def app_rule(self, rule: ir.Rule, node: RuleNode, c: ChainDecl) -> None:
        """Правила «app …» исполняются в хуке connect (cgroup) — раньше остальных правил output."""
        if c.hook != "output":
            raise self.err("условия app допустимы только в базовой цепочке output", node.pos)
        for e in rule.exprs:
            f = getattr(e, "field", None)
            if f is not None and f not in APP_OK_FIELDS:
                raise self.err(f"в правиле app нельзя проверять {f}: в момент connect() известны только "
                               f"программа, пользователь, адрес и порт назначения", node.pos)
            if isinstance(e, ir.Verdict) and e.kind in ("jump", "goto", "return", "continue"):
                raise self.err(f"в правиле app вердикт {e.kind} не поддерживается", node.pos)
        if APP_CHAIN not in self.rs.chains:
            self.rs.chains[APP_CHAIN] = ir.Chain(APP_CHAIN, "connect", "accept")
        self.rs.chains[APP_CHAIN].rules.append(rule)

    def set_decl(self, s: SetDecl) -> None:
        if s.type not in SET_TYPES:
            raise self.err(f"набор {s.name}: тип «{s.type}» не поддерживается ({', '.join(SET_TYPES)})", s.pos)
        for f in s.flags:
            if f not in ("interval", "timeout", "constant", "dynamic"):
                raise self.err(f"набор {s.name}: неизвестный флаг «{f}»", s.pos)
        els = []
        for e in s.elements:
            els.append(self.set_elem(s.type, e.value, f"набор {s.name}"))
            if e.timeout and "timeout" not in s.flags:
                raise self.err(f"набор {s.name}: срок у элемента требует flags timeout", e.value.pos)
        self.rs.sets[s.name] = ir.Set(s.name, s.type, els)

    def set_elem(self, typ: str, v: Value, where: str) -> str:
        if typ == "domain":
            from ..domains import norm
            n = norm(v.v) if v.kind == "single" and isinstance(v.v, str) else None
            if not n:
                raise self.err(f"{where}: «{self.show(v)}» — не имя сайта (тип domain)", v.pos)
            return n
        if typ == "inet_service":
            if v.kind == "range":
                lo, hi = v.v
                self.port_ok(hi, v.pos)
                return f"{lo}-{hi}"
            if v.kind == "single" and isinstance(v.v, int):
                self.port_ok(v.v, v.pos)
                return str(v.v)
            if v.kind == "single" and isinstance(v.v, str):
                try:
                    return str(socket.getservbyname(v.v))
                except OSError:
                    pass
            raise self.err(f"{where}: «{self.show(v)}» — не порт (тип inet_service)", v.pos)
        want = 4 if typ == "ipv4_addr" else 6
        if v.kind != "single" or not isinstance(v.v, (ipaddress._BaseAddress, ipaddress._BaseNetwork)):
            raise self.err(f"{where}: «{self.show(v)}» — не адрес ({typ})", v.pos)
        if v.v.version != want:
            raise self.err(f"{where}: адрес {v.v} — IPv{v.v.version}, а набор {typ}", v.pos)
        return str(ipaddress.ip_network(v.v, strict=False))

    def port_ok(self, p: int, pos: Pos) -> None:
        if not 0 <= p <= 65535:
            raise self.err(f"порт {p} вне диапазона 0–65535", pos)

    def chain_head(self, c: ChainDecl) -> None:
        if c.type and c.type != "filter":
            raise self.err(f"цепочка {c.name}: тип «{c.type}» не поддерживается (только filter)", c.pos)
        if c.hook is not None and c.hook not in BASE_HOOKS + ("ingress",):
            raise self.err(f"цепочка {c.name}: неизвестный хук «{c.hook}» "
                           f"(input, forward, output, ingress)", c.pos)
        if c.policy is not None:
            if c.hook is None:
                raise self.err(f"цепочка {c.name}: policy допустима только у базовой цепочки (с hook)", c.pos)
            if c.policy not in POLICIES:
                raise self.err(f"цепочка {c.name}: политика «{c.policy}» — допустимы accept, drop", c.pos)
            if c.hook == "ingress" and c.policy != "accept":
                raise self.err("цепочка ingress: политика только accept (ранний отсев лишь отбрасывает)", c.pos)
        if c.hook in BASE_HOOKS:
            before = list(self.t.chains.values())
            other = [o.name for o in before[:before.index(c)] if o.hook == c.hook]
            if other:
                raise self.err(f"хук {c.hook} уже занят цепочкой {other[0]}", c.pos)
        if c.hook == "ingress":
            self.early.present = True
            return
        self.rs.chain(c.name, c.hook if c.hook in BASE_HOOKS else None, c.policy or "accept")

    # ---------- правило ----------
    def rule(self, r: RuleNode, c: ChainDecl) -> ir.Rule:
        exprs: list = []
        verdict_seen = None
        for it in r.items:
            if verdict_seen is not None:
                raise self.err(f"после вердикта «{verdict_seen}» выражения не допускаются", it.pos)
            if isinstance(it, Match):
                exprs.extend(self.match(it))
            else:
                e = self.stmt(it, c)
                exprs.append(e)
                if isinstance(e, ir.Verdict):
                    verdict_seen = e.kind
        if not exprs:
            raise self.err("пустое правило", r.pos)
        return ir.Rule(self.dedup(exprs), r.text, r.handle, r.pos.line)

    @staticmethod
    def dedup(exprs: list) -> list:
        """Убрать повторы неявных зависимостей (tcp dport … tcp flags … → один l4proto)."""
        out = []
        for e in exprs:
            if isinstance(e, ir.Cmp) and e.field in ("family", "l4proto") and e.op == "==" and e in out:
                continue
            out.append(e)
        return out

    def stmt(self, s: Stmt, c: ChainDecl):
        a = s.args
        if s.kind == "counter":
            return ir.Counter()
        if s.kind == "log":
            if len(a["prefix"]) > 31:
                raise self.err("log prefix: не длиннее 31 символа", s.pos)
            return ir.Log(a["prefix"].strip())
        if s.kind == "limit":
            if a["rate"] <= 0 or a["rate"] >= 1 << 32:
                raise self.err("limit rate: число от 1", s.pos)
            return ir.Limit(a["rate"], a["burst"], a["over"], a["per"] == "saddr", a["unit"])
        kind, target = a["kind"], a.get("target")
        if target is not None:
            if target not in self.t.chains:
                raise self.err(f"{kind} {target}: нет такой цепочки", s.pos)
            if self.t.chains[target].hook:
                raise self.err(f"{kind} {target}: переход в базовую цепочку запрещён", s.pos)
        if kind == "return" and c.hook:
            pass   # return в базовой цепочке = политика (как в nftables)
        return ir.Verdict(kind, target)

    # ---------- условия ----------
    def match(self, m: Match) -> list:
        sel, op, v = m.sel, m.op, m.value
        if sel in (("ip", "saddr"), ("ip", "daddr"), ("ip6", "saddr"), ("ip6", "daddr")):
            return self.addr_match(m, 4 if sel[0] == "ip" else 6)
        if sel in (("ip", "protocol"), ("ip6", "nexthdr"), ("meta", "l4proto")):
            pre = ir.family(4) if sel[0] == "ip" else ir.family(6) if sel[0] == "ip6" else []
            return pre + self.scalar(m, "l4proto", self.proto_num)
        if sel[0] in ("tcp", "udp") and sel[1] in ("sport", "dport"):
            return ir.proto(sel[0]) + self.scalar(m, sel[1], self.port_num, set_type="inet_service")
        if sel == ("tcp", "flags"):
            return ir.proto("tcp") + [self.bits(m, "tcpflags", ir.TCP_FLAGS, "флаг TCP")]
        if sel[0] in ("icmp", "icmpv6"):
            pre = ir.family(4) + ir.proto("icmp") if sel[0] == "icmp" else ir.family(6) + ir.proto("icmpv6")
            names = ir.ICMP_TYPES if sel[0] == "icmp" else ir.ICMPV6_TYPES
            fld = "icmptype" if sel[1] == "type" else "icmpcode"
            return pre + self.scalar(m, fld, lambda x, p: self.named_num(x, p, names if fld == "icmptype" else {},
                                                                    f"тип {sel[0]}", 255))
        if sel == ("ct", "state"):
            return [self.bits(m, "ctstate", {k: 1 << n for k, n in ir.CT_STATES.items()}, "состояние ct",
                              any_of=True)]
        if sel[0] == "app":
            return self.app_match(m)
        if sel == ("domain",):
            return self.domain_match(m)
        name = sel[-1]
        if name in ("iif", "oif", "iifname", "oifname"):
            return self.scalar(m, name[:3], self.iface_num)
        if name == "mark":
            return self.scalar(m, "mark", lambda x, p: self.named_num(x, p, {}, "метка", (1 << 32) - 1))
        if name == "length":
            return self.scalar(m, "len", lambda x, p: self.named_num(x, p, {}, "длина", 65535))
        raise self.err(f"условие {' '.join(sel)} не поддерживается", m.pos)

    def app_match(self, m: Match) -> list:
        what, v, op = m.sel[1], m.value, m.op
        if what == "unknown":
            return [ir.Cmp("appknown", "==", 0)]
        if what == "path":
            if v.kind != "single" or not isinstance(v.v, str) or op not in ("==", "!="):
                raise self.err("app path: ожидалась строка с путём, оператор только ==", m.pos)
            if op == "!=":
                raise self.err("app path != не поддерживается: запишите разрешающее правило выше", m.pos)
            try:
                st = os.stat(v.v)
            except OSError as e:
                raise self.err(f"app path «{v.v}»: {e.strerror}", v.pos) from None
            return [ir.Cmp("appdev", "==", kernel_dev(st.st_dev)), ir.Cmp("appino", "==", st.st_ino)]
        if what == "name":
            if v.kind != "single" or not isinstance(v.v, str) or op not in ("==", "!="):
                raise self.err("app name: ожидалась строка (имя команды, до 15 символов), == или !=", m.pos)
            return [ir.Cmp("comm", op, v.v)]
        if what in ("user", "group"):
            db, fld, hint = (pwd.getpwnam, "uid", "пользователь") if what == "user" else                 (grp.getgrnam, "gid", "группа")

            def conv(x, pos):
                if isinstance(x, int):
                    return x
                try:
                    e = db(str(x))
                except KeyError:
                    raise self.err(f"нет такого: {hint} «{x}»", pos) from None
                return e.pw_uid if what == "user" else e.gr_gid
            return self.scalar(m, fld, conv)
        return self.scalar(m, "pid", lambda x, p: self.named_num(x, p, {}, "PID", (1 << 32) - 1))

    def domain_match(self, m: Match) -> list:
        """domain "vk.com" | domain {"a.ru", "b.ru"} | domain @set | domain listed|suspicious|normal.
        Имя совпадает и с поддоменами («vk.com» — и «m.vk.com»). Срабатывает в output и forward."""
        v, op = m.value, m.op
        if op not in FLAG_OPS:
            raise self.err(f"имя сайта сравнивается только на == и !=, а не {op}", m.pos)
        pre = [ir.Cmp("domhas", "==", 1)]
        if v.kind == "single" and isinstance(v.v, str) and "." not in v.v:
            if v.v not in ir.DOM_CATS:
                raise self.err(f"domain {v.v}: ожидалось имя сайта в кавычках или категория "
                               f"({', '.join(ir.DOM_CATS)})", v.pos)
            return pre + [ir.Cmp("domcat", op, ir.DOM_CATS[v.v])]
        if v.kind == "ref":
            s = self.ref(v, "domain")
            name = s.name
        elif v.kind == "set":
            name = self.anon_set("domain", [self.set_elem("domain", x, "анонимный набор") for x in v.v])
        else:
            name = self.anon_set("domain", [self.set_elem("domain", v, "domain")])
        return pre + [ir.InSet("domain", name, op == "!=")]

    def addr_match(self, m: Match, ver: int) -> list:
        fld, v, typ = m.sel[1], m.value, "ipv4_addr" if ver == 4 else "ipv6_addr"
        if m.op not in FLAG_OPS:
            raise self.err(f"адреса сравниваются только на == и !=, а не {m.op}", m.pos)
        neg = m.op == "!="
        if v.kind == "ref":
            s = self.ref(v, typ)
            return ir.addr_set(fld, s.name, ver, neg)
        if v.kind == "set":
            name = self.anon_set(typ, [self.set_elem(typ, x, "анонимный набор") for x in v.v])
            return ir.addr_set(fld, name, ver, neg)
        net = ipaddress.ip_network(self.set_elem(typ, v, f"{m.sel[0]} {fld}"))
        return ir.family(ver) + [ir.Cmp(fld, m.op, net)]

    def scalar(self, m: Match, fld: str, conv, set_type: str = "integer") -> list:
        v, op = m.value, m.op
        if v.kind == "ref":
            if set_type != "inet_service":
                raise self.err(f"именованный набор @{v.v} для поля {' '.join(m.sel)} не поддерживается "
                               f"(используйте {{ … }})", v.pos)
            if op not in FLAG_OPS:
                raise self.err(f"набор сравнивается только на == и !=", m.pos)
            return [ir.InSet(fld, self.ref(v, set_type).name, op == "!=")]
        if v.kind == "set":
            if op not in FLAG_OPS:
                raise self.err("набор сравнивается только на == и !=", m.pos)
            els = []
            for x in v.v:
                if x.kind == "range":
                    els.append(f"{conv(x.v[0], x.pos)}-{conv(x.v[1], x.pos)}")
                else:
                    els.append(str(conv(x.v, x.pos)))
            return [ir.InSet(fld, self.anon_set(set_type, els), op == "!=")]
        if v.kind == "range":
            if op not in FLAG_OPS:
                raise self.err("диапазон сравнивается только на == и !=", m.pos)
            return [ir.Range(fld, conv(v.v[0], v.pos), conv(v.v[1], v.pos), op == "!=")]
        if v.kind == "list":
            raise self.err(f"список через запятую здесь недопустим — используйте {{ {', '.join(v.v)} }}", v.pos)
        return [ir.Cmp(fld, op, conv(v.v, v.pos))]

    def bits(self, m: Match, fld: str, names: dict, what: str, any_of: bool = False) -> ir.Mask:
        def val(v: Value) -> int:
            if v.kind == "list":
                words = v.v
            elif v.kind == "set":
                words = [x.v for x in v.v]
            elif v.kind == "single":
                words = [v.v]
            else:
                raise self.err(f"{what}: ожидалось имя или список имён", v.pos)
            out = 0
            for w in words:
                if isinstance(w, int):
                    out |= w
                elif w in names:
                    out |= names[w]
                else:
                    raise self.err(f"{what}: неизвестное значение «{w}» ({', '.join(names)})", v.pos)
            return out
        if m.op not in FLAG_OPS:
            raise self.err(f"{what}: допустимы только == и !=", m.pos)
        value = val(m.value)
        if m.mask is not None:                 # tcp flags & (syn|ack) == syn
            return ir.Mask(fld, val(m.mask), m.op, value)
        # «tcp flags syn», «ct state established,related»: хотя бы один из перечисленных
        return ir.Mask(fld, value, "!=" if m.op == "==" else "==", 0)

    # ---------- значения ----------
    def ref(self, v: Value, typ: str) -> ir.Set:
        s = self.rs.sets.get(v.v)
        if s is None:
            raise self.err(f"нет набора @{v.v}", v.pos)
        if s.type != typ:
            raise self.err(f"набор @{v.v} имеет тип {s.type}, а здесь нужен {typ}", v.pos)
        return s

    def anon_set(self, typ: str, els: list[str]) -> str:
        self.anon += 1
        name = f"__anon{self.anon}"
        self.rs.sets[name] = ir.Set(name, typ, els)
        return name

    def port_num(self, x, pos: Pos) -> int:
        if isinstance(x, str):
            try:
                return socket.getservbyname(x)
            except OSError:
                raise self.err(f"неизвестная служба «{x}»", pos) from None
        if not isinstance(x, int):
            raise self.err(f"«{x}» — не порт", pos)
        self.port_ok(x, pos)
        return x

    def proto_num(self, x, pos: Pos) -> int:
        return self.named_num(x, pos, ir.PROTO, "протокол", 255)

    def named_num(self, x, pos: Pos, names: dict, what: str, hi: int) -> int:
        if isinstance(x, str) and x in names:
            return names[x]
        if isinstance(x, int) and 0 <= x <= hi:
            return x
        known = f" (известны: {', '.join(names)})" if names else ""
        raise self.err(f"{what}: недопустимое значение «{x}»{known}", pos)

    def iface_num(self, x, pos: Pos) -> int:
        if isinstance(x, int):
            return x
        try:
            return self.ifindex(str(x))
        except KeyError:
            raise self.err(f"нет интерфейса «{x}»", pos) from None

    @staticmethod
    def show(v: Value) -> str:
        return f"{v.v[0]}-{v.v[1]}" if v.kind == "range" else str(v.v)

    # ---------- ранняя цепочка (XDP) ----------
    def early_chain(self, c: ChainDecl) -> None:
        hint = ("в hook ingress допустимы только «ip|ip6 saddr <адреса|@набор> drop» и "
                "«tcp flags syn limit rate over N/second [burst N] per saddr drop»")
        for r in c.rules:
            ms = [i for i in r.items if isinstance(i, Match)]
            st = [i for i in r.items if isinstance(i, Stmt)]
            verdict = st[-1].args.get("kind") if st and st[-1].kind == "verdict" else None
            if verdict != "drop":
                raise self.err(hint, r.pos)
            if len(ms) == 1 and ms[0].sel in (("ip", "saddr"), ("ip6", "saddr")) and ms[0].op == "==" \
                    and len(st) == 1:
                self.early_blacklist(ms[0])
            elif len(ms) == 1 and ms[0].sel == ("tcp", "flags") and ms[0].mask is None \
                    and ms[0].value.v == "syn" and len(st) == 2 and st[0].kind == "limit":
                a = st[0].args
                if not a["over"] or a["per"] != "saddr" or a["unit"] != "second":
                    raise self.err("ранний SYN-лимит: «limit rate over N/second per saddr»", st[0].pos)
                if self.early.syn_rate:
                    raise self.err("SYN-лимит задан повторно", r.pos)
                self.early.syn_rate, self.early.syn_burst = a["rate"], a["burst"] or a["rate"]
            else:
                raise self.err(hint, r.pos)

    def early_blacklist(self, m: Match) -> None:
        ver = 4 if m.sel[0] == "ip" else 6
        typ = "ipv4_addr" if ver == 4 else "ipv6_addr"
        v = m.value
        if v.kind == "ref":
            self.ref(v, typ)
            decl = self.t.sets[v.v]
            for e in decl.elements:
                self.early.blacklist.append((ipaddress.ip_network(self.set_elem(typ, e.value, decl.name)),
                                             e.timeout or decl.timeout))
            return
        items = v.v if v.kind == "set" else [v]
        for x in items:
            self.early.blacklist.append((ipaddress.ip_network(self.set_elem(typ, x, "ingress")), 0))

    # ---------- циклы ----------
    def check_loops(self) -> None:
        try:
            codegen._check_loops(self.rs)
        except codegen.CompileError as e:
            first = str(e).split(": ", 1)[-1].split(" → ")[0]
            raise self.err(str(e), self.t.chains[first].pos if first in self.t.chains else None) from None


def compile_text(text: str, src: str = "", ifindex: Callable[[str], int] = default_ifindex) -> Compiled:
    """Текст .rbz → IR. Ошибки — RbzError с номером строки. Номера правил (handle) — с 1."""
    table = parse(text, src)
    n = 0
    for c in table.chains.values():
        for r in c.rules:
            n += 1
            r.handle = n
    comp = Compiler(table, src, ifindex)
    rs = comp.run()
    try:
        codegen.compile_ruleset(rs, 0)     # пробная генерация: пределы программы, наборы
    except codegen.CompileError as e:
        raise RbzError(str(e), 0, 0, src) from None
    return Compiled(table, rs, comp.early, text)

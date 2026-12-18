"""Промежуточное представление (IR) правил «Рубежа» (раздел 5.2 архитектуры).

Правило — упорядоченный список выражений, как в nftables: условия (Cmp, Mask, Range,
InSet, Limit) и операторы (Counter, Log, Verdict). Неявные зависимости
(«tcp dport» ⇒ протокол TCP, «ip saddr» ⇒ IPv4) добавляют помощники ниже;
на этапе 5 их же вызывает компилятор языка .rbz.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

FIELDS = {"family": 1, "l4proto": 2, "saddr": 3, "daddr": 4, "sport": 5, "dport": 6,
          "tcpflags": 7, "icmptype": 8, "icmpcode": 9, "len": 10, "iif": 11, "oif": 12,
          "ctstate": 13, "mark": 14, "hook": 15,
          # программа — только хук connect (cgroup): правила «app …»
          "appino": 16, "appdev": 17, "uid": 18, "gid": 19, "pid": 20, "appknown": 21, "comm": 22,
          # сайт (этап 18, хуки output/forward): есть ли имя, категория; «domain» — поиск в наборе имён
          "domhas": 23, "domcat": 24, "domain": 0}
DOM_CATS = {"listed": 1, "suspicious": 2, "doh": 3, "exception": 4, "normal": 5}
ADDR_FIELDS = {"saddr", "daddr"}
APP_FIELDS = {"appino", "appdev", "uid", "gid", "pid", "appknown", "comm"}
WIDE_FIELDS = ADDR_FIELDS | {"comm"}        # 16-байтные значения (CMP16)
HOOKS = {"input": 1, "forward": 2, "output": 3, "connect": 4}
CT_STATES = {"new": 1, "established": 2, "related": 3, "invalid": 4, "untracked": 5}
PROTO = {"icmp": 1, "tcp": 6, "udp": 17, "icmpv6": 58}
TCP_FLAGS = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "urg": 0x20}
ICMP_TYPES = {"echo-reply": 0, "destination-unreachable": 3, "source-quench": 4, "redirect": 5,
              "echo-request": 8, "router-advertisement": 9, "router-solicitation": 10,
              "time-exceeded": 11, "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14}
ICMPV6_TYPES = {"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3,
                "parameter-problem": 4, "echo-request": 128, "echo-reply": 129, "nd-router-solicit": 133,
                "nd-router-advert": 134, "nd-neighbor-solicit": 135, "nd-neighbor-advert": 136}
VERDICTS = ("accept", "drop", "reject", "continue", "jump", "goto", "return", "ask")


# ---------- выражения ----------
@dataclass
class Cmp:
    """поле <op> значение; для адресов значение — сеть (ip_network), op — == или !="""
    field: str
    op: str
    value: object


@dataclass
class Mask:
    """(поле & mask) <op> value — флаги TCP, ct state"""
    field: str
    mask: int
    op: str
    value: int


@dataclass
class Range:
    field: str
    lo: int
    hi: int
    neg: bool = False


@dataclass
class InSet:
    field: str
    set: str
    neg: bool = False


@dataclass
class Limit:
    rate: int            # пакетов за единицу unit
    burst: int = 0
    over: bool = False
    per_saddr: bool = False
    unit: str = "second"   # second / minute / hour


@dataclass
class Counter:
    pass


@dataclass
class Log:
    prefix: str = ""


@dataclass
class Verdict:
    kind: str
    target: str | None = None

    def __post_init__(self):
        if self.kind not in VERDICTS:
            raise ValueError(f"неизвестный вердикт {self.kind}")
        if (self.kind in ("jump", "goto")) != (self.target is not None):
            raise ValueError(f"{self.kind}: цель указывается только для jump/goto")


MATCHES = (Cmp, Mask, Range, InSet, Limit)


@dataclass
class Rule:
    exprs: list
    text: str = ""       # исходный текст правила (для показа)
    handle: int = 0
    line: int = 0        # строка в файле .rbz (для предупреждений)

    @property
    def verdict(self) -> Verdict | None:
        for e in self.exprs:
            if isinstance(e, Verdict):
                return e
        return None


@dataclass
class Chain:
    name: str
    hook: str | None = None      # input / forward / output; None — обычная цепочка
    policy: str = "accept"
    rules: list[Rule] = field(default_factory=list)

    def add(self, *exprs, text: str = "") -> "Chain":
        flat = []
        for e in exprs:
            flat.extend(e if isinstance(e, list) else [e])
        self.rules.append(Rule(flat, text))
        return self


@dataclass
class Set:
    name: str
    type: str                    # ipv4_addr, ipv6_addr, inet_service; integer — анонимный набор чисел
    elements: list = field(default_factory=list)   # строки: "10.0.0.0/8", "22", "1000-2000"

    @property
    def is_port(self) -> bool:
        """Набор чисел (порты, типы ICMP, протоколы…) — хеш-карта set_port, иначе адреса — LPM."""
        return self.type not in ("ipv4_addr", "ipv6_addr", "domain")


@dataclass
class Ruleset:
    chains: dict[str, Chain] = field(default_factory=dict)
    sets: dict[str, Set] = field(default_factory=dict)

    def chain(self, name: str, hook: str | None = None, policy: str = "accept") -> Chain:
        c = Chain(name, hook, policy)
        self.chains[name] = c
        return c

    def set(self, name: str, type_: str, elements) -> Set:
        s = Set(name, type_, [str(e) for e in elements])
        self.sets[name] = s
        return s


# ---------- помощники с неявными зависимостями ----------
def family(v: int) -> list:
    return [Cmp("family", "==", v)]


def proto(name: str) -> list:
    return [Cmp("l4proto", "==", PROTO[name])]


def addr(fld: str, net: str, op: str = "==") -> list:
    n = ipaddress.ip_network(net, strict=False)
    return family(n.version) + [Cmp(fld, op, n)]


def addr_set(fld: str, setname: str, version: int, neg: bool = False) -> list:
    return family(version) + [InSet(fld, setname, neg)]


def port(l4: str, fld: str, value, op: str = "==") -> list:
    """value: число, (lo, hi) — диапазон, "@имя" — набор портов"""
    out = proto(l4)
    if isinstance(value, str) and value.startswith("@"):
        out.append(InSet(fld, value[1:], op == "!="))
    elif isinstance(value, tuple):
        out.append(Range(fld, value[0], value[1], op == "!="))
    else:
        out.append(Cmp(fld, op, int(value)))
    return out


def ct_state(*states: str) -> list:
    mask = 0
    for s in states:
        mask |= 1 << CT_STATES[s]
    return [Mask("ctstate", mask, "!=", 0)]


def tcp_flags(set_flags: str, mask_flags: str | None = None) -> list:
    """tcp flags & (mask) == set; без mask — точное совпадение по всем флагам."""
    def bits(s):
        return sum(TCP_FLAGS[f] for f in s.split(",") if f)
    m = bits(mask_flags) if mask_flags else 0x3f
    return proto("tcp") + [Mask("tcpflags", m, "==", bits(set_flags))]


def icmp_type(name: str, v6: bool = False) -> list:
    if v6:
        return family(6) + proto("icmpv6") + [Cmp("icmptype", "==", ICMPV6_TYPES[name])]
    return family(4) + proto("icmp") + [Cmp("icmptype", "==", ICMP_TYPES[name])]


def iface(fld: str, ifindex: int, op: str = "==") -> list:
    return [Cmp(fld, op, ifindex)]

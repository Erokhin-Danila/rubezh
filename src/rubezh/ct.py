"""Таблица соединений (bpf/conntrack.h): разбор записей, тайм-ауты, очистка."""
from __future__ import annotations

import ipaddress
import socket
import struct
from dataclasses import dataclass

from .maps import boot_now_ns

KEY = struct.Struct("<BBHHH16s16s")             # struct rz_ct_key, 40 байт
VAL = struct.Struct("<QQQQQQIIBBBBB3x")         # struct rz_ct, 64 байта

CT_STATES = {1: "new", 2: "established", 3: "related", 4: "invalid", 5: "untracked"}
TCP_STATES = {0: "-", 1: "SYN_SENT", 2: "SYN_RECV", 3: "ESTABLISHED",
              4: "FIN_WAIT", 5: "TIME_WAIT", 6: "CLOSE"}
HOOKS = {1: "input", 2: "forward", 3: "output"}
PROTOS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}
CTF_PICKUP = 0x1
SEC = 10**9


@dataclass
class Conn:
    key: bytes
    family: int
    proto: int
    src: str
    sport: int
    dst: str
    dport: int
    created: int
    last: int
    pkts: tuple[int, int]
    bytes: tuple[int, int]
    ifindex: int
    pid: int
    tcp_state: int
    seen_reply: bool
    hook: int
    flags: int

    def timeout_ns(self) -> int:
        """Те же правила, что rz_ct_timeout() в conntrack.h."""
        if self.proto == 6:
            return {3: 432000, 6: 10}.get(self.tcp_state, 120) * SEC
        if self.proto == 17:
            return (180 if self.seen_reply else 30) * SEC
        return 30 * SEC

    def expired(self, now: int) -> bool:
        return now - self.last > self.timeout_ns()

    @property
    def state(self) -> str:
        return "established" if self.seen_reply else "new"

    def ifname(self) -> str:
        try:
            return socket.if_indextoname(self.ifindex)
        except OSError:
            return str(self.ifindex)


def _addr(fam: int, raw: bytes) -> str:
    return str(ipaddress.ip_address(raw[:4] if fam == 4 else raw))


def decode(k: bytes, v: bytes) -> Conn:
    fam, proto, plo, phi, _, alo, ahi = KEY.unpack(k)
    (created, last, p0, p1, b0, b1, ifindex, pid,
     tcp_state, orig_dir, seen_reply, hook, flags) = VAL.unpack(v[:VAL.size])
    lo, hi = (_addr(fam, alo), plo), (_addr(fam, ahi), phi)
    (src, sport), (dst, dport) = (lo, hi) if orig_dir == 0 else (hi, lo)
    return Conn(k, fam, proto, src, sport, dst, dport, created, last, (p0, p1), (b0, b1),
                ifindex, pid, tcp_state, bool(seen_reply), hook, flags)


def entries(m) -> list[Conn]:
    return [decode(k, v) for k, v in m.items()]


def gc(m, now: int | None = None) -> int:
    """Удалить истёкшие записи. Возвращает число удалённых."""
    now = boot_now_ns() if now is None else now
    n = 0
    for c in entries(m):
        if c.expired(now):
            try:
                m.delete(c.key)
                n += 1
            except OSError:
                pass
    return n


def flush(m) -> int:
    keys = list(m.keys())
    for k in keys:
        try:
            m.delete(k)
        except OSError:
            pass
    return len(keys)


def fmt_table(conns: list[Conn], now: int | None = None) -> str:
    now = boot_now_ns() if now is None else now
    rows = [f"{'прот':<6} {'хук':<7} {'источник':<26} {'назначение':<26} {'состояние':<12} "
            f"{'TCP':<11} {'пак. →/←':<13} {'байт →/←':<17} {'возраст':>8} {'интерф.':<8}"]
    for c in sorted(conns, key=lambda c: c.created):
        pick = "*" if c.flags & CTF_PICKUP else ""
        rows.append(
            f"{PROTOS.get(c.proto, str(c.proto)):<6} {HOOKS.get(c.hook, '?'):<7} "
            f"{c.src + ':' + str(c.sport):<26} {c.dst + ':' + str(c.dport):<26} "
            f"{c.state + pick:<12} {TCP_STATES.get(c.tcp_state, '?'):<11} "
            f"{f'{c.pkts[0]}/{c.pkts[1]}':<13} {f'{c.bytes[0]}/{c.bytes[1]}':<17} "
            f"{(now - c.created) // SEC:>7}с {c.ifname():<8}")
    rows.append(f"записей: {len(conns)}   (* — подхвачено посреди соединения)")
    return "\n".join(rows)

"""Наблюдение за адресами узла через netlink (NETLINK_ROUTE), без внешних программ.

Этап 3: разовый дамп адресов (RTM_GETADDR) для карты local_addrs.
Подписка на изменения (RTM_NEWADDR/DELADDR) — в службе, этап 6.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct

NETLINK_ROUTE = 0
RTM_NEWADDR, RTM_GETADDR = 20, 22
NLM_F_REQUEST, NLM_F_DUMP = 0x1, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
IFA_ADDRESS, IFA_LOCAL = 1, 2

_NLMSG = struct.Struct("=IHHII")    # len, type, flags, seq, pid
_IFADDR = struct.Struct("=BBBBI")   # family, prefixlen, flags, scope, index
_RTA = struct.Struct("=HH")


def _align(n: int) -> int:
    return (n + 3) & ~3


def dump_addrs() -> list[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]]:
    """Все адреса узла: [(адрес, ifindex)]."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
    try:
        s.bind((0, 0))
        body = _IFADDR.pack(socket.AF_UNSPEC, 0, 0, 0, 0)
        s.send(_NLMSG.pack(_NLMSG.size + len(body), RTM_GETADDR,
                           NLM_F_REQUEST | NLM_F_DUMP, 1, 0) + body)
        out = []
        while True:
            buf = s.recv(65536)
            off = 0
            while off + _NLMSG.size <= len(buf):
                ln, typ, _, _, _ = _NLMSG.unpack_from(buf, off)
                if ln < _NLMSG.size:
                    return out
                if typ == NLMSG_DONE:
                    return out
                if typ == NLMSG_ERROR:
                    err = -struct.unpack_from("=i", buf, off + _NLMSG.size)[0]
                    if err:
                        raise OSError(err, "netlink RTM_GETADDR: " + os.strerror(err))
                elif typ == RTM_NEWADDR:
                    fam, _, _, _, idx = _IFADDR.unpack_from(buf, off + _NLMSG.size)
                    attrs = {}
                    a = off + _NLMSG.size + _IFADDR.size
                    while a + _RTA.size <= off + ln:
                        alen, atyp = _RTA.unpack_from(buf, a)
                        if alen < _RTA.size:
                            break
                        attrs[atyp] = buf[a + _RTA.size:a + alen]
                        a += _align(alen)
                    raw = attrs.get(IFA_LOCAL) or attrs.get(IFA_ADDRESS)
                    if raw and fam in (socket.AF_INET, socket.AF_INET6):
                        out.append((ipaddress.ip_address(raw), idx))
                off += _align(ln)
    finally:
        s.close()


def addr_key(addr) -> bytes:
    """struct rz_addr_key: family, pad[3], addr[16]."""
    return struct.pack("<B3x16s", addr.version, addr.packed)


def sync_local_addrs(m) -> int:
    """Привести карту local_addrs к текущим адресам узла. Возвращает их число."""
    want = {addr_key(a): idx for a, idx in dump_addrs()}
    for k in list(m.keys()):
        if k not in want:
            m.delete(k)
    for k, idx in want.items():
        m.update(k, struct.pack("<I", idx))
    return len(want)


def list_local_addrs(m) -> list[tuple[str, int]]:
    out = []
    for k, v in m.items():
        fam, raw = struct.unpack("<B3x16s", k)
        addr = ipaddress.ip_address(raw[:4] if fam == 4 else raw)
        out.append((str(addr), struct.unpack("<I", v[:4])[0]))
    return sorted(out)

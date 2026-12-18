"""События из кольцевого буфера `events` (struct rz_event в bpf/vm.h).

kind = log — сработало правило с `log`; kind = ask — запрос решения оператору (раздел 6);
kind = domain / domask — фильтр сайтов (этап 18): блокировка или запрос по имени сайта,
за общим префиксом следуют хэши, категория и имя (struct rz_dom_event в bpf/domain.h).
Для хука connect (cgroup) есть контекст процесса: PID, UID, устройство и inode программы, имя.
"""
from __future__ import annotations

import ipaddress
import os
import pwd
import socket
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta

from .maps import boot_now_ns

EVENT = struct.Struct("<QIIIBBBBHHBB2x16s16sIIIxxxxQ16s")   # 104 байта
DOMEXT = struct.Struct("<QQBBBBxxxx128s")                    # +152: struct rz_dom_event
HOOKS = {1: "input", 2: "forward", 3: "output", 4: "connect"}
VERDICTS = {0: "-", 1: "accept", 2: "drop", 3: "reject", 7: "ask"}
KINDS = {0: "log", 1: "ask", 2: "domain", 3: "domask"}
DOM_SRC = {1: "dns", 2: "tls", 3: "http"}
LOG_DOMAIN = 0xFFFFFFFE     # RZ_LOG_DOMAIN
PROTOS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}
CT = {1: "new", 2: "established", 3: "related", 4: "invalid", 5: "untracked"}


@dataclass
class Event:
    time: datetime
    log_id: int
    ifindex: int
    length: int
    hook: str
    verdict: str
    family: int
    proto: str
    sport: int
    dport: int
    ct_state: str
    src: str
    dst: str
    kind: str = "log"
    pid: int = 0
    uid: int = 0
    app_dev: int = 0
    app_ino: int = 0
    comm: str = ""
    domain: str = ""        # имя сайта (этап 18)
    dhash: int = 0          # хэш полного имени
    dhit: int = 0           # ключ решения (совпавший суффикс)
    dsrc: str = ""          # dns / tls / http
    dcat: int = 0
    dflags: int = 0

    def ifname(self) -> str:
        try:
            return socket.if_indextoname(self.ifindex)
        except OSError:
            return str(self.ifindex)


def decode(raw: bytes) -> Event:
    (ts, log_id, ifindex, length, hook, verdict, fam, proto, sport, dport,
     ct_state, kind, sa, da, pid, uid, dev, ino, comm) = EVENT.unpack(raw[:EVENT.size])
    when = datetime.now() - timedelta(microseconds=(boot_now_ns() - ts) / 1000)

    def a(raw16):
        return str(ipaddress.ip_address(raw16[:4] if fam == 4 else raw16))
    ev = Event(when, log_id, ifindex, length, HOOKS.get(hook, str(hook)),
               VERDICTS.get(verdict, str(verdict)), fam, PROTOS.get(proto, str(proto)),
               sport, dport, CT.get(ct_state, "?"), a(sa), a(da), KINDS.get(kind, str(kind)),
               pid, uid, dev, ino, comm.split(b"\0", 1)[0].decode(errors="replace"))
    if kind in (2, 3) and len(raw) >= EVENT.size + DOMEXT.size:
        h, hit, src, cat, flags, nl, name = DOMEXT.unpack_from(raw, EVENT.size)
        ev.domain = name[:nl].decode("ascii", "replace")
        if flags & 2:
            ev.domain = "…" + ev.domain
        ev.dhash, ev.dhit, ev.dsrc, ev.dcat, ev.dflags = h, hit, DOM_SRC.get(src, ""), cat, flags
    return ev


def exe_of(pid: int) -> str:
    """Путь программы по PID (процесс мог уже завершиться)."""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def user_of(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def fmt(e: Event, prefix: str = "") -> str:
    ports = e.proto in ("tcp", "udp")
    src = f"{e.src}:{e.sport}" if ports else e.src
    dst = f"{e.dst}:{e.dport}" if ports else e.dst
    if e.kind == "ask":
        prefix = prefix or "ЗАПРОС"
    if e.kind in ("domain", "domask"):
        head = f"{e.time:%H:%M:%S.%f}"[:-3] + f" {prefix or 'САЙТ':<12} {e.hook:<7} {e.verdict:<6} {e.proto:<6} "
        return head + f"{src} → {e.domain} ({dst}, {e.dsrc})"
    head = f"{e.time:%H:%M:%S.%f}"[:-3] + f" {prefix:<12} {e.hook:<7} {e.verdict:<6} {e.proto:<6} "
    if e.hook == "connect":
        return head + f"{e.comm} (pid {e.pid}, {user_of(e.uid)}) → {dst}"
    return head + f"{src} → {dst}  ct={e.ct_state} if={e.ifname()} len={e.length}"


LOG_LEARN = 0xFFFFFFFF      # RZ_LOG_LEARN: событие режима обучения


def prefix_of(ev, logs: dict) -> str:
    """Префикс события log: из метаданных набора правил; для режима обучения — «обучение»."""
    if ev.kind == "domain":
        if ev.verdict == "accept":
            return "сайт: обучение"
        return {1: "сайт: опасный", 2: "сайт: подозр.", 3: "сайт: DoH"}.get(ev.dcat, "сайт: запрещён")
    if ev.kind == "domask":
        return "сайт: запрос"
    if ev.kind != "log":
        return ""
    if ev.log_id == LOG_LEARN:
        return "обучение"
    return logs.get(ev.log_id, "")

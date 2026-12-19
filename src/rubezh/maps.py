"""Структуры карт eBPF (bpf/maps.h) и операции над ними."""
from __future__ import annotations

import ipaddress
import os
import struct
import time
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import libbpf

# Номера служебных счётчиков (enum RZ_CNT_* в bpf/maps.h)
CNT_XDP_TOTAL = 0
CNT_XDP_DROP_BL = 1
CNT_XDP_DROP_BAD = 2
CNT_XDP_DROP_SYN = 3
CNT_XDP_PASS = 4
CNT_XDP_NONIP = 5
CNT_TC_INPUT = 8
CNT_TC_FORWARD = 9
CNT_TC_OUTPUT = 10
CNT_TC_NONIP = 11
CNT_CT_NEW = 12          # + (ct state − 1)
CNT_CT_ESTABLISHED = 13
CNT_CT_RELATED = 14
CNT_CT_INVALID = 15
CNT_CT_UNTRACKED = 16
CNT_TC_DROP_BL = 18      # этап 12: чёрный список в TC
CNT_CT_KILLED = 19       # этап 12: пакеты разорванных оператором соединений
CNT_DOM_SEEN = 20        # этап 18: соединений с распознанным именем сайта
CNT_DOM_BLOCK = 21       # этап 18: заблокировано по сайту
CNT_DOM_WAIT = 22        # этап 18: задержано до решения оператора
CNT_QUIC_BLOCK = 23      # этап 18: отклонено пакетов QUIC

COUNTER_NAMES = [
    (CNT_XDP_TOTAL, "XDP: всего"),
    (CNT_XDP_PASS, "XDP: пропущено"),
    (CNT_XDP_NONIP, "XDP: не IP (пропущено)"),
    (CNT_XDP_DROP_BL, "XDP: отброшено, чёрный список"),
    (CNT_XDP_DROP_BAD, "XDP: отброшено, битые"),
    (CNT_XDP_DROP_SYN, "XDP: отброшено, SYN-лимит"),
    (CNT_TC_INPUT, "TC: входящие (input)"),
    (CNT_TC_FORWARD, "TC: транзит (forward)"),
    (CNT_TC_OUTPUT, "TC: исходящие (output)"),
    (CNT_TC_NONIP, "TC: не IP"),
    (CNT_TC_DROP_BL, "TC: отброшено, чёрный список"),
    (CNT_CT_KILLED, "TC: разорванные соединения"),
    (CNT_DOM_SEEN, "сайты: распознано имён"),
    (CNT_DOM_BLOCK, "сайты: заблокировано"),
    (CNT_DOM_WAIT, "сайты: ожидание решения"),
    (CNT_QUIC_BLOCK, "сайты: отклонено QUIC"),
    (CNT_CT_NEW, "ct: new"),
    (CNT_CT_ESTABLISHED, "ct: established"),
    (CNT_CT_RELATED, "ct: related"),
    (CNT_CT_INVALID, "ct: invalid"),
    (CNT_CT_UNTRACKED, "ct: untracked"),
]

# Все карты, общие для объектов (закрепляются по имени в /sys/fs/bpf/rubezh)
MAP_NAMES = ["counters", "rz_config", "blacklist_v4", "blacklist_v6", "syn_limit",
             "ct_table", "local_addrs", "rz_prog", "chain_index", "set_addr", "set_port",
             "limits", "events", "ask_dec", "ask_seen", "ct_killed", "app_seen",
             "dom_dec", "dom_seen", "dom_pend", "dom_known", "rz_self"]

# Счётчики вердиктов: 24 + (хук − 1) · 3 + (вердикт − 1)
CNT_VERDICT = 24
VERDICT_COUNTERS = [(CNT_VERDICT + h * 3 + v, f"правила: {hn} — {vn}")
                    for h, hn in enumerate(("input", "forward", "output", "connect (программы)"))
                    for v, vn in enumerate(("accept", "drop", "reject"))]
COUNTER_NAMES = COUNTER_NAMES + VERDICT_COUNTERS

CFG_DROP_BAD = 0x1
CFG_LEARNING = 0x2
CFG_STRICT = 0x4
CFG_DOMAINS = 0x8      # этап 18: фильтр сайтов
CFG_NOQUIC = 0x10      # этап 18: запрет QUIC (UDP 443)
CFG_DOMRULES = 0x20    # этап 18: в правилах есть «domain …» — разбирать имена и без фильтра
MODES = {"interactive": 0, "learning": CFG_LEARNING, "strict": CFG_STRICT}


def mode_of(flags: int) -> str:
    return "strict" if flags & CFG_STRICT else "learning" if flags & CFG_LEARNING else "interactive"


def with_mode(flags: int, mode: str) -> int:
    if mode not in MODES:
        raise ValueError(f"неизвестный режим {mode!r}: interactive, learning, strict")
    return flags & ~(CFG_LEARNING | CFG_STRICT) | MODES[mode]


@dataclass
class Config:
    """struct rz_config"""
    active_gen: int = 0
    flags: int = 0
    syn_rate: int = 0
    syn_burst: int = 0

    FMT = "<IIII"

    def pack(self) -> bytes:
        return struct.pack(self.FMT, self.active_gen, self.flags, self.syn_rate, self.syn_burst)

    @classmethod
    def unpack(cls, b: bytes) -> "Config":
        return cls(*struct.unpack(cls.FMT, b[:16]))


DEFAULT_CONFIG = Config(flags=CFG_DROP_BAD)


@dataclass
class Counter:
    packets: int = 0
    bytes: int = 0


@dataclass
class BLEntry:
    prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    expires: datetime | None  # None — бессрочно
    hits: int


def boot_now_ns() -> int:
    """CLOCK_BOOTTIME — те же часы, что bpf_ktime_get_boot_ns() (идут и во сне)."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class Maps:
    """Открытые карты «Рубежа»."""

    def __init__(self, maps: dict[str, libbpf.Map]):
        self._maps = maps
        g = maps.get
        self.counters: libbpf.Map = maps["counters"]
        self.config: libbpf.Map = maps["rz_config"]
        self.bl4: libbpf.Map | None = g("blacklist_v4")
        self.bl6: libbpf.Map | None = g("blacklist_v6")
        self.syn_limit: libbpf.Map | None = g("syn_limit")
        self.ct_table: libbpf.Map | None = g("ct_table")
        self.local_addrs: libbpf.Map | None = g("local_addrs")
        self.events: libbpf.Map | None = g("events")
        self.ct_killed: libbpf.Map | None = g("ct_killed")

    @classmethod
    def from_object(cls, obj: libbpf.Object) -> "Maps":
        return cls({n: obj.map(n) for n in MAP_NAMES if obj.has_map(n)})

    @classmethod
    def open_pinned(cls, pin_dir: str) -> "Maps":
        opened = {}
        for name in MAP_NAMES:
            path = os.path.join(pin_dir, name)
            if os.path.exists(path):
                opened[name] = libbpf.Map.pinned(path)
        if "counters" not in opened or "rz_config" not in opened:
            for m in opened.values():
                m.close()
            raise RuntimeError("фаервол не загружен (сначала xdp attach или tc attach)")
        return cls(opened)

    def set_self(self, tgid: int, api_port: int) -> bool:
        """«Рубеж» не блокирует сам себя (0.19.1): PID службы и порт веб-API → карта rz_self фильтра программ.
        False — фильтр программ не загружен (карты нет), записывать некуда."""
        m = self._maps.get("rz_self")
        if m is None:
            return False
        m.update(struct.pack("<I", 0), struct.pack("<IHH", tgid, api_port, 0))
        return True

    def need(self, name: str) -> libbpf.Map:
        m = self._maps.get(name)
        if m is None:
            hint = "xdp attach" if name in ("blacklist_v4", "blacklist_v6", "syn_limit") else "tc attach"
            raise RuntimeError(f"карта {name} не загружена (сначала {hint})")
        return m

    def close(self) -> None:
        for m in self._maps.values():
            m.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # ---------- настройки ----------
    def get_config(self) -> Config:
        return Config.unpack(self.config.lookup(libbpf.u32(0)))

    def set_config(self, c: Config) -> None:
        if c.syn_rate > 1_000_000 or c.syn_burst > 1_000_000:
            raise ValueError("скорость и запас SYN — не более 1 000 000")
        self.config.update(libbpf.u32(0), c.pack())

    # ---------- счётчики ----------
    def counter(self, cid: int) -> Counter:
        s = Counter()
        for v in self.counters.lookup_percpu(libbpf.u32(cid)):
            p, b = struct.unpack("<QQ", v)
            s.packets += p
            s.bytes += b
        return s

    # ---------- чёрный список ----------
    @staticmethod
    def _key(net) -> tuple[bool, bytes]:
        return net.version == 4, struct.pack("<I", net.prefixlen) + net.network_address.packed

    def blacklist_add(self, net, ttl: float = 0, now_ns: int | None = None) -> None:
        """Добавить адрес/подсеть; ttl в секундах, 0 — бессрочно."""
        net = ipaddress.ip_network(net, strict=False)
        now = boot_now_ns() if now_ns is None else now_ns
        expires = now + int(ttl * 1e9) if ttl > 0 else 0
        v4, key = self._key(net)
        (self.bl4 if v4 else self.bl6).update(key, struct.pack("<QQ", expires, 0))

    def kill_mark(self, key: bytes, ttl: float, now_ns: int | None = None) -> None:
        """Отметить соединение (ключ conntrack) разорванным на ttl секунд (этап 12)."""
        m = self.need("ct_killed")
        now = boot_now_ns() if now_ns is None else now_ns
        m.update(key, struct.pack("<Q", now + int(ttl * 1e9)))

    def blacklist_del(self, net) -> None:
        net = ipaddress.ip_network(net, strict=False)
        v4, key = self._key(net)
        (self.bl4 if v4 else self.bl6).delete(key)

    def blacklist_list(self) -> list[BLEntry]:
        now, wall = boot_now_ns(), datetime.now()
        out = []
        for m, ver in ((self.bl4, 4), (self.bl6, 6)):
            for k, v in m.items():
                plen = struct.unpack_from("<I", k)[0]
                addr = ipaddress.ip_address(k[4:])
                exp, hits = struct.unpack("<QQ", v[:16])
                out.append(BLEntry(
                    prefix=ipaddress.ip_network(f"{addr}/{plen}"),
                    expires=wall + timedelta(microseconds=(exp - now) / 1000) if exp else None,
                    hits=hits))
        out.sort(key=lambda e: (e.prefix.version, e.prefix))
        return out

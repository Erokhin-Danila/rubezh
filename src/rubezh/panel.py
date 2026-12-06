"""Данные для разделов веб-интерфейса (этап 8): обзор, соединения, программы, чёрный список,
журнал, режим работы. Слой над Manager и картами ядра; всё возвращается словарями для JSON."""
from __future__ import annotations

import collections
import ipaddress
import os
import socket
import subprocess
import threading
import time

from . import ct, events, maps
from .manager import Manager, OpError

HOOK_NAMES = ("input", "forward", "output", "connect")
VERDICT_NAMES = ("accept", "drop", "reject")
SERIES_POINTS = 60
SERIES_STEP = 5.0                      # секунд между точками графика
EVENT_COLS = ("id", "ts", "kind", "hook", "verdict", "prefix", "family", "proto", "src", "sport", "dst",
              "dport", "ifname", "pid", "uid", "comm", "path")


def hostport(addr: str, port: int, proto: str) -> str:
    if proto not in ("tcp", "udp"):
        return addr
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


class Panel:
    def __init__(self, mgr: Manager):
        self.mgr = mgr
        self.series: collections.deque = collections.deque(maxlen=SERIES_POINTS)
        self._last: tuple[int, int] | None = None
        self.lock = threading.Lock()
        self.exporter = None            # export.Exporter (этап 9), если настроен

    @property
    def open_maps(self):
        return self.mgr.open_maps

    @property
    def db(self):
        return self.mgr.store.db

    # ---------- режим ----------
    def mode(self) -> str:
        try:
            with self.open_maps() as m:
                return maps.mode_of(m.get_config().flags)
        except OSError:
            return "interactive"

    def set_mode(self, mode: str, who: str) -> dict:
        with self.open_maps() as m:
            c = m.get_config()
            old = maps.mode_of(c.flags)
            c.flags = maps.with_mode(c.flags, mode)
            m.set_config(c)
        if old != mode:
            self.mgr.store.audit(who, "режим работы", f"{old} → {mode}")
        return {"mode": mode}

    # ---------- экспорт в SIEM (этап 14) ----------
    def set_export(self, on: bool, who: str) -> dict:
        ex = self.exporter
        if ex is None:
            raise OpError("приёмники SIEM не настроены: /etc/rubezh/rubezhd.toml, раздел [export] "
                          "(file — файл для агента Wazuh, syslog — адрес сервера)")
        if on == ex.enabled:
            return ex.status()
        self.mgr.store.set_setting("export.enabled", "1" if on else "0")
        if on:
            ex.enabled = True                       # запись о включении уже уходит в SIEM
            self.mgr.store.audit(who, "экспорт в SIEM", "включён: " + "; ".join(ex.status()["sinks"]))
        else:
            self.mgr.store.audit(who, "экспорт в SIEM", "выключен")    # последняя запись, которую увидит SIEM
            ex.enabled = False
        return ex.status()

    def status(self) -> dict:
        s = self.mgr.status()
        s["mode"] = self.mode()
        s["host"] = socket.gethostname()
        s["addrs"] = local_addrs()
        s["export"] = self.exporter.status() if self.exporter else None
        return s

    # ---------- обзор ----------
    def _totals(self, m) -> tuple[int, int]:
        acc = drop = 0
        for h in range(4):
            acc += m.counter(maps.CNT_VERDICT + h * 3).packets
            drop += m.counter(maps.CNT_VERDICT + h * 3 + 1).packets + m.counter(maps.CNT_VERDICT + h * 3 + 2).packets
        for c in (maps.CNT_XDP_DROP_BL, maps.CNT_XDP_DROP_BAD, maps.CNT_XDP_DROP_SYN):
            drop += m.counter(c).packets
        return acc, drop

    def sample(self, now: float | None = None) -> None:
        """Точка графика (служба вызывает раз в SERIES_STEP): пакеты за интервал."""
        with self.open_maps() as m:
            cur = self._totals(m)
        with self.lock:
            if self._last is not None:
                self.series.append({"t": now or time.time(),
                                    "accept": max(0, cur[0] - self._last[0]),
                                    "drop": max(0, cur[1] - self._last[1])})
            self._last = cur

    def overview(self) -> dict:
        with self.open_maps() as m:
            hooks = {}
            for h, hn in enumerate(HOOK_NAMES):
                hooks[hn] = {vn: m.counter(maps.CNT_VERDICT + h * 3 + v).packets
                             for v, vn in enumerate(VERDICT_NAMES)}
            xdp = {"pass": m.counter(maps.CNT_XDP_PASS).packets,
                   "drop_bl": m.counter(maps.CNT_XDP_DROP_BL).packets,
                   "drop_bad": m.counter(maps.CNT_XDP_DROP_BAD).packets,
                   "drop_syn": m.counter(maps.CNT_XDP_DROP_SYN).packets}
            conns = self._conns(m)
            try:
                nbl = len(m.blacklist_list())
            except (OSError, AttributeError):
                nbl = 0
        by_hook = collections.Counter(ct.HOOKS.get(c.hook, "?") for c in conns)
        with self.lock:
            series = list(self.series)
        since = time.time() - 3600
        top = [{"ip": r[0], "n": r[1], "why": r[2] or "правило"} for r in self.db.execute(
            "SELECT src, COUNT(*) n, MAX(prefix) FROM events WHERE ts > ? AND verdict IN ('drop', 'reject') "
            "AND hook != 'connect' GROUP BY src ORDER BY n DESC LIMIT 5", (since,))]
        return {"hooks": hooks, "xdp": xdp,
                "ct": {"total": len(conns), "by_hook": {k: by_hook.get(k, 0) for k in ("input", "forward", "output")}},
                "blacklist": nbl, "series": series, "top": top, "events": self.journal(limit=8)["events"]}

    # ---------- соединения ----------
    @staticmethod
    def _conns(m) -> list[ct.Conn]:
        t = m.need("ct_table")
        now = maps.boot_now_ns()
        return [c for c in ct.entries(t) if not c.expired(now)]

    def connections(self) -> dict:
        now = maps.boot_now_ns()
        with self.open_maps() as m:
            conns = self._conns(m)
        out = []
        for c in sorted(conns, key=lambda c: -c.last):
            proto = ct.PROTOS.get(c.proto, str(c.proto))
            path = events.exe_of(c.pid) if c.pid else ""
            out.append({"proto": proto, "hook": ct.HOOKS.get(c.hook, "?"),
                        "src": hostport(c.src, c.sport, proto), "dst": hostport(c.dst, c.dport, proto),
                        "state": c.state, "tcp": ct.TCP_STATES.get(c.tcp_state, "-") if c.proto == 6 else "",
                        "pkts": sum(c.pkts), "bytes": sum(c.bytes),
                        "age": round((now - c.created) / 1e9), "idle": round((now - c.last) / 1e9),
                        "pid": c.pid, "prog": os.path.basename(path) if path else ""})
        return {"conns": out}

    # сколько держится отметка «разорвано» (этап 12): за это время стороны получат сброс или бросят попытки
    KILL_TTL = {6: 120, 17: 30}

    @staticmethod
    def remote_side(c: ct.Conn) -> str:
        """Адрес, который блокировать по умолчанию: у входящего — источник, у исходящего и транзитного —
        назначение (сайт или сервер, куда идёт соединение)."""
        return c.src if c.hook == 1 else c.dst

    def kill(self, proto: str, src: str, dst: str, block: bool, who: str, block_addr: str | None = None) -> dict:
        """Разорвать соединение: запись conntrack удаляется, ключ отмечается в ct_killed — следующий пакет
        соединения получает сброс (TCP) или отбрасывается, новое соединение проходит по правилам.
        block — ещё и внести адрес в чёрный список (block_addr — одна из сторон; по умолчанию удалённая)."""
        n, victim = 0, None
        with self.open_maps() as m:
            t = m.need("ct_table")
            m.need("ct_killed")
            for c in self._conns(m):
                p = ct.PROTOS.get(c.proto, str(c.proto))
                if p == proto and hostport(c.src, c.sport, p) == src and hostport(c.dst, c.dport, p) == dst:
                    if block:
                        sides = {str(ipaddress.ip_address(c.src)), str(ipaddress.ip_address(c.dst))}
                        if block_addr:
                            want = str(ipaddress.ip_address(block_addr))
                            if want not in sides:
                                raise ValueError(f"{block_addr} — не адрес этого соединения")
                            victim = want
                        else:
                            victim = self.remote_side(c)
                    try:
                        t.delete(c.key)
                    except OSError:
                        pass                                   # запись успела истечь — отметку всё равно ставим
                    m.kill_mark(c.key, self.KILL_TTL.get(c.proto, 30))
                    n += 1
            if not n:
                raise OpError("соединение не найдено (уже закрыто?)")
            if block and victim:
                m.blacklist_add(victim, 0)
        self.mgr.store.audit(who, "разрыв соединения", f"{proto} {src} → {dst}"
                             + (f"; {victim} в чёрный список" if block else ""))
        return {"killed": n, "blocked": victim if block else None}

    # ---------- программы ----------
    def apps(self) -> dict:
        rows = self.db.execute(
            "SELECT path, MAX(comm) comm, GROUP_CONCAT(DISTINCT uid) uids, MAX(ts) last, "
            "SUM(verdict = 'accept') allowed, SUM(verdict != 'accept') blocked "
            "FROM events WHERE path != '' GROUP BY path ORDER BY last DESC LIMIT 200").fetchall()
        decs = self.mgr.prompts.decisions()
        try:
            with self.open_maps() as m:
                pids = collections.Counter(events.exe_of(c.pid) for c in self._conns(m) if c.pid)
        except OSError:
            pids = collections.Counter()
        out = []
        for r in rows:
            d = next((d for d in decs if d["title"].startswith(r["path"] + " (")), None)
            uids = sorted({int(u) for u in (r["uids"] or "").split(",") if u.strip().isdigit()})
            out.append({"path": r["path"], "comm": r["comm"], "users": [events.user_of(u) for u in uids],
                        "last": r["last"], "conns": pids.get(r["path"], 0),
                        "allowed": r["allowed"] or 0, "blocked": r["blocked"] or 0,
                        "decision": d["verdict"] if d else None, "decision_id": d["id"] if d else None})
        return {"apps": out}

    # ---------- чёрный список ----------
    def blacklist(self) -> dict:
        with self.open_maps() as m:
            items = m.blacklist_list()
        return {"items": [{"net": str(e.prefix), "expires": e.expires.timestamp() if e.expires else None,
                           "hits": e.hits} for e in items]}

    def blacklist_add(self, net: str, ttl: float, reason: str, who: str) -> dict:
        n = ipaddress.ip_network(net, strict=False)
        if ttl < 0:
            raise ValueError("срок не может быть отрицательным")
        with self.open_maps() as m:
            m.blacklist_add(n, ttl)
        self.mgr.store.audit(who, "чёрный список: добавлен", f"{n}" + (f" на {ttl:g} с" if ttl else " бессрочно")
                             + (f" — {reason}" if reason else ""))
        return {"net": str(n)}

    def blacklist_del(self, net: str, who: str) -> dict:
        n = ipaddress.ip_network(net, strict=False)
        with self.open_maps() as m:
            try:
                m.blacklist_del(n)
            except OSError:
                raise OpError(f"{n} нет в чёрном списке") from None
        self.mgr.store.audit(who, "чёрный список: удалён", str(n))
        return {"net": str(n)}

    # ---------- журнал ----------
    def journal(self, kind: str = "", verdict: str = "", q: str = "", limit: int = 200, after: int = 0,
                hook: str = "") -> dict:
        sql, args = "SELECT * FROM events WHERE id > ?", [after]
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        if verdict:
            sql += " AND verdict = ?"
            args.append(verdict)
        if hook:
            sql += " AND hook = ?"
            args.append(hook)
        if q:
            like = f"%{q}%"
            sql += " AND (src LIKE ? OR dst LIKE ? OR prefix LIKE ? OR comm LIKE ? OR path LIKE ?)"
            args += [like] * 5
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 2000)))
        return {"events": [{k: r[k] for k in EVENT_COLS} for r in self.db.execute(sql, args)]}

    def audit(self, limit: int = 100) -> dict:
        return self.mgr.audit_log(max(1, min(int(limit), 1000)))


_addr_cache: tuple[float, list[str]] = (0.0, [])


def local_addrs() -> list[str]:
    """Глобальные IPv4-адреса узла (для шапки интерфейса); без DNS, кэш 30 с."""
    global _addr_cache
    if time.time() - _addr_cache[0] < 30:
        return _addr_cache[1]
    out: list[str] = []
    try:
        r = subprocess.run(["ip", "-o", "-4", "addr", "show", "scope", "global"], capture_output=True,
                           text=True, timeout=2)
        for line in r.stdout.splitlines():
            a = line.split()[3].split("/")[0]
            if a not in out:
                out.append(a)
    except (OSError, IndexError, subprocess.SubprocessError):
        pass
    _addr_cache = (time.time(), out[:6])
    return _addr_cache[1]

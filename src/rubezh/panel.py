"""Данные для разделов веб-интерфейса (этап 8): обзор, соединения, программы, чёрный список,
журнал, режим работы. Слой над Manager и картами ядра; всё возвращается словарями для JSON."""
from __future__ import annotations

import collections
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time

from . import ct, events, loader, maps
from .manager import Manager, OpError

MODE_RU = {"driver": "в драйвере", "generic": "общий", "offload": "в карте"}

HOOK_NAMES = ("input", "forward", "output", "connect")
VERDICT_NAMES = ("accept", "drop", "reject")
SERIES_POINTS = 60
SERIES_STEP = 5.0                      # секунд между точками графика
EVENT_COLS = ("id", "ts", "kind", "hook", "verdict", "prefix", "family", "proto", "src", "sport", "dst",
              "dport", "ifname", "pid", "uid", "comm", "path", "domain")


def hostport(addr: str, port: int, proto: str) -> str:
    if proto not in ("tcp", "udp"):
        return addr
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


class NeedConfirm(ValueError):
    """Запрет программы, которая нужна многим (интерпретатор, системный компонент): нужно подтверждение."""

    def __init__(self, reason: str):
        super().__init__(f"нужно подтверждение: {reason}")
        self.reason = reason


class Panel:
    def __init__(self, mgr: Manager):
        self.mgr = mgr
        self.series: collections.deque = collections.deque(maxlen=SERIES_POINTS)
        self._last: tuple[int, int] | None = None
        self.lock = threading.Lock()
        self.exporter = None            # export.Exporter (этап 9), если настроен
        # интерфейсы из настроек службы (этап 15); xdp_ifaces — тот же список, что у attach_missing
        self.tc_ifaces: list[str] = []
        self.xdp_ifaces: list[str] = []
        self.trust = None               # apptrust.AppTrust (этап 17)
        self.domains = None             # domains.DomainFilter (этап 18)
        # этап 20: единые решения применяют программы и сайты через фильтры панели
        self.mgr.verdicts.trust_of = self._trust
        self.mgr.verdicts.domains_of = self._domains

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

    # ---------- ранний отсев XDP по интерфейсам (этап 15) ----------
    def xdp_candidates(self, attached: list[str]) -> list[str]:
        """Интерфейсы, для которых показывается переключатель: из настроек tc и xdp и уже подключённые."""
        names = list(dict.fromkeys(list(self.tc_ifaces) + list(self.xdp_ifaces) + list(attached)))
        return [n for n in names if os.path.exists(f"/sys/class/net/{n}") or n in attached]

    def xdp_info(self) -> dict:
        at = loader.attached()["xdp"]
        syn_rate = syn_burst = 0
        drop_bad = True
        cnt = {"drop_syn": 0, "drop_bl": 0, "drop_bad_n": 0}
        try:
            with self.open_maps() as m:
                c = m.get_config()
                syn_rate, syn_burst, drop_bad = c.syn_rate, c.syn_burst, bool(c.flags & maps.CFG_DROP_BAD)
                cnt = {"drop_syn": m.counter(maps.CNT_XDP_DROP_SYN).packets,
                       "drop_bl": m.counter(maps.CNT_XDP_DROP_BL).packets,
                       "drop_bad_n": m.counter(maps.CNT_XDP_DROP_BAD).packets}
        except (OSError, AttributeError):
            pass
        return {"ifaces": [{"name": n, "on": n in at, "mode": loader.xdp_mode(n) if n in at else None}
                           for n in self.xdp_candidates(at)],
                "syn_rate": syn_rate, "syn_burst": syn_burst, "drop_bad": drop_bad, **cnt}

    def set_xdp(self, iface: str, on: bool, who: str) -> dict:
        """Подключить/снять XDP на интерфейсе; выбор сохраняется в БД (settings: xdp.ifaces) и действует
        после перезапуска службы."""
        at = loader.attached()["xdp"]
        if iface not in self.xdp_candidates(at):
            raise OpError(f"интерфейс «{iface}» не найден среди интерфейсов «Рубежа»")
        with self.lock:
            if on and iface not in at:
                try:
                    mode = loader.attach_xdp(iface)
                except (OSError, RuntimeError) as e:
                    raise OpError(f"не удалось подключить XDP к {iface}: {e}") from None
                self.mgr.store.audit(who, "ранний отсев (XDP)", f"{iface}: включён, режим {MODE_RU.get(mode, mode)}")
            elif not on and iface in at:
                try:
                    loader.detach_xdp(iface)
                except (OSError, RuntimeError) as e:
                    raise OpError(f"не удалось снять XDP с {iface}: {e}") from None
                self.mgr.store.audit(who, "ранний отсев (XDP)", f"{iface}: выключен")
            if on and iface not in self.xdp_ifaces:
                self.xdp_ifaces.append(iface)
            if not on:
                while iface in self.xdp_ifaces:
                    self.xdp_ifaces.remove(iface)
            self.mgr.store.set_setting("xdp.ifaces", json.dumps(list(self.xdp_ifaces)))
        return self.xdp_info()

    def status(self) -> dict:
        s = self.mgr.status()
        s["mode"] = self.mode()
        s["host"] = socket.gethostname()
        s["addrs"] = local_addrs()
        s["export"] = self.exporter.status() if self.exporter else None
        s["early"] = self.xdp_info()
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
            dom = {"enabled": self._domains().enabled(), "seen": m.counter(maps.CNT_DOM_SEEN).packets,
                   "blocked": m.counter(maps.CNT_DOM_BLOCK).packets, "waiting": m.counter(maps.CNT_DOM_WAIT).packets,
                   "quic": m.counter(maps.CNT_QUIC_BLOCK).packets}
        by_hook = collections.Counter(ct.HOOKS.get(c.hook, "?") for c in conns)
        with self.lock:
            series = list(self.series)
        since = time.time() - 3600
        top = [{"ip": r[0], "n": r[1], "why": r[2] or "правило"} for r in self.db.execute(
            "SELECT src, COUNT(*) n, MAX(prefix) FROM events WHERE ts > ? AND verdict IN ('drop', 'reject') "
            "AND hook != 'connect' GROUP BY src ORDER BY n DESC LIMIT 5", (since,))]
        return {"hooks": hooks, "xdp": xdp, "domains": dom,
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
        allowed = self._allowed_index()
        out = []
        for c in sorted(conns, key=lambda c: -c.last):
            proto = ct.PROTOS.get(c.proto, str(c.proto))
            path = events.exe_of(c.pid) if c.pid else ""
            site = self._domains().name_of(str(c.dst)) if c.hook != 1 else ""
            out.append({"proto": proto, "hook": ct.HOOKS.get(c.hook, "?"),
                        "src": hostport(c.src, c.sport, proto), "dst": hostport(c.dst, c.dport, proto),
                        "state": c.state, "tcp": ct.TCP_STATES.get(c.tcp_state, "-") if c.proto == 6 else "",
                        "pkts": sum(c.pkts), "bytes": sum(c.bytes),
                        "age": round((now - c.created) / 1e9), "idle": round((now - c.last) / 1e9),
                        "pid": c.pid, "prog": os.path.basename(path) if path else "",
                        "site": site, "decision": self._allowed_by(allowed, c, proto, path, site)})
        return {"conns": out}

    def _allowed_index(self) -> dict:
        """Действующие разрешения (единые решения): (адрес источника, порт) / путь программы / имя сайта → решение."""
        from .verdicts import parse_port
        idx: dict = {"input": {}, "app": {}, "domain": {}}
        for v in self.mgr.verdicts.list(action="allow"):
            short = {"id": v["id"], "who": v["who"], "expires": v["expires"], "object": v["label"],
                     "origin": v["origin_text"]}
            if v["kind"] == "port":
                src, _, dport = parse_port(v["object"])
                idx["input"][(src, dport)] = short
            elif v["kind"] == "app":
                path = v["object"] if v["scope"] == "path" else (v["info"] or {}).get("path")
                if path:
                    idx["app"][path] = short
            elif v["kind"] == "site":
                idx["domain"][v["object"]] = short
        return idx

    @staticmethod
    def _allowed_by(idx: dict, c, proto: str, path: str, site: str) -> dict | None:
        """Соединение пропущено по решению оператора? (входящее/транзитное — по адресу и порту,
        исходящее — по программе или сайту)."""
        if c.hook in (1, 2):
            d = idx["input"].get((str(c.src), int(c.dport)))
            if d:
                return d
        if path and path in idx["app"]:
            return idx["app"][path]
        if site:
            for name, d in idx["domain"].items():
                if site == name or site.endswith("." + name):
                    return d
        return None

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
            self.mgr.blacklist_add(victim, 0, f"{proto} {src} → {dst}", who, "разрыв соединения")
        self.mgr.store.audit(who, "разрыв соединения", f"{proto} {src} → {dst}"
                             + (f"; {victim} в чёрный список" if block else ""))
        return {"killed": n, "blocked": victim if block else None}

    # ---------- сайты (этап 18) ----------
    def _domains(self):
        if self.domains is None:
            from . import domains
            self.domains = domains.DomainFilter(self.mgr.store, self.open_maps)
            self.domains.verdicts = self.mgr.verdicts
            try:
                self.domains.load()
            except OSError:
                pass
        return self.domains

    def sites(self) -> dict:
        return self._domains().inventory()

    def set_sites(self, on: bool, who: str) -> dict:
        try:
            return self._domains().set_enabled(on, who)
        except (OSError, RuntimeError) as e:
            raise OpError(f"фильтр сайтов: {e}") from None

    def site_options(self, who: str, noquic=None, nodoh=None) -> dict:
        return self._domains().set_options(who, noquic, nodoh)

    def site_trust(self, name: str, action: str, who: str) -> dict:
        return self._domains().set_exception(name, action, who)

    def site_trust_del(self, eid: int, who: str) -> dict:
        return self._domains().del_exception(eid, who)

    def site_protect(self, name: str, who: str) -> dict:
        return self._domains().add_protect(name, who)

    def site_protect_del(self, pid: int, who: str) -> dict:
        return self._domains().del_protect(pid, who)

    def site_source_add(self, name: str, url: str, fmt: str, who: str) -> dict:
        return self._domains().add_source(name, url, fmt, who)

    def site_source_toggle(self, sid: int, enabled: bool, who: str) -> dict:
        return self._domains().toggle_source(sid, enabled, who)

    def site_source_del(self, sid: int, who: str) -> dict:
        return self._domains().del_source(sid, who)

    def site_update(self, who: str) -> dict:
        d = self._domains()
        self.mgr.store.audit(who, "фильтр сайтов: обновление списков", "запущено")
        return {"started": d.update_async(who), "updating": True}

    def site_import(self, name: str, text: str, who: str) -> dict:
        return self._domains().import_list(name, text, who)

    def site_check(self, name: str) -> dict:
        return self._domains().check(name)

    # ---------- программы (этап 17) ----------
    def _trust(self):
        if self.trust is None:
            from . import apptrust
            self.trust = apptrust.AppTrust(self.mgr.store, self.open_maps,
                                           cgroup_on=lambda: bool(loader.attached()["cgroup"]))
            self.trust.verdicts = self.mgr.verdicts
        return self.trust

    def apps_ctl(self) -> dict:
        """Состояние раздела «Приложения»: фильтр программ, режим работы (он решает судьбу незнакомых)."""
        on = bool(loader.attached()["cgroup"])
        return {"cgroup": on, "mode": self.mode(), "source": "connect" if on else "ss",
                "trusted": self._trust().last_reconcile}

    def apps(self) -> dict:
        """Этап 20: одна таблица программ с названиями и состоянием."""
        t = self._trust()
        items = t.programs()
        dom = self._domains()
        for a in items:
            for x in a.get("dests") or []:
                x["site"] = dom.name_of(x.get("dst", ""))
        counts: dict[str, int] = {}
        for a in items:
            counts[a["state"]] = counts.get(a["state"], 0) + 1
        return {"apps": items, **self.apps_ctl(), "counts": counts, "exceptions": t.exceptions(),
                "modified": sum(a["origin"] == "modified" for a in items)}

    def apps_installed(self, q: str) -> dict:
        """«Добавить программу…»: поиск по установленным (.desktop и исполняемые файлы пакетов)."""
        t = self._trust()
        with t.lock:
            t.dpkg.refresh()
        return {"items": t.names.search(q)}

    def set_cgroup(self, on: bool, who: str) -> dict:
        """Фильтр программ (cgroup connect/sendmsg): включить/выключить; выбор хранится в БД
        (settings: cgroup.enabled) и действует после перезапуска службы. Перед включением служба записывает
        решения для программ из пакетов — чтобы они не попали в «незнакомые»."""
        with self.lock:
            at = bool(loader.attached()["cgroup"])
            if on and not at:
                t = self._trust()
                t.reconcile()
                try:
                    loader.attach_cgroup()
                except (OSError, RuntimeError) as e:
                    raise OpError(f"не удалось подключить фильтр программ: {e}") from None
                r = t.last_reconcile
                self.mgr.store.audit(who, "фильтр программ (cgroup)",
                                     f"включён: из пакетов разрешено {r.get('allow', 0)}, запрещено изменённых "
                                     f"{r.get('deny', 0)}; незнакомые — по режиму работы ({self.mode()})")
                self.mgr.prompts.restore()
            elif not on and at:
                try:
                    loader.detach_cgroup()
                except (OSError, RuntimeError) as e:
                    raise OpError(f"не удалось снять фильтр программ: {e}") from None
                self.mgr.store.audit(who, "фильтр программ (cgroup)", "выключен: правила app … не действуют")
            self.mgr.store.set_setting("cgroup.enabled", "1" if on else "0")
        return self.apps_ctl()

    def _apply_lines(self, add: list[str], who: str = "", comment: str = "") -> dict | None:
        """Добавить строки в начало цепочки output и применить с подтверждением за 60 с. None — уже есть."""
        from .rulegen import DuplicateRule, insert_rule
        cur = self.mgr.store.current()
        text = cur["text"] if cur else ""
        try:
            new, _ = insert_rule(text, "output", add, "top")
        except DuplicateRule:
            return None
        return self.mgr.apply_text(new, "приложения", who, 60, comment)

    def set_app_trust(self, scope: str, value: str, action: str, who: str) -> dict:
        return self._trust().set_exception(scope, value, action, who)

    def del_app_trust(self, eid: int, who: str) -> dict:
        return self._trust().del_exception(eid, who)

    def app_rules(self, items: list, who: str) -> dict:
        """«Обучение → правила»: [{path|user, action: accept|drop}] → строки app path/app user в output,
        применение с подтверждением за 60 с."""
        lines = []
        for it in items:
            act = it.get("action")
            if act not in ("accept", "drop"):
                raise ValueError("действие: accept или drop")
            if it.get("user"):
                u = str(it["user"])
                if not re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,31}", u):
                    raise ValueError(f"недопустимое имя пользователя: {u}")
                lines.append(f'app user "{u}" {act}')
                continue
            p = str(it.get("path") or "")
            if not p.startswith("/") or any(c in p for c in '"\\\n') or len(p) > 1024:
                raise ValueError(f"недопустимый путь: {p}")
            if not os.path.exists(p):
                raise ValueError(f"файла {p} нет — правило по программе нельзя создать")
            lines.append(f'app path "{p}" {act}')
        if not lines:
            raise ValueError("не выбрано ни одной программы")
        res = self._apply_lines(lines, who, f"правила для программ: {len(lines)}")
        if res is None:
            raise OpError("такие правила уже есть")
        return {**res, "lines": lines}

    # ---------- чёрный список (этап 20: представление единых решений «запретить») ----------
    def blacklist(self) -> dict:
        """Всё, что запрещено, по видам: items — адреса (карта ядра + решение), ports, apps, sites — решения
        «запретить». Снятие любой строки — удаление решения (DELETE /api/verdicts/{id}) — везде."""
        from .verdicts import parse_port
        deny = self.mgr.verdicts.list(action="deny")
        ports, apps, sites = [], [], []
        names = None
        for v in deny:
            row = {"id": v["id"], "object": v["object"], "label": v["label"], "origin": v["origin"],
                   "origin_text": v["origin_text"], "prompt": v["prompt"], "who": v["who"], "created": v["created"],
                   "expires": v["expires"], "reason": v["reason"], "scope": v["scope"], "where": v["where"]}
            if v["kind"] == "port":
                src, proto, dport = parse_port(v["object"])
                ports.append({**row, "device": src, "port": dport, "proto": proto,
                              "target": (v["info"] or {}).get("dst", ""), "hook": v["scope"]})
            elif v["kind"] == "app":
                path = v["object"] if v["scope"] == "path" else (v["info"] or {}).get("path", "")
                name = v["label"]
                if path:
                    try:
                        t = self._trust()
                        names = names or t.names
                        name = names.name(path, t.origin(path)["pkg"])[0]
                    except Exception:           # noqa: BLE001 — без названия: путь
                        name = os.path.basename(path)
                apps.append({**row, "name": name, "path": path, "user": (v["info"] or {}).get("user", ""),
                             "src": "admin" if v["scope"] in ("package", "folder") else "operator"})
            elif v["kind"] == "site":
                sites.append({**row, "src": "operator"})
        return {"items": self.mgr.blacklist_items(), "ports": ports, "apps": apps, "sites": sites,
                "denied": self.mgr.prompts.decisions(verdict="drop")}

    # ---------- единые решения (этап 20) ----------
    ADMIN_ONLY = "решение по пакету, папке и «спросить» — политика администратора"

    @staticmethod
    def _admin_only(kind: str, scope: str, action: str) -> bool:
        return kind == "app" and (scope in ("package", "folder") or action == "ask")

    def verdicts(self, kind: str = "", action: str = "") -> dict:
        return {"verdicts": self.mgr.verdicts.list(kind, action)}

    def verdict_put(self, b: dict, who: str, role: str) -> dict:
        kind, scope, action = str(b.get("kind", "")), str(b.get("scope", "")), str(b.get("action", ""))
        if self._admin_only(kind, scope or "path", action) and role != "admin":
            raise PermissionError(self.ADMIN_ONLY)
        ttl = float(b.get("ttl") or 0)
        if kind == "app" and action == "deny" and not b.get("confirm"):
            from .apptrust import critical
            why = critical(str(b.get("object", ""))) if (scope or "path") == "path" else ""
            if why:
                raise NeedConfirm(why)
        if action == "mode":                         # «по режиму работы» — снять решение
            sc, obj = self.mgr.verdicts.normalize(kind, scope, str(b.get("object", "")))
            v = self.mgr.verdicts.find(kind, obj, sc)
            if v is None:
                return {"deleted": None}
            return self.verdict_del(v["id"], who, role)
        return self.mgr.verdicts.put(kind, str(b.get("object", "")), action, who, scope=scope, origin="manual",
                                     ttl=ttl, reason=str(b.get("reason", ""))[:200])

    def verdict_del(self, vid: int, who: str, role: str) -> dict:
        v = self.mgr.verdicts.get(vid)
        if v is None:
            raise KeyError(f"нет решения {vid}")
        if self._admin_only(v["kind"], v["scope"], v["action"]) and role != "admin":
            raise PermissionError(self.ADMIN_ONLY)
        return self.mgr.verdicts.remove(vid, who)

    def verdict_many(self, b: dict, who: str, role: str) -> dict:
        """Одно действие для нескольких объектов (выделенные программы / сайты): [{kind, scope, object}]."""
        items = b.get("items")
        if not isinstance(items, list) or not items or len(items) > 1000:
            raise ValueError("items — список объектов")
        done, errors = [], []
        with self.mgr.verdicts.batch(who):
            for it in items:
                try:
                    done.append(self.verdict_put({**it, "action": b.get("action"), "ttl": b.get("ttl"),
                                                  "confirm": b.get("confirm")}, who, role))
                except (ValueError, KeyError, PermissionError) as e:
                    errors.append({"object": it.get("object"), "error": str(e.args[0] if e.args else e)})
        return {"done": done, "errors": errors}

    def timeout_options(self) -> dict:
        from .prompts import PROMPT_TTL
        return {**self.mgr.verdicts.timeout_options(), "prompt_ttl": PROMPT_TTL}

    def set_timeout_options(self, b: dict, who: str) -> dict:
        self.mgr.verdicts.set_timeout_options(
            who, b.get("input"), None if b.get("ttl") is None else float(b["ttl"]),
            b.get("protect") if isinstance(b.get("protect"), list) else None,
            None if b.get("protect_auto") is None else bool(b["protect_auto"]))
        return self.timeout_options()

    def blacklist_add(self, net: str, ttl: float, reason: str, who: str) -> dict:
        return self.mgr.blacklist_add(net, ttl, reason, who, "вручную")

    def blacklist_del(self, net: str, who: str) -> dict:
        return self.mgr.blacklist_del(net, who)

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
            sql += " AND (src LIKE ? OR dst LIKE ? OR prefix LIKE ? OR comm LIKE ? OR path LIKE ? OR domain LIKE ?)"
            args += [like] * 6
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

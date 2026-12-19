"""Единые решения (этап 20, specs/20-unified-decisions.md).

Одна таблица `verdicts` — источник истины для всего, что разрешено или запрещено решением человека или службы:
адрес целиком (чёрный список), адрес источника → порт узла, программа, сайт. Все разделы интерфейса
(«Запросы», «Чёрный список», «Приложения», «Сайты», «Правила») — представления этой таблицы; любое изменение
идёт через Verdicts.put / Verdicts.remove, которые:
  1) пишут строку таблицы;
  2) применяют решение в карте ядра (blacklist_v4/v6, ask_dec, через фильтр программ — ask_dec по inode,
     через фильтр сайтов — dom_dec);
  3) пересобирают управляемый блок правил (Manager.reapply_managed) — запреты видны в «Правилах», в истории
     версий и в экспорте.
Карта и правило — два представления одного запрета в одной eBPF-программе (наглядность, а не второй рубеж).
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import subprocess
import threading
import time

from .maps import boot_now_ns
from .prompts import ASK_DEC, ASK_KEY, V_ACCEPT, V_DROP

KINDS = ("address", "port", "app", "site")
ACTIONS = ("allow", "deny", "ask")
APP_SCOPES = ("path", "package", "folder", "file")
PORT_SCOPES = ("input", "forward")
KIND_RU = {"address": "адрес", "port": "адрес и порт", "app": "программа", "site": "сайт"}
ACTION_RU = {"allow": "разрешить", "deny": "запретить", "ask": "спросить"}
ORIGIN_RU = {"prompt": "по запросу", "manual": "вручную", "auto": "нет решения за 120 с",
             "kill": "разрыв соединения"}
SCOPE_RU = {"path": "программа", "package": "пакет", "folder": "папка", "file": "файл (один раз)",
            "input": "входящее", "forward": "транзит"}
MANAGED_HEAD = ("# Решения — управляется Рубежом. Вручную не редактируется: меняется в разделах «Запросы»,\n"
                "# «Чёрный список», «Приложения», «Сайты». Карта ядра и это правило — два представления\n"
                "# одного решения.\n")


def port_object(src: str, proto: str, dport: int) -> str:
    return f"{ipaddress.ip_address(str(src))}|{proto or 'tcp'}|{int(dport)}"


def parse_port(obj: str) -> tuple[str, str, int]:
    src, proto, dport = obj.split("|")
    return src, proto, int(dport)


def port_akey(src: str, dport: int) -> str:
    """Ключ ask_dec входящего/транзитного запроса (как prompts.ask_key: адрес источника + порт)."""
    a = ipaddress.ip_address(str(src))
    return ASK_KEY.pack(1, a.version, int(dport), 0, 0, a.packed.ljust(16, b"\0")).hex()


def where_of(kind: str, action: str) -> str:
    """Где видно решение (кроме «Запросов → Принятые решения»)."""
    if action == "deny":
        return {"address": "Чёрный список → Адреса", "port": "Чёрный список → Порты",
                "app": "Чёрный список → Приложения", "site": "Чёрный список → Сайты"}.get(kind, "Чёрный список")
    return {"port": "Соединения", "app": "Приложения", "site": "Сайты"}.get(kind, "")


def label_of(kind: str, scope: str, obj: str, info: dict | None = None) -> str:
    """Объект решения коротко — для таблиц и журнала аудита."""
    info = info or {}
    if kind == "port":
        try:
            src, proto, dport = parse_port(obj)
        except ValueError:
            return obj
        return f"{src} → порт {dport}/{proto}" + (" (транзит)" if scope == "forward" else "")
    if kind == "app":
        if scope == "file":
            return info.get("path") or info.get("comm") or "программа"
        return {"package": "пакет ", "folder": "папка "}.get(scope, "") + obj
    return obj


_lan_cache: dict = {}


def lan_subnets(now: float | None = None) -> list[str]:
    """Подсети локальных интерфейсов, через которые не идёт маршрут по умолчанию (LAN). Кэш на 60 с."""
    now = now or time.time()
    if _lan_cache.get("ts", 0) > now - 60:
        return _lan_cache["nets"]
    nets: list[str] = []
    try:
        routes = json.loads(subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True,
                                           text=True, timeout=5).stdout or "[]")
        wan = {r.get("dev") for r in routes}
        addrs = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True,
                                          timeout=5).stdout or "[]")
        for i in addrs:
            if i.get("ifname") in wan or i.get("ifname") == "lo":
                continue
            for a in i.get("addr_info") or []:
                if a.get("family") == "inet" or (a.get("family") == "inet6" and a.get("scope") == "global"):
                    nets.append(str(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    _lan_cache.update(ts=now, nets=list(dict.fromkeys(nets)))
    return _lan_cache["nets"]


class Verdicts:
    def __init__(self, store, open_maps):
        self.store, self.open_maps = store, open_maps
        self.lock = threading.RLock()
        self.trust_of = None        # () → apptrust.AppTrust | None (задаёт Panel)
        self.domains_of = None      # () → domains.DomainFilter | None
        self.on_change = None       # (who) → None: пересобрать блок правил (Manager.reapply_managed)
        self._batch = 0
        self._dirty: str | None = None

    @property
    def db(self):
        return self.store.db

    # ---------- чтение ----------
    def _out(self, r) -> dict:
        d = dict(r)
        try:
            d["info"] = json.loads(d.get("info") or "{}")
        except ValueError:
            d["info"] = {}
        d["label"] = label_of(d["kind"], d["scope"], d["object"], d["info"])
        d["where"] = where_of(d["kind"], d["action"])
        d["origin_text"] = ORIGIN_RU.get(d["origin"], d["origin"]) + (f" №{d['prompt']}" if d.get("prompt") else "")
        return d

    def list(self, kind: str = "", action: str = "") -> list[dict]:
        sql, args = "SELECT * FROM verdicts WHERE (expires IS NULL OR expires > ?)", [time.time()]
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        if action:
            sql += " AND action = ?"
            args.append(action)
        return [self._out(r) for r in self.db.execute(sql + " ORDER BY created DESC, id DESC", args)]

    def get(self, vid: int) -> dict | None:
        r = self.db.execute("SELECT * FROM verdicts WHERE id = ?", (vid,)).fetchone()
        return self._out(r) if r else None

    def find(self, kind: str, obj: str, scope: str | None = None) -> dict | None:
        sql, args = "SELECT * FROM verdicts WHERE kind = ? AND object = ?", [kind, obj]
        if scope is not None:
            sql += " AND scope = ?"
            args.append(scope)
        r = self.db.execute(sql + " ORDER BY id DESC LIMIT 1", args).fetchone()
        return self._out(r) if r else None

    # ---------- проверка ----------
    def normalize(self, kind: str, scope: str, obj: str) -> tuple[str, str]:
        """Каноническая (область, объект) — для поиска решения без его действия."""
        act = "deny" if kind in ("address", "port") else "allow"
        sc, o, _ = self._norm(kind, scope, obj, act, "x" if scope == "file" else None)
        return sc, o

    def _norm(self, kind: str, scope: str, obj: str, action: str, akey: str | None) -> tuple[str, str, str | None]:
        if kind not in KINDS:
            raise ValueError("вид решения: address, port, app или site")
        if action not in ACTIONS:
            raise ValueError("действие: allow, deny или ask")
        obj = str(obj or "").strip()
        if not obj or len(obj) > 4096 or "\n" in obj:
            raise ValueError("пустой или слишком длинный объект решения")
        if kind == "address":
            if action != "deny":
                raise ValueError("адрес целиком можно только запретить (чёрный список)")
            try:
                return "", str(ipaddress.ip_network(obj, strict=False)), None
            except ValueError:
                raise ValueError(f"«{obj}» — не адрес IPv4/IPv6 и не подсеть") from None
        if kind == "port":
            scope = scope or "input"
            if scope not in PORT_SCOPES:
                raise ValueError("порт: scope input или forward")
            if action == "ask":
                raise ValueError("для порта — только разрешить или запретить")
            try:
                src, proto, dport = parse_port(obj)
                obj = port_object(src, proto, dport)
            except ValueError:
                raise ValueError("порт: объект «адрес|протокол|порт»") from None
            if proto not in ("tcp", "udp") or not 0 < dport < 65536:
                raise ValueError("порт: протокол tcp/udp, номер 1–65535")
            return scope, obj, akey or port_akey(src, dport)
        if kind == "app":
            scope = scope or "path"
            if scope not in APP_SCOPES:
                raise ValueError("программа: scope path, package, folder или file")
            if scope in ("path", "folder") and not obj.startswith("/"):
                raise ValueError("путь должен быть абсолютным")
            if scope == "folder":
                obj = obj.rstrip("/") + "/"
            if scope == "file":
                if not akey:
                    raise ValueError("решение по файлу программы — только по запросу")
                if action == "ask":
                    raise ValueError("«спросить» — для программы, пакета или папки")
            return scope, obj, akey
        # site
        from .domains import norm
        n = norm(obj)
        if not n:
            raise ValueError("недопустимое имя сайта")
        if action == "ask":
            raise ValueError("по сайтам оператора не спрашивают: разрешить или запретить")
        return "", n, None

    # ---------- запись ----------
    def put(self, kind: str, obj: str, action: str, who: str, *, scope: str = "", origin: str = "manual",
            prompt: int | None = None, ttl: float | None = None, akey: str | None = None, title: str = "",
            info: dict | None = None, reason: str = "") -> dict:
        """Создать или заменить решение (ключ — вид + область + объект) и применить его везде.
        ttl — секунды (None или 0 — бессрочно)."""
        scope, obj, akey = self._norm(kind, scope, obj, action, akey)
        if origin not in ORIGIN_RU:
            raise ValueError("происхождение: prompt, manual, auto или kill")
        now = time.time()
        exp = now + ttl if ttl else None
        with self.lock:
            old = self.db.execute("SELECT akey FROM verdicts WHERE kind = ? AND scope = ? AND object = ?",
                                  (kind, scope, obj)).fetchone()
            if old and old["akey"] and old["akey"] != akey:
                try:
                    self._ask_dec(old["akey"], None, None)      # прежний ключ файла больше не действует
                except (OSError, RuntimeError):
                    pass
            with self.store.lock:
                if akey:     # тот же ключ ядра у другой строки (например, порт из старой записи) — заменить
                    self.db.execute("DELETE FROM verdicts WHERE akey = ? AND NOT (kind = ? AND scope = ? AND object = ?)",
                                    (akey, kind, scope, obj))
                self.db.execute(
                    "INSERT INTO verdicts (kind, scope, object, action, origin, prompt, who, created, expires, akey, "
                    "title, info, reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(kind, scope, object) DO UPDATE SET action=excluded.action, origin=excluded.origin, "
                    "prompt=excluded.prompt, who=excluded.who, created=excluded.created, expires=excluded.expires, "
                    "akey=excluded.akey, title=excluded.title, info=excluded.info, reason=excluded.reason",
                    (kind, scope, obj, action, origin, prompt, who, now, exp, akey, title[:300],
                     json.dumps(info or {}, ensure_ascii=False), reason[:200]))
                row = self.db.execute("SELECT * FROM verdicts WHERE kind = ? AND scope = ? AND object = ?",
                                      (kind, scope, obj)).fetchone()
            v = self._out(row)
            self._apply(v)
        # названия действий — прежние (на них опираются правила Wazuh: ^чёрный список, ^решение по запросу)
        if kind == "address":
            act = "чёрный список: добавлен"
        elif origin in ("prompt", "auto"):
            act = "решение по запросу"
        else:
            act = {"app": "доверие программам: решение", "site": "фильтр сайтов: решение"}.get(kind, "решение")
        self.store.audit(who, act, f"{KIND_RU[kind]} {v['label']}: {ACTION_RU[action]}"
                         + (f" на {ttl:g} с" if ttl else " бессрочно") + f" ({v['origin_text']})"
                         + (f": {reason}" if reason else ""))
        self._changed(who)
        return v

    def remove(self, vid: int, who: str, why: str = "") -> dict:
        with self.lock:
            v = self.get(vid)
            if v is None:
                raise KeyError(f"нет решения {vid}")
            with self.store.lock:
                self.db.execute("DELETE FROM verdicts WHERE id = ?", (vid,))
            self._unapply(v)
        if not why:
            why = "чёрный список: удалён" if v["kind"] == "address" else "отмена решения"
        elif v["kind"] == "address" and not why.startswith("чёрный список"):
            why = f"чёрный список: {why}"
        self.store.audit(who, why, f"{KIND_RU[v['kind']]} {v['label']}: {ACTION_RU[v['action']]}")
        self._changed(who)
        return {"deleted": vid, "kind": v["kind"], "object": v["object"]}

    def expire(self) -> int:
        """Решения с истёкшим сроком — удалить везде (одна пересборка блока правил)."""
        rows = self.db.execute("SELECT id FROM verdicts WHERE expires IS NOT NULL AND expires <= ?",
                               (time.time(),)).fetchall()
        if not rows:
            return 0
        with self.batch("rubezhd"):
            for r in rows:
                try:
                    self.remove(r[0], "rubezhd", "срок решения истёк")
                except KeyError:
                    pass
        return len(rows)

    @contextlib.contextmanager
    def batch(self, who: str):
        """Несколько решений — одна пересборка блока правил."""
        with self.lock:
            self._batch += 1
        try:
            yield self
        finally:
            with self.lock:
                self._batch -= 1
                dirty = self._dirty if self._batch == 0 else None
                if self._batch == 0:
                    self._dirty = None
            if dirty is not None and self.on_change:
                self.on_change(dirty)

    def _changed(self, who: str) -> None:
        if self._batch:
            self._dirty = who
        elif self.on_change:
            self.on_change(who)

    # ---------- ядро ----------
    def _ask_dec(self, akey: str, action: str | None, expires: float | None) -> None:
        with self.open_maps() as m:
            t = m.need("ask_dec")
            if action is None:
                try:
                    t.delete(bytes.fromhex(akey))
                except OSError:
                    pass
                return
            exp = boot_now_ns() + int((expires - time.time()) * 1e9) if expires else 0
            t.update(bytes.fromhex(akey), ASK_DEC.pack(exp, V_ACCEPT if action == "allow" else V_DROP, 0))

    def _apply(self, v: dict) -> None:
        k = v["kind"]
        if k == "address":
            with self.open_maps() as m:
                m.blacklist_add(v["object"], max(v["expires"] - time.time(), 1) if v["expires"] else 0)
        elif k == "port":
            self._ask_dec(v["akey"], v["action"], v["expires"])
        elif k == "app":
            if v["akey"]:           # решение по запросу: ключ файла, который спрашивал
                self._ask_dec(v["akey"], None if v["action"] == "ask" else v["action"], v["expires"])
            t = self.trust_of() if self.trust_of else None
            if t is not None and v["scope"] != "file":
                t.refresh_scope(v["scope"], v["object"])
        elif k == "site":
            d = self.domains_of() if self.domains_of else None
            if d is not None:
                d._changed()

    def _unapply(self, v: dict) -> None:
        k = v["kind"]
        if k == "address":
            try:
                with self.open_maps() as m:
                    m.blacklist_del(v["object"])
            except OSError:
                pass
        elif k == "port":
            self._ask_dec(v["akey"], None, None)
        elif k == "app":
            if v["akey"]:
                self._ask_dec(v["akey"], None, None)
            t = self.trust_of() if self.trust_of else None
            if t is not None and v["scope"] != "file":
                t.refresh_scope(v["scope"], v["object"])     # пересчёт по происхождению и оставшимся решениям
        else:
            self._apply(v)          # сайт: пересчёт по оставшимся решениям

    def restore(self) -> int:
        """Старт службы: адреса и решения по ключу — в карты ядра (программы по пути и сайты восстанавливают
        их фильтры, читая представления app_trust / dom_trust); истёкшие — удалить."""
        self.expire()
        n = 0
        for v in self.list():
            if v["kind"] in ("address", "port") or (v["kind"] == "app" and v["akey"]):
                try:
                    self._apply(v)
                    n += 1
                except (OSError, RuntimeError, ValueError):
                    pass
        return n

    # ---------- блок правил ----------
    def managed_text(self) -> str:
        """Текст .rbz управляемого блока (только запреты). Пустая строка — запретов нет."""
        deny = self.list(action="deny")
        if not deny:
            return ""
        a4 = sorted(v["object"] for v in deny if v["kind"] == "address" and ":" not in v["object"])
        a6 = sorted(v["object"] for v in deny if v["kind"] == "address" and ":" in v["object"])
        sites = sorted(v["object"] for v in deny if v["kind"] == "site")
        out = [MANAGED_HEAD, "table inet rubezh_decisions {"]
        if a4:
            out.append(f"\tset rzd_addr4 {{ type ipv4_addr; flags interval; elements = {{ {', '.join(a4)} }} }}")
        if a6:
            out.append(f"\tset rzd_addr6 {{ type ipv6_addr; flags interval; elements = {{ {', '.join(a6)} }} }}")
        if sites:
            out.append("\tset rzd_sites { type domain; elements = { "
                       + ", ".join(f'"{s}"' for s in sites) + " } }")
        chains: dict[str, list[str]] = {"input": [], "forward": [], "output": []}
        for hook in ("input", "forward"):
            if a4:
                chains[hook].append(f"ip saddr @rzd_addr4 drop  # чёрный список: адресов {len(a4)}")
            if a6:
                chains[hook].append(f"ip6 saddr @rzd_addr6 drop  # чёрный список: адресов {len(a6)}")
        for v in sorted((v for v in deny if v["kind"] == "port"), key=lambda v: v["id"]):
            src, proto, dport = parse_port(v["object"])
            fam = "ip6" if ":" in src else "ip"
            chains[v["scope"]].append(f"{fam} saddr {src} {proto} dport {dport} drop  # решение №{v['id']}")
        for v in sorted((v for v in deny if v["kind"] == "app"), key=lambda v: v["id"]):
            if v["scope"] == "path" and os.path.exists(v["object"]):
                chains["output"].append(f'app path "{v["object"]}" reject  # решение №{v["id"]}')
            else:
                what = v["label"] if v["scope"] in ("package", "folder") else f"программа {v['label']}"
                out.append(f"\t# решение №{v['id']}: {what} — запрещено фильтром программ "
                           "(в языке правил не выражается)")
        if sites:
            for hook in ("forward", "output"):
                chains[hook].append(f"domain @rzd_sites reject  # сайтов {len(sites)}")
        for hook, rules in chains.items():
            if rules:
                out.append(f"\tchain {hook} {{\n\t\ttype filter hook {hook} priority 0; policy accept;")
                out += [f"\t\t{r}" for r in rules]
                out.append("\t}")
        out.append("}")
        return "\n".join(out) + "\n"

    # ---------- защищённые адреса (не блокировать автоматически) ----------
    def timeout_options(self) -> dict:
        g = self.store.get_setting
        try:
            custom = json.loads(g("timeout.protect", "[]"))
        except ValueError:
            custom = []
        try:
            admins = json.loads(g("auth.admin_addrs", "[]"))
        except ValueError:
            admins = []
        auto_on = g("timeout.protect_auto", "1") == "1"
        auto = ([{"net": a, "why": "адрес, с которого входил администратор"} for a in admins]
                + [{"net": n, "why": "своя подсеть (LAN)"} for n in lan_subnets()])
        return {"input": g("timeout.input", "blacklist"), "ttl": float(g("timeout.ttl", "86400")),
                "protect": custom, "protect_auto": auto_on, "auto": auto}

    def set_timeout_options(self, who: str, input_action: str | None = None, ttl: float | None = None,
                            protect: list | None = None, protect_auto: bool | None = None) -> dict:
        s = self.store.set_setting
        if input_action is not None:
            if input_action not in ("blacklist", "port"):
                raise ValueError("действие по истечении: blacklist или port")
            s("timeout.input", input_action)
        if ttl is not None:
            if ttl < 0:
                raise ValueError("срок не может быть отрицательным")
            s("timeout.ttl", f"{float(ttl):g}")
        if protect is not None:
            nets = []
            for p in protect:
                try:
                    nets.append(str(ipaddress.ip_network(str(p).strip(), strict=False)))
                except ValueError:
                    raise ValueError(f"«{p}» — не адрес и не подсеть") from None
            s("timeout.protect", json.dumps(list(dict.fromkeys(nets))))
        if protect_auto is not None:
            s("timeout.protect_auto", "1" if protect_auto else "0")
        o = self.timeout_options()
        act = "адрес в чёрный список" if o["input"] == "blacklist" else "запрет порта"
        term = f"{o['ttl']:g} с" if o["ttl"] else "бессрочно"
        self.store.audit(who, "настройки: нет решения за 120 с",
                         f"входящее — {act}, срок {term}, не блокировать: {', '.join(o['protect']) or '—'}"
                         + (" + автоматически" if o["protect_auto"] else ""))
        return o

    def protected(self, addr: str) -> str | None:
        """Адрес в списке «никогда не блокировать автоматически»? → причина или None."""
        try:
            a = ipaddress.ip_address(str(addr))
        except ValueError:
            return None
        o = self.timeout_options()
        items = [{"net": n, "why": "в списке «не блокировать автоматически»"} for n in o["protect"]]
        if o["protect_auto"]:
            items += o["auto"]
        for i in items:
            try:
                if a in ipaddress.ip_network(i["net"], strict=False):
                    return f"{i['net']}: {i['why']}"
            except ValueError:
                continue
        return None

    def note_admin_login(self, addr: str) -> None:
        """Вход администратора: адрес запоминается (последние 5) — его не заблокирует автоматика."""
        try:
            a = str(ipaddress.ip_address(str(addr)))
        except ValueError:
            return
        try:
            cur = json.loads(self.store.get_setting("auth.admin_addrs", "[]"))
        except ValueError:
            cur = []
        new = [a] + [x for x in cur if x != a]
        if new[:5] != cur:
            self.store.set_setting("auth.admin_addrs", json.dumps(new[:5]))

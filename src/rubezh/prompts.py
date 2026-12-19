"""События и интерактивный режим «Разрешить / Запретить» (раздел 6 архитектуры).

Служба читает кольцевой буфер `events`, обогащает события (PID → путь программы,
UID → пользователь), пишет их в БД, а события ask превращает в запросы оператору.
Решение оператора — единое решение (verdicts.py, этап 20): таблица verdicts, карта ядра и блок правил.
Запрос ждёт решения PROMPT_TTL = 120 с от первой попытки; без ответа служба применяет действие по истечении
(настройки «timeout.*»: адрес в чёрный список или запрет порта; программа — запрет).
"""
from __future__ import annotations

import contextlib
import json
import struct
import threading
import time

from . import events
from .store import Store

ASK_KEY = struct.Struct("<BBHIQ16s")       # struct rz_ask_key
ASK_DEC = struct.Struct("<QII")            # struct rz_ask_dec
V_ACCEPT, V_DROP = 1, 2
PROMPT_TTL = 120                           # срок решения оператора от первой попытки
ONCE = 60                                  # «разрешить один раз» — окно для повторной попытки
KEEP_EVENTS = 200_000


def ask_key(ev: events.Event) -> bytes:
    if ev.kind == "domask":                     # сайт (этап 18): хэш совпавшего имени
        return ASK_KEY.pack(3, 0, 0, 0, ev.dhit, bytes(16))
    if ev.hook == "connect":
        return ASK_KEY.pack(2, 0, 0, ev.app_dev, ev.app_ino, bytes(16))
    import ipaddress
    a = ipaddress.ip_address(ev.src).packed.ljust(16, b"\0")
    return ASK_KEY.pack(1, ev.family, ev.dport, 0, 0, a)


KIND_RU = {"input": "адрес и порт", "app": "программа", "domain": "сайт"}


def object_of(kind: str, info: dict, title: str = "") -> str:
    """Что разрешено или запрещено решением — коротко, для таблиц."""
    if kind == "input" and info.get("src"):
        return f"{info['src']} → порт {info.get('dport')}/{info.get('proto', 'tcp')}"
    if kind == "app":
        return info.get("path") or info.get("comm") or title
    if kind == "domain":
        return info.get("registrable") or info.get("domain") or title
    return title


def where_of(kind: str, verdict: str = "accept") -> str:
    """Где ещё видно действующее решение (кроме «Запросов»)."""
    from .verdicts import where_of as w
    return w({"input": "port", "domain": "site"}.get(kind, kind), "deny" if verdict == "drop" else "allow")


class Prompts:
    def __init__(self, store: Store, open_maps):
        self.store, self.open_maps = store, open_maps
        self.lock = threading.RLock()
        self.n = 0
        # этап 17: автоматическое решение по происхождению программы (AppTrust.on_ask): (ev, path) → (verdict, why) | None
        self.auto = None
        # путь программы по (устройство, inode), если процесс успел завершиться (AppTrust.path_of)
        self.path_of = None
        # этап 18: заголовок запроса по сайту (DomainFilter.title_of): ev → (заголовок, подробности)
        self.domain_title = None
        # этап 20: единые решения (verdicts.Verdicts) — задаёт Manager
        self.verdicts = None

    # ---------- события ----------
    def on_event(self, ev: events.Event, prefix: str = "") -> str:
        """Событие → журнал (и запрос, если ask). Возвращает путь программы (для экспорта)."""
        path = events.exe_of(ev.pid) if ev.pid else ""
        if ev.hook == "connect" and self.path_of is not None and ev.app_ino:
            try:
                path = self.path_of(ev.app_dev, ev.app_ino, ev.pid, ev.comm) or path
            except Exception:           # noqa: BLE001
                pass
        db = self.store.db
        with self.store.lock:
            db.execute("INSERT INTO events (ts, kind, hook, verdict, prefix, family, proto, src, sport, dst, "
                       "dport, ifname, pid, uid, comm, path, domain) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (ev.time.timestamp(), ev.kind, ev.hook, ev.verdict, prefix, ev.family, ev.proto,
                        ev.src, ev.sport, ev.dst, ev.dport, ev.ifname() if ev.ifindex else "",
                        ev.pid, ev.uid, ev.comm, path, ev.domain))
        if ev.kind == "ask":               # по сайтам запросов нет (этап 20): domask — только запись в журнал
            self._ask(ev, path)
        self.n += 1
        if self.n % 1000 == 0:
            with self.store.lock:
                db.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (KEEP_EVENTS,))
        return path

    def _ask(self, ev: events.Event, path: str) -> None:
        key = ask_key(ev).hex()
        if ev.kind == "domask":
            title, info = f"открывается {ev.domain}", {"domain": ev.domain, "src": ev.src, "dst": ev.dst}
            if self.domain_title is not None:
                try:
                    title, info = self.domain_title(ev)
                except Exception:       # noqa: BLE001
                    pass
            kind = "domain"
        elif ev.hook == "connect":
            user = events.user_of(ev.uid)
            prog = path or ev.comm
            title = f"{prog} ({user}) хочет подключиться к {ev.dst}:{ev.dport}/{ev.proto}"
            info = {"path": path, "comm": ev.comm, "pid": ev.pid, "uid": ev.uid, "user": user,
                    "dst": ev.dst, "dport": ev.dport, "proto": ev.proto}
            kind = "app"
        else:
            title = f"{ev.src} → порт {ev.dport}/{ev.proto} ({ev.hook})"
            info = {"src": ev.src, "dst": ev.dst, "dport": ev.dport, "proto": ev.proto, "hook": ev.hook}
            kind = "input"
        db = self.store.db
        if kind == "app" and self.auto is not None:
            try:
                r = self.auto(ev, path)
            except Exception:           # noqa: BLE001 — без автоматики запрос уйдёт оператору
                r = None
            if r:
                verdict, why = r
                with self.store.lock:
                    db.execute("INSERT INTO prompts (created, last, akey, kind, title, info, status, decision) "
                               "VALUES (?, ?, ?, ?, ?, ?, 'decided', ?)",
                               (time.time(), time.time(), key, kind, title, json.dumps(info, ensure_ascii=False),
                                f"{verdict} автоматически: {why}"))
                return
        with self.store.lock:
            row = db.execute("SELECT id FROM prompts WHERE akey = ? AND status = 'pending'", (key,)).fetchone()
            if row:
                db.execute("UPDATE prompts SET last = ?, hits = hits + 1 WHERE id = ?", (time.time(), row[0]))
            else:
                db.execute("INSERT INTO prompts (created, last, akey, kind, title, info, status) "
                           "VALUES (?, ?, ?, ?, ?, ?, 'pending')",
                           (time.time(), time.time(), key, kind, title, json.dumps(info, ensure_ascii=False)))

    def events_after(self, after: int = 0, limit: int = 200) -> list[dict]:
        if after <= 0:       # первый запрос — последние события
            rows = self.store.db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in reversed(rows)]
        rows = self.store.db.execute("SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?", (after, limit))
        return [dict(r) for r in rows]

    # ---------- запросы ----------
    def expire(self, now: float | None = None) -> int:
        """Запросы без решения дольше PROMPT_TTL — действие по истечении (от имени rubezhd, происхождение auto):
        входящее — адрес источника в чёрный список (или запрет порта — по настройке; адрес из списка «не
        блокировать автоматически» — всегда только порт, с предупреждением в аудите), программа — запрет."""
        now = now or time.time()
        rows = self.store.db.execute("SELECT * FROM prompts WHERE status = 'pending' AND created <= ?",
                                     (now - PROMPT_TTL,)).fetchall()
        if not rows:
            return 0
        if self.verdicts is None:
            with self.store.lock:
                self.store.db.execute("UPDATE prompts SET status = 'expired' WHERE status = 'pending' "
                                      "AND created <= ?", (now - PROMPT_TTL,))
            return len(rows)
        opts = self.verdicts.timeout_options()
        ttl = opts["ttl"] or 0
        with self.verdicts.batch("rubezhd"):
            for p in rows:
                info = json.loads(p["info"] or "{}")
                try:
                    if p["kind"] == "input" and info.get("src"):
                        why = self.verdicts.protected(info["src"])
                        bl = opts["input"] == "blacklist" and not why
                        self.decide(p["id"], "deny", "rubezhd", ttl, blacklist=bl, origin="auto")
                        if why and opts["input"] == "blacklist":
                            self.store.audit("rubezhd", "ПРЕДУПРЕЖДЕНИЕ: адрес не заблокирован автоматически",
                                             f"{info['src']} ({why}) — нет решения за {PROMPT_TTL} с по запросу "
                                             f"№{p['id']}; запрещён только порт {info.get('dport')}. Возможна "
                                             "подмена адреса источника")
                    elif p["kind"] == "app":
                        self.decide(p["id"], "deny", "rubezhd", ttl, origin="auto")
                    else:
                        raise ValueError("нет действия по истечении")
                except (KeyError, ValueError, OSError, RuntimeError):
                    with self.store.lock:
                        self.store.db.execute("UPDATE prompts SET status = 'expired' WHERE id = ? "
                                              "AND status = 'pending'", (p["id"],))
        return len(rows)

    def pending(self) -> list[dict]:
        """Ожидающие решения: последние попытки — первыми; deadline — когда сработает действие по истечении."""
        rows = self.store.db.execute("SELECT * FROM prompts WHERE status = 'pending' ORDER BY last DESC, id DESC")
        return [dict(r, info=json.loads(r["info"]), deadline=r["created"] + PROMPT_TTL) for r in rows]

    def decide_many(self, ids, action: str, who: str, duration: float | None = None,
                    blacklist: bool = False) -> dict:
        """Одно решение сразу для нескольких запросов (например, для сотни адресов при рассылке ботнета).
        Ошибка по одному запросу не мешает остальным: она возвращается в errors. Блок правил — один раз."""
        done, errors = [], []
        ctx = self.verdicts.batch(who) if self.verdicts is not None else contextlib.nullcontext()
        with ctx:
            for pid in dict.fromkeys(int(i) for i in ids):
                try:
                    done.append(self.decide(pid, action, who, duration, blacklist))
                except (KeyError, ValueError) as e:
                    errors.append({"id": pid, "error": str(e.args[0] if e.args else e)})
        return {"done": done, "errors": errors}

    def decide(self, pid: int, action: str, who: str, duration: float | None = None,
               blacklist: bool = False, origin: str = "prompt") -> dict:
        """action: allow / deny; duration: секунды, None — по умолчанию (allow — один раз, deny — всегда),
        0 — бессрочно. blacklist — запрет входящего/транзитного соединения распространить на весь адрес
        источника (чёрный список: отсекаются все его пакеты, на любой порт)."""
        from .verdicts import port_object
        with self.lock:
            p = self.store.db.execute("SELECT * FROM prompts WHERE id = ?", (pid,)).fetchone()
            if p is None:
                raise KeyError(f"нет запроса {pid}")
            if p["status"] != "pending":
                raise ValueError(f"запрос {pid} уже {'решён' if p['status'] == 'decided' else 'истёк'}")
            if action not in ("allow", "deny"):
                raise ValueError("решение: allow или deny")
            info = json.loads(p["info"] or "{}")
            if blacklist:
                if action != "deny":
                    raise ValueError("в чёрный список заносится только запрещённый адрес")
                if p["kind"] != "input" or not info.get("src"):
                    raise ValueError("в чёрный список заносится адрес источника входящего или транзитного "
                                     "соединения; программа запрещается своим решением")
            if self.verdicts is None:
                raise ValueError("решения недоступны")
            if duration is None:
                duration = ONCE if action == "allow" else 0
            act = "allow" if action == "allow" else "deny"
            V, common = self.verdicts, dict(origin=origin, prompt=pid, ttl=duration, title=p["title"], info=info)
            if p["kind"] == "input":
                if blacklist:
                    v = V.put("address", info["src"], "deny", who, reason=p["title"], origin=origin, prompt=pid,
                              ttl=duration, info={"source": f"запрос №{pid}"})
                else:
                    hook = info.get("hook") if info.get("hook") in ("input", "forward") else "input"
                    v = V.put("port", port_object(info["src"], info.get("proto", "tcp"), info.get("dport", 0)), act,
                              who, scope=hook, akey=p["akey"], **common)
            elif p["kind"] == "app":
                path = info.get("path") or ""
                if path.startswith("/") and not (act == "allow" and duration):
                    v = V.put("app", path, act, who, scope="path", akey=p["akey"], **common)
                else:
                    v = V.put("app", p["akey"], act, who, scope="file", akey=p["akey"], **common)
            elif p["kind"] == "domain":
                name = info.get("registrable") or info.get("domain") or ""
                v = V.put("site", name, act, who, **common)
            else:
                raise ValueError(f"неизвестный вид запроса {p['kind']}")
            with self.store.lock:
                self.store.db.execute("UPDATE prompts SET status = 'decided', decision = ? WHERE id = ?",
                                      (("accept" if act == "allow" else "drop")
                                       + (f" на {duration:g} с" if duration else " всегда")
                                       + (" + чёрный список" if blacklist else "")
                                       + (" (нет решения за 120 с)" if origin == "auto" else ""), pid))
            return {"prompt": pid, "verdict": "accept" if act == "allow" else "drop", "expires": v["expires"],
                    "kind": p["kind"], "where": v["where"], "blacklisted": v["object"] if blacklist else None,
                    "id": v["id"]}

    def decisions(self, kind: str = "", verdict: str = "") -> list[dict]:
        """Совместимость (этап 19, rbz decisions): решения по запросам в прежнем виде — вид input / app /
        domain, вердикт accept / drop, объект, где видно."""
        if self.verdicts is None:
            return []
        kmap = {"port": "input", "app": "app", "site": "domain"}
        out = []
        for v in self.verdicts.list():
            k = kmap.get(v["kind"])
            if k is None or v["action"] == "ask":
                continue
            d = {**v, "kind": k, "verdict": "accept" if v["action"] == "allow" else "drop", "object": v["label"]}
            if (kind and k != kind) or (verdict and d["verdict"] != verdict):
                continue
            out.append(d)
        return out

    def forget(self, did: int, who: str) -> dict:
        if self.verdicts is None:
            raise KeyError(f"нет решения {did}")
        r = self.verdicts.remove(did, who, "отмена решения")
        return {"forgot": did, **r}

    def restore(self) -> int:
        """Старт службы / включение фильтра программ: решения → карты ядра."""
        return self.verdicts.restore() if self.verdicts is not None else 0

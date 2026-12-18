"""События и интерактивный режим «Разрешить / Запретить» (раздел 6 архитектуры).

Служба читает кольцевой буфер `events`, обогащает события (PID → путь программы,
UID → пользователь), пишет их в БД, а события ask превращает в запросы оператору.
Решение оператора записывается в карту `ask_dec` (ядро применяет его к следующему пакету
или вызову connect()) и в БД — оно переживает перезапуск службы.
"""
from __future__ import annotations

import json
import struct
import threading
import time

from . import events
from .maps import boot_now_ns
from .store import Store

ASK_KEY = struct.Struct("<BBHIQ16s")       # struct rz_ask_key
ASK_DEC = struct.Struct("<QII")            # struct rz_ask_dec
V_ACCEPT, V_DROP = 1, 2
PROMPT_KEEP = 7 * 86400                    # запрос ждёт решения, пока соединения повторяются; после недели
                                           # тишины он удаляется из очереди (событие остаётся в журнале)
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
    """Где ещё видно действующее решение (кроме «Запросов»): запреты всех видов — в чёрном списке,
    разрешения — в разделе, к которому относятся."""
    if verdict == "drop":
        return {"input": "Чёрный список → Порты", "app": "Чёрный список → Приложения",
                "domain": "Чёрный список → Сайты"}.get(kind, "Чёрный список")
    return {"input": "Соединения", "app": "Приложения → Исключения", "domain": "Сайты → Исключения"}.get(kind, "")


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
        # этап 19: занести адрес в чёрный список (Manager.blacklist_add): (net, ttl, reason, who, source) → dict
        self.blacklist = None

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
        if ev.kind in ("ask", "domask"):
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
    def expire(self) -> int:
        with self.store.lock:
            cur = self.store.db.execute("UPDATE prompts SET status = 'expired' WHERE status = 'pending' "
                                        "AND last < ?", (time.time() - PROMPT_KEEP,))
            return cur.rowcount

    def pending(self) -> list[dict]:
        """Очередь запросов «спросить»: последние попытки — первыми."""
        rows = self.store.db.execute("SELECT * FROM prompts WHERE status = 'pending' ORDER BY last DESC, id DESC")
        return [dict(r, info=json.loads(r["info"])) for r in rows]

    def decide_many(self, ids, action: str, who: str, duration: float | None = None,
                    blacklist: bool = False) -> dict:
        """Одно решение сразу для нескольких запросов (например, для сотни адресов при рассылке ботнета).
        Ошибка по одному запросу не мешает остальным: она возвращается в errors."""
        done, errors = [], []
        for pid in dict.fromkeys(int(i) for i in ids):
            try:
                done.append(self.decide(pid, action, who, duration, blacklist))
            except (KeyError, ValueError) as e:
                errors.append({"id": pid, "error": str(e.args[0] if e.args else e)})
        return {"done": done, "errors": errors}

    def decide(self, pid: int, action: str, who: str, duration: float | None = None,
               blacklist: bool = False) -> dict:
        """action: allow / deny; duration: секунды, None — по умолчанию (allow — один раз, deny — всегда),
        0 — бессрочно. blacklist — запрет входящего/транзитного соединения распространить на весь адрес
        источника: он вносится в чёрный список (на тот же срок) — отсекаются все его пакеты, на любой порт."""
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
                                     "соединения; программа и сайт запрещаются своим решением")
                if self.blacklist is None:
                    raise ValueError("чёрный список недоступен")
            if duration is None:
                duration = ONCE if action == "allow" else 0
            verdict = "accept" if action == "allow" else "drop"
            self._write(p["akey"], verdict, duration)
            exp = time.time() + duration if duration else None
            with self.store.lock:
                self.store.db.execute(
                    "INSERT INTO decisions (created, who, akey, title, verdict, expires, kind, info, prompt) "
                    "VALUES (?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(akey) DO UPDATE SET created=excluded.created, who=excluded.who, "
                    "verdict=excluded.verdict, expires=excluded.expires, title=excluded.title, kind=excluded.kind, "
                    "info=excluded.info, prompt=excluded.prompt",
                    (time.time(), who, p["akey"], p["title"], verdict, exp, p["kind"], p["info"], pid))
                self.store.db.execute("UPDATE prompts SET status = 'decided', decision = ? WHERE id = ?",
                                      (f"{verdict}" + (f" на {duration:g} с" if duration else " всегда")
                                       + (" + чёрный список" if blacklist else ""), pid))
            self.store.audit(who, "решение по запросу", f"{p['title']}: {verdict}"
                             + (f" на {duration:g} с" if duration else " бессрочно"))
            res = {"prompt": pid, "verdict": verdict, "expires": exp, "kind": p["kind"], "where": where_of(p["kind"], verdict),
                   "blacklisted": None}
            if blacklist:
                res["blacklisted"] = self.blacklist(info["src"], duration, p["title"], who, f"запрос №{pid}")["net"]
                res["where"] = "Чёрный список → Адреса"
            return res

    def _write(self, akey_hex: str, verdict: str, duration: float) -> None:
        exp = boot_now_ns() + int(duration * 1e9) if duration else 0
        with self.open_maps() as m:
            m.need("ask_dec").update(bytes.fromhex(akey_hex),
                                     ASK_DEC.pack(exp, V_ACCEPT if verdict == "accept" else V_DROP, 0))

    def decisions(self, kind: str = "", verdict: str = "") -> list[dict]:
        """Действующие решения; у каждого — вид (input / app / domain), подробности и объект решения."""
        now = time.time()
        sql, args = "SELECT * FROM decisions WHERE (expires IS NULL OR expires > ?)", [now]
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        if verdict:
            sql += " AND verdict = ?"
            args.append(verdict)
        out = []
        for r in self.store.db.execute(sql + " ORDER BY id", args):
            d = dict(r)
            try:
                d["info"] = json.loads(d.get("info") or "{}")
            except ValueError:
                d["info"] = {}
            d["object"] = object_of(d.get("kind") or "", d["info"], d.get("title") or "")
            d["where"] = where_of(d.get("kind") or "", d.get("verdict") or "")
            out.append(d)
        return out

    def forget(self, did: int, who: str) -> dict:
        with self.lock:
            r = self.store.db.execute("SELECT * FROM decisions WHERE id = ?", (did,)).fetchone()
            if r is None:
                raise KeyError(f"нет решения {did}")
            with self.open_maps() as m:
                try:
                    m.need("ask_dec").delete(bytes.fromhex(r["akey"]))
                except OSError:
                    pass
            with self.store.lock:
                self.store.db.execute("DELETE FROM decisions WHERE id = ?", (did,))
            self.store.audit(who, "отмена решения", r["title"])
            return {"forgot": did}

    def restore(self) -> int:
        """Старт службы: действующие решения из БД → карта ask_dec."""
        n = 0
        for d in self.decisions():
            left = d["expires"] - time.time() if d["expires"] else 0
            self._write(d["akey"], d["verdict"], left)
            n += 1
        return n

"""SQLite-хранилище «Рубежа» (раздел 7.1 архитектуры): версии наборов правил и журнал аудита.

Схема растёт миграциями по PRAGMA user_version; миграция 2 — события и запросы (этап 7), 3 — пользователи (этап 8),
4 — настройки службы (этап 14: экспорт в SIEM включается из интерфейса).
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

DB_PATH = "/var/lib/rubezh/rubezh.db"

MIGRATIONS = [
    # 1 — этап 6
    """
    CREATE TABLE ruleset_versions (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        created     REAL NOT NULL,
        author      TEXT NOT NULL,
        source      TEXT NOT NULL,              -- rbz -f файл / add rule / откат к N …
        comment     TEXT NOT NULL DEFAULT '',
        text        TEXT NOT NULL,              -- канонический текст .rbz
        handles     TEXT NOT NULL,              -- JSON {цепочка: [handle…]}
        next_handle INTEGER NOT NULL,
        status      TEXT NOT NULL CHECK (status IN ('active', 'pending', 'old', 'rolled_back')),
        deadline    REAL                        -- срок подтверждения (pending)
    );
    CREATE TABLE audit (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        ts      REAL NOT NULL,
        who     TEXT NOT NULL,
        action  TEXT NOT NULL,
        details TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX audit_ts ON audit(ts);
    """,
    # 2 — этап 7: события, запросы ask и решения оператора
    """
    CREATE TABLE events (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        ts      REAL NOT NULL,
        kind    TEXT NOT NULL,              -- log / ask
        hook    TEXT NOT NULL,
        verdict TEXT NOT NULL,
        prefix  TEXT NOT NULL DEFAULT '',
        family  INTEGER NOT NULL,
        proto   TEXT NOT NULL,
        src     TEXT NOT NULL, sport INTEGER NOT NULL,
        dst     TEXT NOT NULL, dport INTEGER NOT NULL,
        ifname  TEXT NOT NULL DEFAULT '',
        pid     INTEGER NOT NULL DEFAULT 0,
        uid     INTEGER NOT NULL DEFAULT 0,
        comm    TEXT NOT NULL DEFAULT '',
        path    TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX events_ts ON events(ts);
    CREATE TABLE prompts (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        created REAL NOT NULL,
        last    REAL NOT NULL,
        hits    INTEGER NOT NULL DEFAULT 1,
        akey    TEXT NOT NULL,              -- ключ решения (hex struct rz_ask_key)
        kind    TEXT NOT NULL,              -- input / app
        title   TEXT NOT NULL,              -- «192.168.56.10 → порт 22» / «/usr/bin/curl (danila) → 1.2.3.4:443»
        info    TEXT NOT NULL,              -- JSON подробностей
        status  TEXT NOT NULL CHECK (status IN ('pending', 'decided', 'expired')),
        decision TEXT
    );
    CREATE INDEX prompts_key ON prompts(akey, status);
    CREATE TABLE decisions (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        created REAL NOT NULL,
        who     TEXT NOT NULL,
        akey    TEXT NOT NULL UNIQUE,
        title   TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK (verdict IN ('accept', 'drop')),
        expires REAL                        -- время Unix; NULL — бессрочно
    );
    """,
    # 3 — этап 8: пользователи веб-интерфейса
    """
    CREATE TABLE users (
        login   TEXT PRIMARY KEY,
        role    TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
        pwhash  TEXT NOT NULL,              -- scrypt$N$r$p$соль$хеш
        created REAL NOT NULL,
        failed  INTEGER NOT NULL DEFAULT 0, -- неудачных попыток подряд
        locked_until REAL                   -- время Unix; NULL — не заблокирован
    );
    """,
    # 4 — этап 14
    """
    CREATE TABLE settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    """,
    # 5 — этап 17: учёт программ, происхождение, доверие
    """
    CREATE TABLE apps (
        path    TEXT PRIMARY KEY,             -- исполняемый файл
        comm    TEXT NOT NULL DEFAULT '',
        users   TEXT NOT NULL DEFAULT '[]',   -- JSON: имена пользователей
        first   REAL NOT NULL,
        last    REAL NOT NULL,
        conns   INTEGER NOT NULL DEFAULT 0,   -- попыток подключения
        denied  INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE app_dests (
        path  TEXT NOT NULL,
        dst   TEXT NOT NULL,
        dport INTEGER NOT NULL,
        proto TEXT NOT NULL,
        n     INTEGER NOT NULL DEFAULT 0,
        last  REAL NOT NULL,
        PRIMARY KEY (path, dst, dport, proto)
    );
    CREATE TABLE app_origin (                 -- кэш проверки по dpkg (md5sums)
        path   TEXT PRIMARY KEY,
        dev    INTEGER, ino INTEGER, size INTEGER, mtime INTEGER,
        status TEXT NOT NULL,                 -- verified / modified / foreign / snap
        pkg    TEXT NOT NULL DEFAULT '',
        ver    TEXT NOT NULL DEFAULT '',
        checked REAL NOT NULL
    );
    CREATE TABLE app_trust (                  -- исключения администратора
        id     INTEGER PRIMARY KEY,
        scope  TEXT NOT NULL,                 -- path / package / folder
        value  TEXT NOT NULL,
        action TEXT NOT NULL,                 -- allow / deny / ask
        who    TEXT NOT NULL,
        created REAL NOT NULL,
        UNIQUE (scope, value)
    );
    CREATE TABLE app_seed (                   -- решения доверия, записанные службой в ask_dec
        akey    TEXT PRIMARY KEY,
        verdict TEXT NOT NULL,
        path    TEXT NOT NULL
    );
    """,
    # 6 — этап 18: фильтр сайтов
    """
    CREATE TABLE domains (                    -- учёт имён сайтов
        name    TEXT PRIMARY KEY,
        cat     INTEGER NOT NULL,             -- 1 опасный, 2 подозрительный, 3 DoH, 4 исключение, 5/6 обычный
        reason  TEXT NOT NULL DEFAULT '',
        src     TEXT NOT NULL DEFAULT '',     -- откуда имя: dns, tls, http
        first   REAL NOT NULL,
        last    REAL NOT NULL,
        n       INTEGER NOT NULL DEFAULT 0,
        denied  INTEGER NOT NULL DEFAULT 0,
        flags   INTEGER NOT NULL DEFAULT 0    -- 1 — ECH
    );
    CREATE INDEX domains_last ON domains(last);
    CREATE TABLE domain_clients (
        name   TEXT NOT NULL,
        client TEXT NOT NULL,                 -- программа этого компьютера или адрес клиента сети
        n      INTEGER NOT NULL DEFAULT 0,
        last   REAL NOT NULL,
        PRIMARY KEY (name, client)
    );
    CREATE TABLE dom_sources (                -- списки опасных сайтов
        id      INTEGER PRIMARY KEY,
        name    TEXT NOT NULL,
        url     TEXT NOT NULL DEFAULT '',     -- пусто — свой список, загруженный через интерфейс
        fmt     TEXT NOT NULL,                -- domains / hosts / urls
        enabled INTEGER NOT NULL DEFAULT 1,
        builtin INTEGER NOT NULL DEFAULT 0,
        license TEXT NOT NULL DEFAULT '',
        updated REAL,
        count   INTEGER NOT NULL DEFAULT 0,
        status  TEXT NOT NULL DEFAULT ''
    );
    INSERT INTO dom_sources (name, url, fmt, enabled, builtin, license) VALUES
        ('OpenPhish (бесплатная лента)', 'https://openphish.com/feed.txt', 'urls', 1, 1, 'OpenPhish Community'),
        ('Phishing.Database (активные)',
         'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt',
         'domains', 1, 1, 'MIT'),
        ('URLhaus — вредоносные сайты', 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt',
         'hosts', 1, 1, 'CC0 / MIT'),
        ('Phishing Army', 'https://phishing.army/download/phishing_army_blocklist.txt', 'domains', 0, 1,
         'CC BY-NC 4.0');
    CREATE TABLE dom_trust (                  -- исключения администратора
        id      INTEGER PRIMARY KEY,
        name    TEXT NOT NULL UNIQUE,
        action  TEXT NOT NULL,                -- allow / deny / ask
        who     TEXT NOT NULL,
        created REAL NOT NULL
    );
    CREATE TABLE dom_protect (                -- защищаемые имена организации
        id      INTEGER PRIMARY KEY,
        name    TEXT NOT NULL UNIQUE,
        who     TEXT NOT NULL,
        created REAL NOT NULL
    );
    ALTER TABLE events ADD COLUMN domain TEXT NOT NULL DEFAULT '';
    """,
    # 7 — этап 19: решения по запросам знают свой вид и объект; чёрный список адресов с причиной
    # (переживает перезагрузку: карта ядра восстанавливается из этой таблицы)
    """
    ALTER TABLE decisions ADD COLUMN kind TEXT NOT NULL DEFAULT '';
    ALTER TABLE decisions ADD COLUMN info TEXT NOT NULL DEFAULT '{}';
    ALTER TABLE decisions ADD COLUMN prompt INTEGER;
    UPDATE decisions SET
        kind = COALESCE((SELECT p.kind FROM prompts p WHERE p.akey = decisions.akey ORDER BY p.id DESC LIMIT 1), ''),
        info = COALESCE((SELECT p.info FROM prompts p WHERE p.akey = decisions.akey ORDER BY p.id DESC LIMIT 1), '{}');
    CREATE TABLE blacklist (
        net     TEXT PRIMARY KEY,           -- адрес или подсеть (каноническая запись)
        created REAL NOT NULL,
        who     TEXT NOT NULL,
        source  TEXT NOT NULL DEFAULT '',   -- вручную / разрыв соединения / запрос №N
        reason  TEXT NOT NULL DEFAULT '',
        expires REAL                        -- время Unix; NULL — бессрочно
    );
    """,
]


class Store:
    def __init__(self, path: str = DB_PATH):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL" if path != ":memory:" else "PRAGMA journal_mode=MEMORY")
        self.lock = threading.RLock()
        self.audit_listeners: list = []
        self.migrate()

    def migrate(self) -> int:
        with self.lock:
            v = self.db.execute("PRAGMA user_version").fetchone()[0]
            for n in range(v, len(MIGRATIONS)):
                self.db.executescript("BEGIN;" + MIGRATIONS[n] + f"PRAGMA user_version = {n + 1}; COMMIT;")
            return len(MIGRATIONS)

    def close(self) -> None:
        self.db.close()

    # ---------- версии ----------
    def add_version(self, author: str, source: str, text: str, handles: dict, next_handle: int,
                    status: str, deadline: float | None = None, comment: str = "") -> int:
        """Новая версия. Статус active вытесняет прежнюю активную (→ old)."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if status == "active":
                    self.db.execute("UPDATE ruleset_versions SET status = 'old' WHERE status = 'active'")
                cur = self.db.execute(
                    "INSERT INTO ruleset_versions (created, author, source, comment, text, handles, "
                    "next_handle, status, deadline) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (time.time(), author, source, comment, text, json.dumps(handles), next_handle,
                     status, deadline))
                self.db.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def set_status(self, vid: int, status: str) -> None:
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            if status == "active":
                self.db.execute("UPDATE ruleset_versions SET status = 'old' WHERE status = 'active' AND id != ?",
                                (vid,))
            self.db.execute("UPDATE ruleset_versions SET status = ?, deadline = NULL WHERE id = ?", (status, vid))
            self.db.execute("COMMIT")

    def version(self, vid: int) -> dict | None:
        r = self.db.execute("SELECT * FROM ruleset_versions WHERE id = ?", (vid,)).fetchone()
        return self._row(r)

    def active(self) -> dict | None:
        """Последняя подтверждённая версия."""
        r = self.db.execute("SELECT * FROM ruleset_versions WHERE status = 'active' "
                            "ORDER BY id DESC LIMIT 1").fetchone()
        return self._row(r)

    def pending(self) -> dict | None:
        r = self.db.execute("SELECT * FROM ruleset_versions WHERE status = 'pending' "
                            "ORDER BY id DESC LIMIT 1").fetchone()
        return self._row(r)

    def current(self) -> dict | None:
        """То, что сейчас в ядре: ожидающая подтверждения, иначе активная."""
        return self.pending() or self.active()

    def previous_active(self, before: int) -> dict | None:
        r = self.db.execute("SELECT * FROM ruleset_versions WHERE id < ? AND status IN ('active', 'old') "
                            "ORDER BY id DESC LIMIT 1", (before,)).fetchone()
        return self._row(r)

    def history(self, limit: int = 20) -> list[dict]:
        rows = self.db.execute("SELECT id, created, author, source, comment, status, deadline, "
                               "length(text) AS size FROM ruleset_versions ORDER BY id DESC LIMIT ?",
                               (limit,)).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def _row(r) -> dict | None:
        if r is None:
            return None
        d = dict(r)
        d["handles"] = json.loads(d["handles"])
        return d

    # ---------- аудит ----------
    # ---------- настройки ----------
    def get_setting(self, key: str, default: str = "") -> str:
        row = self.db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.lock:
            self.db.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    def audit(self, who: str, action: str, details: str = "") -> None:
        ts = time.time()
        with self.lock:
            self.db.execute("INSERT INTO audit (ts, who, action, details) VALUES (?, ?, ?, ?)",
                            (ts, who, action, details))
        for fn in self.audit_listeners:     # экспорт в SIEM (этап 9)
            fn(ts, who, action, details)

    def audit_log(self, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]

"""Пользователи веб-интерфейса (этап 8, раздел 7.1 архитектуры): пароли, блокировка, сессии, роли.

Пароли — hashlib.scrypt (стандартная библиотека; argon2 потребовал бы сторонний пакет).
После MAX_FAILED неудачных попыток подряд логин блокируется на LOCK_SECONDS — и для
несуществующих логинов тоже (иначе по ответу можно было бы перебирать имена).
Сессии хранятся в памяти службы: перезапуск службы = повторный вход.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from dataclasses import dataclass

from .store import Store

ROLES = ("viewer", "operator", "admin")          # по возрастанию прав
MAX_FAILED = 5
LOCK_SECONDS = 15 * 60
SESSION_TTL = 8 * 3600
SCRYPT = (2 ** 14, 8, 1)                         # N, r, p — ~16 МБ памяти, ~50 мс
LOGIN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
MIN_PASSWORD = 8


class AuthError(Exception):
    """code: 400 — неверные данные, 401 — неверный вход, 403 — нет прав, 429 — блокировка."""

    def __init__(self, code: int, msg: str, retry_after: int | None = None):
        super().__init__(msg)
        self.code, self.msg, self.retry_after = code, msg, retry_after


def hash_password(password: str, salt: bytes | None = None) -> str:
    n, r, p = SCRYPT
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, h = stored.split("$")
        if kind != "scrypt":
            return False
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(h) // 2)
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(got.hex(), h)


# Пустышка для несуществующего логина: время проверки то же, что для настоящего
_DUMMY = hash_password("-", b"\0" * 16)


def allowed(role: str, need: str) -> bool:
    return ROLES.index(role) >= ROLES.index(need)


@dataclass
class Session:
    token: str
    login: str
    role: str
    expires: float


class Auth:
    def __init__(self, store: Store, clock=time.time):
        self.store, self.clock = store, clock
        self.lock = threading.Lock()
        self.sessions: dict[str, Session] = {}
        self._ghost: dict[str, tuple[int, float | None]] = {}   # неудачи по несуществующим логинам

    # ---------- пользователи ----------
    def useradd(self, login: str, password: str, role: str, who: str = "rubezhd") -> dict:
        if not LOGIN_RE.match(login or ""):
            raise AuthError(400, "логин: 1–32 символа, латиница, цифры, _ . -")
        if role not in ROLES:
            raise AuthError(400, f"роль: {', '.join(ROLES)}")
        if len(password or "") < MIN_PASSWORD:
            raise AuthError(400, f"пароль — не короче {MIN_PASSWORD} символов")
        with self.store.lock:
            if self.store.db.execute("SELECT 1 FROM users WHERE login = ?", (login,)).fetchone():
                raise AuthError(400, f"пользователь {login} уже есть")
            self.store.db.execute("INSERT INTO users (login, role, pwhash, created) VALUES (?, ?, ?, ?)",
                                  (login, role, hash_password(password), self.clock()))
        self.store.audit(who, "новый пользователь", f"{login} ({role})")
        return {"login": login, "role": role}

    def passwd(self, login: str, password: str, who: str = "rubezhd") -> dict:
        if len(password or "") < MIN_PASSWORD:
            raise AuthError(400, f"пароль — не короче {MIN_PASSWORD} символов")
        with self.store.lock:
            cur = self.store.db.execute("UPDATE users SET pwhash = ?, failed = 0, locked_until = NULL "
                                        "WHERE login = ?", (hash_password(password), login))
        if not cur.rowcount:
            raise AuthError(400, f"нет пользователя {login}")
        self._drop_sessions(login)
        self.store.audit(who, "смена пароля", login)
        return {"login": login}

    def userdel(self, login: str, who: str = "rubezhd") -> dict:
        with self.store.lock:
            u = self.store.db.execute("SELECT role FROM users WHERE login = ?", (login,)).fetchone()
            if u is None:
                raise AuthError(400, f"нет пользователя {login}")
            if u["role"] == "admin" and self.store.db.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0] <= 1:
                raise AuthError(400, "нельзя удалить последнего администратора")
            self.store.db.execute("DELETE FROM users WHERE login = ?", (login,))
        self._drop_sessions(login)
        self.store.audit(who, "удалён пользователь", login)
        return {"deleted": login}

    def users(self) -> list[dict]:
        rows = self.store.db.execute("SELECT login, role, created, locked_until FROM users ORDER BY login")
        now = self.clock()
        return [dict(r, locked_until=r["locked_until"] if (r["locked_until"] or 0) > now else None)
                for r in rows]

    def _drop_sessions(self, login: str) -> None:
        with self.lock:
            for t in [t for t, s in self.sessions.items() if s.login == login]:
                del self.sessions[t]

    # ---------- вход ----------
    def login(self, login: str, password: str) -> Session:
        now = self.clock()
        login = (login or "")[:64]
        with self.store.lock:
            u = self.store.db.execute("SELECT * FROM users WHERE login = ?", (login,)).fetchone()
        failed, locked = (u["failed"], u["locked_until"]) if u else self._ghost.get(login, (0, None))
        if locked and locked > now:
            raise AuthError(429, "вход заблокирован после 5 неудачных попыток", math.ceil(locked - now))
        if locked:                                   # срок блокировки истёк — счёт заново
            failed = 0
        ok = verify_password(password or "", u["pwhash"] if u else _DUMMY) and u is not None
        if not ok:
            failed += 1
            lock = now + LOCK_SECONDS if failed >= MAX_FAILED else None
            if u:
                with self.store.lock:
                    self.store.db.execute("UPDATE users SET failed = ?, locked_until = ? WHERE login = ?",
                                          (failed, lock, login))
            else:
                with self.lock:
                    if len(self._ghost) > 10000:
                        self._ghost.clear()
                    self._ghost[login] = (failed, lock)
            self.store.audit(login or "?", "неудачный вход",
                             "блокировка на 15 мин" if lock else f"попытка {failed} из {MAX_FAILED}")
            if lock:
                raise AuthError(429, "вход заблокирован после 5 неудачных попыток", LOCK_SECONDS)
            raise AuthError(401, "неверный логин или пароль")
        with self.store.lock:
            self.store.db.execute("UPDATE users SET failed = 0, locked_until = NULL WHERE login = ?", (login,))
        s = Session(secrets.token_urlsafe(32), login, u["role"], now + SESSION_TTL)
        with self.lock:
            self.sessions = {t: x for t, x in self.sessions.items() if x.expires > now}
            self.sessions[s.token] = s
        self.store.audit(login, "вход в веб-интерфейс")
        return s

    def session(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self.lock:
            s = self.sessions.get(token)
            if s and s.expires <= self.clock():
                del self.sessions[token]
                return None
            return s

    def logout(self, token: str | None) -> None:
        with self.lock:
            s = self.sessions.pop(token or "", None)
        if s:
            self.store.audit(s.login, "выход из веб-интерфейса")

"""Клиент HTTP(S) API службы «Рубеж» для настольного приложения. Без Qt: тестируется отдельно.

Сеанс — cookie `rz_session`; запросы POST/DELETE несут заголовок `X-Rubezh: 1`. Новое соединение
на каждый запрос: клиентом пользуются сразу несколько рабочих потоков, а запросы редкие.

Сертификат (Т6):
  * https и 127.0.0.1/localhost: служба кладёт копию своего сертификата в /run/rubezh-web.pem —
    доверяем ровно ему (цепочка проверяется по этому файлу, плюс сертификат сервера должен
    совпасть с ним байт в байт; имя узла не проверяется — CN=rubezh);
  * остальные адреса: закрепление отпечатка SHA-256 в ~/.config/rubezh/gui.json — первое
    подключение требует подтверждения пользователя (CertUnknown), смена отпечатка — отказ (CertMismatch);
  * http:// — без TLS (тесты).
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import ssl
import time
from email.utils import parsedate_to_datetime
from urllib.parse import quote, urlencode, urlsplit

COOKIE = "rz_session"
LOCAL_CERT = "/run/rubezh-web.pem"
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
DEFAULT_URL = "https://127.0.0.1:8443"
SETTINGS = os.path.join(os.path.expanduser("~"), ".config", "rubezh", "gui.json")


class ApiError(Exception):
    """Ошибка API. status: HTTP-код; 0 — нет связи. data — тело ответа (retry_after, line, col)."""

    def __init__(self, status: int, message: str, data: dict | None = None):
        super().__init__(message)
        self.status, self.message, self.data = status, message, data or {}

    @property
    def retry_after(self) -> int:
        return int(self.data.get("retry_after") or 0)


class CertError(ApiError):
    def __init__(self, message: str, fingerprint: str, expected: str = ""):
        super().__init__(0, message)
        self.fingerprint, self.expected = fingerprint, expected


class CertUnknown(CertError):
    """Сертификат этого адреса ещё не закреплён: нужно подтверждение пользователя."""

    def __init__(self, fingerprint: str):
        super().__init__("Сертификат службы раньше не встречался", fingerprint)


class CertMismatch(CertError):
    """Сертификат отличается от закреплённого (или от /run/rubezh-web.pem)."""

    def __init__(self, fingerprint: str, expected: str = ""):
        super().__init__("Сертификат службы изменился — возможна подмена. Подключение отклонено", fingerprint,
                         expected)


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def format_fingerprint(fp: str) -> str:
    """aa:bb:cc… — как показывают браузеры."""
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)).upper()


# ---------- настройки приложения (~/.config/rubezh/gui.json) ----------
def load_settings(path: str | None = None) -> dict:
    try:
        with open(path or SETTINGS, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_settings(data: dict, path: str | None = None) -> None:
    path = path or SETTINGS
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


class ApiClient:
    def __init__(self, url: str = DEFAULT_URL, cafile: str | None = None, pin_store: str | None = None,
                 timeout: float = 5):
        u = urlsplit(url if "://" in url else "https://" + url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"неверный адрес службы: {url}")
        self.scheme, self.host = u.scheme, u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.timeout = timeout
        self.pin_store = pin_store or SETTINGS
        self.cookie: str | None = None
        self.skew = 0.0                       # часы службы минус часы клиента (по заголовку Date)
        # cafile: None — стандартный /run/rubezh-web.pem; "" — не использовать (закрепление отпечатка)
        self.cafile = None
        if self.scheme == "https" and self.host in LOCAL_HOSTS:
            cafile = LOCAL_CERT if cafile is None else cafile
            if cafile and os.path.exists(cafile):
                self.cafile = cafile
        self.pinned = self.scheme == "https" and not self.cafile
        self._ctx = self._make_context()

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"

    def now(self) -> float:
        """Время службы (для обратных отсчётов), если часы клиента идут иначе."""
        return time.time() + self.skew

    # ---------- TLS ----------
    def _make_context(self) -> ssl.SSLContext | None:
        if self.scheme != "https":
            return None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False            # сертификат самоподписанный, CN=rubezh
        if self.cafile:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=self.cafile)
        else:
            ctx.verify_mode = ssl.CERT_NONE   # доверие — по закреплённому отпечатку
        return ctx

    def _local_der(self) -> bytes:
        with open(self.cafile, encoding="ascii", errors="ignore") as f:
            return ssl.PEM_cert_to_DER_cert(f.read().split("-----END CERTIFICATE-----")[0]
                                            + "-----END CERTIFICATE-----\n")

    def pinned_fingerprint(self) -> str | None:
        return (load_settings(self.pin_store).get("pins") or {}).get(self.key)

    def trust(self, fp: str) -> None:
        """Запомнить отпечаток для этого адреса (после согласия пользователя)."""
        data = load_settings(self.pin_store)
        data.setdefault("pins", {})[self.key] = fp
        save_settings(data, self.pin_store)

    def _check_cert(self, conn: http.client.HTTPSConnection) -> None:
        der = conn.sock.getpeercert(binary_form=True)
        fp = fingerprint(der)
        if self.cafile:
            try:
                want = fingerprint(self._local_der())
            except (OSError, ValueError):
                want = ""
            if fp != want:
                raise CertMismatch(fp, want)
            return
        pinned = self.pinned_fingerprint()
        if pinned is None:
            raise CertUnknown(fp)
        if pinned != fp:
            raise CertMismatch(fp, pinned)

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "http":
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.connect()
            return conn
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self._ctx)
        try:
            conn.connect()
            self._check_cert(conn)
        except ssl.SSLCertVerificationError:
            conn.close()
            raise CertMismatch("", "") from None
        except Exception:
            conn.close()
            raise
        return conn

    # ---------- запросы ----------
    def request(self, method: str, path: str, body: dict | None = None) -> dict:
        headers = {"Accept": "application/json"}
        data = None
        if method != "GET":
            headers["X-Rubezh"] = "1"
            if method == "POST":
                headers["Content-Type"] = "application/json"
                data = json.dumps(body or {}, ensure_ascii=False).encode()
        if self.cookie:
            headers["Cookie"] = f"{COOKIE}={self.cookie}"
        try:
            conn = self._connect()
            try:
                conn.request(method, path, data, headers)
                resp = conn.getresponse()
                raw = resp.read()
                self._remember(resp)
            finally:
                conn.close()
        except CertError:
            raise
        except (OSError, http.client.HTTPException) as e:
            raise ApiError(0, f"Нет связи со службой «Рубеж» ({self.key}): {e.__class__.__name__}") from None
        try:
            obj = json.loads(raw) if raw else {}
        except ValueError:
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        if resp.status >= 400:
            raise ApiError(resp.status, obj.get("error") or f"Ошибка ответа службы (HTTP {resp.status})", obj)
        return obj

    def _remember(self, resp: http.client.HTTPResponse) -> None:
        sc = resp.getheader("Set-Cookie")
        if sc:
            name, _, value = sc.split(";")[0].partition("=")
            if name.strip() == COOKIE:
                self.cookie = value.strip() or None
        date = resp.getheader("Date")
        if date:
            try:
                diff = parsedate_to_datetime(date).timestamp() - time.time()
                self.skew = diff if abs(diff) > 3 else 0.0
            except (TypeError, ValueError):
                pass

    def get(self, path: str, **query) -> dict:
        q = urlencode({k: v for k, v in query.items() if v not in (None, "")})
        return self.request("GET", path + ("?" + q if q else ""))

    def post(self, path: str, body: dict | None = None) -> dict:
        return self.request("POST", path, body or {})

    def delete(self, path: str, **query) -> dict:
        q = urlencode({k: v for k, v in query.items() if v is not None})
        return self.request("DELETE", path + ("?" + q if q else ""))

    # ---------- сеанс ----------
    def login(self, login: str, password: str) -> dict:
        self.cookie = None
        return self.post("/api/login", {"login": login, "password": password})

    def logout(self) -> dict:
        try:
            return self.post("/api/logout")
        finally:
            self.cookie = None

    def me(self) -> dict:
        return self.get("/api/me")

    # ---------- разделы ----------
    def overview(self) -> dict:
        return self.get("/api/overview")

    def status(self) -> dict:
        return self.get("/api/status")

    def set_mode(self, mode: str) -> dict:
        return self.post("/api/mode", {"mode": mode})

    def rules(self) -> dict:
        return self.get("/api/rules")

    def check(self, text: str) -> dict:
        return self.post("/api/rules/check", {"text": text})

    def apply(self, text: str, confirm: float = 60, comment: str = "") -> dict:
        return self.post("/api/rules/apply", {"text": text, "confirm": confirm, "comment": comment})

    def confirm(self) -> dict:
        return self.post("/api/rules/confirm")

    def delete_rule(self, chain: str, handle: int, version: int | None = None, confirm: float = 60) -> dict:
        return self.post("/api/rules/delete", {"chain": chain, "handle": handle, "version": version,
                                               "confirm": confirm})

    def set_export(self, enabled: bool) -> dict:
        return self.post("/api/export", {"enabled": enabled})

    def set_xdp(self, iface: str, enabled: bool) -> dict:
        return self.post("/api/xdp", {"iface": iface, "enabled": enabled})

    def rollback(self, version: int | None = None) -> dict:
        return self.post("/api/rules/rollback", {} if version is None else {"version": version})

    def connections(self) -> dict:
        return self.get("/api/connections")

    def kill(self, proto: str, src: str, dst: str, block: bool = False, block_addr: str | None = None) -> dict:
        body = {"proto": proto, "src": src, "dst": dst, "block": block}
        if block_addr:
            body["block_addr"] = block_addr
        return self.post("/api/connections/kill", body)

    def set_cgroup(self, enabled: bool) -> dict:
        return self.post("/api/cgroup", {"enabled": enabled})

    def app_trust(self, scope: str, value: str, action: str) -> dict:
        return self.post("/api/apps/trust", {"scope": scope, "value": value, "action": action})

    def app_trust_del(self, eid: int) -> dict:
        return self.post("/api/apps/trust/delete", {"id": eid})

    def app_rules(self, items: list) -> dict:
        return self.post("/api/apps/rules", {"items": items})

    def apps(self) -> dict:
        return self.get("/api/apps")

    # ---------- сайты (этап 18): фильтр по доменным именам ----------
    def sites(self) -> dict:
        return self.get("/api/domains")

    def site_check(self, name: str) -> dict:
        return self.get("/api/domains/check", name=name)

    def set_sites(self, enabled: bool) -> dict:
        return self.post("/api/domains/filter", {"enabled": enabled})

    def site_options(self, noquic: bool | None = None, nodoh: bool | None = None) -> dict:
        """Запрет QUIC / DNS-over-HTTPS; None — параметр не менять."""
        body = {k: v for k, v in (("noquic", noquic), ("nodoh", nodoh)) if v is not None}
        return self.post("/api/domains/options", body)

    def site_trust(self, name: str, action: str) -> dict:
        return self.post("/api/domains/trust", {"name": name, "action": action})

    def site_trust_del(self, eid: int) -> dict:
        return self.post("/api/domains/trust/delete", {"id": eid})

    def site_protect(self, name: str) -> dict:
        return self.post("/api/domains/protect", {"name": name})

    def site_protect_del(self, pid: int) -> dict:
        return self.post("/api/domains/protect/delete", {"id": pid})

    def site_source_add(self, name: str, url: str, fmt: str = "domains") -> dict:
        return self.post("/api/domains/sources", {"name": name, "url": url, "fmt": fmt})

    def site_source_toggle(self, sid: int, enabled: bool) -> dict:
        return self.post("/api/domains/sources/toggle", {"id": sid, "enabled": enabled})

    def site_source_del(self, sid: int) -> dict:
        return self.post("/api/domains/sources/delete", {"id": sid})

    def site_update(self) -> dict:
        return self.post("/api/domains/update", {})

    def site_import(self, name: str, text: str) -> dict:
        return self.post("/api/domains/import", {"name": name, "text": text})

    def prompts(self) -> dict:
        return self.get("/api/prompts")

    def decide(self, pid: int, action: str, duration: float | None = None, blacklist: bool = False) -> dict:
        """action: allow / deny. duration: None — по умолчанию (allow — один раз, deny — всегда);
        0 — бессрочно; N — секунд. blacklist — внести адрес источника в чёрный список (только deny, вид input)."""
        body: dict = {"action": action}
        if duration is not None:
            body["duration"] = duration
        if blacklist:
            body["blacklist"] = True
        return self.post(f"/api/prompts/{int(pid)}", body)

    def decisions(self, kind: str = "", verdict: str = "") -> dict:
        """Действующие решения; kind: input / app / domain, verdict: accept / drop (пусто — все)."""
        return self.get("/api/decisions", kind=kind, verdict=verdict)

    def forget(self, did: int) -> dict:
        return self.delete(f"/api/decisions/{int(did)}")

    def decide_many(self, ids, action: str, duration: float | None = None, blacklist: bool = False) -> dict:
        """Одно решение для нескольких запросов: {done: [...], errors: [{id, error}]}."""
        body: dict = {"ids": [int(i) for i in ids], "action": action}
        if duration is not None:
            body["duration"] = duration
        if blacklist:
            body["blacklist"] = True
        return self.post("/api/prompts/decide", body)

    # ---------- единые решения (этап 20) ----------
    def verdicts(self, kind: str = "", action: str = "") -> dict:
        """Все решения: {verdicts: [...]}; kind: address / port / app / site, action: allow / deny / ask."""
        return self.get("/api/verdicts", kind=kind, action=action)

    def verdict_put(self, kind: str, obj: str, action: str, scope: str = "", ttl: float | None = None,
                    reason: str = "", confirm: bool = False) -> dict:
        """Решение вручную. action: allow / deny / ask; mode — «по режиму работы» (решение снимается).
        confirm — подтверждение запрета важной программы (без него служба отвечает 409 с причиной)."""
        body: dict = {"kind": kind, "object": obj, "action": action}
        if scope:
            body["scope"] = scope
        if ttl is not None:
            body["ttl"] = ttl
        if reason:
            body["reason"] = reason
        if confirm:
            body["confirm"] = True
        return self.post("/api/verdicts", body)

    def verdict_many(self, action: str, items: list[dict], ttl: float | None = None, confirm: bool = False) -> dict:
        """Одно решение для нескольких объектов: items — [{kind, scope?, object}]; {done, errors: [{object, error}]}.
        confirm — подтверждение запрета важных программ."""
        body: dict = {"action": action, "items": items}
        if ttl is not None:
            body["ttl"] = ttl
        if confirm:
            body["confirm"] = True
        return self.post("/api/verdicts/many", body)

    def verdict_del(self, vid: int) -> dict:
        """Удалить решение везде: таблица, карта ядра, правила."""
        return self.delete(f"/api/verdicts/{int(vid)}")

    def apps_installed(self, q: str = "") -> dict:
        return self.get("/api/apps/installed", q=q)

    def timeout_get(self) -> dict:
        return self.get("/api/settings/timeout")

    def timeout_set(self, **fields) -> dict:
        """input: blacklist / port, ttl, protect: [сети], protect_auto: bool."""
        return self.post("/api/settings/timeout", fields)

    def blacklist(self) -> dict:
        return self.get("/api/blacklist")

    def blacklist_add(self, net: str, ttl: float = 0, reason: str = "") -> dict:
        return self.post("/api/blacklist", {"net": net, "ttl": ttl, "reason": reason})

    def blacklist_del(self, net: str) -> dict:
        return self.delete("/api/blacklist", net=net)

    def journal(self, kind: str | None = None, verdict: str | None = None, q: str | None = None,
                hook: str | None = None, limit: int = 200, after: int = 0) -> dict:
        return self.get("/api/journal", kind=kind, verdict=verdict, q=q, hook=hook, limit=limit,
                        after=after or None)

    def audit(self, limit: int = 100) -> dict:
        return self.get("/api/audit", limit=limit)

    def users(self) -> dict:
        return self.get("/api/users")

    def useradd(self, login: str, password: str, role: str) -> dict:
        return self.post("/api/users", {"login": login, "password": password, "role": role})

    def userdel(self, login: str) -> dict:
        return self.delete("/api/users/" + quote(login, safe=""))

"""HTTPS-сервер веб-интерфейса (этап 8, раздел 7.2 архитектуры): REST API + статические файлы.

Без сторонних пакетов: http.server + ssl. Сессия — cookie `rz_session` (HttpOnly, Secure,
SameSite=Strict); запросы, меняющие состояние, требуют заголовок `X-Rubezh: 1` — браузер не
пошлёт его с чужого сайта без CORS-разрешения (защита от CSRF). Права: viewer < operator < admin.
"""
from __future__ import annotations

import json
import os
import re
import socketserver
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from .auth import Auth, AuthError, allowed
from .lang import RbzError
from .manager import Manager, OpError
from .panel import NeedConfirm, Panel
from .rulegen import RuleSpec, build_and_insert

STATIC = os.path.join(os.path.dirname(__file__), "web")
TLS_DIR = "/var/lib/rubezh/tls"
COOKIE = "rz_session"
MAX_BODY = 1 << 20
MAX_IMPORT = 24 << 20      # свой список опасных сайтов (этап 18)
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
         ".ico": "image/x-icon", ".woff2": "font/woff2"}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class HttpError(Exception):
    def __init__(self, code: int, msg: str, **extra):
        super().__init__(msg)
        self.code, self.msg, self.extra = code, msg, extra


class Request:
    def __init__(self, method: str, path: str, query: dict, body: dict, user):
        self.method, self.path, self.query, self.body, self.user = method, path, query, body, user

    def q(self, name: str, default: str = "") -> str:
        return self.query.get(name, [default])[0]

    def need(self, role: str) -> str:
        if not allowed(self.user.role, role):
            raise HttpError(403, f"недостаточно прав: нужна роль {role}")
        return self.user.login


# ---------- маршруты API ----------
# (метод, шаблон пути, роль) → функция(app, req, *группы) → dict
ROUTES: list[tuple[str, re.Pattern, str, callable]] = []


def route(method: str, pattern: str, role: str = "viewer"):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), role, fn))
        return fn
    return deco


@route("GET", "/api/me")
def _me(app, r):
    return {"login": r.user.login, "role": r.user.role}


@route("GET", "/api/status")
def _status(app, r):
    return app.panel.status()


@route("GET", "/api/overview")
def _overview(app, r):
    return app.panel.overview()


@route("POST", "/api/mode", "admin")
def _mode(app, r):
    return app.panel.set_mode(str(r.body.get("mode", "")), r.user.login)


@route("GET", "/api/rules")
def _rules(app, r):
    m = app.mgr
    cur = m.store.current()
    if cur is None:
        return {"text": "", "listing": "", "version": None, "status": None, "deadline": None,
                "warnings": [], "analysis": [], "history": m.store.history(20), "managed": m.managed_info()}
    c = m.compile(cur["text"], f"версия {cur['id']}", cur["handles"])
    try:
        listing = m.listing(handles=True)["text"]
    except OSError:                       # карт ядра нет (служба без программ) — без счётчиков
        listing = cur["text"]
    hist = [{k: h[k] for k in ("id", "created", "author", "source", "comment", "status")}
            for h in m.store.history(20)]
    return {"text": cur["text"], "listing": listing, "version": cur["id"], "status": cur["status"],
            "deadline": cur["deadline"], "warnings": m.warnings(c, by_handle=True), "analysis": m.analysis(c), "history": hist,
            "managed": m.managed_info()}


@route("POST", "/api/rules/check")
def _check(app, r):
    return app.mgr.check(str(r.body.get("text", "")), "веб")


@route("POST", "/api/rules/build", "admin")
def _build(app, r):
    """Конструктор правил: поля → строки .rbz (домены — в адреса), при text — вставка в текст правил.
    Ничего не применяет: результат попадает в редактор, дальше — «Проверить» и «Применить»."""
    spec = r.body.get("spec")
    if not isinstance(spec, dict):
        raise HttpError(400, "нет полей правила (spec)")
    text = r.body.get("text")
    if text is not None and (not isinstance(text, str) or len(text) > 1_000_000):
        raise HttpError(400, "текст правил — строка до 1 МБ")
    return build_and_insert(RuleSpec.from_dict(spec), text)


@route("POST", "/api/rules/apply", "admin")
def _apply(app, r):
    b = r.body
    confirm = float(b.get("confirm") or 0)
    if not 0 <= confirm <= 3600:
        raise HttpError(400, "срок подтверждения — от 0 до 3600 с")
    return app.mgr.apply_text(str(b.get("text", "")), "веб", r.user.login, confirm, str(b.get("comment", ""))[:200])


@route("POST", "/api/rules/delete", "admin")
def _delete(app, r):
    b = r.body
    try:
        handle = int(b.get("handle"))
        version = None if b.get("version") is None else int(b.get("version"))
        confirm = float(b.get("confirm", 60))
    except (TypeError, ValueError):
        raise HttpError(400, "handle и version — числа") from None
    if not 0 <= confirm <= 3600:
        raise HttpError(400, "срок подтверждения — от 0 до 3600 с")
    return app.mgr.delete_rule(str(b.get("chain", "")), handle, r.user.login, version, confirm)


@route("POST", "/api/export", "admin")
def _export(app, r):
    return app.panel.set_export(bool(r.body.get("enabled")), r.user.login)


@route("POST", "/api/xdp", "admin")
def _xdp(app, r):
    iface = r.body.get("iface")
    if not isinstance(iface, str) or not iface or len(iface) > 15:
        raise OpError("укажите интерфейс")
    return app.panel.set_xdp(iface, bool(r.body.get("enabled")), r.user.login)


@route("POST", "/api/rules/confirm", "admin")
def _confirm(app, r):
    return app.mgr.confirm(r.user.login)


@route("POST", "/api/rules/rollback", "admin")
def _rollback(app, r):
    v = r.body.get("version")
    return app.mgr.rollback(r.user.login, int(v) if v is not None else None)


@route("GET", "/api/connections")
def _conns(app, r):
    return app.panel.connections()


@route("POST", "/api/connections/kill", "operator")
def _kill(app, r):
    b = r.body
    return app.panel.kill(str(b.get("proto", "")), str(b.get("src", "")), str(b.get("dst", "")),
                          bool(b.get("block")), r.user.login, str(b.get("block_addr") or "") or None)


@route("GET", "/api/apps")
def _apps(app, r):
    return app.panel.apps()


@route("POST", "/api/cgroup", "admin")
def _cgroup(app, r):
    return app.panel.set_cgroup(bool(r.body.get("enabled")), r.user.login)


@route("POST", "/api/apps/trust", "admin")
def _apps_trust(app, r):
    b = r.body
    return app.panel.set_app_trust(str(b.get("scope", "")), str(b.get("value", "")), str(b.get("action", "")),
                                   r.user.login)


@route("POST", "/api/apps/trust/delete", "admin")
def _apps_trust_del(app, r):
    try:
        eid = int(r.body.get("id"))
    except (TypeError, ValueError):
        raise HttpError(400, "id — число") from None
    return app.panel.del_app_trust(eid, r.user.login)


@route("POST", "/api/apps/rules", "admin")
def _apps_rules(app, r):
    items = r.body.get("items")
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items) or len(items) > 200:
        raise HttpError(400, "items — список до 200 программ")
    return app.panel.app_rules(items, r.user.login)


# ---------- сайты (этап 18) ----------
def _int(v, what="id") -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        raise HttpError(400, f"{what} — число") from None


@route("GET", "/api/domains")
def _domains(app, r):
    return app.panel.sites()


@route("GET", "/api/domains/check")
def _domains_check(app, r):
    return app.panel.site_check(r.q("name"))


@route("POST", "/api/domains/filter", "admin")
def _domains_filter(app, r):
    return app.panel.set_sites(bool(r.body.get("enabled")), r.user.login)


@route("POST", "/api/domains/options", "admin")
def _domains_options(app, r):
    b = r.body
    return app.panel.site_options(r.user.login, None if "noquic" not in b else bool(b["noquic"]),
                                  None if "nodoh" not in b else bool(b["nodoh"]))


@route("POST", "/api/domains/trust", "admin")
def _domains_trust(app, r):
    return app.panel.site_trust(str(r.body.get("name", "")), str(r.body.get("action", "")), r.user.login)


@route("POST", "/api/domains/trust/delete", "admin")
def _domains_trust_del(app, r):
    return app.panel.site_trust_del(_int(r.body.get("id")), r.user.login)


@route("POST", "/api/domains/protect", "admin")
def _domains_protect(app, r):
    return app.panel.site_protect(str(r.body.get("name", "")), r.user.login)


@route("POST", "/api/domains/protect/delete", "admin")
def _domains_protect_del(app, r):
    return app.panel.site_protect_del(_int(r.body.get("id")), r.user.login)


@route("POST", "/api/domains/sources", "admin")
def _domains_src_add(app, r):
    b = r.body
    return app.panel.site_source_add(str(b.get("name", "")), str(b.get("url", "")), str(b.get("fmt", "domains")),
                                     r.user.login)


@route("POST", "/api/domains/sources/toggle", "admin")
def _domains_src_toggle(app, r):
    return app.panel.site_source_toggle(_int(r.body.get("id")), bool(r.body.get("enabled")), r.user.login)


@route("POST", "/api/domains/sources/delete", "admin")
def _domains_src_del(app, r):
    return app.panel.site_source_del(_int(r.body.get("id")), r.user.login)


@route("POST", "/api/domains/update", "admin")
def _domains_update(app, r):
    return app.panel.site_update(r.user.login)


@route("POST", "/api/domains/import", "admin")
def _domains_import(app, r):
    text = r.body.get("text")
    if not isinstance(text, str):
        raise HttpError(400, "text — содержимое списка")
    return app.panel.site_import(str(r.body.get("name", "Свой список"))[:100], text, r.user.login)


@route("GET", "/api/prompts")
def _prompts(app, r):
    from .prompts import PROMPT_TTL
    app.mgr.prompts.expire()
    return {"prompts": app.mgr.prompts.pending(), "ttl": PROMPT_TTL}


@route("POST", "/api/prompts/decide", "operator")
def _decide_many(app, r):
    ids = r.body.get("ids")
    if not isinstance(ids, list) or not ids or len(ids) > 5000:
        raise HttpError(400, "ids — список номеров запросов")
    try:
        ids = [int(i) for i in ids]
    except (TypeError, ValueError):
        raise HttpError(400, "ids — номера запросов") from None
    d = r.body.get("duration")
    action = str(r.body.get("action", ""))
    if action not in ("allow", "deny"):
        raise HttpError(400, "решение: allow или deny")
    return app.mgr.prompts.decide_many(ids, action, r.user.login, None if d is None else float(d),
                                       bool(r.body.get("blacklist")))


@route("POST", r"/api/prompts/(\d+)", "operator")
def _decide(app, r, pid):
    d = r.body.get("duration")
    return app.mgr.prompts.decide(int(pid), str(r.body.get("action", "")), r.user.login,
                                  None if d is None else float(d), bool(r.body.get("blacklist")))


# ---------- единые решения (этап 20) ----------
@route("GET", "/api/verdicts")
def _verdicts(app, r):
    return app.panel.verdicts(r.q("kind"), r.q("action"))


@route("POST", "/api/verdicts", "operator")
def _verdict_put(app, r):
    try:
        return app.panel.verdict_put(r.body, r.user.login, r.user.role)
    except PermissionError as e:
        raise HttpError(403, str(e)) from None


@route("POST", "/api/verdicts/many", "operator")
def _verdict_many(app, r):
    return app.panel.verdict_many(r.body, r.user.login, r.user.role)


@route("DELETE", r"/api/verdicts/(\d+)", "operator")
def _verdict_del(app, r, vid):
    try:
        return app.panel.verdict_del(int(vid), r.user.login, r.user.role)
    except PermissionError as e:
        raise HttpError(403, str(e)) from None


@route("GET", "/api/settings/timeout")
def _timeout_get(app, r):
    return app.panel.timeout_options()


@route("POST", "/api/settings/timeout", "admin")
def _timeout_set(app, r):
    return app.panel.set_timeout_options(r.body, r.user.login)


@route("GET", "/api/apps/installed")
def _apps_installed(app, r):
    return app.panel.apps_installed(r.q("q"))


@route("GET", "/api/decisions")
def _decisions(app, r):
    return {"decisions": app.mgr.prompts.decisions(r.q("kind"), r.q("verdict"))}


@route("DELETE", r"/api/decisions/(\d+)", "operator")
def _forget(app, r, did):
    return app.mgr.prompts.forget(int(did), r.user.login)


@route("GET", "/api/blacklist")
def _bl(app, r):
    return app.panel.blacklist()


@route("POST", "/api/blacklist", "operator")
def _bl_add(app, r):
    b = r.body
    return app.panel.blacklist_add(str(b.get("net", "")), float(b.get("ttl") or 0), str(b.get("reason", ""))[:200],
                                   r.user.login)


@route("DELETE", "/api/blacklist", "operator")
def _bl_del(app, r):
    return app.panel.blacklist_del(r.q("net"), r.user.login)


@route("GET", "/api/journal")
def _journal(app, r):
    return app.panel.journal(r.q("kind"), r.q("verdict"), r.q("q"), int(r.q("limit", "200") or 200),
                             int(r.q("after", "0") or 0), r.q("hook"))


@route("GET", "/api/audit")
def _audit(app, r):
    return app.panel.audit(int(r.q("limit", "100") or 100))


@route("GET", "/api/users", "admin")
def _users(app, r):
    return {"users": app.auth.users()}


@route("POST", "/api/users", "admin")
def _useradd(app, r):
    b = r.body
    return app.auth.useradd(str(b.get("login", "")), str(b.get("password", "")), str(b.get("role", "")),
                            r.user.login)


@route("DELETE", r"/api/users/([A-Za-z0-9_.-]{1,32})", "admin")
def _userdel(app, r, login):
    if login == r.user.login:
        raise HttpError(400, "нельзя удалить самого себя")
    return app.auth.userdel(login, r.user.login)


class App:
    """Всё, что нужно обработчику: менеджер, данные разделов, пользователи."""

    def __init__(self, mgr: Manager, auth: Auth, panel: Panel | None = None, static: str = STATIC,
                 secure_cookie: bool = True):
        self.mgr, self.auth = mgr, auth
        self.panel = panel or Panel(mgr)
        self.static, self.secure_cookie = static, secure_cookie


class Handler(BaseHTTPRequestHandler):
    server_version = "rubezh"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    timeout = 30                        # простаивающее keep-alive соединение закрывается

    def setup(self):
        self.request.settimeout(self.timeout)
        if isinstance(self.request, ssl.SSLSocket):
            self.request.do_handshake()
        super().setup()

    def log_message(self, *a):          # журнал запросов не нужен: изменения пишутся в аудит
        pass

    @property
    def app(self) -> App:
        return self.server.app

    # ---------- ответы ----------
    def _send(self, code: int, body: bytes, ctype: str, headers: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, obj: dict, headers: dict | None = None) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode(),
                   "application/json; charset=utf-8", headers)

    def _cookie(self, value: str, max_age: int) -> str:
        sec = "; Secure" if self.app.secure_cookie else ""
        return f"{COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly{sec}; SameSite=Strict"

    def _token(self) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return None

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        limit = MAX_IMPORT if self.path.split("?", 1)[0] == "/api/domains/import" else MAX_BODY
        if n > limit:
            raise HttpError(413, "слишком большой запрос")
        if not n:
            return {}
        try:
            b = json.loads(self.rfile.read(n))
        except ValueError:
            raise HttpError(400, "тело запроса — не JSON") from None
        if not isinstance(b, dict):
            raise HttpError(400, "тело запроса — JSON-объект")
        return b

    # ---------- методы ----------
    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        url = urlsplit(self.path)
        path = url.path
        try:
            if not path.startswith("/api/"):
                if method != "GET":
                    raise HttpError(405, "метод не разрешён")
                return self._static(path)
            if method != "GET" and self.headers.get("X-Rubezh") != "1":
                raise HttpError(403, "нет заголовка X-Rubezh (защита от подделки запросов)")
            body = self._body() if method != "GET" else {}
            if path == "/api/login" and method == "POST":
                return self._login(body)
            token = self._token()
            if path == "/api/logout" and method == "POST":
                self.app.auth.logout(token)
                return self._json(200, {"ok": True}, {"Set-Cookie": self._cookie("", 0)})
            user = self.app.auth.session(token)
            if user is None:
                raise HttpError(401, "нужен вход")
            for m, rx, role, fn in ROUTES:
                g = rx.match(path)
                if g and m == method:
                    req = Request(method, path, parse_qs(url.query), body, user)
                    req.need(role)
                    return self._json(200, fn(self.app, req, *[unquote(x) for x in g.groups()]) or {})
            if any(rx.match(path) for _, rx, _, _ in ROUTES):
                raise HttpError(405, "метод не разрешён")
            raise HttpError(404, "нет такого адреса API")
        except HttpError as e:
            self._json(e.code, {"error": e.msg, **e.extra})
        except AuthError as e:
            extra = {"retry_after": e.retry_after} if e.retry_after else {}
            hdr = {"Retry-After": str(e.retry_after)} if e.retry_after else None
            self._json(e.code, {"error": e.msg, **extra}, hdr)
        except RbzError as e:
            self._json(400, {"error": e.msg, "line": e.line, "col": e.col})
        except NeedConfirm as e:                     # 0.19.1: запрет интерпретатора / системной программы
            self._json(409, {"error": str(e), "confirm": e.reason})
        except (OpError, ValueError, KeyError, TypeError) as e:
            msg = e.args[0] if isinstance(e, KeyError) and e.args else str(e)
            self._json(400, {"error": str(msg) or type(e).__name__})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:                       # noqa: BLE001 — ответ вместо обрыва соединения
            try:
                self._json(500, {"error": f"внутренняя ошибка: {type(e).__name__}: {e}"})
            except OSError:
                pass

    def _login(self, body: dict) -> None:
        s = self.app.auth.login(str(body.get("login", "")), str(body.get("password", "")))
        if s.role == "admin":                 # этап 20: адрес администратора не блокируется автоматически
            try:
                self.app.mgr.verdicts.note_admin_login(self.client_address[0])
            except Exception:                 # noqa: BLE001 — вход важнее
                pass
        self._json(200, {"login": s.login, "role": s.role},
                   {"Set-Cookie": self._cookie(s.token, int(s.expires - time.time()))})

    def _static(self, path: str) -> None:
        if path in ("/", ""):
            path = "/index.html"
        rel = os.path.normpath(unquote(path).lstrip("/"))
        if rel.startswith("..") or os.path.isabs(rel):
            raise HttpError(404, "нет файла")
        full = os.path.join(self.app.static, rel)
        ext = os.path.splitext(full)[1]
        if ext not in TYPES or not os.path.isfile(full):
            raise HttpError(404, "нет файла")
        with open(full, "rb") as f:
            self._send(200, f.read(), TYPES[ext])


class WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, app: App, addr: tuple[str, int], ctx: ssl.SSLContext | None):
        self.app, self.ctx = app, ctx
        super().__init__(addr, Handler)

    def server_bind(self):
        # HTTPServer.server_bind вызывает getfqdn() — без DNS это зависание (урок этапа 7)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def get_request(self):
        sock, addr = super().get_request()
        if self.ctx is None:
            return sock, addr
        # рукопожатие — в потоке обработчика (Handler.setup), а не здесь: медленный клиент
        # не должен задерживать приём остальных соединений
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        pass                                # обрывы TLS-рукопожатий — не повод печатать трассировку

    def start(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="web", daemon=True)
        t.start()
        return t

    def stop(self) -> None:
        self.shutdown()
        self.server_close()


def tls_context(tls_dir: str = TLS_DIR) -> ssl.SSLContext:
    """Самоподписанный сертификат создаётся при первом запуске (openssl, ключ EC P-256, 10 лет)."""
    cert, key = os.path.join(tls_dir, "cert.pem"), os.path.join(tls_dir, "key.pem")
    if not (os.path.exists(cert) and os.path.exists(key)):
        os.makedirs(tls_dir, mode=0o700, exist_ok=True)
        old = os.umask(0o077)
        try:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-keyout", key, "-out", cert, "-days", "3650", "-subj", "/CN=rubezh",
                            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                           check=True, capture_output=True, timeout=30)
        finally:
            os.umask(old)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


PUBLIC_CERT = "/run/rubezh-web.pem"


def publish_cert(tls_dir: str = TLS_DIR, dest: str = PUBLIC_CERT) -> bool:
    """Копия публичного сертификата для настольного приложения (этап 11): каталог tls_dir закрыт (0700),
    а приложение работает без root и должно доверять ровно этому сертификату. Ключ не копируется."""
    try:
        with open(os.path.join(tls_dir, "cert.pem"), "rb") as f:
            data = f.read()
        tmp = dest + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
        return True
    except OSError:
        return False


def parse_addr(s: str) -> tuple[str, int]:
    host, _, port = s.rpartition(":")
    return (host.strip("[]") or "127.0.0.1"), int(port or 8443)

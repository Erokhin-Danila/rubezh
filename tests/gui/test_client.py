"""Тесты клиента настольного приложения (этап 11) без Qt и без root: ApiClient против настоящего
WebServer на 127.0.0.1 (карты ядра подменены, как в tests/web), закрепление сертификата — на
настоящем TLS-сервере с самоподписанным сертификатом (openssl; без него эти тесты пропускаются)."""
import contextlib
import http.client
import json
import shutil
import ssl
import time

import pytest

from rubezh import auth, maps
from rubezh.auth import Auth
from rubezh.gui.client import (ApiClient, ApiError, CertMismatch, CertUnknown, fingerprint, format_fingerprint,
                               load_settings, save_settings)
from rubezh.manager import Manager
from rubezh.maps import Config, Counter
from rubezh.store import Store
from rubezh.web import App, WebServer, tls_context

RULES = """table inet rubezh {
  chain input { hook input priority 0; policy drop;
    tcp dport 22 accept
  }
}
"""


class FakeMap(dict):
    def update(self, k, v):
        self[bytes(k)] = bytes(v)

    def delete(self, k):
        if bytes(k) not in self:
            raise OSError("нет ключа")
        del self[bytes(k)]

    def update_batch(self, keys, values):                         # карта имён сайтов (dom_dec): ключ — 8 байт
        n = len(keys) // 8
        vs = len(values) // n if n else 0
        for i in range(n):
            self[bytes(keys[i * 8:i * 8 + 8])] = bytes(values[i * vs:i * vs + vs])

    def delete_batch(self, keys):
        for i in range(len(keys) // 8):
            self.pop(bytes(keys[i * 8:i * 8 + 8]), None)


class FakeMaps:
    def __init__(self):
        self.maps, self.cfg, self.bl, self.cnt = {}, Config(), {}, {}
        self.counters = FakeMap()

    def need(self, name):
        return self.maps.setdefault(name, FakeMap())

    def get_config(self):
        return Config(**vars(self.cfg))

    def set_config(self, c):
        self.cfg = c

    def counter(self, cid):
        return Counter(self.cnt.get(cid, 0), 0)

    def blacklist_add(self, net, ttl=0):
        self.bl[str(net)] = ttl

    def blacklist_del(self, net):
        if str(net) not in self.bl:
            raise OSError("нет")
        del self.bl[str(net)]

    def blacklist_list(self):
        import ipaddress
        return [maps.BLEntry(ipaddress.ip_network(n), None, 0) for n in self.bl]


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch):
    monkeypatch.setattr(auth, "SCRYPT", (2 ** 10, 8, 1))


def make_server(tmp_path, ctx=None, secure_cookie=False):
    fm = FakeMaps()
    st = Store(str(tmp_path / "r.db"))
    mgr = Manager(st, open_maps=lambda: contextlib.nullcontext(fm), meta_dir=str(tmp_path / "run"),
                  ifindex=lambda n: 1)
    a = Auth(st)
    a.useradd("admin", "admin-pass-1", "admin")
    a.useradd("oper", "oper-pass-1", "operator")
    a.useradd("view", "view-pass-1", "viewer")
    static = tmp_path / "web"
    static.mkdir(exist_ok=True)
    srv = WebServer(App(mgr, a, static=str(static), secure_cookie=secure_cookie), ("127.0.0.1", 0), ctx)
    srv.start()
    return srv, fm, st


@pytest.fixture
def env(tmp_path):
    srv, fm, st = make_server(tmp_path)
    yield srv, fm, st
    srv.stop()
    st.close()


def client(srv, **kw) -> ApiClient:
    return ApiClient(f"http://127.0.0.1:{srv.server_address[1]}", **kw)


def login(srv, user="admin", pw="admin-pass-1") -> ApiClient:
    c = client(srv)
    c.login(user, pw)
    return c


# ---------- вход и ошибки ----------
def test_login_logout(env):
    srv, *_ = env
    c = client(srv)
    with pytest.raises(ApiError) as e:                          # без входа — 401
        c.me()
    assert e.value.status == 401
    assert c.login("admin", "admin-pass-1") == {"login": "admin", "role": "admin"}
    assert c.cookie
    assert c.me() == {"login": "admin", "role": "admin"}
    assert c.status()["mode"] == "interactive"
    c.logout()
    assert c.cookie is None
    with pytest.raises(ApiError) as e:
        c.me()
    assert e.value.status == 401


def test_wrong_password_and_lockout(env):
    srv, *_ = env
    c = client(srv)
    for _ in range(4):
        with pytest.raises(ApiError) as e:
            c.login("view", "неверный-пароль")
        assert e.value.status == 401 and e.value.message
    with pytest.raises(ApiError) as e:                          # 5-я неудача — блокировка
        c.login("view", "неверный-пароль")
    assert e.value.status == 429 and e.value.retry_after == 900
    with pytest.raises(ApiError) as e:                          # верный пароль в блокировке не помогает
        c.login("view", "view-pass-1")
    assert e.value.status == 429 and 0 < e.value.retry_after <= 900


def test_csrf_header_is_sent(env):
    srv, fm, _ = env
    c = login(srv)
    c.set_mode("strict")                                        # POST без X-Rubezh сервер отклонил бы
    assert fm.cfg.flags & maps.CFG_STRICT
    c.blacklist_add("203.0.113.5", 60, "скан")
    # то же без заголовка — 403
    raw = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    raw.request("POST", "/api/mode", json.dumps({"mode": "learning"}),
                {"Content-Type": "application/json", "Cookie": f"rz_session={c.cookie}"})
    assert raw.getresponse().status == 403
    raw.close()


def test_no_connection():
    c = ApiClient("http://127.0.0.1:1", timeout=1)
    with pytest.raises(ApiError) as e:
        c.status()
    assert e.value.status == 0 and "Нет связи" in e.value.message


def test_bad_url():
    with pytest.raises(ValueError):
        ApiClient("ftp://example.com")


# ---------- роли ----------
def test_roles(env):
    srv, fm, _ = env
    v, o, ad = login(srv, "view", "view-pass-1"), login(srv, "oper", "oper-pass-1"), login(srv)
    assert v.rules()["version"] is None or v.rules()["version"] >= 1     # смотреть может любой
    for read in (v.overview, v.connections, v.apps, v.prompts, v.decisions, v.blacklist, v.journal, v.audit):
        read()
    with pytest.raises(ApiError) as e:
        v.apply(RULES)
    assert e.value.status == 403
    with pytest.raises(ApiError) as e:
        v.blacklist_add("203.0.113.5")
    assert e.value.status == 403
    o.blacklist_add("203.0.113.5", 60, "скан")
    assert "203.0.113.5/32" in fm.bl
    for denied in (lambda: o.apply(RULES), lambda: o.set_mode("strict"), o.users):
        with pytest.raises(ApiError) as e:
            denied()
        assert e.value.status == 403
    assert {u["login"] for u in ad.users()["users"]} == {"admin", "oper", "view"}


# ---------- действия ----------
def test_rules_flow(env):
    srv, *_ = env
    c = login(srv)
    with pytest.raises(ApiError) as e:
        c.check(RULES.replace("accept", "acept"))
    assert e.value.status == 400 and e.value.data["line"] == 3 and e.value.message
    assert c.check(RULES)["rules"] == 1
    r = c.apply(RULES, 60, "из приложения")
    assert r["status"] == "pending"
    st = c.status()
    assert st["status"] == "pending" and st["deadline"] > time.time()
    c.confirm()
    d = c.rules()
    assert d["status"] == "active" and "tcp dport 22 accept" in d["text"]
    assert d["history"][0]["comment"] == "из приложения" and d["history"][0]["author"] == "admin"
    c.apply(RULES.replace("22", "2222"), 0)
    c.rollback(1)
    assert "dport 22 " in c.rules()["text"]


def test_blacklist_and_journal(env):
    srv, fm, st = env
    c = login(srv, "oper", "oper-pass-1")
    c.blacklist_add("198.51.100.0/24", 0, "тест")
    assert c.blacklist()["items"][0]["net"] == "198.51.100.0/24"
    with pytest.raises(ApiError) as e:
        c.blacklist_add("не-адрес")
    assert e.value.status == 400
    c.blacklist_del("198.51.100.0/24")
    assert c.blacklist()["items"] == []
    with pytest.raises(ApiError):
        c.blacklist_del("198.51.100.0/24")                      # второй раз — «нет в списке»
    for v, src in (("drop", "1.2.3.4"), ("accept", "5.6.7.8"), ("drop", "1.2.3.4")):
        st.db.execute("INSERT INTO events (ts, kind, hook, verdict, prefix, family, proto, src, sport, dst, dport) "
                      "VALUES (?, 'log', 'input', ?, 'IN', 4, 'tcp', ?, 1000, '10.0.0.1', 22)", (time.time(), v, src))
    assert len(c.journal()["events"]) == 3
    assert len(c.journal(verdict="drop")["events"]) == 2
    assert len(c.journal(q="5.6.7", kind="log", hook="input")["events"]) == 1
    first = c.journal()["events"][0]["id"]
    assert c.journal(after=first)["events"] == []               # дозагрузка: новее нет
    assert [a["action"] for a in c.audit(10)["audit"]][:2] == ["чёрный список: удалён", "чёрный список: добавлен"]


def test_prompts_and_users(env):
    srv, fm, st = env
    now = time.time()
    st.db.execute("INSERT INTO prompts (created, last, akey, kind, title, info, status) "
                  "VALUES (?, ?, ?, 'input', '10.0.0.5 → порт 22/tcp (input)', ?, 'pending')",
                  (now, now, "01" + "00" * 31, json.dumps({"src": "10.0.0.5", "dport": 22, "proto": "tcp"})))
    c = login(srv, "oper", "oper-pass-1")
    p = c.prompts()
    assert p["ttl"] == 120 and len(p["prompts"]) == 1                  # этап 20: срок решения 120 с
    assert p["prompts"][0]["deadline"] == pytest.approx(now + 120)
    r = c.decide(p["prompts"][0]["id"], "allow", 0)
    assert r["verdict"] == "accept" and r["expires"] is None
    with pytest.raises(ApiError) as e:
        c.decide(p["prompts"][0]["id"], "deny")                 # уже решён
    assert e.value.status == 400
    did = c.decisions()["decisions"][0]["id"]
    c.forget(did)
    assert c.decisions()["decisions"] == []
    ad = login(srv)
    ad.useradd("new", "new-pass-12", "viewer")
    assert ApiClient(f"http://127.0.0.1:{srv.server_address[1]}").login("new", "new-pass-12")["role"] == "viewer"
    with pytest.raises(ApiError) as e:
        ad.userdel("admin")                                     # самого себя нельзя
    assert e.value.status == 400
    ad.userdel("new")


def test_decide_blacklist_and_decisions_filter(env):
    """Этап 19: decide(..., blacklist=True) — тело запроса и ответ службы; decisions(kind, verdict); чёрный список
    с источником и списком запретов; права наблюдателя."""
    srv, fm, st = env
    now = time.time()
    info = json.dumps({"src": "192.168.0.35", "dport": 22, "proto": "tcp"})
    for n, title in ((2, "ssh 192.168.0.35"), (3, "ssh 192.168.0.36")):
        st.db.execute("INSERT INTO prompts (created, last, akey, kind, title, info, status) "
                      "VALUES (?, ?, ?, 'input', ?, ?, 'pending')", (now, now, f"0{n}" + "00" * 31, title, info))
    c = login(srv, "oper", "oper-pass-1")
    p1, p2 = [p["id"] for p in c.prompts()["prompts"]]
    with pytest.raises(ApiError) as e:
        c.decide(p1, "allow", 0, blacklist=True)                  # разрешение — не в чёрный список
    assert e.value.status == 400
    r = c.decide(p1, "deny", None, blacklist=True)
    assert r["verdict"] == "drop" and r["blacklisted"] == "192.168.0.35/32" and r["kind"] == "input"
    assert "192.168.0.35/32" in fm.bl
    bl = c.blacklist()
    assert bl["items"][0]["source"] == f"запрос №{p1}" and bl["items"][0]["who"] == "oper"
    assert bl["items"][0]["id"] and bl["denied"] == []                # этап 20: адрес — решение «адрес», не «порт»
    r = c.decide(p2, "allow", 0)                                  # без blacklist — поле не отправляется
    assert r["blacklisted"] is None and r["where"] == "Соединения"
    assert [d["verdict"] for d in c.decisions(kind="input")["decisions"]] == ["accept"]
    assert [d["verdict"] for d in c.decisions(verdict="accept")["decisions"]] == ["accept"]
    assert c.verdicts(kind="address")["verdicts"][0]["origin_text"] == f"по запросу №{p1}"
    assert c.decisions(kind="app")["decisions"] == []
    assert c.decisions()["decisions"][0]["object"] == "192.168.0.35 → порт 22/tcp"
    v = login(srv, "view", "view-pass-1")
    v.decisions(kind="input")                                     # просмотр — всем
    with pytest.raises(ApiError) as e:
        v.forget(c.decisions()["decisions"][0]["id"])
    assert e.value.status == 403


def test_decide_many_and_blacklist_tabs(env):
    """POST /api/prompts/decide: одно решение для нескольких запросов, ошибки по отдельным номерам; чёрный список по видам
    (адреса и запреты «адрес → порт»); права наблюдателя."""
    srv, fm, st = env
    now = time.time()
    for n, ip in ((2, "192.168.0.35"), (3, "192.168.0.36"), (4, "192.168.0.37")):
        info = json.dumps({"src": ip, "dst": "10.0.0.1", "dport": 22, "proto": "tcp", "hook": "input"})
        st.db.execute("INSERT INTO prompts (created, last, akey, kind, title, info, status) "
                      "VALUES (?, ?, ?, 'input', ?, ?, 'pending')", (now, now + n, f"0{n}" + "00" * 31, f"ssh {ip}", info))
    c = login(srv, "oper", "oper-pass-1")
    p = c.prompts()
    assert p["ttl"] == 120
    ids = [x["id"] for x in p["prompts"]]
    assert [x["last"] for x in p["prompts"]] == sorted((x["last"] for x in p["prompts"]), reverse=True)   # новые — первыми
    r = c.decide_many(ids + [9999], "deny", None, blacklist=True)
    assert len(r["done"]) == 3 and [e["id"] for e in r["errors"]] == [9999] and r["errors"][0]["error"]
    assert c.prompts()["prompts"] == []
    bl = c.blacklist()
    assert {i["net"] for i in bl["items"]} == {"192.168.0.35/32", "192.168.0.36/32", "192.168.0.37/32"}
    assert bl["ports"] == [] and bl["apps"] == [] and bl["sites"] == []      # этап 20: весь адрес, не порт
    c.verdict_del(bl["items"][0]["id"])                           # снятие из «Чёрного списка» — решение удалено
    assert len(c.blacklist()["items"]) == 2 and len(c.verdicts(kind="address")["verdicts"]) == 2
    info = json.dumps({"src": "192.168.0.38", "dst": "10.0.0.1", "dport": 22, "proto": "tcp", "hook": "input"})
    st.db.execute("INSERT INTO prompts (created, last, akey, kind, title, info, status) "
                  "VALUES (?, ?, ?, 'input', 'ssh 192.168.0.38', ?, 'pending')", (now, now, "05" + "00" * 31, info))
    c.decide_many([c.prompts()["prompts"][0]["id"]], "deny", None)  # «Запретить порт»
    port = c.blacklist()["ports"][0]
    assert (port["device"], port["port"], port["proto"], port["target"], port["hook"]) == (
        "192.168.0.38", 22, "tcp", "10.0.0.1", "input")
    assert port["where"] == "Чёрный список → Порты"
    c.forget(port["id"])
    assert c.blacklist()["ports"] == []
    v = login(srv, "view", "view-pass-1")
    with pytest.raises(ApiError) as e:
        v.decide_many([ids[0]], "deny")
    assert e.value.status == 403
    with pytest.raises(ApiError) as e:
        c.decide_many([], "deny")                                 # пустой список — ошибка запроса
    assert e.value.status == 400


# ---------- сайты (этап 18) ----------
def test_sites_client_requests(monkeypatch):
    """Методы «Сайтов» обращаются к нужным адресам с нужным телом (служба подменена записью вызовов)."""
    calls = []
    monkeypatch.setattr(ApiClient, "request", lambda self, method, path, body=None: calls.append((method, path, body)) or {})
    c = ApiClient("http://127.0.0.1:1")
    c.sites()
    c.site_check("example.com")
    c.set_sites(True)
    c.site_options(noquic=True)
    c.site_options(nodoh=False)
    c.site_options(True, False)
    c.site_trust("gogle.com", "deny")
    c.site_trust_del(3)
    c.site_protect("zavod-rubezh.ru")
    c.site_protect_del(2)
    c.site_source_add("Мой список", "https://example.com/l.txt", "hosts")
    c.site_source_add("Без формата", "https://example.com/m.txt")
    c.site_source_toggle(4, True)
    c.site_source_del(5)
    c.site_update()
    c.site_import("my.txt", "a.example\nb.example\n")
    assert calls == [
        ("GET", "/api/domains", None),
        ("GET", "/api/domains/check?name=example.com", None),
        ("POST", "/api/domains/filter", {"enabled": True}),
        ("POST", "/api/domains/options", {"noquic": True}),
        ("POST", "/api/domains/options", {"nodoh": False}),
        ("POST", "/api/domains/options", {"noquic": True, "nodoh": False}),
        ("POST", "/api/domains/trust", {"name": "gogle.com", "action": "deny"}),
        ("POST", "/api/domains/trust/delete", {"id": 3}),
        ("POST", "/api/domains/protect", {"name": "zavod-rubezh.ru"}),
        ("POST", "/api/domains/protect/delete", {"id": 2}),
        ("POST", "/api/domains/sources", {"name": "Мой список", "url": "https://example.com/l.txt", "fmt": "hosts"}),
        ("POST", "/api/domains/sources", {"name": "Без формата", "url": "https://example.com/m.txt", "fmt": "domains"}),
        ("POST", "/api/domains/sources/toggle", {"id": 4, "enabled": True}),
        ("POST", "/api/domains/sources/delete", {"id": 5}),
        ("POST", "/api/domains/update", {}),
        ("POST", "/api/domains/import", {"name": "my.txt", "text": "a.example\nb.example\n"})]


def test_verdict_confirm_is_sent_only_when_asked(monkeypatch):
    """0.19.1: подтверждение запрета важной программы идёт в теле как "confirm": true, а без него поля нет."""
    calls = []
    monkeypatch.setattr(ApiClient, "request", lambda self, method, path, body=None: calls.append((method, path, body)) or {})
    c = ApiClient("http://127.0.0.1:1")
    c.verdict_put("app", "/usr/bin/python3.12", "deny")
    c.verdict_put("app", "/usr/bin/python3.12", "deny", confirm=True)
    items = [{"kind": "app", "scope": "path", "object": "/usr/bin/python3.12"}]
    c.verdict_many("deny", items)
    c.verdict_many("deny", items, confirm=True)
    c.verdict_del(7)
    assert calls == [
        ("POST", "/api/verdicts", {"kind": "app", "object": "/usr/bin/python3.12", "action": "deny"}),
        ("POST", "/api/verdicts", {"kind": "app", "object": "/usr/bin/python3.12", "action": "deny", "confirm": True}),
        ("POST", "/api/verdicts/many", {"action": "deny", "items": items}),
        ("POST", "/api/verdicts/many", {"action": "deny", "items": items, "confirm": True}),
        ("DELETE", "/api/verdicts/7", None)]


def test_sites_changes_need_admin(env):
    """Менять фильтр сайтов может только администратор: оператор и наблюдатель получают 403 от службы."""
    srv, *_ = env
    v, o = login(srv, "view", "view-pass-1"), login(srv, "oper", "oper-pass-1")
    for c in (v, o):
        for change in (lambda: c.set_sites(True), lambda: c.site_options(noquic=True),
                       lambda: c.site_trust("example.com", "allow"), lambda: c.site_trust_del(1),
                       lambda: c.site_protect("example.com"), lambda: c.site_protect_del(1),
                       lambda: c.site_source_add("x", "https://example.com/x.txt"),
                       lambda: c.site_source_toggle(1, False), lambda: c.site_source_del(1), c.site_update,
                       lambda: c.site_import("x", "a.example\n")):
            with pytest.raises(ApiError) as e:
                change()
            assert e.value.status == 403


# ---------- сертификат (Т6) ----------
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="нет openssl")


def cert_der(path) -> bytes:
    with open(path, encoding="ascii") as f:
        return ssl.PEM_cert_to_DER_cert(f.read())


@pytest.fixture
def tls_env(tmp_path):
    ctx = tls_context(str(tmp_path / "tls"))
    srv, fm, st = make_server(tmp_path, ctx, secure_cookie=True)
    yield srv, tmp_path / "tls" / "cert.pem"
    srv.stop()
    st.close()


def https(srv, **kw) -> ApiClient:
    return ApiClient(f"https://127.0.0.1:{srv.server_address[1]}", **kw)


@needs_openssl
def test_local_cert_is_trusted(tls_env):
    srv, cert = tls_env
    c = https(srv, cafile=str(cert))                            # аналог /run/rubezh-web.pem
    assert not c.pinned
    assert c.login("admin", "admin-pass-1")["role"] == "admin"
    assert c.status()["mode"] == "interactive"


@needs_openssl
def test_other_local_cert_is_rejected(tls_env, tmp_path):
    srv, _ = tls_env
    other = tls_context(str(tmp_path / "other-tls"))             # чужой самоподписанный сертификат
    assert other
    c = https(srv, cafile=str(tmp_path / "other-tls" / "cert.pem"))
    with pytest.raises(CertMismatch):
        c.login("admin", "admin-pass-1")


@needs_openssl
def test_pinning_flow(tls_env, tmp_path):
    srv, cert = tls_env
    store = str(tmp_path / "cfg" / "gui.json")
    fp = fingerprint(cert_der(cert))
    c = https(srv, cafile="", pin_store=store)
    assert c.pinned and c.pinned_fingerprint() is None
    with pytest.raises(CertUnknown) as e:                        # первое подключение — вопрос пользователю
        c.login("admin", "admin-pass-1")
    assert e.value.fingerprint == fp
    assert load_settings(store).get("pins") is None              # ничего не запомнено без согласия
    c.trust(fp)
    assert c.login("admin", "admin-pass-1")["login"] == "admin"  # после согласия — работает
    assert load_settings(store)["pins"] == {c.key: fp}
    again = https(srv, cafile="", pin_store=store)               # отпечаток хранится на диске
    assert again.login("admin", "admin-pass-1")["role"] == "admin"
    assert len(format_fingerprint(fp)) == 95 and format_fingerprint(fp).count(":") == 31


@needs_openssl
def test_pinning_mismatch(tls_env, tmp_path):
    srv, cert = tls_env
    store = str(tmp_path / "gui.json")
    c = https(srv, cafile="", pin_store=store)
    c.trust("00" * 32)                                           # раньше был другой сертификат
    with pytest.raises(CertMismatch) as e:
        c.login("admin", "admin-pass-1")
    assert e.value.expected == "00" * 32 and e.value.fingerprint == fingerprint(cert_der(cert))
    assert c.cookie is None


def test_settings_roundtrip(tmp_path):
    p = str(tmp_path / "x" / "gui.json")
    assert load_settings(p) == {}
    save_settings({"url": "https://10.0.0.1:8443", "pins": {"a:1": "ff"}}, p)
    assert load_settings(p)["pins"] == {"a:1": "ff"}
    (tmp_path / "x" / "gui.json").write_text("не json", encoding="utf-8")
    assert load_settings(p) == {}


def test_unified_verdicts_client_methods(env):
    """Этап 20: единые решения — путь и тело запросов клиента; права наблюдателя; удаление решения."""
    srv, fm, st = env
    c = login(srv, "oper", "oper-pass-1")
    c.verdict_put("address", "203.0.113.77", "deny", ttl=600, reason="тест")
    found = c.verdicts(kind="address", action="deny")["verdicts"]
    assert [v["object"] for v in found] == ["203.0.113.77/32"] and found[0]["reason"] == "тест"
    r = c.verdict_many("deny", [{"kind": "site", "object": "casino-bonus.top"}])
    assert r["errors"] == [] and len(r["done"]) == 1
    assert c.verdicts(kind="site")["verdicts"][0]["object"] == "casino-bonus.top"
    assert "items" in c.apps_installed("")
    tm = c.timeout_get()
    assert tm["prompt_ttl"] == 120 and tm["input"] in ("blacklist", "port")
    with pytest.raises(ApiError) as e:
        c.timeout_set(input="port")                              # менять может только администратор
    assert e.value.status == 403
    v = login(srv, "view", "view-pass-1")
    v.verdicts()                                               # просмотр — всем
    with pytest.raises(ApiError) as e:
        v.verdict_put("address", "203.0.113.78", "deny")
    assert e.value.status == 403
    for item in found + c.verdicts(kind="site")["verdicts"]:
        c.verdict_del(item["id"])
    assert c.verdicts()["verdicts"] == []

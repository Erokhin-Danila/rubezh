"""Тесты этапа 8 без root: пользователи (scrypt, блокировка, сессии), HTTP API (роли, CSRF,
маршруты) и данные разделов. Карты ядра подменены словарями, сервер — без TLS на 127.0.0.1."""
import contextlib
import http.client
import json
import time

import pytest

from rubezh import auth, maps
from rubezh.auth import Auth, AuthError
from rubezh.manager import Manager
from rubezh.maps import Config, Counter
from rubezh.panel import Panel
from rubezh.store import Store
from rubezh.web import App, WebServer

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

    def update_batch(self, ks, vs):
        n = len(ks) // 8
        w = len(vs) // n
        for i in range(n):
            self[bytes(ks[i * 8:(i + 1) * 8])] = bytes(vs[i * w:(i + 1) * w])

    def delete_batch(self, ks):
        for i in range(0, len(ks), 8):
            self.pop(bytes(ks[i:i + 8]), None)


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
    monkeypatch.setattr(auth, "SCRYPT", (2 ** 10, 8, 1))     # тесты быстрее; формат тот же


@pytest.fixture
def env(tmp_path):
    fm = FakeMaps()
    st = Store(str(tmp_path / "r.db"))
    mgr = Manager(st, open_maps=lambda: contextlib.nullcontext(fm), meta_dir=str(tmp_path / "run"),
                  ifindex=lambda n: 1)
    a = Auth(st)
    a.useradd("admin", "admin-pass-1", "admin")
    a.useradd("oper", "oper-pass-1", "operator")
    a.useradd("view", "view-pass-1", "viewer")
    static = tmp_path / "web"
    static.mkdir()
    (static / "index.html").write_text("<!doctype html><title>Рубеж</title>", encoding="utf-8")
    srv = WebServer(App(mgr, a, static=str(static), secure_cookie=False), ("127.0.0.1", 0), None)
    srv.start()
    yield srv, mgr, a, fm, st
    srv.stop()
    st.close()


class Client:
    def __init__(self, srv):
        self.port = srv.server_address[1]
        self.cookie = None

    def req(self, method, path, body=None, csrf=True):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Content-Type": "application/json"}
        if csrf:
            h["X-Rubezh"] = "1"
        if self.cookie:
            h["Cookie"] = self.cookie
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        sc = r.getheader("Set-Cookie")
        if sc:
            self.cookie = sc.split(";")[0]
            self.set_cookie = sc
        c.close()
        try:
            return r.status, json.loads(data)
        except ValueError:
            return r.status, data.decode()

    def login(self, user, pw):
        return self.req("POST", "/api/login", {"login": user, "password": pw})


# ---------- пароли и блокировка ----------
def test_password_hash():
    h = auth.hash_password("секрет-123")
    assert h.startswith("scrypt$") and "секрет" not in h
    assert auth.verify_password("секрет-123", h)
    assert not auth.verify_password("секрет-124", h)
    assert auth.hash_password("секрет-123") != h              # соль у каждого хеша своя
    assert not auth.verify_password("x", "мусор")


def test_users_table(tmp_path):
    st = Store(str(tmp_path / "u.db"))
    a = Auth(st)
    a.useradd("danila", "длинный-пароль", "admin")
    row = st.db.execute("SELECT * FROM users").fetchone()
    assert row["role"] == "admin" and row["pwhash"].startswith("scrypt$")
    for bad in (("", "длинный-пароль", "admin"), ("a b", "длинный-пароль", "admin"),
                ("x", "корот", "admin"), ("x", "длинный-пароль", "root"), ("danila", "длинный-пароль", "viewer")):
        with pytest.raises(AuthError):
            a.useradd(*bad)
    with pytest.raises(AuthError, match="последнего администратора"):
        a.userdel("danila")
    st.close()


def test_lockout(tmp_path):
    st = Store(str(tmp_path / "l.db"))
    now = [1000.0]
    a = Auth(st, clock=lambda: now[0])
    a.useradd("u", "верный-пароль", "viewer")
    for i in range(4):
        with pytest.raises(AuthError) as e:
            a.login("u", "неверный")
        assert e.value.code == 401
    with pytest.raises(AuthError) as e:                       # 5-я неудача — блокировка
        a.login("u", "неверный")
    assert e.value.code == 429 and e.value.retry_after == 900
    with pytest.raises(AuthError) as e:                       # и верный пароль не помогает
        a.login("u", "верный-пароль")
    assert e.value.code == 429 and 0 < e.value.retry_after <= 900
    now[0] += 15 * 60 + 1
    s = a.login("u", "верный-пароль")
    assert s.login == "u" and a.session(s.token) is s
    # несуществующий логин тоже блокируется (нельзя перебирать имена по ответам)
    for i in range(5):
        with pytest.raises(AuthError):
            a.login("нет-такого", "x")
    with pytest.raises(AuthError) as e:
        a.login("нет-такого", "x")
    assert e.value.code == 429
    # сессия истекает через 8 ч
    now[0] += 8 * 3600 + 1
    assert a.session(s.token) is None
    assert any(r["action"] == "неудачный вход" for r in st.audit_log(50))
    st.close()


# ---------- HTTP ----------
def test_auth_required_and_login(env):
    srv, *_ = env
    c = Client(srv)
    assert c.req("GET", "/api/status")[0] == 401
    st, r = c.login("admin", "неверный")
    assert st == 401 and "error" in r
    st, r = c.login("admin", "admin-pass-1")
    assert st == 200 and r == {"login": "admin", "role": "admin"}
    assert "HttpOnly" in c.set_cookie and "SameSite=Strict" in c.set_cookie
    st, r = c.req("GET", "/api/me")
    assert st == 200 and r["role"] == "admin"
    st, r = c.req("GET", "/api/status")
    assert st == 200 and r["mode"] == "interactive" and "host" in r
    assert c.req("POST", "/api/logout")[0] == 200
    c.cookie = c.cookie or None
    assert c.req("GET", "/api/me")[0] == 401


def test_lockout_http(env):
    srv, *_ = env
    c = Client(srv)
    for _ in range(4):
        assert c.login("view", "x")[0] == 401
    st, r = c.login("view", "x")
    assert st == 429 and r["retry_after"] == 900


def test_csrf_header(env):
    srv, *_ = env
    c = Client(srv)
    assert c.req("POST", "/api/login", {"login": "admin", "password": "admin-pass-1"}, csrf=False)[0] == 403
    c.login("admin", "admin-pass-1")
    st, r = c.req("POST", "/api/mode", {"mode": "strict"}, csrf=False)
    assert st == 403 and "X-Rubezh" in r["error"]


def test_roles(env):
    srv, mgr, a, fm, st = env
    v, o, ad = Client(srv), Client(srv), Client(srv)
    v.login("view", "view-pass-1")
    o.login("oper", "oper-pass-1")
    ad.login("admin", "admin-pass-1")
    # смотреть может любой
    for path in ("/api/overview", "/api/rules", "/api/connections", "/api/apps", "/api/prompts",
                 "/api/decisions", "/api/blacklist", "/api/journal", "/api/audit"):
        assert v.req("GET", path)[0] == 200, path
    # viewer ничего не меняет
    assert v.req("POST", "/api/blacklist", {"net": "203.0.113.5", "ttl": 0})[0] == 403
    assert v.req("POST", "/api/rules/apply", {"text": RULES})[0] == 403
    # operator: чёрный список — да, правила, режим и пользователи — нет
    assert o.req("POST", "/api/blacklist", {"net": "203.0.113.5", "ttl": 60, "reason": "скан"})[0] == 200
    assert "203.0.113.5/32" in fm.bl
    assert o.req("POST", "/api/rules/apply", {"text": RULES})[0] == 403
    assert o.req("POST", "/api/mode", {"mode": "strict"})[0] == 403
    assert o.req("GET", "/api/users")[0] == 403
    # admin — всё
    st_, r = ad.req("POST", "/api/mode", {"mode": "strict"})
    assert st_ == 200 and fm.cfg.flags & maps.CFG_STRICT
    assert ad.req("POST", "/api/mode", {"mode": "learning"})[0] == 200
    assert fm.cfg.flags & maps.CFG_LEARNING and not fm.cfg.flags & maps.CFG_STRICT
    assert ad.req("POST", "/api/mode", {"mode": "бог"})[0] == 400
    st_, r = ad.req("GET", "/api/users")
    assert st_ == 200 and {u["login"] for u in r["users"]} == {"admin", "oper", "view"}
    assert all("pwhash" not in u for u in r["users"])
    # аудит с логином
    acts = {(x["who"], x["action"]) for x in st.audit_log(100)}
    assert ("oper", "чёрный список: добавлен") in acts and ("admin", "режим работы") in acts


def test_rules_flow(env):
    srv, mgr, a, fm, st = env
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    st_, r = c.req("POST", "/api/rules/check", {"text": RULES.replace("accept", "acept")})
    assert st_ == 400 and r["line"] == 3 and "error" in r
    st_, r = c.req("POST", "/api/rules/check", {"text": RULES})
    assert st_ == 200 and r["rules"] == 1
    st_, r = c.req("POST", "/api/rules/apply", {"text": RULES, "confirm": 60, "comment": "из веба"})
    assert st_ == 200 and r["status"] == "pending", r
    st_, r = c.req("GET", "/api/status")
    assert r["status"] == "pending" and r["deadline"] > time.time()
    assert c.req("POST", "/api/rules/confirm")[0] == 200
    st_, r = c.req("GET", "/api/rules")
    assert r["status"] == "active" and "tcp dport 22 accept" in r["text"]
    assert r["history"][0]["comment"] == "из веба" and r["history"][0]["author"] == "admin"
    st_, r = c.req("POST", "/api/rules/apply", {"text": RULES.replace("22", "2222"), "confirm": 0})
    assert st_ == 200
    st_, r = c.req("POST", "/api/rules/rollback", {"version": 1})
    assert st_ == 200
    assert "dport 22 " in c.req("GET", "/api/rules")[1]["text"]


def test_rule_builder_api(env, monkeypatch):
    """Этап 13: POST /api/rules/build — тот же конструктор, что в приложении (без применения правил)."""
    from rubezh import rulegen
    monkeypatch.setattr(rulegen, "resolve", lambda name, ttl=60: ["203.0.113.7"] if name == "example.org" else [])
    srv, mgr, a, fm, st = env
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    spec = {"hook": "input", "proto": "tcp", "saddr": "example.org", "dport": "ssh", "verdict": "drop"}
    st_, r = c.req("POST", "/api/rules/build", {"spec": spec, "text": RULES})
    assert st_ == 200 and r["errors"] == {} and r["lines"] == ["ip saddr 203.0.113.7 tcp dport 22 drop"], r
    assert r["text"].split("\n")[r["line"] - 1].strip() == r["lines"][0]
    assert c.req("POST", "/api/rules/check", {"text": r["text"]})[0] == 200
    st_, r2 = c.req("POST", "/api/rules/build", {"spec": spec, "text": r["text"]})
    assert "duplicate" in r2["errors"] and r2["duplicate_line"] == r["line"]
    st_, r3 = c.req("POST", "/api/rules/build", {"spec": dict(spec, saddr="nx.example", verdict="drop")})
    assert "saddr" in r3["errors"]
    st_, r4 = c.req("POST", "/api/rules/build", {"spec": dict(spec, verdict='accept"; drop')})
    assert "verdict" in r4["errors"]
    assert c.req("POST", "/api/rules/build", {"spec": "x"})[0] == 400
    assert "203.0.113.7" not in str(c.req("GET", "/api/rules")[1].get("text"))      # ничего не применено
    o = Client(srv)
    o.login("oper", "oper-pass-1")
    assert o.req("POST", "/api/rules/build", {"spec": spec})[0] == 403


def test_rule_delete_api(env):
    """Этап 14: удаление правила по handle — с подтверждением, текст остальных правил не меняется."""
    srv, mgr, a, fm, st = env
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    text = RULES.replace("    tcp dport 22 accept\n", "    tcp dport 22 accept   # ssh\n    udp dport 53 accept\n")
    assert c.req("POST", "/api/rules/apply", {"text": text, "confirm": 0})[0] == 200
    r = c.req("GET", "/api/rules")[1]
    ver = r["version"]
    st_, d = c.req("POST", "/api/rules/delete", {"chain": "input", "handle": 1, "version": ver - 1})
    assert st_ == 400 and "изменились" in d["error"]                    # устаревшая версия — отказ
    st_, d = c.req("POST", "/api/rules/delete", {"chain": "input", "handle": 1, "version": ver})
    assert st_ == 200 and d["status"] == "pending" and d["deleted"] == "tcp dport 22 accept", d
    r = c.req("GET", "/api/rules")[1]
    assert "dport 22" not in r["text"] and "udp dport 53 accept" in r["text"]
    assert r["history"][0]["comment"].startswith("удалено правило input #1")
    # handle оставшегося правила сохранился (2), повторное удаление №1 — ошибка
    st_, d = c.req("POST", "/api/rules/delete", {"chain": "input", "handle": 1})
    assert st_ == 400 and "нет правила" in d["error"]
    assert c.req("POST", "/api/rules/delete", {"chain": "input", "handle": "x"})[0] == 400
    o = Client(srv)
    o.login("oper", "oper-pass-1")
    assert o.req("POST", "/api/rules/delete", {"chain": "input", "handle": 2})[0] == 403


def test_export_switch(env, tmp_path):
    """Этап 14: экспорт в SIEM включается из интерфейса; выключен — в файл ничего не пишется."""
    from rubezh import export
    srv, mgr, a, fm, st = env
    out = tmp_path / "events.json"
    ex = export.Exporter([export.FileSink(str(out))], enabled=False)
    srv.app.panel.exporter = ex
    st.audit_listeners.append(ex.audit)
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    assert c.req("GET", "/api/status")[1]["export"]["enabled"] is False
    ex.flush()
    assert not out.exists() or out.read_text() == ""                   # вход в веб не ушёл в SIEM
    st_, r = c.req("POST", "/api/export", {"enabled": True})
    assert st_ == 200 and r["enabled"] is True and st.get_setting("export.enabled") == "1"
    st_, r = c.req("POST", "/api/export", {"enabled": False})
    assert r["enabled"] is False and st.get_setting("export.enabled") == "0"
    ex.flush()
    lines = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    assert [x["details"] for x in lines if x["type"] == "audit"][-2:] == \
        ["включён: " + "; ".join(ex.status()["sinks"]), "выключен"]
    n = len(lines)
    st.audit("admin", "проверка", "после выключения")
    ex.flush()
    assert len(out.read_text(encoding="utf-8").splitlines()) == n
    o = Client(srv)
    o.login("oper", "oper-pass-1")
    assert o.req("POST", "/api/export", {"enabled": True})[0] == 403
    srv.app.panel.exporter = None
    assert c.req("POST", "/api/export", {"enabled": True})[0] == 400       # приёмники не настроены
    ex.close()


def test_xdp_switch(env, monkeypatch):
    """Этап 15: ранний отсев XDP включается/выключается по интерфейсам; выбор — в БД, действия — в аудите."""
    from rubezh import loader
    srv, mgr, a, fm, st = env
    attached = []
    monkeypatch.setattr(loader, "attached", lambda: {"xdp": list(attached), "tc": ["lo"], "cgroup": []})
    monkeypatch.setattr(loader, "attach_xdp", lambda i: attached.append(i) or "generic")
    monkeypatch.setattr(loader, "detach_xdp", lambda i: attached.remove(i))
    monkeypatch.setattr(loader, "xdp_mode", lambda i: "generic" if i in attached else None)
    pnl = srv.app.panel
    pnl.tc_ifaces, pnl.xdp_ifaces = ["lo"], []
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    e = c.req("GET", "/api/status")[1]["early"]
    assert e["ifaces"] == [{"name": "lo", "on": False, "mode": None}]
    st_, r = c.req("POST", "/api/xdp", {"iface": "lo", "enabled": True})
    assert st_ == 200 and r["ifaces"] == [{"name": "lo", "on": True, "mode": "generic"}], r
    assert attached == ["lo"] and pnl.xdp_ifaces == ["lo"] and json.loads(st.get_setting("xdp.ifaces")) == ["lo"]
    st_, r = c.req("POST", "/api/xdp", {"iface": "lo", "enabled": False})
    assert st_ == 200 and not r["ifaces"][0]["on"] and attached == [] and st.get_setting("xdp.ifaces") == "[]"
    acts = [x["details"] for x in st.audit_log(10) if x["action"] == "ранний отсев (XDP)"]
    assert acts[:2] == ["lo: выключен", "lo: включён, режим общий"]
    assert c.req("POST", "/api/xdp", {"iface": "eth-нет", "enabled": True})[0] == 400     # чужой интерфейс
    assert c.req("POST", "/api/xdp", {"enabled": True})[0] == 400
    o = Client(srv)
    o.login("oper", "oper-pass-1")
    assert o.req("POST", "/api/xdp", {"iface": "lo", "enabled": True})[0] == 403


def test_apply_saved_xdp(tmp_path, monkeypatch):
    """Этап 15: при запуске службы выбор из БД заменяет [interfaces] xdp и снимает лишние связи."""
    from rubezh import loader, rubezhd, store
    st = store.Store(str(tmp_path / "db.sqlite"))
    cfg = {"interfaces": {"tc": ["lo"], "xdp": ["wlo1"], "cgroup": False}}
    gone = []
    monkeypatch.setattr(loader, "attached", lambda: {"xdp": ["wlo1", "eth9"], "tc": [], "cgroup": []})
    monkeypatch.setattr(loader, "detach_xdp", gone.append)
    rubezhd.apply_saved_xdp(cfg, st)                        # в БД ничего — файл настроек как есть
    assert cfg["interfaces"]["xdp"] == ["wlo1"] and gone == []
    st.set_setting("xdp.ifaces", '["eth9"]')
    lst = cfg["interfaces"]["xdp"]
    rubezhd.apply_saved_xdp(cfg, st)
    assert cfg["interfaces"]["xdp"] is lst and lst == ["eth9"] and gone == ["wlo1"]
    st.close()


def test_prompts_blacklist_users(env):
    srv, mgr, a, fm, st = env
    now = time.time()
    st.db.execute("INSERT INTO prompts (created, last, akey, kind, title, info, status) "
                  "VALUES (?, ?, ?, 'input', '10.0.0.5 → порт 22/tcp (input)', "
                  "'{\"src\": \"10.0.0.5\", \"dport\": 22, \"proto\": \"tcp\"}', 'pending')",
                  (now, now, "01" + "00" * 31))
    c = Client(srv)
    c.login("oper", "oper-pass-1")
    st_, r = c.req("GET", "/api/prompts")
    assert st_ == 200 and r["ttl"] == 120 and len(r["prompts"]) == 1
    pid = r["prompts"][0]["id"]
    assert c.req("POST", f"/api/prompts/{pid}", {"action": "allow", "blacklist": True})[0] == 400
    st_, r = c.req("POST", f"/api/prompts/{pid}", {"action": "allow", "duration": 0})
    assert st_ == 200 and r["verdict"] == "accept" and r["expires"] is None
    assert c.req("POST", f"/api/prompts/{pid}", {"action": "deny"})[0] == 400   # уже решён
    st_, r = c.req("POST", "/api/prompts/decide", {"ids": [pid, 777], "action": "deny"})
    assert st_ == 200 and r["done"] == [] and {e["id"] for e in r["errors"]} == {pid, 777}
    assert c.req("POST", "/api/prompts/decide", {"ids": "x", "action": "deny"})[0] == 400
    st_, r = c.req("GET", "/api/decisions")
    did = r["decisions"][0]["id"]
    assert c.req("DELETE", f"/api/decisions/{did}")[0] == 200
    assert c.req("GET", "/api/decisions")[1]["decisions"] == []
    # чёрный список
    assert c.req("POST", "/api/blacklist", {"net": "198.51.100.0/24", "ttl": 0})[0] == 200
    assert c.req("POST", "/api/blacklist", {"net": "не-адрес"})[0] == 400
    bl = c.req("GET", "/api/blacklist")[1]
    assert bl["items"][0]["net"] == "198.51.100.0/24" and bl["items"][0]["who"] == "oper" and "denied" in bl
    assert bl["ports"] == [] and bl["apps"] == [] and bl["sites"] == []
    assert c.req("DELETE", "/api/blacklist?net=198.51.100.0%2F24")[0] == 200
    assert c.req("DELETE", "/api/blacklist?net=198.51.100.0%2F24")[0] == 400
    # пользователи (admin)
    ad = Client(srv)
    ad.login("admin", "admin-pass-1")
    assert ad.req("POST", "/api/users", {"login": "new", "password": "new-pass-12", "role": "viewer"})[0] == 200
    assert Client(srv).login("new", "new-pass-12")[0] == 200
    assert ad.req("DELETE", "/api/users/admin")[0] == 400                      # самого себя нельзя
    assert ad.req("DELETE", "/api/users/new")[0] == 200


def test_journal_and_static(env):
    srv, mgr, a, fm, st = env
    for i, (v, src) in enumerate([("drop", "1.2.3.4"), ("accept", "5.6.7.8"), ("drop", "1.2.3.4")]):
        st.db.execute("INSERT INTO events (ts, kind, hook, verdict, prefix, family, proto, src, sport, dst, dport) "
                      "VALUES (?, 'log', 'input', ?, 'IN', 4, 'tcp', ?, 1000, '10.0.0.1', 22)",
                      (time.time(), v, src))
    c = Client(srv)
    c.login("view", "view-pass-1")
    st_, r = c.req("GET", "/api/journal?verdict=drop")
    assert st_ == 200 and len(r["events"]) == 2
    assert len(c.req("GET", "/api/journal?q=5.6.7")[1]["events"]) == 1
    st_, r = c.req("GET", "/api/overview")
    assert r["top"][0] == {"ip": "1.2.3.4", "n": 2, "why": "IN"}
    assert set(r["hooks"]) == {"input", "forward", "output", "connect"}
    # статические файлы и защита от выхода за каталог
    st_, body = c.req("GET", "/")
    assert st_ == 200 and "Рубеж" in body
    assert c.req("GET", "/../../etc/passwd")[0] == 404
    assert c.req("GET", "/api/nope")[0] == 404
    assert c.req("DELETE", "/api/overview")[0] == 405


def test_series(env):
    srv, mgr, a, fm, st = env
    p = Panel(mgr)
    p.sample(1.0)
    fm.cnt[maps.CNT_VERDICT] = 10                 # input accept
    fm.cnt[maps.CNT_VERDICT + 1] = 3              # input drop
    fm.cnt[maps.CNT_XDP_DROP_BL] = 2
    p.sample(6.0)
    assert list(p.series) == [{"t": 6.0, "accept": 10, "drop": 5}]


def test_publish_cert(tmp_path):
    """Этап 11: публичная копия сертификата для rubezh-gui — 0644, без ключа."""
    from rubezh import web
    tls = tmp_path / "tls"
    tls.mkdir()
    (tls / "cert.pem").write_text("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n")
    (tls / "key.pem").write_text("секрет")
    dest = tmp_path / "rubezh-web.pem"
    assert web.publish_cert(str(tls), str(dest))
    assert dest.read_text() == (tls / "cert.pem").read_text()
    assert oct(dest.stat().st_mode & 0o777) == "0o644"
    assert not web.publish_cert(str(tmp_path / "нет"), str(dest))


def test_rule_builder_early_api(env):
    """Этап 16: POST /api/rules/build — ранний отсев (XDP): предел SYN, цепочка early создаётся."""
    srv, mgr, a, fm, st = env
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    spec = {"hook": "ingress", "early_kind": "synlimit", "syn_rate": "150", "syn_burst": "300"}
    st_, r = c.req("POST", "/api/rules/build", {"spec": spec, "text": RULES})
    assert st_ == 200 and r["errors"] == {}, r
    assert r["lines"] == ["tcp flags syn limit rate over 150/second burst 300 packets per saddr drop"]
    assert "chain early {" in r["text"] and c.req("POST", "/api/rules/check", {"text": r["text"]})[0] == 200
    st_, r = c.req("POST", "/api/rules/build", {"spec": {"hook": "ingress", "early_kind": "block"}, "text": RULES})
    assert "saddr" in r["errors"]


def test_apps_api(env, monkeypatch, tmp_path):
    """Этап 17: /api/cgroup, /api/apps/trust, /api/apps/rules — только администратор; профилей нет."""
    from rubezh import apptrust, loader
    srv, mgr, a, fm, st = env
    cg = []
    monkeypatch.setattr(loader, "attached", lambda: {"xdp": [], "tc": ["lo"], "cgroup": list(cg)})
    monkeypatch.setattr(loader, "attach_cgroup", lambda: cg.append("/sys/fs/cgroup"))
    monkeypatch.setattr(loader, "detach_cgroup", lambda: cg.clear())
    srv.app.panel.trust = apptrust.AppTrust(st, mgr.open_maps, apptrust.Dpkg(str(tmp_path / "nodpkg")),
                                            cgroup_on=lambda: bool(cg))
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    s, r = c.req("GET", "/api/apps")
    assert s == 200 and r["apps"] == [] and r["mode"] == "interactive" and r["cgroup"] is False
    assert "profile" not in r
    s, r = c.req("POST", "/api/cgroup", {"enabled": True})
    assert s == 200 and r["cgroup"] and st.get_setting("cgroup.enabled") == "1"
    assert c.req("POST", "/api/apps/profile", {"profile": "server"})[0] == 404   # профилей больше нет
    s, r = c.req("POST", "/api/apps/trust", {"scope": "folder", "value": "/opt/x", "action": "deny"})
    assert s == 200 and r["value"] == "/opt/x/"
    ex = c.req("GET", "/api/apps")[1]["exceptions"]
    assert [(e["scope"], e["value"], e["action"]) for e in ex] == [("folder", "/opt/x/", "deny")]
    assert c.req("POST", "/api/apps/trust", {"scope": "user", "value": "x", "action": "deny"})[0] == 400
    assert c.req("POST", "/api/apps/trust/delete", {"id": ex[0]["id"]})[0] == 200
    assert c.req("POST", "/api/apps/trust/delete", {"id": "x"})[0] == 400
    exe = tmp_path / "tool"
    exe.write_bytes(b"\x7fELF")
    s, r = c.req("POST", "/api/apps/rules", {"items": [{"path": str(exe), "action": "drop"}]})
    assert s == 200 and r["lines"] == [f'app path "{exe}" drop'] and r["status"] == "pending"
    assert c.req("POST", "/api/apps/rules", {"items": "x"})[0] == 400
    assert c.req("POST", "/api/apps/rules", {"items": [{"path": "/нет/файла", "action": "drop"}]})[0] == 400
    o = Client(srv)
    o.login("oper", "oper-pass-1")
    assert o.req("GET", "/api/apps")[0] == 200
    for path, body in (("/api/cgroup", {"enabled": False}),
                       ("/api/apps/trust", {"scope": "path", "value": "/x", "action": "deny"}),
                       ("/api/apps/rules", {"items": []})):
        assert o.req("POST", path, body)[0] == 403, path
    s, r = c.req("POST", "/api/cgroup", {"enabled": False})
    assert s == 200 and not r["cgroup"] and not cg


def test_domains_api(env, tmp_path):
    """Этап 18: раздел «Сайты» — состояние, проверка имени, исключения, защищаемые имена, списки, роли."""
    from rubezh import domains as D
    srv, mgr, a, fm, st = env
    psl = D.PSL(text="com\nru\nxyz\norg\n")
    srv.app.panel.domains = D.DomainFilter(st, mgr.open_maps, base=str(tmp_path / "dom"), psl=psl,
                                           top=["google.com", "sberbank.ru"], fetch=lambda url: "")
    srv.app.panel.domains.update_async = lambda *x: False
    c = Client(srv)
    c.login("admin", "admin-pass-1")
    s, r = c.req("GET", "/api/domains")
    assert s == 200 and r["enabled"] is False and r["noquic"] and r["nodoh"] and len(r["lists"]["sources"]) == 4
    s, r = c.req("GET", "/api/domains/check?name=www.gogle.com")
    assert s == 200 and r["cat"] == "suspicious" and "google.com" in r["reason"] and r["verdict"] == "block"
    assert c.req("GET", "/api/domains/check?name=a%20b")[0] == 400
    s, r = c.req("POST", "/api/domains/filter", {"enabled": True})
    assert s == 200 and fm.cfg.flags & maps.CFG_DOMAINS and st.get_setting("domains.enabled") == "1"
    assert c.req("POST", "/api/domains/options", {"noquic": False})[1] == {"noquic": False, "nodoh": True}
    assert not fm.cfg.flags & maps.CFG_NOQUIC
    assert c.req("POST", "/api/domains/trust", {"name": "gogle.com", "action": "allow"})[0] == 200
    assert c.req("POST", "/api/domains/trust", {"name": "gogle.com", "action": "maybe"})[0] == 400
    assert c.req("GET", "/api/domains/check?name=gogle.com")[1]["cat"] == "exception"
    ex = c.req("GET", "/api/domains")[1]["exceptions"]
    assert c.req("POST", "/api/domains/trust/delete", {"id": ex[0]["id"]})[0] == 200
    assert c.req("POST", "/api/domains/protect", {"name": "www.zavod-rubezh.ru"})[1] == {"name": "zavod-rubezh.ru"}
    assert c.req("GET", "/api/domains/check?name=zavod-rubez.ru")[1]["cat"] == "suspicious"
    s, r = c.req("POST", "/api/domains/import", {"name": "Свой", "text": "evil.test\nbad.test\n"})
    assert s == 200 and r["count"] == 2
    assert c.req("GET", "/api/domains/check?name=x.evil.test")[1]["verdict"] == "block"
    src = c.req("GET", "/api/domains")[1]["lists"]["sources"]
    own = [x for x in src if x["name"] == "Свой"][0]
    assert c.req("POST", "/api/domains/sources/delete", {"id": src[0]["id"]})[0] == 400, "встроенный — нельзя"
    assert c.req("POST", "/api/domains/sources/toggle", {"id": own["id"], "enabled": False})[0] == 200
    assert c.req("GET", "/api/domains/check?name=x.evil.test")[1]["verdict"] == "allow"
    assert c.req("POST", "/api/domains/sources/delete", {"id": own["id"]})[0] == 200
    assert c.req("POST", "/api/domains/sources", {"name": "x", "url": "ftp://x", "fmt": "domains"})[0] == 400
    assert c.req("GET", "/api/overview")[1]["domains"]["enabled"] is True
    o = Client(srv)
    o.login("oper", "oper-pass-1")
    assert o.req("GET", "/api/domains")[0] == 200
    for path, body in (("/api/domains/filter", {"enabled": False}), ("/api/domains/trust", {"name": "a.ru",
                       "action": "deny"}), ("/api/domains/update", {}), ("/api/domains/import", {"text": "a.ru"})):
        assert o.req("POST", path, body)[0] == 403, path


def test_critical_deny_409_and_analysis(env):
    """0.19.1: запрет интерпретатора без подтверждения — 409 с причиной; /api/rules отдаёт analysis."""
    srv, mgr, a, fm, st = env
    ad = Client(srv)
    ad.login("admin", "admin-pass-1")
    s, r = ad.req("POST", "/api/verdicts", {"kind": "app", "object": "/usr/bin/python3", "action": "deny"})
    assert s == 409 and "интерпретатор" in r["confirm"] and r["error"].startswith("нужно подтверждение")
    s, r = ad.req("POST", "/api/verdicts", {"kind": "app", "object": "/usr/bin/python3", "action": "deny",
                                            "confirm": True})
    assert s == 200 and r["action"] == "deny"
    s, rules = ad.req("GET", "/api/rules")
    assert s == 200 and isinstance(rules["analysis"], list)


def test_verdicts_api(env):
    """Этап 20: /api/verdicts — решения вручную, «по режиму работы», удаление, права; настройки истечения."""
    srv, mgr, a, fm, st = env
    o, ad, v = Client(srv), Client(srv), Client(srv)
    o.login("oper", "oper-pass-1")
    ad.login("admin", "admin-pass-1")
    v.login("view", "view-pass-1")
    assert v.req("POST", "/api/verdicts", {"kind": "address", "object": "203.0.113.9", "action": "deny"})[0] == 403
    s, r = o.req("POST", "/api/verdicts", {"kind": "address", "object": "203.0.113.9", "action": "deny", "ttl": 3600})
    assert s == 200 and r["object"] == "203.0.113.9/32" and r["where"] == "Чёрный список → Адреса"
    assert o.req("POST", "/api/verdicts", {"kind": "app", "scope": "package", "object": "curl",
                                           "action": "deny"})[0] == 403          # пакет — только администратор
    s, r = ad.req("POST", "/api/verdicts", {"kind": "app", "scope": "package", "object": "curl", "action": "deny"})
    assert s == 200
    assert o.req("DELETE", f"/api/verdicts/{r['id']}")[0] == 403
    s, many = o.req("POST", "/api/verdicts/many", {"action": "deny", "items": [
        {"kind": "site", "object": "a.example"}, {"kind": "site", "object": "b.example"}, {"kind": "site", "object": ""}]})
    assert s == 200 and len(many["done"]) == 2 and len(many["errors"]) == 1
    s, r = o.req("POST", "/api/verdicts", {"kind": "site", "object": "a.example", "action": "mode"})
    assert s == 200 and r["deleted"]
    lst = o.req("GET", "/api/verdicts?action=deny")[1]["verdicts"]
    assert {x["kind"] for x in lst} == {"address", "app", "site"}
    bl = o.req("GET", "/api/blacklist")[1]
    assert [x["object"] for x in bl["sites"]] == ["b.example"] and bl["apps"][0]["src"] == "admin"
    s, t = o.req("GET", "/api/settings/timeout")
    assert s == 200 and t["input"] == "blacklist" and t["ttl"] == 86400 and t["prompt_ttl"] == 120
    assert o.req("POST", "/api/settings/timeout", {"input": "port"})[0] == 403
    s, t = ad.req("POST", "/api/settings/timeout", {"input": "port", "ttl": 0, "protect": ["192.0.2.0/24"]})
    assert s == 200 and t["input"] == "port" and t["ttl"] == 0 and t["protect"] == ["192.0.2.0/24"]
    assert ad.req("POST", "/api/settings/timeout", {"protect": ["не-адрес"]})[0] == 400
    assert any(x["net"].startswith("127.0.0.1") or x["why"].startswith("адрес") for x in t["auto"]), \
        "адрес входа администратора — в автоматическом списке"
    s, r = o.req("GET", "/api/rules")
    assert s == 200 and "managed" in r

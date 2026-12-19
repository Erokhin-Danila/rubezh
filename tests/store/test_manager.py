"""Тесты этапа 6 без root: SQLite-хранилище и логика версий/подтверждения/отката.
Карты ядра подменены словарями — проверяется то, что уходит в «ядро»."""
import contextlib
import sqlite3
import time

import pytest

from datetime import datetime

from rubezh import events, prompts, txn
from rubezh.lang import RbzError
from rubezh.manager import Manager, OpError
from rubezh.maps import Config, Counter
from rubezh.store import Store

A = """table inet rubezh {
  chain input { hook input priority 0; policy drop;
    tcp dport 22 accept
  }
}
"""
B = A.replace("tcp dport 22 accept", "tcp dport 22 accept\n    tcp dport 9090 accept")


class FakeMap(dict):
    def update(self, k, v):          # noqa: D401 — интерфейс libbpf.Map
        self[bytes(k)] = bytes(v)

    def delete(self, k):
        self.pop(bytes(k), None)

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
        self.maps = {}
        self.cfg = Config()
        self.counters = FakeMap()
        self.bl = []

    def need(self, name):
        return self.maps.setdefault(name, FakeMap())

    def get_config(self):
        return Config(**vars(self.cfg))

    def set_config(self, c):
        self.cfg = c

    def counter(self, cid):
        return Counter()

    def blacklist_add(self, net, ttl=0):
        self.bl.append((net, ttl))

    def blacklist_del(self, net):
        import ipaddress
        n = ipaddress.ip_network(str(net), strict=False)
        keep = [(x, t) for x, t in self.bl if ipaddress.ip_network(str(x), strict=False) != n]
        if len(keep) == len(self.bl):
            raise OSError("нет")
        self.bl = keep

    def blacklist_list(self):
        import ipaddress
        from rubezh import maps
        return [maps.BLEntry(ipaddress.ip_network(str(n), strict=False), None, 0) for n, _ in self.bl]

    def kill_mark(self, key, ttl):
        self.need("ct_killed")[bytes(key)] = ttl


@pytest.fixture
def env(tmp_path):
    fm = FakeMaps()
    st = Store(str(tmp_path / "r.db"))
    mgr = Manager(st, open_maps=lambda: contextlib.nullcontext(fm), meta_dir=str(tmp_path / "run"),
                  ifindex=lambda n: {"lo": 1}[n])
    yield mgr, st, fm
    st.close()


def kernel_version(mgr):
    return txn.load_meta(mgr.meta_dir)["version"]


def test_migration(tmp_path):
    p = str(tmp_path / "x.db")
    Store(p).close()
    st = Store(p)
    assert st.db.execute("PRAGMA user_version").fetchone()[0] == 8
    assert {r[0] for r in st.db.execute("SELECT name FROM sqlite_master WHERE type='table'")} >= \
        {"ruleset_versions", "audit", "events", "prompts", "verdicts", "users"}
    assert {r[0] for r in st.db.execute("SELECT name FROM sqlite_master WHERE type='view'")} == \
        {"decisions", "app_trust", "dom_trust", "blacklist"}
    with pytest.raises(sqlite3.IntegrityError):
        st.add_version("x", "s", "t", {}, 1, "bogus")


def test_versions_and_audit(env):
    mgr, st, fm = env
    r1 = mgr.apply_text(A, "a.rbz", "danila")
    r2 = mgr.apply_text(B, "b.rbz", "danila", comment="открыть 9090")
    assert (r1["version"], r2["version"]) == (1, 2) and r2["status"] == "active"
    h = mgr.history()["versions"]
    assert [v["status"] for v in h] == ["active", "old"] and h[0]["comment"] == "открыть 9090"
    assert kernel_version(mgr) == 2 and fm.cfg.active_gen == r2["gen"]
    assert [a["who"] for a in mgr.audit_log()["audit"]] == ["danila", "danila"]


def test_confirm_timeout_rollback(env):
    mgr, st, fm = env
    mgr.apply_text(A, "a.rbz", "danila")
    r = mgr.apply_text(B, "b.rbz", "danila", confirm=5)
    assert r["status"] == "pending" and kernel_version(mgr) == 2
    assert mgr.tick(time.time() + 1) is None                    # срок не вышел
    out = mgr.tick(time.time() + 6)
    assert out["rolled_back"] == 2 and out["version"] == 1
    assert kernel_version(mgr) == 1, "в ядре снова версия 1"
    assert st.version(2)["status"] == "rolled_back" and st.active()["id"] == 1
    assert "автооткат" in mgr.audit_log()["audit"][0]["action"]


def test_confirm(env):
    mgr, st, _ = env
    mgr.apply_text(A, "a.rbz", "danila")
    mgr.apply_text(B, "b.rbz", "danila", confirm=5)
    mgr.confirm("danila")
    assert mgr.tick(time.time() + 60) is None
    assert st.active()["id"] == 2 and st.version(1)["status"] == "old"
    with pytest.raises(OpError):
        mgr.confirm("danila")


def test_first_apply_unconfirmed_rolls_back_to_empty(env):
    mgr, st, fm = env
    mgr.apply_text(B, "b.rbz", "danila", confirm=1)
    out = mgr.tick(time.time() + 2)
    assert out["version"] is None and kernel_version(mgr) is None
    assert txn.load_meta(mgr.meta_dir)["chains"] == {}


def test_restore_after_crash(env):
    mgr, st, _ = env
    mgr.apply_text(A, "a.rbz", "danila")
    mgr.apply_text(B, "b.rbz", "danila", confirm=300)
    # служба «упала» и запустилась заново — срок ещё не вышел, но подтверждения не было
    out = mgr.restore()
    assert out["rolled_back"] == 2 and kernel_version(mgr) == 1


def test_rollback(env):
    mgr, st, _ = env
    mgr.apply_text(A, "a.rbz", "danila")
    mgr.apply_text(B, "b.rbz", "danila")
    r = mgr.rollback("danila")
    assert r["target"] == 1 and r["version"] == 3 and kernel_version(mgr) == 3
    assert "9090" not in st.active()["text"]
    r = mgr.rollback("danila", 2)
    assert "9090" in st.active()["text"]
    with pytest.raises(OpError):
        mgr.rollback("danila", 99)


def test_edit_handles(env):
    mgr, st, _ = env
    mgr.apply_text(A, "a.rbz", "danila")                       # handle 1
    r = mgr.edit("add", "input", "danila", rule="tcp dport 80 accept")
    assert "handle 2" in r["message"]
    mgr.edit("insert", "input", "danila", rule="iif \"lo\" accept")
    assert st.active()["handles"] == {"input": [3, 1, 2]}
    mgr.edit("delete", "input", "danila", handle=1)
    assert st.active()["handles"] == {"input": [3, 2]}
    r = mgr.edit("add", "input", "danila", rule="tcp dport 81 accept")
    assert "handle 4" in r["message"], "номера не переиспользуются"
    with pytest.raises(OpError):
        mgr.edit("delete", "input", "danila", handle=1)
    with pytest.raises(RbzError):
        mgr.edit("add", "input", "danila", rule="tcp dport accept")
    mgr.apply_text(B, "b.rbz", "danila", confirm=10)
    with pytest.raises(OpError, match="ждёт подтверждения"):
        mgr.edit("add", "input", "danila", rule="tcp dport 82 accept")


def test_errors_do_not_create_versions(env):
    mgr, st, _ = env
    with pytest.raises(RbzError):
        mgr.apply_text("table inet t { chain c { jump nowhere } }", "bad.rbz", "danila")
    assert mgr.history()["versions"] == []


# ---------- этап 7: события, запросы, решения ----------
def ev(**kw):
    base = dict(time=datetime.now(), log_id=0, ifindex=0, length=60, hook="input", verdict="ask",
                family=4, proto="tcp", sport=40000, dport=22, ct_state="new", src="10.20.0.8",
                dst="10.20.0.1", kind="ask")
    base.update(kw)
    return events.Event(**base)


def test_prompts_input(env):
    mgr, st, fm = env
    pr = mgr.prompts
    pr.on_event(ev())
    pr.on_event(ev(sport=40001))                       # повтор — тот же запрос
    pr.on_event(ev(kind="log", verdict="drop"), "IN-DROP")
    ps = pr.pending()
    assert len(ps) == 1 and ps[0]["hits"] == 2 and "10.20.0.8 → порт 22" in ps[0]["title"]
    assert [e["prefix"] for e in pr.events_after(0)] == ["", "", "IN-DROP"]
    r = pr.decide(ps[0]["id"], "allow", "danila")             # по умолчанию — один раз (60 с)
    assert r["verdict"] == "accept" and 55 < r["expires"] - time.time() <= 60
    key = prompts.ask_key(ev())
    exp, verdict, _ = prompts.ASK_DEC.unpack(fm.need("ask_dec")[key])
    assert verdict == prompts.V_ACCEPT and exp > 0
    assert pr.pending() == [] and len(pr.decisions()) == 1
    with pytest.raises(ValueError):
        pr.decide(ps[0]["id"], "deny", "danila")


def test_prompts_app_and_restore(env):
    mgr, st, fm = env
    pr = mgr.prompts
    pr.on_event(ev(hook="connect", pid=0, uid=0, app_dev=0x800003, app_ino=1234, comm="curl",
                   dst="1.2.3.4", dport=443))
    p = pr.pending()[0]
    assert p["kind"] == "app" and "curl (root) хочет подключиться к 1.2.3.4:443" in p["title"]
    pr.decide(p["id"], "deny", "danila")                       # по умолчанию — всегда
    key = prompts.ASK_KEY.pack(2, 0, 0, 0x800003, 1234, bytes(16))
    assert prompts.ASK_DEC.unpack(fm.need("ask_dec")[key])[:2] == (0, prompts.V_DROP)
    fm.need("ask_dec").clear()                                 # «перезагрузка»: карта пуста
    assert pr.restore() == 1 and key in fm.need("ask_dec")
    d = pr.decisions()[0]
    pr.forget(d["id"], "danila")
    assert key not in fm.need("ask_dec") and pr.decisions() == []


def test_prompt_expiry(env, monkeypatch):
    """Этап 20: нет решения за 120 с — адрес в чёрный список (срок из настроек); адрес из защищённых — только
    порт и предупреждение; по настройке — только порт; программа — запрет."""
    from rubezh import verdicts
    monkeypatch.setattr(verdicts, "lan_subnets", lambda now=None: ["10.10.0.0/24"])
    mgr, st, fm = env
    pr, V = mgr.prompts, mgr.verdicts
    pr.on_event(ev(src="203.0.113.7"))
    assert pr.expire() == 0 and len(pr.pending()) == 1
    assert 115 < pr.pending()[0]["deadline"] - time.time() <= 120
    st.db.execute("UPDATE prompts SET created = created - 121")
    assert pr.expire() == 1 and pr.pending() == []
    v = V.find("address", "203.0.113.7/32")
    assert v and v["origin"] == "auto" and v["who"] == "rubezhd" and 86000 < v["expires"] - time.time() <= 86400
    assert [str(n) for n, _ in fm.bl] == ["203.0.113.7/32"]
    assert "нет решения за 120 с" in mgr.blacklist_items()[0]["source"]
    pr.on_event(ev(src="10.10.0.5"))                                   # своя подсеть — не блокировать автоматически
    st.db.execute("UPDATE prompts SET created = created - 121")
    pr.expire()
    assert V.find("address", "10.10.0.5/32") is None and V.find("port", "10.10.0.5|tcp|22")["action"] == "deny"
    assert st.db.execute("SELECT 1 FROM audit WHERE action LIKE 'ПРЕДУПРЕЖДЕНИЕ%'").fetchone()
    V.set_timeout_options("admin", input_action="port", ttl=0)
    pr.on_event(ev(src="198.51.100.9"))
    st.db.execute("UPDATE prompts SET created = created - 121")
    pr.expire()
    v = V.find("port", "198.51.100.9|tcp|22")
    assert v and v["expires"] is None and V.find("address", "198.51.100.9/32") is None
    pr.on_event(ev(hook="connect", pid=0, uid=0, app_dev=1, app_ino=9, comm="nc", dst="1.2.3.4", dport=443))
    st.db.execute("UPDATE prompts SET created = created - 121")
    pr.expire()
    assert [x for x in V.list(kind="app") if x["action"] == "deny" and x["origin"] == "auto"]


def test_verdicts_link_everywhere(env):
    """Этап 20: решение одно — удаление в любом разделе убирает его из таблицы, карты ядра и блока правил."""
    mgr, st, fm = env
    V = mgr.verdicts
    mgr.apply_text("table inet rubezh { chain input { type filter hook input priority 0; policy accept; } }",
                   "t.rbz", "admin")
    n0 = len(st.history())
    with V.batch("oper"):
        a = V.put("address", "203.0.113.0/24", "deny", "oper", reason="скан")
        s = V.put("site", "Evil.Example", "deny", "oper")
        V.put("port", "198.51.100.1|tcp|22", "deny", "oper")
    assert len(st.history()) == n0 + 1, "пачка решений — одна версия правил"
    cur = st.current()
    assert "rzd_addr4" in cur["managed"] and '"evil.example"' in cur["managed"] and "dport 22 drop" in cur["managed"]
    assert cur["source"] == "решения" and cur["status"] == "active"
    assert st.db.execute("SELECT net, source FROM blacklist").fetchall()[0][1] == "вручную"
    assert [r["name"] for r in st.db.execute("SELECT * FROM dom_trust")] == ["evil.example"]
    with pytest.raises(ValueError):
        V.put("address", "203.0.113.1", "allow", "oper")
    with pytest.raises(ValueError):
        V.put("site", "x.ru", "ask", "oper")
    mgr.blacklist_del("203.0.113.0/24", "oper")                       # из «Чёрного списка»
    assert V.get(a["id"]) is None and not fm.bl and "rzd_addr4" not in st.current()["managed"]
    mgr.prompts.forget(s["id"], "oper")                                # из «Принятых решений»
    assert st.db.execute("SELECT COUNT(*) FROM dom_trust").fetchone()[0] == 0
    acts = [r["action"] for r in st.db.execute("SELECT action FROM audit")]
    assert "чёрный список: добавлен" in acts and "чёрный список: удалён" in acts and "отмена решения" in acts
    mgr.rollback("admin", n0)                                         # откат правил не возвращает старых решений
    assert "rzd_addr4" not in (st.current()["managed"] or "")


def test_analysis_levels(env):
    """0.19.1: анализатор — «ошибка» для перекрытия правилом пользователя, «к сведению» для перекрытия решением
    (чёрный список), с понятным текстом и действиями; в warnings (rbz) — только ошибки."""
    mgr, st, fm = env
    text = ("table inet rubezh { chain input { type filter hook input priority 0; policy accept;\n"
            "tcp dport 22 accept\n"
            "tcp dport 22 ip saddr 10.0.0.0/8 drop\n"
            "ip saddr 192.168.0.35 tcp dport 22 ct state new ask\n} }")
    mgr.apply_text(text, "t.rbz", "admin")
    c = mgr.compile(st.current()["text"], "t", st.current()["handles"])
    an = mgr.analysis(c)
    assert [a["level"] for a in an] == ["error", "error"]               # drop и ask перекрыты accept'ом
    v = mgr.verdicts.put("address", "192.168.0.35", "deny", "rubezhd", origin="auto", prompt=65, ttl=600)
    text2 = text.replace("tcp dport 22 accept\n", "").replace("tcp dport 22 ip saddr 10.0.0.0/8 drop\n", "")
    mgr.apply_text(text2, "t.rbz", "admin")
    cur = st.current()
    c = mgr.compile(cur["text"], "t", cur["handles"])
    an = mgr.analysis(c)
    assert len(an) == 1 and an[0]["level"] == "info"
    a = an[0]
    assert a["text"].startswith("Адрес 192.168.0.35 в чёрном списке до ") and "нет решения за 120 с №65" in a["text"]
    assert "@rzd" not in a["text"] and a["rule"].startswith("ip saddr 192.168.0.35")
    assert [x["action"] for x in a["actions"]] == ["verdict_del", "open"] and a["actions"][0]["id"] == v["id"]
    assert mgr.warnings(c, by_handle=True) == []                       # не ошибка правил
    mgr.verdicts.remove(v["id"], "admin")
    cur = st.current()
    assert mgr.analysis(mgr.compile(cur["text"], "t", cur["handles"])) == []


def test_critical_programs_need_confirm(env):
    """0.19.1: запрет интерпретатора или системной программы — только с подтверждением."""
    from rubezh import apptrust
    from rubezh.panel import NeedConfirm, Panel
    mgr, st, fm = env
    assert "интерпретатор" in apptrust.critical("/usr/bin/python3.12")
    assert "системный компонент" in apptrust.critical("/usr/lib/systemd/systemd-resolved")
    assert apptrust.critical("/usr/bin/curl") == "" and apptrust.critical("/home/u/tool") == ""
    pnl = Panel(mgr)
    with pytest.raises(NeedConfirm) as e:
        pnl.verdict_put({"kind": "app", "object": "/usr/bin/python3.12", "action": "deny"}, "admin", "admin")
    assert "интерпретатор" in e.value.reason and mgr.verdicts.list(kind="app") == []
    r = pnl.verdict_put({"kind": "app", "object": "/usr/bin/python3.12", "action": "deny", "confirm": True},
                        "admin", "admin")
    assert mgr.verdicts.get(r["id"])["action"] == "deny"
    pnl.verdict_put({"kind": "app", "object": "/usr/bin/python3.12", "action": "allow"}, "admin", "admin")
    m = pnl.verdict_many({"action": "deny", "items": [{"kind": "app", "object": "/usr/bin/bash"},
                                                      {"kind": "app", "object": "/usr/bin/curl"}]}, "admin", "admin")
    assert len(m["done"]) == 1 and "нужно подтверждение" in m["errors"][0]["error"]


def test_migration_8_keeps_data(tmp_path):
    """Миграция 8: decisions / app_trust / dom_trust / blacklist → verdicts без потерь; представления читаются."""
    import sqlite3
    from rubezh import store as S
    path = str(tmp_path / "old.db")
    db = sqlite3.connect(path)
    for n in range(7):
        db.executescript("BEGIN;" + S.MIGRATIONS[n] + f"PRAGMA user_version = {n + 1}; COMMIT;")
    db.execute("INSERT INTO decisions (created, who, akey, title, verdict, kind, info, prompt) VALUES "
               "(1, 'danila', 'aa', 't', 'drop', 'input', ?, 5)",
               ('{"src": "192.168.0.35", "dport": 22, "proto": "tcp", "hook": "input"}',))
    db.execute("INSERT INTO decisions (created, who, akey, title, verdict, kind, info) VALUES "
               "(2, 'danila', 'bb', 't', 'accept', 'app', ?)", ('{"path": "/usr/bin/curl"}',))
    db.execute("INSERT INTO decisions (created, who, akey, title, verdict, kind, info) VALUES "
               "(3, 'danila', 'cc', 't', 'accept', 'domain', ?)", ('{"registrable": "fastly-edge.com"}',))
    db.execute("INSERT INTO app_trust (scope, value, action, who, created) VALUES ('folder', '/opt/', 'deny', 'adm', 4)")
    db.execute("INSERT INTO dom_trust (name, action, who, created) VALUES ('vk.com', 'deny', 'adm', 5)")
    db.execute("INSERT INTO blacklist (net, created, who, source, reason) VALUES "
               "('192.168.0.50/32', 6, 'danila', 'разрыв соединения', 'tcp …')")
    db.commit()
    db.close()
    st = Store(path)
    rows = {(r["kind"], r["scope"], r["object"]): dict(r) for r in st.db.execute("SELECT * FROM verdicts")}
    assert rows[("port", "input", "192.168.0.35|tcp|22")]["action"] == "deny"
    assert rows[("port", "input", "192.168.0.35|tcp|22")]["akey"] == "aa"
    assert rows[("app", "path", "/usr/bin/curl")]["action"] == "allow"
    assert rows[("site", "", "fastly-edge.com")]["action"] == "allow"
    assert rows[("app", "folder", "/opt/")]["origin"] == "manual"
    assert rows[("site", "", "vk.com")]["action"] == "deny"
    assert rows[("address", "", "192.168.0.50/32")]["origin"] == "kill"
    assert st.db.execute("SELECT source FROM blacklist").fetchone()[0] == "разрыв соединения"
    assert st.db.execute("SELECT verdict FROM decisions WHERE akey = 'aa'").fetchone()[0] == "drop"
    assert st.db.execute("SELECT value FROM app_trust").fetchone()[0] == "/opt/"
    st.close()


def test_decide_many(env):
    mgr, st, fm = env
    pr = mgr.prompts
    pr.blacklist = lambda net, ttl, reason, who, source: {"net": net + "/32"}
    for i in range(5):
        pr.on_event(ev(src=f"203.0.113.{i + 1}"))
    ids = [p["id"] for p in pr.pending()]
    assert len(ids) == 5 and pr.pending()[0]["info"]["src"] == "203.0.113.5"     # последние — первыми
    r = pr.decide_many(ids[:3] + [999], "deny", "danila", None, True)
    assert len(r["done"]) == 3 and r["errors"][0]["id"] == 999
    assert all(x["blacklisted"] for x in r["done"]) and len(pr.pending()) == 2
    assert pr.decide_many(ids[:1], "allow", "danila")["errors"][0]["id"] == ids[0]  # уже решён


def test_restore_with_missing_interface(tmp_path):
    """Этап 9: при загрузке интерфейса из правил ещё нет — служба не падает, а перекомпилирует версию,
    когда он появится. При ручном применении отсутствующий интерфейс — по-прежнему ошибка."""
    fm = FakeMaps()
    st = Store(str(tmp_path / "r.db"))
    ifs = {"lo": 1, "rz-lan": 7}
    mgr = Manager(st, open_maps=lambda: contextlib.nullcontext(fm), meta_dir=str(tmp_path / "run"),
                  ifindex=lambda n: ifs[n])
    text = ('table inet rubezh {\n chain forward { type filter hook forward priority 0; policy drop;\n'
            '  iif "rz-lan" accept\n }\n}\n')
    mgr.apply_text(text, "f.rbz", "danila")
    del ifs["rz-lan"]                                   # перезагрузка: интерфейса ещё нет
    with pytest.raises(RbzError, match="нет интерфейса"):
        mgr.apply_text(text, "f.rbz", "danila")
    mgr2 = Manager(st, open_maps=lambda: contextlib.nullcontext(fm), meta_dir=str(tmp_path / "run"),
                   ifindex=lambda n: ifs[n])
    r = mgr2.restore()
    assert r["version"] == 1 and r["missing"] == ["rz-lan"]
    assert mgr2.reload_if_ifaces_appeared() is None    # всё ещё нет
    ifs["rz-lan"] = 9                                   # появился (с новым номером)
    rl = mgr2.reload_if_ifaces_appeared()
    assert rl["appeared"] == ["rz-lan"] and rl["missing"] == [] and rl["gen"] != r["gen"]
    assert mgr2.reload_if_ifaces_appeared() is None
    assert len(st.history()) == 1                       # новых версий не создано
    st.close()


def test_deny_to_blacklist_and_restore(env):
    """Этап 19: «запретить и в чёрный список» — адрес источника в карте ядра и в таблице (с причиной),
    решение знает свой вид и объект; после перезагрузки чёрный список восстанавливается."""
    mgr, st, fm = env
    pr = mgr.prompts
    pr.on_event(ev(src="192.168.0.35", dport=22))
    p = pr.pending()[0]
    r = pr.decide(p["id"], "deny", "oper", blacklist=True)
    assert r["verdict"] == "drop" and r["blacklisted"] == "192.168.0.35/32" and "Чёрный список" in r["where"]
    assert [str(n) for n, _ in fm.bl] == ["192.168.0.35/32"]
    items = mgr.blacklist_items()
    assert items[0]["source"] == f"запрос №{p['id']}" and items[0]["who"] == "oper" and "порт 22" in items[0]["reason"]
    v = mgr.verdicts.list()[0]                                      # этап 20: одно решение — адрес целиком
    assert v["kind"] == "address" and v["origin"] == "prompt" and v["where"] == "Чёрный список → Адреса"
    assert pr.decisions() == []                                     # порт отдельно не запрещается
    assert "@rzd_addr4" in mgr.verdicts.managed_text() and "192.168.0.35/32" in mgr.verdicts.managed_text()
    fm.bl.clear()                                                   # перезагрузка: карта пуста
    assert mgr.blacklist_restore() == 1 and [str(n) for n, _ in fm.bl] == ["192.168.0.35/32"]
    st.db.execute("UPDATE verdicts SET expires = ?", (time.time() - 1,))   # срок вышел — не восстанавливать
    fm.bl.clear()
    assert mgr.blacklist_restore() == 0 and not st.db.execute("SELECT * FROM blacklist").fetchall()


def test_blacklist_only_for_denied_address(env):
    mgr, st, fm = env
    pr = mgr.prompts
    pr.on_event(ev(src="10.20.0.9"))
    pid = pr.pending()[0]["id"]
    with pytest.raises(ValueError):
        pr.decide(pid, "allow", "oper", blacklist=True)            # разрешение — не в чёрный список
    pr.on_event(ev(hook="connect", pid=0, uid=0, app_dev=1, app_ino=7, comm="curl", dst="1.2.3.4", dport=443))
    app = [p for p in pr.pending() if p["kind"] == "app"][0]
    with pytest.raises(ValueError):
        pr.decide(app["id"], "deny", "oper", blacklist=True)       # программа запрещается своим решением
    r = pr.decide(app["id"], "deny", "oper")
    assert r["blacklisted"] is None and r["where"] == "Чёрный список → Приложения" and not fm.bl
    mgr.blacklist_add("203.0.113.0/24", 0, "скан портов", "admin")
    assert mgr.blacklist_items()[0]["source"] == "вручную"
    mgr.blacklist_del("203.0.113.0/24", "admin")
    with pytest.raises(OpError):
        mgr.blacklist_del("203.0.113.0/24", "admin")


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
    assert st.db.execute("PRAGMA user_version").fetchone()[0] == 7
    assert {r[0] for r in st.db.execute("SELECT name FROM sqlite_master WHERE type='table'")} >= \
        {"ruleset_versions", "audit", "events", "prompts", "decisions", "users"}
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


def test_prompt_expiry(env):
    mgr, st, _ = env
    mgr.prompts.on_event(ev())
    st.db.execute("UPDATE prompts SET last = last - 1000")
    assert mgr.prompts.expire() == 0 and len(mgr.prompts.pending()) == 1     # запрос ждёт решения, а не 2 мин
    st.db.execute("UPDATE prompts SET last = last - 8 * 86400")
    assert mgr.prompts.expire() == 1 and mgr.prompts.pending() == []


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
    d = pr.decisions()[0]
    assert d["kind"] == "input" and d["object"] == "192.168.0.35 → порт 22/tcp" and d["where"] == "Чёрный список → Порты"
    assert pr.decisions(verdict="drop") and not pr.decisions(verdict="accept")
    fm.bl.clear()                                                   # перезагрузка: карта пуста
    assert mgr.blacklist_restore() == 1 and [str(n) for n, _ in fm.bl] == ["192.168.0.35/32"]
    st.db.execute("UPDATE blacklist SET expires = ?", (time.time() - 1,))   # срок вышел — не восстанавливать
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


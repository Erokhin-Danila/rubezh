"""Этап 17: учёт программ, происхождение по dpkg, доверие к пакетам, исключения, автоматические решения,
неявное правило «незнакомые — по режиму работы».
Карты ядра подменены словарями; база dpkg — во временном каталоге."""
import contextlib
import hashlib
import json
import os
import time
from datetime import datetime

import pytest

from rubezh import apptrust, codegen, events, loader, prompts, rubezhd
from rubezh.lang.compiler import APP_CHAIN
from rubezh.manager import APP_DEFAULT_TEXT, Manager
from rubezh.panel import Panel
from rubezh.store import Store

from test_manager import FakeMaps


def md5(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


@pytest.fixture
def env(tmp_path, monkeypatch):
    root = tmp_path / "root"
    info = root / "var/lib/dpkg/info"
    info.mkdir(parents=True)
    bins = tmp_path / "bin"
    bins.mkdir()
    good, bad, foreign = bins / "good", bins / "bad", bins / "foreign"
    good.write_bytes(b"\x7fELF good v1")
    bad.write_bytes(b"\x7fELF bad, patched")
    foreign.write_bytes(b"\x7fELF foreign")
    for f in (good, bad, foreign):
        f.chmod(0o755)
    (info / "goodpkg:amd64.list").write_text(f"/.\n{bins}\n{good}\n")
    (info / "goodpkg:amd64.md5sums").write_text(f"{md5(good.read_bytes())}  {str(good).lstrip('/')}\n")
    (info / "badpkg.list").write_text(f"{bad}\n")
    (info / "badpkg.md5sums").write_text(f"{md5(b'original')}  {str(bad).lstrip('/')}\n")
    (root / "var/lib/dpkg/status").write_text("Package: goodpkg\nVersion: 1.0-1\n\nPackage: badpkg\nVersion: 2.0\n")
    fm = FakeMaps()
    st = Store(str(tmp_path / "r.db"))
    om = lambda: contextlib.nullcontext(fm)          # noqa: E731
    t = apptrust.AppTrust(st, om, apptrust.Dpkg(str(root)), cgroup_on=lambda: True)
    yield t, st, fm, {"good": str(good), "bad": str(bad), "foreign": str(foreign), "root": root, "info": info}
    st.close()


def test_origin_and_alarm(env):
    t, st, fm, p = env
    assert t.origin(p["good"]) == {"status": "verified", "pkg": "goodpkg", "ver": "1.0-1"}
    assert t.origin(p["bad"])["status"] == "modified"
    assert t.origin(p["foreign"])["status"] == "foreign"
    assert t.origin("/snap/firefox/4793/usr/lib/firefox/firefox") == {"status": "snap", "pkg": "firefox",
                                                                     "ver": "4793"}
    t.origin(p["bad"])                                  # из кэша — повторной тревоги нет
    alarms = [a for a in st.audit_log(20) if a["action"].startswith("ТРЕВОГА")]
    assert len(alarms) == 1 and p["bad"] in alarms[0]["details"]


def test_resolve_and_exceptions(env):
    """Из пакета (сверена) — разрешена, изменена — запрещена, не из пакета — по режиму работы (None)."""
    t, st, fm, p = env
    o = {k: t.origin(p[k]) for k in ("good", "bad", "foreign")}
    assert tuple(t.resolve(p[k], o[k])[0] for k in ("good", "bad", "foreign")) == ("allow", "deny", None)
    assert "по режиму работы" in t.resolve(p["foreign"], o["foreign"])[1]
    assert t.resolve("/snap/x/1/bin/x", {"status": "snap", "pkg": "x", "ver": "1"})[0] == "allow"
    t.set_exception("folder", os.path.dirname(p["foreign"]), "allow", "admin")
    assert t.resolve(p["foreign"], o["foreign"])[0] == "allow"
    assert t.resolve(p["bad"], o["bad"])[0] == "deny"                 # изменённую папка не разрешает
    t.set_exception("package", "goodpkg", "ask", "admin")
    assert t.resolve(p["good"], o["good"])[0] == "ask"               # пакет важнее папки: доверие снято
    t.set_exception("path", p["bad"], "allow", "admin")
    assert t.resolve(p["bad"], o["bad"]) == ("allow", "исключение для программы")
    with pytest.raises(ValueError):
        t.set_exception("user", "root", "allow", "admin")
    with pytest.raises(ValueError):
        t.set_exception("path", "relative", "allow", "admin")


def test_reconcile_and_package_update(env):
    """Решения доверия → ask_dec; решение оператора не трогается; обновлённая программа из того же
    пакета (новый inode) снова разрешена, старый ключ убран."""
    t, st, fm, p = env
    for k in ("good", "bad", "foreign"):
        st.db.execute("INSERT INTO apps (path, first, last) VALUES (?, 0, 0)", (p[k],))
    kg, kb, kf = (apptrust.app_key(*apptrust.file_key(p[k])) for k in ("good", "bad", "foreign"))
    st.db.execute("INSERT INTO verdicts (kind, scope, object, action, origin, who, created, akey) "
                  "VALUES ('app', 'file', ?1, 'allow', 'prompt', 'op', 0, ?1)",
                  (kf,))
    r = t.reconcile()
    dec = fm.need("ask_dec")
    assert r["allow"] == 1 and r["deny"] == 1
    assert prompts.ASK_DEC.unpack(dec[bytes.fromhex(kg)])[1] == prompts.V_ACCEPT
    assert prompts.ASK_DEC.unpack(dec[bytes.fromhex(kb)])[1] == prompts.V_DROP
    assert bytes.fromhex(kf) not in dec                               # оператор решает сам
    assert t.restore() == 2
    # обновление пакета: новый файл (новый inode), новые md5sums, dpkg/status изменён
    new = p["good"] + ".dpkg-new"
    with open(new, "wb") as f:
        f.write(b"\x7fELF good v2")
    os.chmod(new, 0o755)
    os.replace(new, p["good"])
    (p["info"] / "goodpkg:amd64.md5sums").write_text(f"{md5(b'\x7fELF good v2')}  {p['good'].lstrip('/')}\n")
    status = p["root"] / "var/lib/dpkg/status"
    status.write_text(status.read_text().replace("1.0-1", "1.0-2"))
    os.utime(status, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
    kg2 = apptrust.app_key(*apptrust.file_key(p["good"]))
    assert kg2 != kg
    t.reconcile()
    assert bytes.fromhex(kg) not in dec and prompts.ASK_DEC.unpack(dec[bytes.fromhex(kg2)])[1] == prompts.V_ACCEPT
    assert t.origin(p["good"]) == {"status": "verified", "pkg": "goodpkg", "ver": "1.0-2"}
    t.set_exception("package", "goodpkg", "ask", "admin")            # «по режиму работы»: доверие снято
    assert bytes.fromhex(kg2) not in dec and bytes.fromhex(kb) in dec   # изменённая запрещена всегда


def test_seed_new(env):
    """Впервые замеченная программа получает решение сразу (в обучении и строгом режиме ядро не спрашивает);
    незнакомая и программа с решением оператора не трогаются."""
    t, st, fm, p = env
    kg, kb, kf = (apptrust.app_key(*apptrust.file_key(p[k])) for k in ("good", "bad", "foreign"))
    st.db.execute("INSERT INTO verdicts (kind, scope, object, action, origin, who, created, akey) "
                  "VALUES ('app', 'file', ?1, 'deny', 'prompt', 'op', 0, ?1)",
                  (kg,))
    assert t.seed_new([p["good"], p["bad"], p["foreign"], "comm-only"]) == 1
    dec = fm.need("ask_dec")
    assert bytes.fromhex(kg) not in dec and bytes.fromhex(kf) not in dec
    assert prompts.ASK_DEC.unpack(dec[bytes.fromhex(kb)])[1] == prompts.V_DROP
    st.db.execute("DELETE FROM verdicts WHERE scope = 'file'")
    assert t.seed_new([p["good"], p["bad"]]) == 1                     # bad уже записана
    assert prompts.ASK_DEC.unpack(dec[bytes.fromhex(kg)])[1] == prompts.V_ACCEPT


def test_poll_inventory(env, monkeypatch):
    t, st, fm, p = env
    dev, ino = apptrust.file_key(p["good"])
    seen = fm.need("app_seen")
    k1 = apptrust.SEEN_KEY.pack(ino, dev, os.getuid(), bytes([93, 184, 216, 34]) + bytes(12), 443, 6, 4)
    k2 = apptrust.SEEN_KEY.pack(ino, dev, os.getuid(), bytes([8, 8, 8, 8]) + bytes(12), 53, 17, 4)
    seen[k1] = apptrust.SEEN_VAL.pack(5, 1, 0, 999999, b"good")
    seen[k2] = apptrust.SEEN_VAL.pack(2, 0, 0, 999999, b"good")
    t.ino_path[(dev, ino)] = p["good"]                 # процесс уже завершился — путь по inode
    monkeypatch.setattr(events, "exe_of", lambda pid: "")
    assert t.poll() == 2 and not seen
    seen[k1] = apptrust.SEEN_VAL.pack(3, 0, 0, 999999, b"good")
    t.poll()
    inv = t.inventory()
    assert len(inv) == 1
    a = inv[0]
    assert a["path"] == p["good"] and a["conns"] == 10 and a["denied"] == 1 and a["origin"] == "verified"
    assert a["users"] == [events.user_of(os.getuid())]
    assert a["dests"][0] == {"dst": "93.184.216.34", "dport": 443, "proto": "tcp", "n": 8}


def test_on_ask_auto(env):
    """Запрос от программы (интерактивный режим): изменённую служба запрещает сама, незнакомую — спрашивает
    оператора."""
    t, st, fm, p = env
    pr = prompts.Prompts(st, t.open_maps)
    pr.auto = t.on_ask
    import rubezh.prompts as pm
    orig = pm.events.exe_of

    def ev_of(k):
        dev, ino = apptrust.file_key(p[k])
        return events.Event(datetime.now(), 0, 0, 0, "connect", "ask", 4, "tcp", 0, 443, "new", "0.0.0.0",
                            "1.2.3.4", kind="ask", pid=4242, uid=0, app_dev=dev, app_ino=ino, comm=k)
    try:
        pm.events.exe_of = lambda pid: p["bad"]
        pr.on_event(ev_of("bad"))
        assert pr.pending() == []
        row = st.db.execute("SELECT * FROM prompts").fetchone()
        assert row["status"] == "decided" and row["decision"].startswith("drop автоматически")
        pm.events.exe_of = lambda pid: p["foreign"]
        pr.on_event(ev_of("foreign"))
        assert len(pr.pending()) == 1
    finally:
        pm.events.exe_of = orig


@pytest.fixture
def panel(tmp_path, monkeypatch):
    fm = FakeMaps()
    st = Store(str(tmp_path / "p.db"))
    mgr = Manager(st, open_maps=lambda: contextlib.nullcontext(fm), meta_dir=str(tmp_path / "run"),
                  ifindex=lambda n: 1)
    cg = []
    monkeypatch.setattr(loader, "attached", lambda: {"xdp": [], "tc": ["lo"], "cgroup": list(cg)})
    monkeypatch.setattr(loader, "attach_cgroup", lambda: cg.append("/sys/fs/cgroup"))
    monkeypatch.setattr(loader, "detach_cgroup", lambda: cg.clear())
    pnl = Panel(mgr)
    pnl.trust = apptrust.AppTrust(st, mgr.open_maps, apptrust.Dpkg(str(tmp_path / "nodpkg")),
                                  cgroup_on=lambda: bool(cg))
    yield pnl, mgr, st, cg
    st.close()


def test_cgroup_switch_and_saved(panel, tmp_path, monkeypatch):
    pnl, mgr, st, cg = panel
    r = pnl.set_cgroup(True, "admin")
    assert r["cgroup"] and cg and st.get_setting("cgroup.enabled") == "1"
    r = pnl.set_cgroup(False, "admin")
    assert not r["cgroup"] and not cg and st.get_setting("cgroup.enabled") == "0"
    acts = [x["details"] for x in st.audit_log(10) if x["action"] == "фильтр программ (cgroup)"]
    assert acts[0].startswith("выключен") and acts[1].startswith("включён")
    # запуск службы: выбор из БД важнее файла настроек
    cfg = {"interfaces": {"tc": ["lo"], "xdp": [], "cgroup": True}}
    cg.append("/sys/fs/cgroup")
    rubezhd.apply_saved_cgroup(cfg, st)
    assert cfg["interfaces"]["cgroup"] is False and not cg
    st.set_setting("cgroup.enabled", "1")
    rubezhd.apply_saved_cgroup(cfg, st)
    assert cfg["interfaces"]["cgroup"] is True


def test_implicit_rule_and_app_rules(panel, tmp_path):
    """Правило «незнакомые — по режиму работы» добавляет служба: в тексте правил его нет, подтверждать
    нечего; правила app path/app user встают перед ним."""
    pnl, mgr, st, cg = panel
    from test_manager import A
    assert mgr.compile("table inet rubezh {\n}\n", "flush").ruleset.chains == {}   # правил нет — пусто
    c = mgr.compile(A, "test")
    rules = c.ruleset.chains[APP_CHAIN].rules
    assert rules[-1].text == APP_DEFAULT_TEXT and len(rules) == 1
    assert codegen.compile_ruleset(c.ruleset, 0)                     # байткод собирается
    exe = tmp_path / "tool"
    exe.write_bytes(b"\x7fELF")
    r = pnl.app_rules([{"path": str(exe), "action": "accept"}, {"user": "nobody", "action": "drop"}], "admin")
    text = st.current()["text"]
    assert r["status"] == "pending" and f'app path "{exe}" accept' in text and 'app user "nobody" drop' in text
    rules = mgr.compile(text, "test").ruleset.chains[APP_CHAIN].rules
    assert [x.text for x in rules].count(APP_DEFAULT_TEXT) == 1 and rules[-1].text == APP_DEFAULT_TEXT
    mgr.confirm("admin")
    with pytest.raises(ValueError):
        pnl.app_rules([{"path": 'x" accept; #', "action": "accept"}], "admin")
    with pytest.raises(ValueError):
        pnl.app_rules([{"path": str(exe), "action": "jump"}], "admin")
    a = pnl.apps()
    assert a["mode"] in ("learning", "interactive", "strict") and "profile" not in a
    assert a["apps"] == [] and "counts" in a and json.dumps(a)


def test_path_of_short_lived(env, monkeypatch):
    """Процесс уже завершился (/proc/PID/exe не прочесть): путь находится по имени команды и inode;
    неудачный поиск не повторяется чаще раза в минуту."""
    t, st, fm, p = env
    monkeypatch.setattr(events, "exe_of", lambda pid: "")
    monkeypatch.setattr(apptrust, "SEARCH_DIRS", (os.path.dirname(p["foreign"]),))
    dev, ino = apptrust.file_key(p["foreign"])
    assert t.path_of(dev, ino, 999999, "foreign") == p["foreign"]
    assert t.ino_path[(dev, ino)] == p["foreign"]
    assert t.path_of(dev, ino + 10**9, 999999, "foreign") == ""
    calls = []
    monkeypatch.setattr(t, "_find_by_name", lambda *a: calls.append(a) or "")
    assert t.path_of(dev, ino + 10**9, 999999, "foreign") == "" and not calls


def test_dpkg_changed_not_consumed(env):
    """Индекс dpkg перечитывают и поиск пути, и перепроверка: признак «пакеты обновились» для перепроверки
    не должен теряться, если первым индекс перечитал поиск пути."""
    t, st, fm, p = env
    t.reconcile()
    assert not t.dpkg_changed()
    status = p["root"] / "var/lib/dpkg/status"
    os.utime(status, ns=(time.time_ns() + 5 * 10**9, time.time_ns() + 5 * 10**9))
    assert t.dpkg.refresh()                 # индекс перечитан «чужим» вызовом (поиск пути программы)
    assert t.dpkg_changed()
    t.reconcile()
    assert not t.dpkg_changed()

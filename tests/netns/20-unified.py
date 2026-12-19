#!/usr/bin/env python3
"""Этап 20 на стенде (root, служба rubezhd 0.19+ работает, netns lan/wan): единые решения.

Узел слушает TCP 10.10.0.1:2220; правило input «iif "rz-lan" tcp dport 2220 ct state new ask» в начале цепочки,
режим «Интерактивный». Клиент — netns lan (10.10.0.2). Проверяется:
  1. нет решения за 120 с (возраст запроса сдвигается в БД, решает сама служба) → адрес источника в чёрном
     списке: решение «auto», карта ядра, блок правил действующей версии; снятие из «Чёрного списка» убирает всё;
  2. адрес из своей подсети (LAN) — «не блокировать автоматически»: только порт, предупреждение в аудите;
  3. запрет программы (/usr/bin/curl): чёрный список → «Приложения» (с названием), блок правил, ask_dec;
     при включённом фильтре программ curl не подключается; удаление из «Приложений» убирает всё;
  4. запрет сайта и удаление из «Принятых решений»; подозрительный сайт в интерактивном режиме — сразу сброс,
     запросов по сайтам нет;
  5. миграция БД 0.18.1 (резервная копия /var/lib/rubezh/rubezh-0.18.1.db, если есть) — без потерь.
В конце всё возвращается: режим, правила, настройки «нет решения за 120 с», решения, чёрный список.

Запуск: sudo python3 tests/netns/20-unified.py"""
import os
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time

from rubezh import apptrust, manager, panel, store
from rubezh.rulegen import insert_rule

DB = "/var/lib/rubezh/rubezh.db"
BACKUP = "/var/lib/rubezh/rubezh-0.18.1.db"
WHO = "стенд-20"
HOST, CLIENT, PORT = "10.10.0.1", "10.10.0.2", 2220
RULE = f'iif "rz-lan" tcp dport {PORT} ct state new ask'
CURL = "/usr/bin/curl"
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("  ✔ " if ok else "  ✘ ") + name + (f" — {detail}" if detail else ""), flush=True)


def connect(timeout: float = 2.5) -> bool:
    code = (f"import socket,sys\ns=socket.socket();s.settimeout({timeout})\n"
            f"try:\n s.connect(('{HOST}',{PORT}))\nexcept OSError:\n sys.exit(1)")
    return subprocess.run(["ip", "netns", "exec", "lan", "python3", "-c", code], timeout=timeout + 5).returncode == 0


def ping() -> bool:
    return subprocess.run(["ip", "netns", "exec", "lan", "ping", "-c", "1", "-W", "1", HOST],
                          capture_output=True).returncode == 0


def curl_connects() -> bool:
    """curl с узла на его же порт: 7 — «не удалось подключиться» (запрет cgroup), иначе соединение было."""
    r = subprocess.run([CURL, "-s", "-m", "2", f"http://{HOST}:{PORT}/"], capture_output=True)
    return r.returncode != 7


def wait(fn, timeout: float = 8, step: float = 0.3):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def prompt_of(mgr):
    for p in mgr.prompts.pending():
        if p["kind"] == "input" and p["info"].get("src") == CLIENT and int(p["info"].get("dport") or 0) == PORT:
            return p
    return None


def serve(stop: threading.Event) -> None:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(16)
    s.settimeout(0.3)
    while not stop.is_set():
        try:
            c, _ = s.accept()
            c.close()
        except OSError:
            pass
    s.close()


def expire_now(st, pid: int) -> None:
    """Сдвинуть возраст запроса за 120 с — решение по истечении примет служба (цикл раз в 2 с)."""
    st.db.execute("UPDATE prompts SET created = created - 125 WHERE id = ?", (pid,))


def check_migration() -> None:
    if not os.path.exists(BACKUP):
        print("  (резервной копии БД 0.18.1 нет — пропуск)")
        return
    tmp = tempfile.mkdtemp()
    try:
        copy = os.path.join(tmp, "old.db")
        shutil.copy(BACKUP, copy)
        old = sqlite3.connect(copy)
        ver = old.execute("PRAGMA user_version").fetchone()[0]
        n = {t: old.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
             for t in ("decisions", "app_trust", "dom_trust", "blacklist")}
        n_ask = old.execute("SELECT COUNT(*) FROM dom_trust WHERE action = 'ask'").fetchone()[0]
        n_app = old.execute("SELECT COUNT(*) FROM decisions WHERE kind = 'app' AND (expires IS NULL OR expires > ?)",
                            (time.time(),)).fetchone()[0]       # решения по запросам → решения по пути
        now = time.time()
        n_old = sum(old.execute(f"SELECT COUNT(*) FROM {t} WHERE expires IS NOT NULL AND expires < ?",
                                (now,)).fetchone()[0] for t in ("decisions", "blacklist"))
        old.close()
        st = store.Store(copy)
        by = {k: st.db.execute("SELECT COUNT(*) FROM verdicts WHERE kind = ? AND (expires IS NULL OR expires > ?)",
                               (k, now)).fetchone()[0] for k in ("address", "port", "app", "site")}
        total = sum(by.values())
        want = sum(n.values()) - n_ask - n_old
        check("миграция БД 0.18.1: все действующие записи перенесены в verdicts", ver == 7 and total == want,
              f"было {n} (истёкших {n_old}, сайтов «по режиму» {n_ask}) → {by}")
        check("представления прежних таблиц читаются",
              st.db.execute("SELECT COUNT(*) FROM blacklist").fetchone()[0] == n["blacklist"]
              and st.db.execute("SELECT COUNT(*) FROM app_trust").fetchone()[0] == n["app_trust"] + n_app)
        st.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    t0 = time.time()
    st = store.Store(DB)
    mgr = manager.Manager(st)
    pnl = panel.Panel(mgr)
    V = mgr.verdicts
    mode0 = pnl.mode()
    orig = st.active()["id"]
    v0 = {v["id"] for v in V.list()}
    bl0 = {e["net"] for e in mgr.blacklist_items()}
    keys = ("timeout.input", "timeout.ttl", "timeout.protect", "timeout.protect_auto")
    set0 = {k: st.db.execute("SELECT value FROM settings WHERE key = ?", (k,)).fetchone() for k in keys}
    stop = threading.Event()
    threading.Thread(target=serve, args=(stop,), daemon=True).start()
    try:
        print("0. Исходное состояние")
        new, _ = insert_rule(st.current()["text"], "input", [RULE], "top")
        r = mgr.apply_text(new, "стенд-20", WHO, 60, "стенд-20")
        mgr.confirm(WHO)
        pnl.set_mode("interactive", WHO)
        check("правило «спросить» применено, режим «Интерактивный», клиент видит узел",
              pnl.mode() == "interactive" and ping(), f"версия {r['version']}")

        print("1. Нет решения за 120 с → адрес в чёрный список")
        V.set_timeout_options(WHO, input_action="blacklist", ttl=600, protect_auto=False)
        connect()
        p = wait(lambda: prompt_of(mgr))
        check("запрос в очереди, срок решения — 120 с", p is not None and 115 < p["deadline"] - time.time() <= 120,
              p["title"] if p else "запроса нет")
        expire_now(st, p["id"])
        v = wait(lambda: V.find("address", f"{CLIENT}/32"))
        check("служба сама заблокировала адрес (решение «нет решения за 120 с», срок 600 с)",
              v is not None and v["origin"] == "auto" and v["who"] == "rubezhd" and 590 < v["expires"] - time.time() <= 600,
              v["origin_text"] if v else "решения нет")
        cur = st.current()
        check("адрес — в карте ядра и в блоке правил действующей версии",
              f"{CLIENT}/32" in {e["net"] for e in mgr.blacklist_items()} and f"{CLIENT}/32" in cur["managed"]
              and cur["source"] == "решения", f"версия {cur['id']}")
        check("весь адрес отсекается: и порт, и пинг", not connect() and not ping())
        mgr.blacklist_del(f"{CLIENT}/32", WHO)                        # «Чёрный список → Адреса → Снять»
        time.sleep(0.5)
        check("снятие из «Чёрного списка» убирает решение, карту и правило",
              V.find("address", f"{CLIENT}/32") is None and f"{CLIENT}/32" not in st.current()["managed"]
              and ping())

        print("2. Своя подсеть — не блокировать автоматически")
        V.set_timeout_options(WHO, protect_auto=True)
        connect()
        p = wait(lambda: prompt_of(mgr))
        expire_now(st, p["id"])
        v = wait(lambda: V.find("port", f"{CLIENT}|tcp|{PORT}"))
        warn = st.db.execute("SELECT details FROM audit WHERE action LIKE 'ПРЕДУПРЕЖДЕНИЕ%' ORDER BY id DESC "
                             "LIMIT 1").fetchone()
        check("только порт (адрес не в чёрном списке), предупреждение в аудите",
              v is not None and v["action"] == "deny" and V.find("address", f"{CLIENT}/32") is None
              and warn is not None and CLIENT in warn[0], warn[0][:90] if warn else "нет предупреждения")
        check("порт закрыт, пинг проходит; запрет — в «Чёрный список → Порты» с адресом устройства",
              not connect() and ping() and any(x["device"] == CLIENT and x["port"] == PORT
                                               for x in pnl.blacklist()["ports"]))
        mgr.prompts.forget(v["id"], WHO)                              # «Принятые решения → Удалить»
        check("удаление из «Принятых решений» — порт снова открыт (запрос заново)",
              V.find("port", f"{CLIENT}|tcp|{PORT}") is None and f"dport {PORT} drop" not in st.current()["managed"])

        print("3. Запрет программы: чёрный список + правила + ядро")
        cg = pnl.apps_ctl()["cgroup"]
        before = curl_connects() if cg else True
        r = pnl.verdict_put({"kind": "app", "scope": "path", "object": CURL, "action": "deny"}, WHO, "admin")
        apps = [a for a in pnl.blacklist()["apps"] if a["id"] == r["id"]]
        check("программа в «Чёрный список → Приложения» с названием", bool(apps) and apps[0]["name"] == "curl"
              and apps[0]["path"] == CURL, apps[0]["name"] if apps else "нет")
        check("правило app path в блоке действующей версии правил",
              f'app path "{CURL}" reject' in st.current()["managed"])
        fk = apptrust.file_key(CURL)
        with mgr.open_maps() as m:
            raw = m.need("ask_dec").lookup(bytes.fromhex(apptrust.app_key(*fk)))
        check("ask_dec: решение «запретить» для файла curl", raw is not None and raw[8] == 2)
        if cg:
            check("фильтр программ включён: curl не подключается", before and not curl_connects())
        a = [x for x in pnl.apps()["apps"] if x["path"] == CURL]
        check("«Приложения»: curl — состояние «запрещена» по решению", bool(a) and a[0]["state"] == "deny"
              and a[0]["verdict"]["id"] == r["id"])
        pnl.verdict_del(r["id"], WHO, "admin")                        # «Приложения → По режиму работы»
        with mgr.open_maps() as m:
            raw = m.need("ask_dec").lookup(bytes.fromhex(apptrust.app_key(*fk)))
        check("удаление в «Приложениях» убирает решение, правило; curl снова из пакета (разрешена)",
              V.get(r["id"]) is None and CURL not in st.current()["managed"] and (raw is None or raw[8] == 1)
              and (not cg or curl_connects()))

        print("4. Сайты")
        r = pnl.verdict_put({"kind": "site", "object": "rz-unified.test", "action": "deny"}, WHO, "operator")
        ok = r["where"] == "Чёрный список → Сайты" and '"rz-unified.test"' in st.current()["managed"]
        mgr.prompts.forget(r["id"], WHO)
        check("запрет сайта — в чёрном списке и правилах; удаление из «Принятых решений» убирает везде",
              ok and V.get(r["id"]) is None and "rz-unified.test" not in st.current()["managed"])
        chk = pnl.site_check("www.gogle.com")
        check("подозрительный сайт в интерактивном режиме — сразу сброс, запросов по сайтам нет",
              chk["verdict"] == "block" and not [x for x in mgr.prompts.pending() if x["kind"] == "domain"],
              chk.get("verdict_text", ""))

        print("5. Миграция данных")
        check_migration()
    finally:
        print("Возврат стенда в исходное состояние")
        stop.set()
        with V.batch(WHO):
            for v in V.list():
                if v["id"] not in v0:
                    try:
                        V.remove(v["id"], WHO, "стенд: уборка")
                    except Exception as ex:            # noqa: BLE001
                        print("  решение:", ex)
        for e in mgr.blacklist_items():
            if e["net"] not in bl0:
                try:
                    mgr.blacklist_del(e["net"], WHO)
                except Exception as ex:                # noqa: BLE001
                    print("  чёрный список:", ex)
        st.db.execute("UPDATE prompts SET status = 'expired' WHERE status = 'pending' AND info LIKE ?",
                      (f'%"{CLIENT}"%',))
        for k, row in set0.items():
            if row is None:
                st.db.execute("DELETE FROM settings WHERE key = ?", (k,))
            else:
                st.set_setting(k, row[0])
        try:
            if st.pending():
                mgr.rollback(WHO)
            if st.active()["text"] != st.version(orig)["text"]:
                mgr.rollback(WHO, orig)
        except Exception as ex:                        # noqa: BLE001
            print("  откат правил:", ex)
        try:
            pnl.set_mode(mode0, WHO)
        except Exception as ex:                        # noqa: BLE001
            print("  режим работы:", ex)
        print(f"  режим: {pnl.mode()}, версия правил: {st.active()['id']}, решений: {len(V.list())}, "
              f"чёрный список: {len(mgr.blacklist_items())} записей")
    n_ok = sum(ok for _, ok, _ in results)
    print(f"\nИтог: {n_ok} из {len(results)} проверок, {time.time() - t0:.0f} с")
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

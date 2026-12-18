#!/usr/bin/env python3
"""Этап 17 на стенде (root, служба rubezhd 0.16 работает): фильтр программ, учёт, происхождение по dpkg,
доверие к пакетам, незнакомые программы по режиму работы (строгий / обучение / интерактивный), исключения,
«обучение → правила», сохранение доверия после переустановки пакета.

Действия выполняются теми же методами Panel, что вызывает веб-API (/api/cgroup, /api/apps/...), на рабочей
БД службы; учёт и автоматические решения по запросам делает сама служба. Изменённый пакетный файл
имитируется bind-монтированием копии curl (из /var/lib/rz17 — вне каталогов поиска по имени) поверх /usr/bin/wget —
системные файлы не меняются.
В конце всё возвращается как было: правила (откат к исходной версии), режим работы, фильтр программ,
исключения.

Запуск: sudo python3 tests/netns/17-apps.py"""
import os
import shutil
import subprocess
import sys
import time

from rubezh import apptrust, loader, manager, panel, prompts, store, txn

DB = "/var/lib/rubezh/rubezh.db"
WHO = "стенд-17"
T = "/tmp/rz17"
COPY = f"{T}/curl-copy"
FAKE = "/var/lib/rz17/wget-fake"
URL = "http://127.0.0.1:18081/"
HERE = os.path.dirname(os.path.abspath(__file__))
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("  ✔ " if ok else "  ✘ ") + name + (f" — {detail}" if detail else ""), flush=True)


def fetch(exe: str) -> tuple[int, str]:
    r = subprocess.run([exe, "-s", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", URL],
                       capture_output=True, text=True)
    return r.returncode, r.stdout.strip()


def seed_of(st, path: str) -> str | None:
    fk = apptrust.file_key(path)
    if not fk:
        return None
    with loader.open_pinned() as m:
        v = m.need("ask_dec").lookup(bytes.fromhex(apptrust.app_key(*fk)))
    if v is None:
        return None
    return {prompts.V_ACCEPT: "accept", prompts.V_DROP: "drop"}[prompts.ASK_DEC.unpack(v)[1]]


def wait(cond, timeout: float, step: float = 1.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()


def main() -> int:
    st = store.Store(DB)
    mgr = manager.Manager(st)
    pnl = panel.Panel(mgr)
    tr = pnl._trust()
    before = {k: st.get_setting(k, None) for k in ("cgroup.enabled",)}
    mode0 = pnl.mode()
    orig = st.active()["id"]
    os.makedirs(T, exist_ok=True)
    shutil.copy2("/usr/bin/curl", COPY)
    os.makedirs(os.path.dirname(FAKE), exist_ok=True)
    shutil.copy2("/usr/bin/curl", FAKE)
    httpd = subprocess.Popen([sys.executable, os.path.join(HERE, "httpd.py"), "127.0.0.1", "18081"])
    mounted = False
    t0 = time.time()
    try:
        time.sleep(0.5)
        print("1. Фильтр программ (cgroup) включается из интерфейса")
        if loader.attached()["cgroup"]:
            pnl.set_cgroup(False, WHO)                 # уже включён администратором — проверяем включение заново
        t1 = time.time()
        r = pnl.set_cgroup(True, WHO)
        took = time.time() - t1
        tru = tr.last_reconcile
        check("cgroup подключён, выбор в БД, решения доверия записаны до подключения",
              r["cgroup"] and st.get_setting("cgroup.enabled") == "1" and tru.get("allow", 0) > 0,
              f"из пакетов разрешено {tru.get('allow')}, изменённых запрещено {tru.get('deny')}, {took:.1f} с")
        app = txn.load_meta(mgr.meta_dir)["chains"].get("@app", {}).get("rules", [])
        check("правило «незнакомые — по режиму работы» неявное: в ядре последним в @app, подтверждать нечего",
              st.pending() is None and bool(app) and app[-1] == manager.APP_DEFAULT_TEXT, f"правил в @app: {len(app)}")

        print("2. Учёт: каждая попытка connect() попадает в карту app_seen, служба сводит её в БД")
        for exe in ("/usr/bin/curl", COPY):
            for _ in range(3):
                fetch(exe)

        def seen(path):
            return st.db.execute("SELECT conns FROM apps WHERE path = ?", (path,)).fetchone()
        ok = wait(lambda: seen("/usr/bin/curl") and seen(COPY), 12)
        row = st.db.execute("SELECT * FROM apps WHERE path = ?", (COPY,)).fetchone()
        d = st.db.execute("SELECT dst, dport, proto, n FROM app_dests WHERE path = ? ORDER BY n DESC", (COPY,)).fetchone()
        check("curl и копия curl в списке программ", ok,
              f"копия: {row['conns'] if row else 0} подключений, куда — {tuple(d) if d else '—'}")

        print("3. Происхождение по dpkg")
        o1, o2 = tr.origin("/usr/bin/curl"), tr.origin(COPY)
        check("/usr/bin/curl — из пакета, проверена", o1["status"] == "verified", f"{o1['pkg']} {o1['ver']}")
        check(f"{COPY} — не из пакета", o2["status"] == "foreign")
        subprocess.run(["mount", "--bind", FAKE, "/usr/bin/wget"], check=True)
        mounted = True
        o3 = tr.origin("/usr/bin/wget")
        alarm = [a for a in st.audit_log(10) if a["action"].startswith("ТРЕВОГА") and "/usr/bin/wget" in a["details"]]
        check("/usr/bin/wget подменён — «из пакета, но изменена», тревога в аудите",
              o3["status"] == "modified" and bool(alarm), alarm[0]["details"][:90] if alarm else "")

        print("4. Режим «Строгий»: из пакетов — разрешены, незнакомые и изменённые — запрещены без вопросов")
        pnl.set_mode("strict", WHO)
        n0 = st.db.execute("SELECT COUNT(*) FROM prompts").fetchone()[0]
        rc, code = fetch("/usr/bin/curl")
        check("/usr/bin/curl подключается сразу (решение записано заранее)", code == "200", f"HTTP {code}")
        rc, code = fetch(COPY)
        time.sleep(1.5)
        n1 = st.db.execute("SELECT COUNT(*) FROM prompts").fetchone()[0]
        check("незнакомая копия curl — отказ, запроса оператору нет", rc != 0 and n1 == n0 and seed_of(st, COPY) is None,
              f"curl rc={rc}")
        rc, code = fetch("/usr/bin/wget")
        t3 = time.time()
        ok = wait(lambda: seed_of(st, "/usr/bin/wget") == "drop", 8, 0.5)
        check("подменённый /usr/bin/wget — отказ; служба опознала подмену и записала «запретить» навсегда",
              rc != 0 and ok, f"rc={rc}, решение в ядре через {time.time() - t3:.1f} с")

        print("5. Режим «Обучение»: незнакомые пропускаются и записываются, изменённые — всё равно запрещены")
        pnl.set_mode("learning", WHO)
        c0 = (seen(COPY) or [0])[0]
        rc, code = fetch(COPY)
        check("незнакомая копия curl подключается", code == "200", f"HTTP {code}")
        ok = wait(lambda: (seen(COPY) or [0])[0] > c0, 12)
        check("подключение записано в учёт (для вкладки «Обучение → правила»)", ok)
        rc, code = fetch("/usr/bin/wget")
        check("подменённый /usr/bin/wget и в обучении — отказ", rc != 0, f"rc={rc}")

        print("6. Режим «Интерактивный»: о незнакомой программе спрашивается оператор")
        pnl.set_mode("interactive", WHO)
        rc, code = fetch(COPY)
        found: list = []
        wait(lambda: found.extend(p for p in mgr.prompts.pending() if p["info"].get("path") == COPY) or found, 5)
        check("копия curl — отказ и запрос «Разрешить / Запретить» оператору", rc != 0 and bool(found),
              found[0]["title"] if found else "")
        rc, code = fetch("/usr/bin/wget")
        auto = st.db.execute("SELECT COUNT(*) FROM prompts WHERE title LIKE '%/usr/bin/wget%' AND status = 'pending'"
                             ).fetchone()[0]
        check("подменённый /usr/bin/wget — отказ без запроса", rc != 0 and auto == 0, f"rc={rc}")

        print("7. Исключение для папки важнее режима работы")
        pnl.set_app_trust("folder", T, "allow", WHO)
        rc, code = fetch(COPY)
        check(f"папка {T}/ разрешена → копия curl подключается", code == "200", f"HTTP {code}")

        print("8. Обучение → правила: строка app path в output, подтверждение за 60 с")
        r = pnl.app_rules([{"path": COPY, "action": "drop"}], WHO)
        rc, code = fetch(COPY)
        check("правило app path … drop создано (ждёт подтверждения) и действует", r["status"] == "pending"
              and rc != 0, r["lines"][0])
        mgr.rollback(WHO)
        rc, code = fetch(COPY)
        check("откат неподтверждённой версии — снова действует исключение", code == "200", f"HTTP {code}")

        print("9. Переустановка пакета: новый inode, доверие сохраняется")
        k1 = apptrust.file_key("/usr/bin/curl")
        p = subprocess.run(["apt-get", "install", "--reinstall", "-y", "-q", "curl"], capture_output=True, text=True,
                           env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
        k2 = apptrust.file_key("/usr/bin/curl")
        check("apt-get install --reinstall curl", p.returncode == 0 and k1 != k2, f"inode {k1[1]} → {k2[1]}")
        t2 = time.time()
        ok = wait(lambda: seed_of(st, "/usr/bin/curl") == "accept", 70)
        check("служба заметила обновление (dpkg/status) и перепроверила программы", ok,
              f"через {time.time() - t2:.0f} с")
        rc, code = fetch("/usr/bin/curl")
        check("обновлённый curl подключается без запроса", code == "200", f"HTTP {code}")
    finally:
        print("Возврат стенда в исходное состояние")
        if mounted:
            subprocess.run(["umount", "/usr/bin/wget"])
        httpd.terminate()
        try:
            if st.pending():
                mgr.rollback(WHO)
            if st.active()["id"] != orig and st.active()["text"] != st.version(orig)["text"]:
                mgr.rollback(WHO, orig)
        except Exception as e:                         # noqa: BLE001
            print("  откат правил:", e)
        for e in tr.exceptions():
            if e["who"] == WHO:
                tr.del_exception(e["id"], WHO)
        try:
            pnl.set_mode(mode0, WHO)
        except Exception as e:                         # noqa: BLE001
            print("  режим работы:", e)
        tr.reconcile()
        if before["cgroup.enabled"] != "1":
            pnl.set_cgroup(False, WHO)
        with st.lock:
            for k, v in before.items():
                if v is None:
                    st.db.execute("DELETE FROM settings WHERE key = ?", (k,))
                else:
                    st.set_setting(k, v)
            st.db.execute("DELETE FROM apps WHERE path LIKE ? OR path = '/usr/bin/wget'", (T + "/%",))
            st.db.execute("DELETE FROM app_dests WHERE path LIKE ? OR path = '/usr/bin/wget'", (T + "/%",))
            st.db.execute("DELETE FROM app_origin WHERE path LIKE ? OR path = '/usr/bin/wget'", (T + "/%",))
        shutil.rmtree(T, ignore_errors=True)
        shutil.rmtree(os.path.dirname(FAKE), ignore_errors=True)
        cur = st.active()
        print(f"  правила: версия {cur['id']} (текст как у версии {orig}: {cur['text'] == st.version(orig)['text']}), "
              f"cgroup: {'подключён' if loader.attached()['cgroup'] else 'снят'}, режим: {pnl.mode()}")
    bad = [n for n, ok, _ in results if not ok]
    print(f"\nИтог: {len(results) - len(bad)} из {len(results)} проверок пройдено за {time.time() - t0:.0f} с")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

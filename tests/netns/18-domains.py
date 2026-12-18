#!/usr/bin/env python3
"""Этап 18 на стенде (root, служба rubezhd 0.17 работает, netns lan/wan): фильтр сайтов по именам.

Сервер HTTPS (любое имя, самоподписанный сертификат) и HTTP — в netns wan (10.20.0.2). Имена «подставляются»
через curl --resolve: адрес один, а SNI / Host — разные, как у разных сайтов. Проверяются:
настоящие списки (загрузка, размер, имя из списка блокируется), свой список, исходящий трафик узла (output)
и клиента сети (forward, netns lan), HTTP Host, запрос DNS (учёт), QUIC, DoH, похожие имена в трёх режимах
(интерактивный — запрос оператору и решение, строгий, обучение), исключения, защищаемые имена, правило языка
domain, задержка рукопожатия TLS с фильтром и без.

Действия выполняются теми же методами Panel, что вызывает веб-API (/api/domains/...), на рабочей БД службы;
служба замечает изменения по поколению настроек (domains.gen) и перечитывает списки. В конце всё
возвращается как было: режим работы, фильтр сайтов и его настройки, правила, исключения, решения.

Запуск: sudo python3 tests/netns/18-domains.py"""
import os
import socket
import statistics
import struct
import subprocess
import sys
import time

from rubezh import domains, loader, manager, panel, store

DB = "/var/lib/rubezh/rubezh.db"
WHO = "стенд-18"
T = "/tmp/rz18"
WAN = "10.20.0.2"
HERE = os.path.dirname(os.path.abspath(__file__))
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("  ✔ " if ok else "  ✘ ") + name + (f" — {detail}" if detail else ""), flush=True)


def curl(name: str, ns: str | None = None, scheme: str = "https", timeout: float = 4,
         fmt: str = "%{http_code}") -> tuple[int, str, float]:
    port = 443 if scheme == "https" else 80
    cmd = ["curl", "-sk", "-m", str(timeout), "-o", "/dev/null", "-w", fmt, "--resolve", f"{name}:{port}:{WAN}",
           f"{scheme}://{name}/"]
    if ns:
        cmd = ["ip", "netns", "exec", ns] + cmd
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout.strip(), time.time() - t


def blocked(r) -> bool:
    """Сброс: curl завершился ошибкой соединения/TLS быстро (не по тайм-ауту)."""
    return r[0] in (7, 35, 52, 56) and r[2] < 2


def waited(r) -> bool:
    """Задержано до решения оператора: тайм-аут curl (код 28)."""
    return r[0] == 28


def wait(cond, timeout: float, step: float = 0.5) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()


def dns_query(name: str) -> None:
    q = struct.pack(">HHHHHH", 0x1818, 0x0100, 1, 0, 0, 0)
    for lb in name.split("."):
        q += bytes([len(lb)]) + lb.encode()
    q += b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    try:
        s.sendto(q, (WAN, 53))
        s.recv(512)
    except OSError:
        pass
    s.close()


def quic_probe() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    try:
        s.connect((WAN, 443))
        s.send(b"\xc3" + b"\0" * 1200)
        s.recv(100)
        return "ответ"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return type(e).__name__
    finally:
        s.close()


def row(st, name):
    return st.db.execute("SELECT * FROM domains WHERE name = ?", (name,)).fetchone()


def ev_of(st, name, since):
    return st.db.execute("SELECT prefix, verdict, kind FROM events WHERE domain = ? AND ts > ? ORDER BY id",
                         (name, since)).fetchall()


def map_info(name: str) -> str:
    r = subprocess.run(["bpftool", "-j", "map", "show", "name", name], capture_output=True, text=True)
    try:
        import json
        j = json.loads(r.stdout)
        j = j[0] if isinstance(j, list) else j
        return f"{j.get('bytes_memlock', 0) / 2**20:.1f} МБ"
    except (ValueError, IndexError, KeyError):
        return "?"


def main() -> int:
    st = store.Store(DB)
    mgr = manager.Manager(st)
    pnl = panel.Panel(mgr)
    d = pnl._domains()
    keys = ("domains.enabled", "domains.noquic", "domains.nodoh")
    before = {k: st.get_setting(k, None) for k in keys}
    mode0 = pnl.mode()
    orig = st.active()["id"]
    decisions0 = {r["id"] for r in mgr.prompts.decisions()}
    os.makedirs(T, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=rz18",
                    "-keyout", f"{T}/key.pem", "-out", f"{T}/cert.pem"], capture_output=True, check=True)
    srv = [subprocess.Popen(["ip", "netns", "exec", "wan", sys.executable, os.path.join(HERE, "tlsd.py"), WAN, "443",
                             f"{T}/cert.pem", f"{T}/key.pem"]),
           subprocess.Popen(["ip", "netns", "exec", "wan", sys.executable, os.path.join(HERE, "httpd.py"), WAN, "80"])]
    t0 = time.time()
    try:
        time.sleep(1)
        print("0. Исходное состояние: сайт открывается с узла и из сети, фильтр сайтов выключен")
        d.set_enabled(False, WHO)
        r1, r2 = curl("www.rz-lab.test"), curl("www.rz-lab.test", ns="lan")
        check("HTTPS-сервер в wan доступен с узла (output) и из lan (forward)", r1[1] == "200" and r2[1] == "200",
              f"узел {r1[1]}, lan {r2[1]}")
        base = [float(curl("www.rz-lab.test", fmt="%{time_appconnect}")[1]) for _ in range(20)]

        print("1. Списки опасных сайтов: загрузка настоящих лент")
        t1 = time.time()
        res = d.update(WHO)
        took = time.time() - t1
        total = len(d.listed)
        check("списки загружены и записаны в карту ядра dom_dec", total > 10000,
              f"{', '.join(f'{k}: {v}' for k, v in res.items())}; всего {total} имён, {took:.1f} с; "
              f"карта dom_dec {map_info('dom_dec')}")
        r = d.import_list("стенд-18", "evil-bank.test\nmalware-cdn.test\n", WHO)
        check("свой список (загрузка через интерфейс)", r["count"] == 2)
        d.set_options(WHO, noquic=True, nodoh=True)
        d.set_enabled(True, WHO)
        pnl.set_mode("interactive", WHO)
        time.sleep(6)                                  # служба перечитывает списки по поколению настроек

        print("2. Опасный сайт: соединение сбрасывается на ClientHello")
        since = time.time()
        r = curl("login.evil-bank.test")
        check("узел → login.evil-bank.test (SNI, поддомен имени из списка) — сброс", blocked(r),
              f"curl {r[0]}, {r[2] * 1000:.0f} мс")
        sample = None
        for s in d.sources():
            txt = d._read_text(s["id"]) if s["builtin"] and s["enabled"] else None
            if txt:
                names = domains.parse_list(txt[:20000], s["fmt"])
                if names:
                    sample = names[len(names) // 2]
                    break
        r = curl(sample) if sample else (0, "", 0)
        check("имя из настоящего списка — сброс", bool(sample) and blocked(r), f"{sample}: curl {r[0]}")
        r = curl("evil-bank.test", scheme="http")
        check("HTTP: заголовок Host: evil-bank.test — сброс", blocked(r), f"curl {r[0]}")
        r = curl("login.evil-bank.test", ns="lan")
        check("клиент сети (forward) → login.evil-bank.test — сброс", blocked(r), f"curl {r[0]}")
        r = curl("www.rz-lab.test")
        check("обычный сайт открывается", r[1] == "200")
        ok = wait(lambda: any(e["prefix"] == "сайт: опасный" for e in ev_of(st, "login.evil-bank.test", since)), 8)
        check("в журнале: «сайт: опасный» с именем сайта", ok)
        ok = wait(lambda: row(st, "login.evil-bank.test") is not None and
                  st.db.execute("SELECT COUNT(*) FROM domain_clients WHERE name = 'login.evil-bank.test' AND "
                                "client = '10.10.0.2'").fetchone()[0] > 0, 10)
        rw = row(st, "login.evil-bank.test")
        cl = [x[0] for x in st.db.execute("SELECT client FROM domain_clients WHERE name = 'login.evil-bank.test'")]
        check("учёт посещений: категория «опасный», клиенты — программа узла и 10.10.0.2", ok and rw["cat"] == 1,
              f"обращений {rw['n'] if rw else 0}, отказов {rw['denied'] if rw else 0}; кто: {', '.join(cl)}")

        print("3. DNS, QUIC, DoH")
        dns_query("dns-probe.evil-bank.test")
        ok = wait(lambda: row(st, "dns-probe.evil-bank.test") is not None, 10)
        rw = row(st, "dns-probe.evil-bank.test")
        check("запрос DNS: имя учтено (источник dns), сам запрос не блокируется", ok and "dns" in rw["src"],
              rw["src"] if rw else "")
        check("QUIC (UDP 443) отклоняется: ICMP «порт недоступен»", quic_probe() == "refused")
        r = curl("dns.google")
        check("DoH-сервер dns.google — сброс", blocked(r), f"curl {r[0]}")

        print("4. Похожие имена: режим «Интерактивный» — запрос оператору")
        c = pnl.site_check("www.gogle.com")
        check("проверка имени: www.gogle.com — подозрительный", c["cat"] == "suspicious", c["reason"])
        since = time.time()
        curl("www.gogle.com")                          # первое обращение: служба классифицирует имя
        time.sleep(1.5)
        r = curl("www.gogle.com", timeout=3)
        check("повторное обращение задержано до решения", waited(r), f"curl {r[0]}")
        pr = [p for p in mgr.prompts.pending() if p["kind"] == "domain" and "gogle.com" in p["title"]]
        check("запрос оператору создан", bool(pr), pr[0]["title"] if pr else "")
        if pr:
            mgr.prompts.decide(pr[0]["id"], "allow", WHO, 0)
            r = curl("www.gogle.com")
            check("оператор разрешил — сайт открывается (и поддомены)", r[1] == "200" and curl("mail.gogle.com")[1]
                  == "200")

        print("5. Режим «Строгий» и «Обучение»")
        pnl.set_mode("strict", WHO)
        curl("www.gooogle.com")
        time.sleep(1.5)
        r = curl("www.gooogle.com")
        check("строгий: подозрительное www.gooogle.com — сброс без запроса", blocked(r), f"curl {r[0]}")
        pnl.set_mode("learning", WHO)
        since = time.time()
        curl("www.yamdex.ru")
        time.sleep(1.5)
        r = curl("www.yamdex.ru")
        ok = wait(lambda: any(e["prefix"] == "сайт: обучение" for e in ev_of(st, "www.yamdex.ru", since)), 8)
        check("обучение: подозрительное www.yamdex.ru пропущено и записано в журнал", r[1] == "200" and ok,
              f"HTTP {r[1]}")
        pnl.set_mode("interactive", WHO)

        print("6. Исключения и защищаемые имена")
        pnl.site_trust("evil-bank.test", "allow", WHO)
        r = curl("login.evil-bank.test")
        check("исключение «разрешить evil-bank.test» важнее списка", r[1] == "200")
        ex = [e for e in d.exceptions() if e["name"] == "evil-bank.test"][0]
        pnl.site_trust_del(ex["id"], WHO)
        check("исключение удалено — снова сброс", blocked(curl("login.evil-bank.test")))
        pnl.site_trust("rz-lab.test", "deny", WHO)
        check("исключение «запретить rz-lab.test»", blocked(curl("www.rz-lab.test")))
        pnl.site_trust_del([e for e in d.exceptions() if e["name"] == "rz-lab.test"][0]["id"], WHO)
        a = pnl.site_check("zavod-rubez.ru")["cat"]
        pnl.site_protect("zavod-rubezh.ru", WHO)
        b, c2 = pnl.site_check("zavod-rubez.ru"), pnl.site_check("portal.zavod-rubezh.ru")
        check("защищаемое имя: подделка zavod-rubez.ru стала подозрительной, своё — обычное",
              a == "normal" and b["cat"] == "suspicious" and c2["verdict"] == "allow", b["reason"])

        print("7. Правило языка: domain")
        r = pnl._apply_lines(['domain "rule-blocked.test" reject'], WHO, "стенд-18")
        r1 = curl("rule-blocked.test")
        r2 = curl("www.rz-lab.test")
        check('правило output «domain "rule-blocked.test" reject» действует', bool(r) and blocked(r1)
              and r2[1] == "200", f"версия {r['version'] if r else '—'}")
        mgr.rollback(WHO)

        print("8. Задержка рукопожатия TLS (20 соединений, медиана)")
        on = [float(curl("www.rz-lab.test", fmt="%{time_appconnect}")[1]) for _ in range(20)]
        mb, mo = statistics.median(base) * 1000, statistics.median(on) * 1000
        check("фильтр сайтов не замедляет соединение заметно", mo - mb < 5,
              f"без фильтра {mb:.2f} мс, с фильтром и {total} именами {mo:.2f} мс")
    finally:
        print("Возврат стенда в исходное состояние")
        for p in srv:
            p.terminate()
        try:
            if st.pending():
                mgr.rollback(WHO)
            if st.active()["id"] != orig and st.active()["text"] != st.version(orig)["text"]:
                mgr.rollback(WHO, orig)
        except Exception as e:                         # noqa: BLE001
            print("  откат правил:", e)
        for dd in mgr.prompts.decisions():
            if dd["id"] not in decisions0:
                mgr.prompts.forget(dd["id"], WHO)
        for e in d.exceptions():
            if e["who"] == WHO:
                d.del_exception(e["id"], WHO)
        for p in d.protected():
            if p["who"] == WHO:
                d.del_protect(p["id"], WHO)
        for s in d.sources():
            if s["name"] == "стенд-18":
                d.del_source(s["id"], WHO)
        try:
            pnl.set_mode(mode0, WHO)
        except Exception as e:                         # noqa: BLE001
            print("  режим работы:", e)
        with st.lock:
            for k, v in before.items():
                if v is None:
                    st.db.execute("DELETE FROM settings WHERE key = ?", (k,))
                else:
                    st.set_setting(k, v)
            st.db.execute("DELETE FROM domains WHERE name LIKE '%.test' OR name LIKE '%gogle.com' OR "
                          "name LIKE '%gooogle.com' OR name LIKE '%yamdex.ru'")
            st.db.execute("DELETE FROM domain_clients WHERE name NOT IN (SELECT name FROM domains)")
        d.cache.clear()
        d.apply_flags()
        d.sync()
        print(f"  режим: {pnl.mode()}, фильтр сайтов: {'включён' if d.enabled() else 'выключен'}, "
              f"версия правил: {st.active()['id']}")
    n_ok = sum(ok for _, ok, _ in results)
    print(f"\nИтог: {n_ok} из {len(results)} проверок, {time.time() - t0:.0f} с")
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("нужен root")
    loader.open_pinned().close()
    sys.exit(main())

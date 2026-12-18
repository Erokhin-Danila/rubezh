#!/usr/bin/env python3
"""Этап 19 на стенде (root, служба rubezhd работает, netns lan/wan): решения по запросам.

Узел слушает TCP 10.10.0.1:2219; правило input «iif "rz-lan" tcp dport 2219 ct state new ask» в начале цепочки.
Клиент — netns lan (10.10.0.2). Проверяется: запрос оператору (вид «адрес и порт»), «Разрешить всегда» →
соединение проходит и видно в «Соединениях» с пометкой «решение оператора»; «Запретить порт» — точечный
запрет (пинг узла проходит); «В чёрный список» — адрес в «Чёрный список → Адреса» с источником «запрос №N»
и причиной, запрет в «Запретах по запросам», пинг узла больше не проходит; адрес снимается из чёрного списка.

Действия — теми же методами, что вызывает веб-API, на рабочей БД службы. В конце всё возвращается как было:
режим работы, правила, решения, чёрный список.

Запуск: sudo python3 tests/netns/19-decisions.py"""
import socket
import subprocess
import threading
import time

from rubezh import manager, panel, store
from rubezh.rulegen import insert_rule

DB = "/var/lib/rubezh/rubezh.db"
WHO = "стенд-19"
HOST, CLIENT, PORT = "10.10.0.1", "10.10.0.2", 2219
RULE = f'iif "rz-lan" tcp dport {PORT} ct state new ask'
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("  ✔ " if ok else "  ✘ ") + name + (f" — {detail}" if detail else ""), flush=True)


def connect(hold: float = 0, timeout: float = 2.5) -> bool:
    """TCP-подключение из netns lan к узлу; hold — сколько держать открытым."""
    code = (f"import socket,time,sys\ns=socket.socket();s.settimeout({timeout})\n"
            f"try:\n s.connect(('{HOST}',{PORT}))\nexcept OSError:\n sys.exit(1)\ntime.sleep({hold})")
    return subprocess.run(["ip", "netns", "exec", "lan", "python3", "-c", code], timeout=timeout + hold + 5).returncode == 0


def ping() -> bool:
    return subprocess.run(["ip", "netns", "exec", "lan", "ping", "-c", "1", "-W", "1", HOST],
                          capture_output=True).returncode == 0


def wait_prompt(mgr, timeout: float = 6) -> dict | None:
    end = time.time() + timeout
    while time.time() < end:
        for p in mgr.prompts.pending():
            if p["kind"] == "input" and p["info"].get("src") == CLIENT and int(p["info"].get("dport") or 0) == PORT:
                return p
        time.sleep(0.2)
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
            threading.Thread(target=lambda c=c: (time.sleep(10), c.close()), daemon=True).start()
        except OSError:
            pass
    s.close()


def main() -> int:
    t0 = time.time()
    st = store.Store(DB)
    mgr = manager.Manager(st)
    pnl = panel.Panel(mgr)
    mode0 = pnl.mode()
    orig = st.active()["id"]
    decisions0 = {d["id"] for d in mgr.prompts.decisions()}
    bl0 = {e["net"] for e in mgr.blacklist_items()}
    stop = threading.Event()
    threading.Thread(target=serve, args=(stop,), daemon=True).start()
    try:
        print("0. Исходное состояние")
        check("клиент сети видит узел (пинг), адреса клиента нет в чёрном списке",
              ping() and f"{CLIENT}/32" not in bl0)
        new, _ = insert_rule(st.current()["text"], "input", [RULE], "top")
        r = mgr.apply_text(new, "стенд-19", WHO, 60, "стенд-19")
        mgr.confirm(WHO)
        pnl.set_mode("interactive", WHO)
        check("правило «спросить» применено, режим «Интерактивный»", pnl.mode() == "interactive",
              f"версия {r['version']}")

        print("1. Запрос и «Разрешить всегда»")
        first = connect()
        p = wait_prompt(mgr)
        check("первое подключение задержано, оператор получил запрос (вид «адрес и порт»)", not first and p is not None,
              p["title"] if p else "запроса нет")
        res = mgr.prompts.decide(p["id"], "allow", WHO, 0)
        check("ответ указывает, где видно решение", res["where"] == "Соединения" and res["blacklisted"] is None,
              res["where"])
        th = threading.Thread(target=lambda: connect(hold=4))
        th.start()
        time.sleep(1.5)
        conns = [c for c in pnl.connections()["conns"] if c["src"].startswith(CLIENT + ":") and c["dst"].endswith(f":{PORT}")]
        mark = conns[0].get("decision") if conns else None
        check("соединение прошло и видно в «Соединениях» с пометкой «решение оператора»",
              bool(conns) and bool(mark) and mark.get("who") == WHO, mark["object"] if mark else "нет соединения/пометки")
        th.join()
        d = [x for x in mgr.prompts.decisions() if x.get("prompt") == p["id"]][0]
        check("решение в списке: вид input, объект «адрес → порт»", d["kind"] == "input"
              and d["object"] == f"{CLIENT} → порт {PORT}/tcp", d["object"])
        mgr.prompts.forget(d["id"], WHO)

        print("2. «Запретить порт» — точечный запрет")
        connect()
        p = wait_prompt(mgr)
        mgr.prompts.decide(p["id"], "deny", WHO)
        blocked = not connect()
        check("порт закрыт для клиента, а пинг узла проходит (адрес не в чёрном списке)", blocked and ping()
              and f"{CLIENT}/32" not in {e["net"] for e in mgr.blacklist_items()})
        den = pnl.blacklist()["ports"]
        check("запрет виден в «Чёрный список → Порты» с адресом устройства",
              any(x.get("prompt") == p["id"] and x["device"] == CLIENT and x["port"] == PORT for x in den),
              f"запретов: {len(den)}")
        mgr.prompts.forget([x for x in mgr.prompts.decisions() if x.get("prompt") == p["id"]][0]["id"], WHO)

        print("3. «В чёрный список»")
        connect()
        p = wait_prompt(mgr)
        res = mgr.prompts.decide(p["id"], "deny", WHO, blacklist=True)
        items = {e["net"]: e for e in pnl.blacklist()["items"]}
        e = items.get(f"{CLIENT}/32")
        check("адрес в «Чёрный список → Адреса»: источник «запрос №N», причина, кто",
              res["blacklisted"] == f"{CLIENT}/32" and e is not None and e["source"] == f"запрос №{p['id']}"
              and e["who"] == WHO and str(PORT) in e["reason"], f"{e['source']}: {e['reason']}" if e else "нет")
        check("весь адрес отсекается: и порт, и пинг узла", not connect() and not ping())
        mgr.blacklist_del(f"{CLIENT}/32", WHO)
        time.sleep(0.5)
        check("адрес снят из чёрного списка — пинг снова проходит", ping())
    finally:
        print("Возврат стенда в исходное состояние")
        stop.set()
        for e in mgr.blacklist_items():
            if e["net"] not in bl0:
                try:
                    mgr.blacklist_del(e["net"], WHO)
                except Exception as ex:                # noqa: BLE001
                    print("  чёрный список:", ex)
        for dd in mgr.prompts.decisions():
            if dd["id"] not in decisions0:
                mgr.prompts.forget(dd["id"], WHO)
        for pp in mgr.prompts.pending():
            if pp["info"].get("src") == CLIENT:
                st.db.execute("UPDATE prompts SET status = 'expired' WHERE id = ?", (pp["id"],))
        try:
            if st.pending():
                mgr.rollback(WHO)
            if st.active()["id"] != orig and st.active()["text"] != st.version(orig)["text"]:
                mgr.rollback(WHO, orig)
        except Exception as ex:                        # noqa: BLE001
            print("  откат правил:", ex)
        try:
            pnl.set_mode(mode0, WHO)
        except Exception as ex:                        # noqa: BLE001
            print("  режим работы:", ex)
        print(f"  режим: {pnl.mode()}, версия правил: {st.active()['id']}, "
              f"чёрный список: {len(mgr.blacklist_items())} записей")
    n_ok = sum(ok for _, ok, _ in results)
    print(f"\nИтог: {n_ok} из {len(results)} проверок, {time.time() - t0:.0f} с")
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

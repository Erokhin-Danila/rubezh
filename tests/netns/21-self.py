#!/usr/bin/env python3
"""0.19.1 на стенде (root, служба rubezhd работает, фильтр программ включён): «Рубеж» не блокирует сам себя.

Запрещается интерпретатор /usr/bin/python3.12 (с подтверждением — без него служба отказывает). Проверяется:
  1. карта rz_self: PID службы rubezhd и порт веб-API;
  2. без подтверждения запрет python3 не ставится (NeedConfirm);
  3. с запретом python-программа не подключается к узлу 10.10.0.1:2221 (EPERM),
     но подключается к API «Рубежа» на петле 127.0.0.1:8443 — приложение rubezh-gui продолжает работать;
  4. после снятия запрета python снова подключается.
Запрет действует несколько секунд; в конце решение снимается в любом случае.

Запуск: sudo python3 tests/netns/21-self.py"""
import socket
import struct
import subprocess
import threading
import time

from rubezh import loader, manager, panel, store

DB = "/var/lib/rubezh/rubezh.db"
WHO = "стенд-21"
PY = "/usr/bin/python3.12"
HOST, PORT, API = "10.10.0.1", 2221, 8443
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("  ✔ " if ok else "  ✘ ") + name + (f" — {detail}" if detail else ""), flush=True)


def py_connect(host: str, port: int) -> str:
    """Подключение новым процессом python3 (его и касается запрет) → ok / EPERM / другая ошибка."""
    code = (f"import socket\ns=socket.socket();s.settimeout(3)\n"
            f"try:\n s.connect(('{host}',{port}));print('ok')\n"
            f"except PermissionError:\n print('EPERM')\nexcept OSError as e:\n print(type(e).__name__)")
    return subprocess.run([PY, "-c", code], capture_output=True, text=True, timeout=10).stdout.strip()


def serve(stop: threading.Event) -> None:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(8)
    s.settimeout(0.3)
    while not stop.is_set():
        try:
            c, _ = s.accept()
            c.close()
        except OSError:
            pass
    s.close()


def main() -> int:
    st = store.Store(DB)
    mgr = manager.Manager(st)
    pnl = panel.Panel(mgr)
    if not pnl.apps_ctl()["cgroup"]:
        print("фильтр программ выключен — проверять нечего")
        return 1
    stop = threading.Event()
    threading.Thread(target=serve, args=(stop,), daemon=True).start()
    time.sleep(0.3)
    vid = None
    try:
        print("1. Исключение для службы в ядре")
        pid = int(subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", "rubezhd"],
                                 capture_output=True, text=True).stdout.strip() or 0)
        with loader.open_pinned() as m:
            raw = m.need("rz_self").lookup(struct.pack("<I", 0))
        tgid, port, _ = struct.unpack("<IHH", raw)
        check("rz_self: PID службы rubezhd и порт API", tgid == pid and port == API, f"PID {tgid}, порт {port}")
        check("до запрета python подключается и к узлу, и к API",
              py_connect(HOST, PORT) == "ok" and py_connect("127.0.0.1", API) == "ok")

        print("2. Запрет интерпретатора — только с подтверждением")
        try:
            pnl.verdict_put({"kind": "app", "object": PY, "action": "deny"}, WHO, "admin")
            check("без подтверждения запрет не ставится", False)
        except panel.NeedConfirm as e:
            check("без подтверждения запрет не ставится", True, e.reason[:70] + "…")
        vid = pnl.verdict_put({"kind": "app", "object": PY, "action": "deny", "confirm": True}, WHO, "admin")["id"]
        time.sleep(0.5)

        print("3. python запрещён")
        r1, r2 = py_connect(HOST, PORT), py_connect("127.0.0.1", API)
        check("python не подключается к узлу 10.10.0.1:2221", r1 == "EPERM", r1)
        check("python подключается к API «Рубежа» 127.0.0.1:8443 (rubezh-gui работает)", r2 == "ok", r2)
        check("служба работает (API отвечает)", subprocess.run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
                                                               f"https://127.0.0.1:{API}/api/status"],
                                                              capture_output=True, text=True).stdout == "401")
    finally:
        if vid is not None:
            mgr.verdicts.remove(vid, WHO, "стенд: уборка")
    time.sleep(0.5)
    print("4. Запрет снят")
    r = py_connect(HOST, PORT)
    check("python снова подключается к узлу", r == "ok", r)
    stop.set()
    n_ok = sum(ok for _, ok, _ in results)
    print(f"\nИтог: {n_ok} из {len(results)} проверок")
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

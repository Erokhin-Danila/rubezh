"""Этап 12 (П12.3): разорвать транзитное соединение к адресу PEER — тот же код службы, что у кнопок
«Разорвать» / «Разорвать и заблокировать» (Panel.kill), от root по закреплённым картам; аудит — во временную БД.

  sudo python3 tests/deploy/kill_conn.py PEER once|block|unblock
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../src"))
from rubezh import store  # noqa: E402
from rubezh.manager import Manager  # noqa: E402
from rubezh.panel import Panel  # noqa: E402

peer, mode = sys.argv[1:3]
with tempfile.TemporaryDirectory() as d:
    p = Panel(Manager(store.Store(os.path.join(d, "audit.db"))))
    if mode == "unblock":
        print(p.blacklist_del(f"{peer}/32", "проверка-12"))
        sys.exit(0)
    cs = [c for c in p.connections()["conns"] if c["hook"] == "forward" and c["dst"].startswith(peer + ":")]
    if not cs:
        sys.exit(f"нет транзитных соединений к {peer}")
    c = max(cs, key=lambda c: c["bytes"])
    print(f"соединение: {c['src']} → {c['dst']}, {c['bytes']} байт, {c['tcp']}")
    print("ответ службы:", p.kill(c["proto"], c["src"], c["dst"], mode == "block", "проверка-12"))
    if mode == "block":
        print("чёрный список:", [b for b in p.blacklist()["items"] if b["net"].startswith(peer)])

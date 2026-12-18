"""Unix-сокет службы (раздел 7 архитектуры, модуль api): один JSON-запрос на соединение.

Запрос:  {"op": "apply", "text": "...", "src": "rules.rbz", "confirm": 30, "author": "danila"}
Ответ:   {"ok": true, ...} | {"ok": false, "error": "...", "line": 3, "col": 15}
REST и WebSocket для веб-интерфейса — этап 8.
"""
from __future__ import annotations

import json
import os
import socket
import socketserver
import threading

from .lang import RbzError
from .manager import Manager, OpError

SOCK = "/run/rubezh.sock"
MAX_REQ = 4 << 20


def dispatch(mgr: Manager, req: dict) -> dict:
    op, who = req.get("op"), req.get("author") or "?"
    if op == "apply":
        return mgr.apply_text(req["text"], req.get("src", "-"), who, float(req.get("confirm") or 0),
                              req.get("comment", ""))
    if op == "check":
        return mgr.check(req["text"], req.get("src", "-"), bool(req.get("debug")))
    if op == "edit":
        return mgr.edit(req["verb"], req["chain"], who, req.get("rule"), req.get("handle"), req.get("position"))
    if op == "flush":
        return mgr.flush(who)
    if op == "confirm":
        return mgr.confirm(who)
    if op == "rollback":
        return mgr.rollback(who, req.get("version"))
    if op == "list":
        return mgr.listing(req.get("chain"), bool(req.get("handles")))
    if op == "history":
        return mgr.history(int(req.get("limit", 20)))
    if op == "audit":
        return mgr.audit_log(int(req.get("limit", 30)))
    if op == "status":
        return mgr.status()
    pr = mgr.prompts
    if op == "prompts":
        pr.expire()
        return {"prompts": pr.pending()}
    if op == "decide":
        d = req.get("duration")
        return pr.decide(int(req["id"]), req["action"], who, None if d is None else float(d),
                         bool(req.get("blacklist")))
    if op == "decide_many":
        d = req.get("duration")
        return pr.decide_many(req["ids"], req["action"], who, None if d is None else float(d),
                              bool(req.get("blacklist")))
    if op == "decisions":
        return {"decisions": pr.decisions()}
    if op == "forget":
        return pr.forget(int(req["id"]), who)
    if op == "events":
        return {"events": pr.events_after(int(req.get("after", 0)), int(req.get("limit", 200)))}
    raise OpError(f"неизвестная операция {op!r}")


def handle(mgr: Manager, req: dict) -> dict:
    try:
        return {"ok": True, **dispatch(mgr, req)}
    except RbzError as e:
        return {"ok": False, "error": e.msg, "line": e.line, "col": e.col, "src": e.src}
    except (OpError, KeyError, ValueError, OSError, RuntimeError) as e:
        return {"ok": False, "error": str(e) or type(e).__name__}


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        raw = self.rfile.readline(MAX_REQ)
        try:
            req = json.loads(raw)
        except ValueError:
            resp = {"ok": False, "error": "неверный запрос"}
        else:
            resp = handle(self.server.mgr, req)
        try:
            self.wfile.write(json.dumps(resp, ensure_ascii=False).encode() + b"\n")
        except BrokenPipeError:
            pass             # клиент ушёл, не дождавшись ответа


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, mgr: Manager, path: str = SOCK):
        if os.path.exists(path):
            os.unlink(path)
        old = os.umask(0o177)              # сокет 0600: только root
        try:
            super().__init__(path, _Handler)
        finally:
            os.umask(old)
        self.mgr, self.path = mgr, path

    def start(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="api", daemon=True)
        t.start()
        return t

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def available(path: str = SOCK) -> bool:
    if not os.path.exists(path):
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(path)
        return True
    except OSError:
        return False


def call(req: dict, path: str = SOCK, timeout: float = 60) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(path)
        s.sendall(json.dumps(req, ensure_ascii=False).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf)

"""Экспорт событий и аудита в SIEM (этап 9, раздел 7 архитектуры — модуль `export`).

Приёмники: файл JSON-строк (для Wazuh `localfile`) и syslog по RFC 5424 — UDP, TCP (кадры по RFC 6587,
octet counting), TLS (RFC 5425). Формат сообщения: JSON или CEF.
Запись идёт из отдельного потока через ограниченную очередь: медленный SIEM не тормозит службу.
"""
from __future__ import annotations

import json
import os
import queue
import select
import socket
import ssl
import threading
import time
from datetime import datetime

from . import __version__

SEV = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7}
BAD_AUDIT = ("неудачный вход",)


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="milliseconds")


def event_record(ev, prefix: str, path: str, host: str) -> dict:
    """Запись события ядра (events.Event); поля — статические поля Wazuh."""
    return {"timestamp": iso(ev.time.timestamp()), "product": "rubezh", "host": host, "type": "event",
            "kind": ev.kind if not (ev.kind == "log" and prefix == "обучение") else "learn",
            "prefix": prefix, "hook": ev.hook, "action": ev.verdict, "protocol": ev.proto,
            "srcip": ev.src, "srcport": ev.sport, "dstip": ev.dst, "dstport": ev.dport,
            "ifname": ev.ifname() if ev.ifindex else "", "ct_state": ev.ct_state,
            "pid": ev.pid, "uid": ev.uid, "comm": ev.comm, "path": path,
            "domain": getattr(ev, "domain", "")}


def audit_record(ts: float, who: str, action: str, details: str, host: str) -> dict:
    return {"timestamp": iso(ts), "product": "rubezh", "host": host, "type": "audit",
            "srcuser": who, "operation": action, "details": details}


def severity(r: dict) -> str:
    if r["type"] == "audit":
        return "warning" if r["operation"] in BAD_AUDIT else "notice"
    if r["action"] in ("drop", "reject"):
        return "warning"
    return "notice" if r["kind"] == "ask" else "info"


# ---------- форматы ----------

def to_json(r: dict) -> str:
    return json.dumps(r, ensure_ascii=False, separators=(",", ":"))


def _cef_hdr(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace("|", "\\|")


def _cef_val(s) -> str:
    return (str(s).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n"))


CEF_SEV = {"warning": 6, "notice": 4, "info": 3}


def to_cef(r: dict) -> str:
    ts = int(datetime.fromisoformat(r["timestamp"]).timestamp() * 1000)
    if r["type"] == "audit":
        sig, name = "audit", r["operation"]
        ext = {"rt": ts, "suser": r["srcuser"], "act": r["operation"], "msg": r["details"]}
    else:
        sig = f"{r['kind']}-{r['action']}"
        name = r["prefix"] or {"ask": "запрос оператору", "learn": "обучение"}.get(r["kind"], "событие фильтра")
        ext = {"rt": ts, "src": r["srcip"], "spt": r["srcport"], "dst": r["dstip"], "dpt": r["dstport"],
               "proto": r["protocol"], "act": r["action"], "deviceDirection": r["hook"],
               "deviceInboundInterface": r["ifname"], "cs1Label": "prefix", "cs1": r["prefix"]}
        if r["pid"]:
            ext.update(spid=r["pid"], sproc=r["comm"], filePath=r["path"], suid=r["uid"])
        if r.get("domain"):
            ext.update(dhost=r["domain"])
    hdr = "|".join(_cef_hdr(x) for x in ("Rubezh", "rubezhd", __version__, sig, name,
                                          CEF_SEV[severity(r)]))
    return f"CEF:0|{hdr}|" + " ".join(f"{k}={_cef_val(v)}" for k, v in ext.items() if v != "")


def rfc5424(r: dict, msg: str, facility: int = 16, host: str = "", pid: int = 0) -> bytes:
    """Сообщение syslog RFC 5424: <PRI>1 ВРЕМЯ УЗЕЛ ПРИЛОЖЕНИЕ PID MSGID SD СООБЩЕНИЕ.
    Без BOM (RFC 5424 допускает MSG-ANY): с BOM многие приёмники, в том числе Wazuh, не узнают JSON."""
    pri = facility * 8 + SEV[severity(r)]
    head = f"<{pri}>1 {r['timestamp']} {host or r['host'] or '-'} rubezhd {pid or os.getpid()} {r['type']} - "
    return (head + msg).encode()


def bsd(r: dict, msg: str, facility: int = 16, host: str = "", pid: int = 0) -> bytes:
    """Заголовок в стиле BSD с точным временем (как RSYSLOG_FileFormat): <PRI>ВРЕМЯ УЗЕЛ rubezhd[PID]: СООБЩЕНИЕ.
    Его разбирает предварительный декодер Wazuh (заголовок RFC 5424 — нет)."""
    pri = facility * 8 + SEV[severity(r)]
    return f"<{pri}>{r['timestamp']} {host or r['host'] or '-'} rubezhd[{pid or os.getpid()}]: {msg}".encode()


def frame(data: bytes) -> bytes:
    """RFC 6587, octet counting: «ДЛИНА пробел СООБЩЕНИЕ»."""
    return f"{len(data)} ".encode() + data


# ---------- приёмники ----------

class FileSink:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", mode=0o750, exist_ok=True)
        self.f = None

    def describe(self) -> str:
        return f"файл {self.path} (json)"

    def send(self, r: dict, msg: str) -> None:
        # O_APPEND: logrotate с copytruncate не ломает запись; файл открывается заново, если его удалили
        if self.f is None or not os.path.exists(self.path):
            if self.f:
                self.f.close()
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            self.f = os.fdopen(fd, "a", encoding="utf-8")
        self.f.write(to_json(r) + "\n")     # для файла — всегда JSON-строка
        self.f.flush()

    def close(self) -> None:
        if self.f:
            self.f.close()
            self.f = None


class SyslogSink:
    def __init__(self, url: str, fmt: str = "json", facility: int = 16, tls_ca: str = "",
                 tls_verify: bool = True, timeout: float = 5.0, header: str = "rfc5424"):
        self.header = bsd if header == "bsd" else rfc5424
        proto, rest = url.split("://", 1)
        host, _, port = rest.rpartition(":")
        self.proto, self.host = proto, host.strip("[]")
        self.port = int(port) if port else (6514 if proto == "tls" else 514)
        self.fmt, self.facility, self.timeout = fmt, facility, timeout
        self.tls_ca, self.tls_verify = tls_ca, tls_verify
        self.sock = None
        self.hostname = socket.gethostname()

    def _connect(self):
        if self.proto == "udp":
            fam = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)[0]
            s = socket.socket(fam[0], socket.SOCK_DGRAM)
            s.connect(fam[4])
            return s
        s = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.proto == "tls":
            ctx = ssl.create_default_context(cafile=self.tls_ca or None)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if not self.tls_verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=self.host)
        return s

    def describe(self) -> str:
        return f"syslog {self.proto}://{self.host}:{self.port} ({self.fmt}, {self.header.__name__})"

    def send(self, r: dict, msg: str) -> None:
        data = self.header(r, msg, self.facility, self.hostname)
        if self.proto != "udp":
            data = frame(data)
        for attempt in (1, 2):          # обрыв TCP/TLS — одно переподключение
            try:
                if self.sock is not None and self.proto != "udp" and self._peer_closed():
                    self.close()
                if self.sock is None:
                    self.sock = self._connect()
                self.sock.sendall(data) if self.proto != "udp" else self.sock.send(data)
                return
            except OSError:
                self.close()
                if attempt == 2:
                    raise

    def _peer_closed(self) -> bool:
        """Сервер syslog ничего не присылает: сокет стал читаемым — значит, соединение закрыто.
        Без этой проверки первая запись в закрытое сервером соединение «успешна», а сообщение теряется."""
        try:
            r, _, _ = select.select([self.sock], [], [], 0)
        except (OSError, ValueError):
            return True
        return bool(r)

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


class Exporter:
    """Очередь записей → приёмники. emit() не блокирует; при переполнении запись отбрасывается."""

    def __init__(self, sinks: list, fmt: str = "json", events: bool = True, audit: bool = True,
                 maxsize: int = 10000, enabled: bool = True):
        self.sinks, self.fmt = sinks, fmt
        self.enabled = enabled          # выключатель из интерфейса (этап 14); приёмники остаются открытыми
        self.want = {"event": events, "audit": audit}
        self.q: queue.Queue = queue.Queue(maxsize)
        self.sent = self.dropped = self.errors = 0
        self.last_error = ""
        self.host = socket.gethostname()
        self.t = threading.Thread(target=self._run, name="export", daemon=True)
        self.t.start()

    @classmethod
    def from_config(cls, e: dict) -> "Exporter | None":
        sinks = []
        if e["file"]:
            sinks.append(FileSink(e["file"]))
        if e["syslog"]:
            sinks.append(SyslogSink(e["syslog"], e["format"], e["facility"], e["tls_ca"], e["tls_verify"],
                                    header=e["syslog_format"]))
        if not sinks:
            return None
        return cls(sinks, e["format"], e["events"], e["audit"], e["queue"])

    def emit(self, r: dict) -> None:
        if not self.enabled or not self.want.get(r["type"], False):
            return
        try:
            self.q.put_nowait(r)
        except queue.Full:
            self.dropped += 1

    def event(self, ev, prefix: str = "", path: str = "") -> None:
        self.emit(event_record(ev, prefix, path, self.host))

    def audit(self, ts: float, who: str, action: str, details: str) -> None:
        self.emit(audit_record(ts, who, action, details, self.host))

    def _run(self) -> None:
        while True:
            r = self.q.get()
            if r is None:
                break
            msg = to_cef(r) if self.fmt == "cef" else to_json(r)
            ok = True
            for s in self.sinks:
                try:
                    s.send(r, msg)
                except Exception as ex:      # приёмник недоступен — считаем и идём дальше
                    ok = False
                    self.errors += 1
                    self.last_error = f"{time.strftime('%H:%M:%S')} {type(s).__name__}: {ex}"
            self.sent += ok
            self.q.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.01)
        return not self.q.unfinished_tasks

    def close(self) -> None:
        self.flush(2.0)
        try:
            self.q.put_nowait(None)
        except queue.Full:
            pass
        self.t.join(2.0)
        for s in self.sinks:
            s.close()

    def status(self) -> dict:
        names = [s.describe() if hasattr(s, "describe") else type(s).__name__ for s in self.sinks]
        return {"enabled": self.enabled, "sinks": names, "sent": self.sent, "dropped": self.dropped, "errors": self.errors,
                "queued": self.q.qsize(), "last_error": self.last_error}

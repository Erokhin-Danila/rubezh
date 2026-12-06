"""Этап 9 (П9.1): настройки, форматы экспорта, приёмники, очередь, уведомления systemd. Без root."""
import json
import os
import re
import socket
import threading
import time
from datetime import datetime

import pytest

from rubezh import config, export, rubezhd
from rubezh.events import Event
from rubezh.store import Store


def ev(**kw):
    d = dict(time=datetime(2026, 12, 3, 23, 59, 1), log_id=1, ifindex=0, length=60, hook="input",
             verdict="drop", family=4, proto="tcp", sport=51234, dport=22, ct_state="new",
             src="10.10.0.5", dst="10.10.0.1")
    d.update(kw)
    return Event(**d)


# ---------- настройки ----------

def test_config_defaults_and_merge():
    c = config.loads('[interfaces]\ntc = ["eth0"]\n[export]\nsyslog = "udp://10.0.0.1:514"\nformat = "cef"\n')
    assert c["interfaces"]["tc"] == ["eth0"] and c["interfaces"]["xdp"] == []
    assert c["export"]["syslog"] == "udp://10.0.0.1:514" and c["export"]["format"] == "cef"
    assert c["service"]["db"] == "/var/lib/rubezh/rubezh.db"


@pytest.mark.parametrize("text, msg", [
    ("[interfaces]\ntcc = []", "неизвестный параметр «interfaces.tcc»"),
    ("[export]\nqueue = \"10\"", "ожидается целое"),
    ("[export]\nformat = \"xml\"", "json или cef"),
    ("[export]\nsyslog = \"http://x\"", "udp://"),
    ("[interfaces]\ntc = [1]", "список строк"),
    ("[service]\nmode = \"fast\"", "service.mode"),
    ("interfaces = 1", "разделом"),
    ("[web\n", "синтаксис TOML"),
])
def test_config_errors(text, msg):
    with pytest.raises(config.ConfigError, match=msg):
        config.loads(text)


def test_config_cli_overrides(tmp_path):
    f = tmp_path / "r.toml"
    f.write_text('[interfaces]\ntc = ["a", "b"]\n[web]\nlisten = "127.0.0.1:8443"\n', encoding="utf-8")
    a = rubezhd.build_parser().parse_args(["run", "--config", str(f), "--tc", "c", "--db", "/tmp/x.db"])
    c = config.from_args(a)
    assert c["interfaces"]["tc"] == ["c"] and c["service"]["db"] == "/tmp/x.db"
    assert c["web"]["listen"] == "127.0.0.1:8443"       # не задан ключом — из файла
    a = rubezhd.build_parser().parse_args(["run", "--tc", "x,y"])
    assert config.from_args(a)["interfaces"]["tc"] == ["x", "y"]


def test_packaged_config_valid():
    path = os.path.join(os.path.dirname(__file__), "../../packaging/rubezhd.toml")
    c = config.load(path)
    assert c["service"]["rules"] == "/etc/rubezh/rules.rbz"
    assert c["export"]["file"] == "/var/log/rubezh/events.json"


def test_packaged_rules_compile():
    from rubezh.manager import Manager
    m = Manager(Store(":memory:"), open_maps=None)
    path = os.path.join(os.path.dirname(__file__), "../../packaging/rules.rbz")
    r = m.check(open(path, encoding="utf-8").read(), "rules.rbz")
    assert r["rules"] >= 6


# ---------- форматы ----------

def test_json_record_wazuh_fields():
    r = export.event_record(ev(), "вход-запрещён", "", "fw")
    j = json.loads(export.to_json(r))
    assert j["product"] == "rubezh" and j["type"] == "event"
    assert (j["srcip"], j["srcport"], j["dstip"], j["dstport"], j["protocol"], j["action"]) == \
        ("10.10.0.5", 51234, "10.10.0.1", 22, "tcp", "drop")
    assert j["prefix"] == "вход-запрещён"
    assert datetime.fromisoformat(j["timestamp"]).tzinfo is not None
    assert export.severity(r) == "warning"
    assert export.event_record(ev(log_id=0xFFFFFFFF, verdict="accept"), "обучение", "", "fw")["kind"] == "learn"
    assert export.severity(export.event_record(ev(kind="ask", verdict="ask"), "", "", "fw")) == "notice"


def test_cef_escaping():
    r = export.event_record(ev(hook="connect", pid=42, uid=1000, comm="nc", dport=4444),
                            "a=b|c\\d", "/usr/bin/nc", "fw")
    s = export.to_cef(r)
    assert s.startswith("CEF:0|Rubezh|rubezhd|")
    head = re.split(r"(?<!\\)\|", s)             # по неэкранированным |
    assert head[4] == "log-drop" and head[5] == r"a=b\|c\\d" and head[6] == "6"
    assert "src=10.10.0.5" in s and "dpt=4444" in s and "act=drop" in s and "sproc=nc" in s
    assert "cs1=a\\=b|c\\\\d" in s                    # в расширении экранируются = и \
    assert "|a\\|b" not in s
    a = export.audit_record(1.0e9, "admin", "неудачный вход", "попытка 1 из 5", "fw")
    sa = export.to_cef(a)
    assert "|audit|неудачный вход|6|" in sa and "suser=admin" in sa


def test_rfc5424_and_framing():
    r = export.audit_record(1.0e9, "admin", "применение", "версия 3", "fw")
    b = export.rfc5424(r, export.to_json(r), facility=16, host="fw", pid=77)
    assert b.startswith(b"<133>1 ")                   # local0 (16*8) + notice (5)
    assert b"\xef\xbb\xbf" not in b
    head, msg = b.decode().split(" - ", 1)
    parts = head.split(" ")
    assert parts[2:6] == ["fw", "rubezhd", "77", "audit"]
    assert json.loads(msg)["operation"] == "применение"
    h = export.bsd(r, export.to_json(r), facility=16, host="fw", pid=77).decode()
    assert re.match(r"<133>\S+ fw rubezhd\[77\]: \{", h) and json.loads(h.split(": ", 1)[1])["srcuser"] == "admin"
    assert export.frame(b"abc") == b"3 abc"
    assert export.frame("ё".encode()) == b"2 \xd1\x91"   # длина в байтах


# ---------- приёмники и очередь ----------

def test_file_sink_and_reopen(tmp_path):
    p = tmp_path / "log" / "events.json"
    x = export.Exporter([export.FileSink(str(p))])
    x.event(ev())
    assert x.flush()
    os.unlink(p)                                       # logrotate без copytruncate
    x.audit(time.time(), "admin", "режим работы", "interactive → strict")
    assert x.flush()
    x.close()
    lines = p.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["operation"] == "режим работы"
    assert x.status()["sent"] == 2 and x.status()["errors"] == 0


def test_udp_syslog():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(3)
    x = export.Exporter([export.SyslogSink(f"udp://127.0.0.1:{srv.getsockname()[1]}", "cef")], fmt="cef")
    x.event(ev())
    data = srv.recv(65535)
    x.close()
    srv.close()
    assert data.startswith(b"<132>1 ") and b"CEF:0|Rubezh|" in data   # warning: 16*8+4


def _tcp_server(n_conns, frames):
    """Сервер syslog: на каждом соединении принимает один кадр и закрывает соединение."""
    srv = socket.create_server(("127.0.0.1", 0))

    def run():
        for _ in range(n_conns):
            c, _ = srv.accept()
            c.settimeout(3)
            buf = b""
            while b" " not in buf or len(buf.split(b" ", 1)[1]) < int(buf.split(b" ", 1)[0]):
                d = c.recv(65535)
                if not d:
                    break
                buf += d
            ln, rest = buf.split(b" ", 1)
            frames.append(rest[:int(ln)])
            c.close()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv, t


def test_tcp_syslog_reconnect():
    frames = []
    srv, t = _tcp_server(3, frames)
    x = export.Exporter([export.SyslogSink(f"tcp://127.0.0.1:{srv.getsockname()[1]}")])
    for i in range(3):
        x.audit(time.time(), "u", f"действие {i}", "")
        x.flush()
        time.sleep(0.2)
    x.close()
    srv.close()
    got = [json.loads(f.decode().split(" - ", 1)[1])["operation"] for f in frames]
    assert got == ["действие 0", "действие 1", "действие 2"]


def test_unreachable_counts_errors():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                          # порт закрыт — отказ в соединении
    x = export.Exporter([export.SyslogSink(f"tcp://127.0.0.1:{port}")])
    x.audit(time.time(), "u", "a", "")
    x.flush()
    st = x.status()
    x.close()
    assert st["errors"] == 1 and st["sent"] == 0 and "SyslogSink" in st["last_error"]


def test_queue_overflow_drops():
    gate = threading.Event()

    class Slow:
        def send(self, r, msg):
            gate.wait(5)

        def close(self):
            pass

    x = export.Exporter([Slow()], maxsize=5)
    for _ in range(20):
        x.event(ev())
    st = x.status()
    gate.set()
    x.close()
    assert st["dropped"] >= 14 and st["dropped"] + st["queued"] <= 20


def test_filters_and_from_config(tmp_path):
    e = dict(config.DEFAULTS["export"], file=str(tmp_path / "e.json"), events=False)
    x = export.Exporter.from_config(e)
    x.event(ev())
    x.audit(time.time(), "a", "b", "c")
    x.close()
    assert x.status()["sent"] == 1
    assert export.Exporter.from_config(config.DEFAULTS["export"]) is None


def test_store_audit_listener():
    st = Store(":memory:")
    got = []
    st.audit_listeners.append(lambda *a: got.append(a))
    st.audit("admin", "режим работы", "x")
    assert got and got[0][1:] == ("admin", "режим работы", "x")


# ---------- systemd ----------

def test_sd_notify(tmp_path, monkeypatch):
    path = str(tmp_path / "notify")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(path)
    srv.settimeout(2)
    monkeypatch.setenv("NOTIFY_SOCKET", path)
    assert rubezhd.sd_notify("READY=1\nSTATUS=ok")
    assert srv.recv(100) == b"READY=1\nSTATUS=ok"
    srv.close()
    monkeypatch.delenv("NOTIFY_SOCKET")
    assert rubezhd.sd_notify("READY=1") is False


def test_sd_notify_abstract(monkeypatch):
    name = f"rz-test-{os.getpid()}"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind("\0" + name)
    srv.settimeout(2)
    monkeypatch.setenv("NOTIFY_SOCKET", "@" + name)
    assert rubezhd.sd_notify("WATCHDOG=1")
    assert srv.recv(100) == b"WATCHDOG=1"
    srv.close()


def test_attach_missing_waits_for_interface(monkeypatch):
    calls, logs = [], []
    monkeypatch.setattr(rubezhd.loader, "attached", lambda: {"tc": ["lo"], "xdp": [], "cgroup": []})
    monkeypatch.setattr(rubezhd.loader, "attach_tc", lambda i: calls.append(i))
    monkeypatch.setattr(rubezhd, "log", logs.append)
    cfg = {"interfaces": {"tc": ["lo", "rz-нет-такого"], "xdp": [], "cgroup": False}}
    warned = set()
    rubezhd.attach_missing(cfg, warned)
    rubezhd.attach_missing(cfg, warned)                # повторное предупреждение не пишется
    assert calls == [] and len(logs) == 1 and "появится" in logs[0]


def test_down_parser():
    a = rubezhd.build_parser().parse_args(["down"])
    assert a.func is rubezhd.cmd_down

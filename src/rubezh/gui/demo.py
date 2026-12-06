"""Демо-режим (Т7): DemoClient с теми же методами, что ApiClient, но на встроенных данных-примерах
(перенесены из demoApi веб-интерфейса, web/app.js). Службы и пароля не нужно; действия имеют
правдоподобные последствия: адрес появляется в чёрном списке, запрос исчезает из очереди и
становится решением, режим меняется. Без Qt."""
from __future__ import annotations

import ipaddress
import math
import re
import threading
import time

from .client import ApiError

HOOKS = ("input", "forward", "output", "connect")
PROMPT_TTL = 120
VERDICT_WORD = re.compile(r"\b(accept|drop|reject|ask)\b")

# цепочка → (заголовок, [(условие, вердикт, пакетов, комментарий)])
RULE_SRC = {
    "input": ("type filter hook input priority filter; policy drop;", [
        ("ct state established,related", "accept", 1284112, "Ответы на наши соединения"),
        ("ct state invalid", "drop", 312, "Битые пакеты"),
        ('iifname "lo"', "accept", 88540, "Локальная петля"),
        ("ip saddr @blacklist", "drop", 18422, "Чёрный список"),
        ('iifname "enp0s8" tcp dport { 22, 8443 }', "accept", 9731, "Управление: SSH и панель"),
        ('iifname "enp0s3" tcp dport 22 ct state new limit rate 10/minute', "ask", 47, "SSH из интернета — спросить"),
        ("icmp type echo-request limit rate 5/second", "accept", 2018, "Ping с ограничением"),
        ('iifname "enp0s8" ip saddr 192.168.56.0/24 tcp dport 22', "accept", 0, "SSH из сети управления"),
        ("tcp dport { 80, 443 }", "accept", 51207, "Веб-сервер"),
        ('iifname "enp0s9" ip saddr 10.10.0.0/24 udp dport 53', "accept", 14880, "DNS для ЛВС"),
        ("ct state new", "ask", 5, "Прочие новые — спросить")]),
    "output": ("type filter hook output priority filter; policy accept;", [
        ("ct state established,related", "accept", 2941006, "Ответы"),
        ('app path "/usr/bin/apt" app user "_apt" tcp dport { 80, 443 }', "accept", 3412, "Обновления системы"),
        ('app path "/usr/lib/firefox/firefox" app user "danila"', "accept", 61093, "Браузер"),
        ('app path "/usr/bin/nc"', "reject with tcp reset", 412, "Запрет netcat"),
        ('app path "/usr/bin/curl"', "ask", 3, "curl — по запросу"),
        ("udp dport 53 ip daddr 10.10.0.1", "accept", 22760, "DNS только через шлюз"),
        ("app unknown", "ask", 9, "Новые программы — спросить")]),
    "forward": ("type filter hook forward priority filter; policy drop;", [
        ("ct state established,related", "accept", 4107553, "Ответы"),
        ('iifname "enp0s9" oifname "enp0s3" ip saddr 10.10.0.0/24', "accept", 188204, "ЛВС → интернет"),
        ('iifname "enp0s3" oifname "enp0s9" tcp dport 3389', "drop", 3210, "RDP снаружи"),
        ('iifname "enp0s3" ip daddr 10.10.0.20 tcp dport 443', "accept", 7115, "Проброс на веб-сервер ЛВС"),
        ("ip saddr @lan ip daddr @trusted", "jump lan_out", 1022, "Переход в lan_out")]),
    "lan_out": (None, [("tcp dport { 80, 443 }", "accept", 900, "Веб из ЛВС"), ("", "drop", 12, "Остальное")]),
}
WARNINGS = ["Правило input №8 никогда не сработает: его перекрывает правило №5 "
            "(tcp dport { 22, 8443 } на enp0s8 для любого источника)."]

# (секунд назад, направление, вердикт, src, sport, dst, dport, интерфейс, программа, путь, правило, протокол)
EVENTS = [
    (8, "input", "drop", "203.0.113.47", 51822, "192.168.56.102", 22, "enp0s3", "", "", "input #4 @blacklist", "tcp"),
    (10, "connect", "accept", "192.168.56.102", 48211, "151.101.2.132", 443, "enp0s3", "firefox",
     "/usr/lib/firefox/firefox", "output #3", "tcp"),
    (13, "input", "ask", "203.0.113.47", 51822, "192.168.56.102", 22, "enp0s3", "sshd", "/usr/sbin/sshd",
     "input #6", "tcp"),
    (16, "connect", "ask", "192.168.56.102", 51630, "93.184.216.34", 443, "enp0s3", "curl", "/usr/bin/curl",
     "output #5", "tcp"),
    (20, "forward", "accept", "10.10.0.15", 53344, "142.250.74.46", 443, "enp0s9", "", "", "forward #2", "tcp"),
    (22, "xdp", "drop", "198.51.100.23", 40112, "192.168.56.102", 443, "enp0s3", "", "", "xdp #2 SYN-флуд", "tcp"),
    (29, "forward", "drop", "192.0.2.88", 61002, "10.10.0.20", 3389, "enp0s3", "", "", "forward #3", "tcp"),
    (31, "connect", "reject", "192.168.56.102", 39118, "203.0.113.9", 4444, "enp0s3", "nc", "/usr/bin/nc",
     "output #4", "tcp"),
    (38, "input", "accept", "192.168.56.1", 50214, "192.168.56.102", 22, "enp0s8", "sshd", "/usr/sbin/sshd",
     "input #5", "tcp"),
    (45, "input", "accept", "10.10.0.31", 5353, "192.168.56.102", 53, "enp0s9", "systemd-resolved",
     "/usr/lib/systemd/systemd-resolved", "input #10", "udp"),
    (62, "xdp", "drop", "192.0.2.14", 0, "192.168.56.102", 0, "enp0s3", "", "", "xdp #3 фрагменты", "tcp"),
    (79, "forward", "accept", "10.10.0.22", 40110, "185.199.108.153", 443, "enp0s9", "", "", "forward #2", "tcp"),
]

# (программа, pid, направление, источник, назначение, протокол, состояние, байт туда, байт обратно)
CONNS = [
    ("sshd", 812, "input", "192.168.56.1:50214", "192.168.56.102:22", "tcp", "ESTABLISHED", 4.2e6, 1.1e6),
    ("rubezhd", 644, "input", "127.0.0.1:41522", "127.0.0.1:8443", "tcp", "ESTABLISHED", 2.8e5, 3.9e6),
    ("nginx", 1203, "input", "198.51.100.140:52011", "192.168.56.102:443", "tcp", "ESTABLISHED", 1.9e5, 8.4e6),
    ("nginx", 1203, "input", "203.0.113.15:61800", "192.168.56.102:443", "tcp", "SYN_RECV", 0, 640),
    ("firefox", 3381, "output", "192.168.56.102:48211", "151.101.2.132:443", "tcp", "ESTABLISHED", 2.31e7, 4.1e5),
    ("firefox", 3381, "output", "192.168.56.102:48230", "140.82.121.4:443", "tcp", "ESTABLISHED", 6.2e6, 1.4e5),
    ("apt", 4410, "output", "192.168.56.102:39902", "151.101.130.132:80", "tcp", "FIN_WAIT", 4.4e7, 2.1e5),
    ("systemd-resolved", 522, "output", "192.168.56.102:41012", "10.10.0.1:53", "udp", "ESTABLISHED", 1.2e4, 6.8e3),
    ("curl", 5127, "output", "192.168.56.102:51630", "93.184.216.34:443", "tcp", "SYN_SENT", 0, 74),
    ("", 0, "forward", "10.10.0.15:53344", "142.250.74.46:443", "tcp", "ESTABLISHED", 3.2e7, 9.1e5),
    ("", 0, "forward", "10.10.0.22:40110", "185.199.108.153:443", "tcp", "ESTABLISHED", 5.4e6, 2.2e5),
    ("", 0, "forward", "10.10.0.31:50888", "91.189.91.81:123", "udp", "ESTABLISHED", 980, 980),
    ("", 0, "forward", "203.0.113.200:44012", "10.10.0.20:443", "tcp", "TIME_WAIT", 2.2e5, 1.7e6),
    ("chronyd", 701, "output", "192.168.56.102:123", "10.10.0.1:123", "udp", "ESTABLISHED", 1960, 1960),
]

# (программа, путь, пользователь, соединений, решение, id решения, разрешено, заблокировано)
APPS = [
    ("curl", "/usr/bin/curl", "danila", 1, None, None, 2, 0),
    ("python3.12", "/usr/bin/python3.12", "danila", 2, None, None, 5, 0),
    ("firefox", "/usr/lib/firefox/firefox", "danila", 18, "accept", 31, 6100, 4),
    ("apt", "/usr/bin/apt", "_apt", 4, "accept", 32, 340, 0),
    ("nc", "/usr/bin/nc", "danila", 0, "drop", 33, 0, 12),
    ("systemd-resolved", "/usr/lib/systemd/systemd-resolved", "systemd-resolve", 3, "accept", 34, 2200, 0),
    ("chronyd", "/usr/sbin/chronyd", "_chrony", 1, "accept", 35, 900, 0),
    ("code", "/usr/share/code/code", "danila", 5, "accept", 36, 120, 1),
    ("wget", "/usr/bin/wget", "root", 0, "drop", 37, 0, 3),
]


class DemoClient:
    """Те же методы, что у ApiClient (ответы — те же формы). Потокобезопасен."""

    key = "демо"
    skew = 0.0

    def __init__(self, role: str = "admin", login: str = "dorlov"):
        self.role, self.me_login = role, login
        self.lock = threading.RLock()
        t = self.t0 = time.time()
        self.mode = "interactive"
        self.version, self.status_, self.deadline = 42, "active", None
        self.text = self.base_text = self._rules_text()
        self.versions = {i: self.text for i in (39, 40, 41, 42)}
        self.history = [
            {"id": 42, "created": t - 2600, "author": "dorlov", "source": "панель",
             "comment": "+ input №6 SSH из интернета — спросить", "status": "active"},
            {"id": 41, "created": t - 11000, "author": "dorlov", "source": "панель",
             "comment": "output: запрет /usr/bin/nc", "status": "superseded"},
            {"id": 40, "created": t - 90000, "author": "kmarina", "source": "панель",
             "comment": "откат: не подтверждено за 60 с", "status": "rolled_back"},
            {"id": 39, "created": t - 90500, "author": "kmarina", "source": "панель",
             "comment": "forward: проброс 443 на 10.10.0.20", "status": "superseded"}]
        self.conns = [self._conn(i, r) for i, r in enumerate(CONNS)]
        self.export_on = False
        self.prompts_ = [
            {"id": 1, "created": t - 6, "last": t - 6, "hits": 3, "kind": "input",
             "title": "Пустить клиента к службе SSH?",
             "info": {"src": "203.0.113.47", "sport": 51822, "dst": "192.168.56.102", "dport": 22, "proto": "tcp",
                      "comm": "sshd", "pid": 812, "ifname": "enp0s3", "rule": "input №6"}},
            {"id": 2, "created": t - 9, "last": t - 9, "hits": 1, "kind": "app",
             "title": "/usr/bin/curl (danila) выходит в сеть",
             "info": {"path": "/usr/bin/curl", "comm": "curl", "user": "danila", "uid": 1000, "pid": 5127,
                      "dst": "93.184.216.34", "dport": 443, "proto": "tcp", "sha256": "9c1e7b…d2a04f",
                      "rule": "output №5"}},
            {"id": 3, "created": t - 41, "last": t - 41, "hits": 2, "kind": "input",
             "title": "Пустить клиента к PostgreSQL?",
             "info": {"src": "10.10.0.31", "sport": 60114, "dst": "192.168.56.102", "dport": 5432, "proto": "tcp",
                      "comm": "postgres", "ifname": "enp0s9"}}]
        self.next_prompt = 4
        self.decisions_ = [
            {"id": 11, "created": t - 1700, "who": "dorlov", "title": "10.10.0.15 → :8080/tcp",
             "verdict": "accept", "expires": None},
            {"id": 12, "created": t - 2000, "who": "dorlov", "title": "198.51.100.23 → :443/tcp",
             "verdict": "drop", "expires": t + 86400 - 2000},
            {"id": 13, "created": t - 3400, "who": "kmarina", "title": "/usr/bin/apt → deb.debian.org:80",
             "verdict": "accept", "expires": None},
            {"id": 14, "created": t - 4800, "who": "dorlov", "title": "/usr/bin/nc → 203.0.113.9:4444",
             "verdict": "drop", "expires": t + 3600}]
        self.next_decision = 40
        self.forgotten: set[int] = set()
        self.bl = [
            {"net": "198.51.100.0/24", "expires": t + 5400, "hits": 2186644},
            {"net": "203.0.113.47", "expires": t + 80000, "hits": 18422},
            {"net": "192.0.2.88", "expires": None, "hits": 3210},
            {"net": "203.0.113.9", "expires": t + 540000, "hits": 412},
            {"net": "198.51.100.71", "expires": t + 6000, "hits": 902114},
            {"net": "2001:db8:4f::/48", "expires": None, "hits": 1077},
            {"net": "192.0.2.0/26", "expires": None, "hits": 644},
            {"net": "203.0.113.128/25", "expires": t + 400000, "hits": 5903}]
        self.events = [self._event(1000 - i, t - r[0], r) for i, r in enumerate(EVENTS)]
        self.next_event, self.last_event = 1001, t
        self.audit_ = [
            {"id": 6, "ts": t - 120, "who": "dorlov", "action": "применены правила", "details": "v42, подтверждение 60 с"},
            {"id": 5, "ts": t - 900, "who": "dorlov", "action": "решение по запросу",
             "details": "ssh 203.0.113.47 → :22 (один раз)"},
            {"id": 4, "ts": t - 4100, "who": "kmarina", "action": "чёрный список: добавлен",
             "details": "203.0.113.128/25 на 604800 с — источник спама на 25/tcp"},
            {"id": 3, "ts": t - 9000, "who": "dorlov", "action": "режим работы", "details": "learning → interactive"},
            {"id": 2, "ts": t - 20000, "who": "kmarina", "action": "вход", "details": "10.10.0.5"},
            {"id": 1, "ts": t - 86400, "who": "audit", "action": "неудачный вход", "details": "неверный пароль, 10.10.0.9"}]
        self.users_ = [
            {"login": "dorlov", "role": "admin", "created": t - 86400 * 40, "locked_until": None},
            {"login": "kmarina", "role": "operator", "created": t - 86400 * 30, "locked_until": None},
            {"login": "night-shift", "role": "operator", "created": t - 86400 * 12, "locked_until": None},
            {"login": "audit", "role": "viewer", "created": t - 86400 * 5, "locked_until": t + 540}]

    # ---------- построение данных ----------
    @staticmethod
    def _rules_text(listing: bool = False) -> str:
        out = ["table inet rubezh {\n\tset blacklist {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n"
               "\t\telements = { 203.0.113.47 timeout 1d, 198.51.100.0/24 }\n\t}\n"]
        handle = 2
        for name, (head, rules) in RULE_SRC.items():
            out.append(f"\tchain {name} {{\n")
            if head:
                out.append(f"\t\t{head}\n")
            for cond, verdict, n, comment in rules:
                c = cond + " " if cond else ""
                if listing:
                    out.append(f'\t\t{c}counter packets {n} bytes {n * 83} {verdict} comment "{comment}" '
                               f"# handle {handle}\n")
                    handle += 1
                else:
                    out.append(f'\t\t{c}counter {verdict} comment "{comment}"\n')
            out.append("\t}\n")
        out.append("}\n")
        return "".join(out)

    @staticmethod
    def _conn(i: int, r: tuple) -> dict:
        prog, pid, hook, src, dst, proto, state = r[:7]
        return {"proto": proto, "hook": hook, "src": src, "dst": dst, "state": "ESTABLISHED",
                "tcp": state if proto == "tcp" else None, "pkts": round((r[7] + r[8]) / 900),
                "bytes": int(r[7] + r[8]), "age": 30 + i * 411, "idle": i * 3 % 17,
                "pid": pid or None, "prog": prog or None}

    @staticmethod
    def _event(eid: int, ts: float, r: tuple) -> dict:
        _, hook, verdict, src, sport, dst, dport, ifname, comm, path, prefix, proto = r
        return {"id": eid, "ts": ts, "kind": "ask" if verdict == "ask" else "log", "hook": hook,
                "verdict": verdict, "prefix": prefix, "family": 6 if ":" in src else 4, "proto": proto,
                "src": src, "sport": sport, "dst": dst, "dport": dport, "ifname": ifname,
                "pid": 800 + eid % 97 if comm else None, "uid": (0 if comm == "sshd" else 1000) if comm else None,
                "comm": comm, "path": path}

    def _grow(self) -> None:
        """Раз в несколько секунд в журнале появляется новое событие (для демонстрации дозагрузки)."""
        now = time.time()
        if now - self.last_event < 4:
            return
        r = EVENTS[self.next_event % len(EVENTS)]
        self.events.insert(0, self._event(self.next_event, now, r))
        self.next_event += 1
        self.last_event = now
        del self.events[2000:]

    def _expire_pending(self) -> None:
        if self.status_ == "pending" and self.deadline and time.time() > self.deadline:
            self._rollback_locked(None, "служба")

    def _audit(self, who: str, action: str, details: str) -> None:
        self.audit_.insert(0, {"id": len(self.audit_) + 1, "ts": time.time(), "who": who, "action": action,
                               "details": details})

    def _need(self, role: str) -> None:
        order = ("viewer", "operator", "admin")
        if order.index(self.role) < order.index(role):
            raise ApiError(403, f"недостаточно прав: нужна роль {role}")

    def now(self) -> float:
        return time.time()

    # ---------- сеанс ----------
    def login(self, login: str, password: str) -> dict:
        return {"login": login or self.me_login, "role": self.role}

    def logout(self) -> dict:
        return {"ok": True}

    def me(self) -> dict:
        return {"login": self.me_login, "role": self.role}

    # ---------- чтение ----------
    def status(self) -> dict:
        with self.lock:
            self._expire_pending()
            return {"version": self.version, "status": self.status_, "deadline": self.deadline, "mode": self.mode,
                    "xdp": ["enp0s3"], "tc": ["enp0s3", "enp0s8", "enp0s9"], "cgroup": ["/sys/fs/cgroup"],
                    "prompts": 0 if self.mode == "strict" else len(self.prompts_), "host": "rubezh-fw",
                    "addrs": ["192.168.56.102", "10.10.0.1", "203.0.113.2"],
                    "export": {"enabled": self.export_on,
                               "sinks": ["файл /var/log/rubezh/events.json", "syslog udp://192.0.2.10:514 (json)"],
                               "sent": 18233 + int((time.time() - self.t0) * 3), "queued": 0, "dropped": 0,
                               "errors": 0, "last_error": ""}}

    def overview(self) -> dict:
        t = time.time()
        series = []
        spike = [3200, 18500, 33600, 41800, 39100, 27600, 12400, 2900, 600]
        for i in range(60):
            a = 1320 + 170 * math.sin(i / 5) + 80 * math.sin(i * 1.7)
            d = 70 + 40 * abs(math.sin(i * 2.3))
            if 22 <= i < 22 + len(spike):
                d = spike[i - 22]
            series.append({"t": int(t - (59 - i) * 30), "accept": round(a * 30), "drop": round(d * 30)})
        k = int(t % 100000) * 7
        with self.lock:
            self._grow()
            events = [dict(e) for e in self.events[:10]]
            nbl = 214 + len(self.bl) - 8
            by_hook = {"input": 27, "output": 64, "forward": 139}
        return {
            "hooks": {"input": {"accept": 1284112 + k, "drop": 18734 + k // 40, "reject": 312},
                      "forward": {"accept": 4296000 + k * 2, "drop": 3210, "reject": 0},
                      "output": {"accept": 3040000 + k, "drop": 412, "reject": 3},
                      "connect": {"accept": 61093, "drop": 3, "reject": 0}},
            "xdp": {"pass": 91330218 + k * 9, "drop_bl": 2186644, "drop_bad": 86, "drop_syn": 2241905},
            "ct": {"total": sum(by_hook.values()) + len(self.conns) - 14, "by_hook": by_hook},
            "blacklist": nbl, "series": series,
            "top": [{"ip": "198.51.100.23", "n": 1284530, "why": "SYN-флуд, ранний отсев"},
                    {"ip": "198.51.100.71", "n": 902114, "why": "SYN-флуд, ранний отсев"},
                    {"ip": "203.0.113.47", "n": 18422, "why": "@blacklist — перебор паролей SSH"},
                    {"ip": "192.0.2.88", "n": 3210, "why": "RDP снаружи, forward #3"},
                    {"ip": "203.0.113.9", "n": 412, "why": "исходящие от nc, output #4"}],
            "events": events}

    def rules(self) -> dict:
        with self.lock:
            self._expire_pending()
            listing = self._rules_text(True) if self.text == self.versions.get(42) and self.version == 42 \
                else self.text
            return {"text": self.text, "listing": listing, "version": self.version, "status": self.status_,
                    "deadline": self.deadline, "warnings": list(WARNINGS), "history": [dict(h) for h in self.history]}

    def connections(self) -> dict:
        with self.lock:
            return {"conns": [dict(c, idle=(c["idle"] + int(time.time() - self.t0)) % 60,
                                   age=c["age"] + int(time.time() - self.t0)) for c in self.conns]}

    def apps(self) -> dict:
        t = time.time()
        with self.lock:
            out = []
            for i, a in enumerate(APPS):
                dec, did = a[4], a[5]
                if did in self.forgotten:
                    dec, did = None, None              # решение забыли — у программы его больше нет
                out.append({"path": a[1], "comm": a[0], "users": [a[2]], "last": t - 60 - i * 900, "conns": a[3],
                            "allowed": a[6], "blocked": a[7], "decision": dec, "decision_id": did})
            return {"apps": out}

    def prompts(self) -> dict:
        t = time.time()
        with self.lock:
            for p in self.prompts_:                    # в демо запросы не истекают
                if t - p["last"] > PROMPT_TTL - 15:
                    p["last"] = t - 6
            return {"ttl": PROMPT_TTL, "prompts": [] if self.mode == "strict" else [dict(p) for p in self.prompts_]}

    def decisions(self) -> dict:
        with self.lock:
            t = time.time()
            return {"decisions": [dict(d) for d in self.decisions_ if not d["expires"] or d["expires"] > t]}

    def blacklist(self) -> dict:
        with self.lock:
            return {"items": [dict(i) for i in self.bl]}

    def journal(self, kind: str | None = None, verdict: str | None = None, q: str | None = None,
                hook: str | None = None, limit: int = 200, after: int = 0) -> dict:
        with self.lock:
            self._grow()
            ev = [e for e in self.events if e["id"] > after]
        if kind == "ask":
            ev = [e for e in ev if e["kind"] == "ask"]
        if verdict:
            ev = [e for e in ev if e["verdict"] == verdict]
        if hook:
            ev = [e for e in ev if e["hook"] == hook]
        if q:
            q = q.lower()
            ev = [e for e in ev if q in " ".join(str(e[k]) for k in ("src", "dst", "sport", "dport", "comm", "path",
                                                                     "prefix")).lower()]
        return {"events": [dict(e) for e in ev[:max(1, min(int(limit), 2000))]]}

    def audit(self, limit: int = 100) -> dict:
        with self.lock:
            return {"audit": [dict(a) for a in self.audit_[:limit]]}

    def users(self) -> dict:
        self._need("admin")
        with self.lock:
            return {"users": [dict(u) for u in self.users_]}

    # ---------- действия ----------
    def set_mode(self, mode: str) -> dict:
        self._need("admin")
        if mode not in ("learning", "interactive", "strict"):
            raise ApiError(400, f"неизвестный режим: {mode}")
        with self.lock:
            if mode != self.mode:
                self._audit(self.me_login, "режим работы", f"{self.mode} → {mode}")
            self.mode = mode
        return {"mode": mode}

    def check(self, text: str) -> dict:
        depth = 0
        for n, line in enumerate(text.split("\n"), 1):
            depth += line.count("{") - line.count("}")
            if depth < 0:
                raise ApiError(400, "лишняя «}»", {"error": "лишняя «}»", "line": n, "col": line.index("}") + 1})
        if depth:
            n = len(text.split("\n"))
            raise ApiError(400, "не хватает «}» в конце", {"line": n, "col": 1})
        rules = sum(1 for ln in text.split("\n") if VERDICT_WORD.search(ln.split("#")[0])
                    and not ln.strip().startswith(("type", "policy")))
        return {"rules": rules, "warnings": list(WARNINGS)}

    def apply(self, text: str, confirm: float = 60, comment: str = "") -> dict:
        self._need("admin")
        self.check(text)
        if not 0 <= confirm <= 3600:
            raise ApiError(400, "срок подтверждения — от 0 до 3600 с")
        with self.lock:
            for h in self.history:
                if h["status"] in ("active", "pending"):
                    h["status"] = "superseded"
            self.version += 1
            self.text = self.versions[self.version] = text
            self.status_ = "pending" if confirm else "active"
            self.deadline = time.time() + confirm if confirm else None
            self.history.insert(0, {"id": self.version, "created": time.time(), "author": self.me_login,
                                    "source": "приложение", "comment": comment, "status": self.status_})
            self._audit(self.me_login, "применены правила", f"v{self.version}"
                        + (f", подтверждение {confirm:g} с" if confirm else ""))
            return {"version": self.version, "status": self.status_, "deadline": self.deadline}

    def delete_rule(self, chain: str, handle: int, version: int | None = None, confirm: float = 60) -> dict:
        """Демо: номера правил — как в исходном листинге (по порядку с 2); после правок текста — недоступно."""
        self._need("admin")
        with self.lock:
            if self.text != self.base_text:
                raise ApiError(400, "демо: удаление по номеру — только в исходном наборе")
            h, where = 2, None
            for name, (_, rules) in RULE_SRC.items():
                for i in range(len(rules)):
                    if h == handle and name == chain:
                        where = (name, i)
                    h += 1
            if where is None:
                raise ApiError(400, f"в цепочке {chain} нет правила с handle {handle}")
            lines, cur, idx, out, gone = self.text.split("\n"), None, -1, [], ""
            for ln in lines:
                st = ln.strip()
                if st.startswith("chain "):
                    cur, idx = st.split()[1], -1
                elif cur and "counter" in st:
                    idx += 1
                    if (cur, idx) == where:
                        gone = st
                        continue
                out.append(ln)
        r = self.apply("\n".join(out), confirm, f"удалено правило {chain} #{handle}")
        r["deleted"] = gone
        return r

    def set_export(self, enabled: bool) -> dict:
        self._need("admin")
        with self.lock:
            if enabled != self.export_on:
                self.export_on = enabled
                self._audit(self.me_login, "экспорт в SIEM", "включён" if enabled else "выключен")
        return {"enabled": self.export_on}

    def confirm(self) -> dict:
        self._need("admin")
        with self.lock:
            if self.status_ != "pending":
                raise ApiError(400, "нечего подтверждать")
            self.status_, self.deadline = "active", None
            self.history[0]["status"] = "active"
            self._audit(self.me_login, "правила подтверждены", f"v{self.version}")
            return {"version": self.version, "status": "active"}

    def _rollback_locked(self, version: int | None, who: str) -> dict:
        ids = [h["id"] for h in self.history]
        if version is None:                             # к предыдущей версии
            older = [h for h in self.history if h["id"] < self.version and h["status"] != "rolled_back"]
            if not older:
                raise ApiError(400, "нет версии для отката")
            version = older[0]["id"]
        if version not in ids:
            raise ApiError(400, f"нет версии {version}")
        for h in self.history:
            if h["id"] == self.version:
                h["status"] = "rolled_back"
            if h["id"] == version:
                h["status"] = "active"
        self.version, self.status_, self.deadline = version, "active", None
        self.text = self.versions.get(version, self.text)
        self._audit(who, "откат правил", f"v{version}")
        return {"version": version, "status": "active"}

    def rollback(self, version: int | None = None) -> dict:
        self._need("admin")
        with self.lock:
            return self._rollback_locked(version, self.me_login)

    def kill(self, proto: str, src: str, dst: str, block: bool = False, block_addr: str | None = None) -> dict:
        self._need("operator")
        with self.lock:
            for c in self.conns:
                if (c["proto"], c["src"], c["dst"]) == (proto, src, dst):
                    host = lambda hp: hp.rsplit(":", 1)[0].strip("[]")       # noqa: E731
                    if block_addr and block_addr not in (host(src), host(dst)):
                        raise ApiError(400, f"{block_addr} — не адрес этого соединения")
                    self.conns.remove(c)
                    victim = block_addr or host(src if c["hook"] == "input" else dst)
                    if block:
                        self.bl.insert(0, {"net": victim, "expires": None, "hits": 0})
                    self._audit(self.me_login, "разрыв соединения", f"{proto} {src} → {dst}"
                                + (f"; {victim} в чёрный список" if block else ""))
                    return {"killed": 1, "blocked": victim if block else None}
        raise ApiError(400, "соединение не найдено (уже закрыто?)")

    def decide(self, pid: int, action: str, duration: float | None = None) -> dict:
        self._need("operator")
        if action not in ("allow", "deny"):
            raise ApiError(400, "решение: allow или deny")
        with self.lock:
            p = next((p for p in self.prompts_ if p["id"] == int(pid)), None)
            if p is None:
                raise ApiError(400, f"запрос {pid} уже решён")
            if duration is None:
                duration = 60 if action == "allow" else 0
            verdict = "accept" if action == "allow" else "drop"
            exp = time.time() + duration if duration else None
            self.prompts_.remove(p)
            self.decisions_.append({"id": self.next_decision, "created": time.time(), "who": self.me_login,
                                    "title": p["title"], "verdict": verdict, "expires": exp})
            self.next_decision += 1
            self._audit(self.me_login, "решение по запросу", f"{p['title']}: {verdict}"
                        + (f" на {duration:g} с" if duration else " бессрочно"))
            return {"prompt": int(pid), "verdict": verdict, "expires": exp}

    def forget(self, did: int) -> dict:
        self._need("operator")
        with self.lock:
            d = next((d for d in self.decisions_ if d["id"] == int(did)), None)
            if d is not None:
                self.decisions_.remove(d)
            elif int(did) in {a[5] for a in APPS if a[5] is not None} - self.forgotten:
                self.forgotten.add(int(did))             # решение, привязанное к программе из списка «Приложения»
                d = {"title": next(a[1] for a in APPS if a[5] == int(did))}
            else:
                raise ApiError(400, f"нет решения {did}")
            self._audit(self.me_login, "отмена решения", d["title"])
            return {"forgot": int(did)}

    def blacklist_add(self, net: str, ttl: float = 0, reason: str = "") -> dict:
        self._need("operator")
        try:
            n = ipaddress.ip_network(net, strict=False)
        except ValueError as e:
            raise ApiError(400, str(e)) from None
        with self.lock:
            self.bl = [i for i in self.bl if i["net"] != str(n)]
            self.bl.insert(0, {"net": str(n), "expires": time.time() + ttl if ttl else None, "hits": 0})
            self._audit(self.me_login, "чёрный список: добавлен", f"{n}" + (f" на {ttl:g} с" if ttl else " бессрочно")
                        + (f" — {reason}" if reason else ""))
        return {"net": str(n)}

    def blacklist_del(self, net: str) -> dict:
        self._need("operator")
        try:
            n = str(ipaddress.ip_network(net, strict=False))
        except ValueError as e:
            raise ApiError(400, str(e)) from None
        with self.lock:
            left = [i for i in self.bl if i["net"] != n]
            if len(left) == len(self.bl):
                raise ApiError(400, f"{n} нет в чёрном списке")
            self.bl = left
            self._audit(self.me_login, "чёрный список: удалён", n)
        return {"net": n}

    def useradd(self, login: str, password: str, role: str) -> dict:
        self._need("admin")
        if not re.match(r"^[A-Za-z0-9_.-]{1,32}$", login or ""):
            raise ApiError(400, "логин: 1–32 символа, латиница, цифры, _ . -")
        if role not in ("viewer", "operator", "admin"):
            raise ApiError(400, "роль: viewer, operator, admin")
        if len(password or "") < 8:
            raise ApiError(400, "пароль — не короче 8 символов")
        with self.lock:
            if any(u["login"] == login for u in self.users_):
                raise ApiError(400, f"пользователь {login} уже есть")
            self.users_.append({"login": login, "role": role, "created": time.time(), "locked_until": None})
            self._audit(self.me_login, "новый пользователь", f"{login} ({role})")
        return {"login": login, "role": role}

    def userdel(self, login: str) -> dict:
        self._need("admin")
        if login == self.me_login:
            raise ApiError(400, "нельзя удалить самого себя")
        with self.lock:
            left = [u for u in self.users_ if u["login"] != login]
            if len(left) == len(self.users_):
                raise ApiError(400, f"нет пользователя {login}")
            self.users_ = left
            self._audit(self.me_login, "удалён пользователь", login)
        return {"deleted": login}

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
import zlib

from .client import ApiError

HOOKS = ("input", "forward", "output", "connect")
PROMPT_KEEP = 7 * 86400                      # запрос ждёт решения (как на службе), без истечения за минуты
VERDICT_WORD = re.compile(r"\b(accept|drop|reject|ask)\b")

# цепочка → (заголовок, [(условие, вердикт, пакетов, комментарий)])
RULE_SRC = {
    "early": ("type filter hook ingress priority -100;", [
        ("tcp flags syn limit rate over 200/second burst 400 packets per saddr", "drop", 2241905,
         "Защита от SYN-флуда")]),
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

# (программа, путь, пользователь, подключений, решение, id решения, происхождение, пакет, версия, адреса)
APPS = [
    ("curl", "/usr/bin/curl", "danila", 14, None, None, "verified", "curl", "8.5.0-2ubuntu10.6",
     [("93.184.216.34", 443, "tcp", 9), ("1.1.1.1", 443, "tcp", 5)]),
    ("python3.12", "/usr/bin/python3.12", "danila", 27, None, None, "verified", "python3.12", "3.12.3-1ubuntu0.8",
     [("10.20.0.2", 8081, "tcp", 21), ("151.101.0.223", 443, "tcp", 6)]),
    ("firefox", "/snap/firefox/6738/usr/lib/firefox/firefox", "danila", 6104, "accept", 31, "snap", "firefox",
     "6738", [("142.250.74.110", 443, "tcp", 2810), ("77.88.55.88", 443, "tcp", 1220)]),
    ("apt", "/usr/lib/apt/methods/http", "_apt", 340, "accept", 32, "verified", "apt", "2.8.3",
     [("91.189.91.81", 80, "tcp", 300), ("185.125.190.36", 80, "tcp", 40)]),
    ("nc", "/usr/bin/nc.openbsd", "danila", 12, "drop", 33, "verified", "netcat-openbsd", "1.226-1ubuntu2",
     [("203.0.113.9", 4444, "tcp", 12)]),
    ("systemd-resolve", "/usr/lib/systemd/systemd-resolved", "systemd-resolve", 2200, None, None, "verified",
     "systemd-resolved", "255.4-1ubuntu8.6", [("192.168.0.1", 53, "udp", 2150), ("8.8.8.8", 53, "udp", 50)]),
    ("chronyd", "/usr/sbin/chronyd", "_chrony", 900, None, None, "verified", "chrony", "4.5-1ubuntu4.1",
     [("185.125.190.57", 123, "udp", 900)]),
    ("agent", "/opt/monitor/bin/agent", "root", 433, None, None, "foreign", "", "",
     [("10.97.1.100", 1514, "tcp", 433)]),
    ("sshd", "/usr/sbin/sshd", "root", 3, None, None, "modified", "openssh-server", "1:9.6p1-3ubuntu13.5",
     [("198.51.100.23", 8443, "tcp", 3)]),
    ("miner", "/home/danila/.cache/x/miner", "danila", 57, None, None, "foreign", "", "",
     [("203.0.113.66", 3333, "tcp", 57)]),
]
ORIGIN_RU = {"verified": "из пакета (проверена)", "modified": "из пакета, но изменена", "foreign": "не из пакета",
             "snap": "snap-пакет"}


# сайты (этап 18): имя, основной домен, категория, причина, откуда имя, впервые (с назад), последнее (с назад),
# обращений, отказов, ECH, клиенты [(кто, обращений)], решение оператора (accept/drop), id решения
SITES = [
    ("yandex.ru", "yandex.ru", "normal", "", "tls,dns", 86400 * 5, 40, 1820, 0, False,
     [("/snap/firefox/6738/usr/lib/firefox/firefox", 1500), ("этот компьютер (DNS)", 320)], None, None),
    ("www.google.com", "google.com", "normal", "", "tls,dns", 86400 * 5, 95, 940, 0, False,
     [("/snap/firefox/6738/usr/lib/firefox/firefox", 610), ("10.10.0.15", 330)], None, None),
    ("login.evil-bank.xyz", "evil-bank.xyz", "listed", "в списке «Phishing.Database (активные)»", "tls", 3600, 6,
     7, 7, False, [("10.10.0.22", 7)], None, None),
    ("www.gogle.com", "gogle.com", "suspicious", "похож на google.com (пропущена буква)", "tls,dns", 900, 18, 3, 0,
     False, [("/snap/firefox/6738/usr/lib/firefox/firefox", 3)], None, None),
    ("sberbank-online.xyz", "sberbank-online.xyz", "suspicious", "содержит название sberbank.ru", "tls", 7200, 33,
     2, 2, False, [("10.10.0.31", 2)], "drop", 51),
    ("dns.google", "dns.google", "doh", "известный сервер DNS-over-HTTPS", "tls", 86400, 47, 12, 12, False,
     [("/snap/firefox/6738/usr/lib/firefox/firefox", 12)], None, None),
    ("portal.zavod-rubezh.ru", "zavod-rubezh.ru", "normal", "защищаемое имя организации", "tls,dns", 86400 * 4, 120,
     410, 0, False, [("10.10.0.2", 300), ("10.10.0.15", 90), ("10.10.0.22", 20)], None, None),
    ("vk.com", "vk.com", "normal", "", "tls", 86400 * 2, 260, 85, 0, False, [("10.10.0.2", 85)], None, None),
    ("www.cloudflare.com", "cloudflare.com", "normal", "", "tls", 86400 * 3, 400, 156, 0, True,
     [("/snap/firefox/6738/usr/lib/firefox/firefox", 156)], None, None),
    ("archive.ubuntu.com", "ubuntu.com", "normal", "", "http,dns", 86400 * 6, 1500, 340, 0, False,
     [("/usr/lib/apt/methods/http", 340)], None, None),
]
# адрес назначения → имя сайта (поле site в таблице соединений)
SITE_BY_IP = {"93.184.216.34": "www.gogle.com", "142.250.74.46": "www.google.com", "151.101.130.132": "archive.ubuntu.com",
              "140.82.121.4": "github.com", "185.199.108.153": "raw.githubusercontent.com"}
# события фильтра сайтов: (с назад, kind, направление, вердикт, src, sport, dst, dport, интерфейс, программа, префикс,
# протокол, имя сайта)
DOMAIN_EVENTS = [
    (6, "domain", "forward", "reject", "10.10.0.22", 52114, "203.0.113.77", 443, "enp0s9", "", "сайт: опасный", "tcp",
     "login.evil-bank.xyz"),
    (18, "domask", "connect", "ask", "192.168.56.102", 51744, "93.184.216.34", 443, "enp0s3", "firefox",
     "сайт: запрос", "tcp", "www.gogle.com"),
    (33, "domain", "forward", "reject", "10.10.0.31", 40021, "203.0.113.78", 443, "enp0s9", "", "сайт: подозр.", "tcp",
     "sberbank-online.xyz"),
    (47, "domain", "connect", "reject", "192.168.56.102", 49002, "8.8.8.8", 443, "enp0s3", "firefox", "сайт: DoH",
     "tcp", "dns.google"),
    (140, "domain", "forward", "accept", "10.10.0.15", 53870, "142.250.74.46", 443, "enp0s9", "", "сайт: обучение",
     "tcp", "www.google.com"),
]
SITE_SOURCES = [
    {"id": 1, "name": "OpenPhish (бесплатная лента)", "url": "https://openphish.com/feed.txt", "fmt": "urls",
     "enabled": 1, "builtin": 1, "license": "OpenPhish Community", "age": 3 * 3600, "count": 1840, "status": "ok"},
    {"id": 2, "name": "Phishing.Database (активные)", "fmt": "domains", "enabled": 1, "builtin": 1, "license": "MIT",
     "url": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
     "age": 3 * 3600, "count": 94312, "status": "ok"},
    {"id": 3, "name": "URLhaus — вредоносные сайты", "fmt": "hosts", "enabled": 1, "builtin": 1,
     "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "license": "CC0 / MIT",
     "age": 3 * 3600, "count": 12604, "status": "ok"},
    {"id": 4, "name": "Phishing Army", "url": "https://phishing.army/download/phishing_army_blocklist.txt",
     "fmt": "domains", "enabled": 0, "builtin": 1, "license": "CC BY-NC 4.0", "age": None, "count": 0, "status": ""},
]
SITE_NAME = re.compile(r"^(?!-)[\w-]{1,63}(\.[\w-]{1,63})+$")
CAT_TEXT = {"listed": "опасный", "suspicious": "подозрительный", "doh": "сервер DoH", "exception": "исключение",
            "normal": "обычный"}
VERDICT_TEXT = {"block": "соединение будет сброшено", "allow": "разрешён",
                "allow+log": "режим «Обучение»: пропускается и записывается в журнал",
                "ask": "режим «Интерактивный»: оператор получит запрос"}
MAX_IMPORT = 20 * 1024 * 1024


KIND_WHERE = {"input": "Соединения", "app": "Приложения → Исключения", "domain": "Сайты → Исключения"}
KIND_WHERE_DROP = {"input": "Чёрный список → Порты", "app": "Чёрный список → Приложения",
                   "domain": "Чёрный список → Сайты"}


def dec_object(kind: str, info: dict, title: str = "") -> str:
    """Что разрешено или запрещено решением — коротко (как object_of на службе)."""
    if kind == "input" and info.get("src"):
        return f"{info['src']} → порт {info.get('dport')}/{info.get('proto', 'tcp')}"
    if kind == "app":
        return info.get("path") or info.get("comm") or title
    if kind == "domain":
        return info.get("registrable") or info.get("domain") or title
    return title


def site_parents(name: str) -> list[str]:
    """Имя и его родительские домены: a.b.example.com → [a.b.example.com, b.example.com, example.com]."""
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def site_registrable(name: str) -> str:
    parts = name.split(".")
    n = 3 if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov") else 2
    return ".".join(parts[-n:])


def site_norm(name: str) -> str:
    n = str(name or "").strip().lower()
    n = re.sub(r"^[a-z]+://", "", n).split("/", 1)[0].rstrip(".")
    if not SITE_NAME.match(n):
        raise ApiError(400, "недопустимое имя сайта")
    return n


def site_classify(name: str) -> tuple[str, str, str]:
    """Демо-классификация: (категория, причина, на что похож)."""
    reg = site_registrable(name)
    if reg == "gogle.com":
        return "suspicious", "похож на google.com (пропущена буква)", "google.com"
    if reg == "evil-bank.xyz":
        return "listed", "в списке «Phishing.Database (активные)»", ""
    if reg == "sberbank-online.xyz":
        return "suspicious", "содержит название sberbank.ru", "sberbank.ru"
    return "normal", "", ""


def site_verdict(cat: str, ex: dict | None, dec: str | None, mode: str) -> str:
    """Что делает фильтр (так же, как на службе): исключение → списки и DoH → решение оператора → режим работы."""
    by_mode = {"learning": "allow+log", "interactive": "ask", "strict": "block"}[mode]
    if ex:
        return {"allow": "allow", "deny": "block"}.get(ex["action"]) or by_mode
    if cat in ("listed", "doh"):
        return "block"
    if cat == "suspicious":
        return by_mode if not dec else ("allow" if dec == "accept" else "block")
    return "allow"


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
        self.xdp_on = ["enp0s3"]
        self.cgroup_on = True
        self.app_ex = [{"id": 1, "scope": "folder", "value": "/opt/monitor/", "action": "allow", "who": "dorlov",
                        "created": t - 7200},
                       {"id": 2, "scope": "folder", "value": "/tmp/", "action": "deny", "who": "dorlov",
                        "created": t - 50000}]
        self.prompts_ = [
            {"id": 1, "created": t - 640, "last": t - 6, "hits": 9, "kind": "input",
             "title": "Пустить клиента к службе SSH?",
             "info": {"src": "203.0.113.47", "sport": 51822, "dst": "192.168.56.102", "dport": 22, "proto": "tcp",
                      "hook": "input", "comm": "sshd", "pid": 812, "ifname": "enp0s3", "rule": "input №6"}},
            {"id": 2, "created": t - 9, "last": t - 9, "hits": 1, "kind": "app",
             "title": "/usr/bin/curl (danila) выходит в сеть",
             "info": {"path": "/usr/bin/curl", "comm": "curl", "user": "danila", "uid": 1000, "pid": 5127,
                      "dst": "93.184.216.34", "dport": 443, "proto": "tcp", "sha256": "9c1e7b…d2a04f",
                      "rule": "output №5"}},
            {"id": 3, "created": t - 3600, "last": t - 41, "hits": 2, "kind": "input",
             "title": "Пустить клиента к PostgreSQL?",
             "info": {"src": "10.10.0.31", "sport": 60114, "dst": "192.168.56.102", "dport": 5432, "proto": "tcp",
                      "hook": "input", "comm": "postgres", "ifname": "enp0s9"}}]
        # рассылка ботнета: подбор SSH с разных адресов (id 4–12), для каждого — свой запрос и своё число попыток
        for n, (ip, hits, first, last) in enumerate((
                ("198.51.100.14", 5, 900, 25), ("198.51.100.77", 3, 760, 60), ("203.0.113.101", 12, 1500, 12),
                ("203.0.113.102", 2, 300, 95), ("192.0.2.19", 7, 2100, 33), ("192.0.2.64", 1, 140, 140),
                ("198.18.0.5", 4, 480, 71), ("198.18.0.6", 4, 470, 72), ("203.0.113.230", 15, 3200, 18))):
            self.prompts_.append(
                {"id": 4 + n, "created": t - first, "last": t - last, "hits": hits, "kind": "input",
                 "title": "Пустить клиента к службе SSH?",
                 "info": {"src": ip, "sport": 40000 + n * 713, "dst": "192.168.56.102", "dport": 22, "proto": "tcp",
                          "hook": "input", "comm": "sshd", "pid": 812, "ifname": "enp0s3", "rule": "input №6"}})
        self.prompts_ += [
            {"id": 13, "created": t - 1800, "last": t - 120, "hits": 3, "kind": "app",
             "title": "/usr/bin/python3.12 (danila) выходит в сеть",
             "info": {"path": "/usr/bin/python3.12", "comm": "python3.12", "user": "danila", "uid": 1000, "pid": 6044,
                      "dst": "151.101.0.223", "dport": 443, "proto": "tcp", "rule": "output №5"}},
            {"id": 14, "created": t - 2400, "last": t - 18, "hits": 6, "kind": "domain",
             "title": "/usr/bin/firefox открывает www.gogle.com — похож на google.com (пропущена буква)",
             "info": {"domain": "www.gogle.com", "registrable": "gogle.com",
                      "reason": "похож на google.com (пропущена буква)", "client": "/usr/bin/firefox",
                      "src": "192.168.56.102", "dst": "93.184.216.34", "dport": 443, "proto": "tcp",
                      "hook": "connect", "via": "tls,dns"}},
            {"id": 15, "created": t - 300, "last": t - 47, "hits": 2, "kind": "domain",
             "title": "10.10.0.22 открывает free-vpn-gift.top — содержит слово «free»",
             "info": {"domain": "free-vpn-gift.top", "registrable": "free-vpn-gift.top",
                      "reason": "подозрительное имя", "client": "10.10.0.22", "src": "10.10.0.22",
                      "dst": "203.0.113.90", "dport": 443, "proto": "tcp", "hook": "forward", "via": "tls"}}]
        self.next_prompt = 16
        self.decisions_ = [
            self._dec(11, t - 1700, "dorlov", "Пустить клиента к nginx?", "accept", None, "input",
                      {"src": "198.51.100.140", "dport": 443, "proto": "tcp"}, 8),
            self._dec(12, t - 2000, "dorlov", "Пустить клиента к службе SSH?", "drop", t + 86400 - 2000, "input",
                      {"src": "203.0.113.47", "dst": "192.168.56.102", "dport": 22, "proto": "tcp", "hook": "input"}, 12),
            self._dec(15, t - 2600, "kmarina", "Пустить клиента к службе SSH?", "accept", t + 3000, "input",
                      {"src": "192.168.56.1", "dport": 22, "proto": "tcp"}, 15),
            self._dec(16, t - 3100, "kmarina", "Пустить клиента к PostgreSQL?", "drop", t + 7200, "input",
                      {"src": "10.10.0.77", "dst": "10.10.0.20", "dport": 5432, "proto": "tcp", "hook": "forward"}, 16)]
        self.next_decision = 40
        self.forgotten: set[int] = set()
        # сайты (этап 18)
        self.sites_on, self.noquic, self.nodoh = True, True, False
        self.site_ex = [{"id": 1, "name": "vk.com", "action": "allow", "who": "dorlov", "created": t - 5000},
                        {"id": 2, "name": "casino-bonus.top", "action": "deny", "who": "dorlov", "created": t - 30000}]
        self.site_prot = [{"id": 1, "name": "zavod-rubezh.ru", "who": "dorlov", "created": t - 86400 * 3}]
        self.site_src = [dict(s, updated=t - s["age"] if s["age"] else None) for s in SITE_SOURCES]
        self.site_dec = {s[1]: (s[11], s[12]) for s in SITES if s[11]}      # основной домен → (решение, id)
        self.site_updating = 0.0                                          # время окончания обновления списков
        self.bl = [
            {"net": "198.51.100.0/24", "expires": t + 5400, "hits": 2186644},
            {"net": "203.0.113.47", "expires": t + 80000, "hits": 18422, "who": "dorlov", "created": t - 2000,
             "source": "запрос №12", "reason": "перебор паролей SSH"},
            {"net": "192.0.2.88", "expires": None, "hits": 3210, "who": "kmarina", "created": t - 36000,
             "source": "разрыв соединения", "reason": "tcp 192.0.2.88:61002 → 10.10.0.20:3389"},
            {"net": "203.0.113.9", "expires": t + 540000, "hits": 412, "who": "dorlov", "created": t - 90000,
             "source": "вручную", "reason": "сервер управления майнера (цель nc)"},
            {"net": "198.51.100.71", "expires": t + 6000, "hits": 902114},
            {"net": "2001:db8:4f::/48", "expires": None, "hits": 1077, "who": "kmarina", "created": t - 172800,
             "source": "вручную", "reason": "сканирование портов"},
            {"net": "192.0.2.0/26", "expires": None, "hits": 644},
            {"net": "203.0.113.128/25", "expires": t + 400000, "hits": 5903, "who": "kmarina", "created": t - 4100,
             "source": "вручную", "reason": "источник спама на 25/tcp"}]
        rows = sorted([(r[0], r) for r in EVENTS] + [(r[0], r) for r in DOMAIN_EVENTS], key=lambda x: x[0])
        self.events = [(self._devent if len(r) > 12 else self._event)(1000 - i, t - r[0], r)
                       for i, (_, r) in enumerate(rows)]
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
    def _dec(did: int, created: float, who: str, title: str, verdict: str, expires, kind: str, info: dict,
             prompt: int = 0) -> dict:
        """Решение оператора в форме /api/decisions: вид, подробности, объект и «где видно»."""
        return {"id": did, "created": created, "who": who, "akey": f"{kind}:{did}", "title": title, "verdict": verdict,
                "expires": expires, "kind": kind, "info": info, "object": dec_object(kind, info, title),
                "where": (KIND_WHERE_DROP if verdict == "drop" else KIND_WHERE).get(kind, ""), "prompt": prompt}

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
                "pid": pid or None, "prog": prog or None,
                "site": SITE_BY_IP.get(dst.rsplit(":", 1)[0], "") if hook != "input" else ""}

    @staticmethod
    def _event(eid: int, ts: float, r: tuple) -> dict:
        _, hook, verdict, src, sport, dst, dport, ifname, comm, path, prefix, proto = r
        return {"id": eid, "ts": ts, "kind": "ask" if verdict == "ask" else "log", "hook": hook,
                "verdict": verdict, "prefix": prefix, "family": 6 if ":" in src else 4, "proto": proto,
                "src": src, "sport": sport, "dst": dst, "dport": dport, "ifname": ifname,
                "pid": 800 + eid % 97 if comm else None, "uid": (0 if comm == "sshd" else 1000) if comm else None,
                "comm": comm, "path": path, "domain": ""}

    @staticmethod
    def _devent(eid: int, ts: float, r: tuple) -> dict:
        """Событие фильтра сайтов (kind domain / domask): как _event, плюс имя сайта."""
        _, kind, hook, verdict, src, sport, dst, dport, ifname, comm, prefix, proto, domain = r
        return {"id": eid, "ts": ts, "kind": kind, "hook": hook, "verdict": verdict, "prefix": prefix, "family": 4,
                "proto": proto, "src": src, "sport": sport, "dst": dst, "dport": dport, "ifname": ifname,
                "pid": 3381 if comm else None, "uid": 1000 if comm else None, "comm": comm,
                "path": "/usr/lib/firefox/firefox" if comm else "", "domain": domain}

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
                    "xdp": list(self.xdp_on), "tc": ["enp0s3", "enp0s8", "enp0s9"], "cgroup": ["/sys/fs/cgroup"] if self.cgroup_on else [],
                    "early": self._early(),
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
            "domains": {"enabled": self.sites_on, "seen": 2814 + k // 700, "blocked": 41, "waiting": 1, "quic": 17},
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
                                   age=c["age"] + int(time.time() - self.t0), decision=self._conn_decision(c))
                              for c in self.conns]}

    def _conn_decision(self, c: dict) -> dict | None:
        """Решение оператора, по которому пропущено соединение (разрешение «адрес и порт»), иначе None."""
        src, dst = c["src"].rsplit(":", 1)[0], c["dst"].rsplit(":", 1)[-1]
        t = time.time()
        for d in self.decisions_:
            i = d["info"]
            if (d["kind"] == "input" and d["verdict"] == "accept" and (not d["expires"] or d["expires"] > t)
                    and i.get("src") == src and str(i.get("dport")) == dst):
                return {"id": d["id"], "who": d["who"], "expires": d["expires"], "object": d["object"]}
        return None

    def _resolve(self, path: str, origin: str, pkg: str) -> tuple[str | None, str]:
        ex = {(e["scope"], e["value"]): e["action"] for e in self.app_ex}
        if ("path", path) in ex:
            return ex[("path", path)], "исключение для программы"
        if origin == "modified":
            return "deny", "файл изменён после установки пакета"
        if pkg and origin == "verified" and ("package", pkg) in ex:
            return ex[("package", pkg)], f"исключение для пакета {pkg}"
        folders = sorted((v for s, v in ex if s == "folder" and path.startswith(v)), key=len, reverse=True)
        if folders:
            return ex[("folder", folders[0])], f"исключение для папки {folders[0]}"
        if origin in ("verified", "snap"):
            return "allow", ORIGIN_RU[origin]
        return None, "незнакомая программа — по режиму работы"

    def apps(self) -> dict:
        t = time.time()
        with self.lock:
            out = []
            for i, a in enumerate(APPS):
                dec, did = a[4], a[5]
                if did in self.forgotten:
                    dec, did = None, None              # решение забыли — у программы его больше нет
                trust, why = self._resolve(a[1], a[6], a[7])
                out.append({"path": a[1], "comm": a[0], "users": [a[2]], "first": t - 86400 * 3 - i * 5000,
                            "last": t - 60 - i * 900, "conns": a[3], "denied": a[3] if a[6] == "modified" else 0,
                            "origin": a[6], "origin_text": ORIGIN_RU[a[6]], "pkg": a[7], "ver": a[8],
                            "dests": [{"dst": d, "dport": p, "proto": pr, "n": n} for d, p, pr, n in a[9]],
                            "trust": trust, "trust_why": why, "seeded": None,
                            "rule": f'app path "{a[1]}"' in self.text,
                            "decision": dec, "decision_id": did})
            return {"apps": out, "cgroup": self.cgroup_on, "mode": self.mode,
                    "source": "connect" if self.cgroup_on else "ss",
                    "trusted": {"allow": 2817, "deny": 1} if self.cgroup_on else {},
                    "exceptions": [dict(e) for e in self.app_ex],
                    "modified": sum(a[6] == "modified" for a in APPS)}

    def set_cgroup(self, enabled: bool) -> dict:
        self._need("admin")
        with self.lock:
            if enabled != self.cgroup_on:
                self.cgroup_on = enabled
                self._audit(self.me_login, "фильтр программ (cgroup)",
                            "включён: из пакетов разрешено 2817, запрещено изменённых 1; незнакомые — по режиму "
                            f"работы ({self.mode})" if enabled else "выключен: правила app … не действуют")
            return {"cgroup": self.cgroup_on, "mode": self.mode}

    def app_trust(self, scope: str, value: str, action: str) -> dict:
        self._need("admin")
        if scope not in ("path", "package", "folder") or action not in ("allow", "deny", "ask"):
            raise ApiError(400, "область: path/package/folder, действие: allow/deny/ask")
        if scope == "folder":
            value = value.rstrip("/") + "/"
        with self.lock:
            self.app_ex = [e for e in self.app_ex if (e["scope"], e["value"]) != (scope, value)]
            self.app_ex.append({"id": max([e["id"] for e in self.app_ex] + [0]) + 1, "scope": scope, "value": value,
                                "action": action, "who": self.me_login, "created": time.time()})
            self._audit(self.me_login, "доверие программам: исключение", f"{scope} {value}: {action}")
            return {"scope": scope, "value": value, "action": action}

    def app_trust_del(self, eid: int) -> dict:
        self._need("admin")
        with self.lock:
            e = next((e for e in self.app_ex if e["id"] == int(eid)), None)
            if e is None:
                raise ApiError(400, f"нет исключения {eid}")
            self.app_ex.remove(e)
            self._audit(self.me_login, "доверие программам: исключение удалено", f"{e['scope']} {e['value']}")
            return {"deleted": int(eid)}

    def app_rules(self, items: list) -> dict:
        self._need("admin")
        lines = []
        for it in items:
            if it.get("action") not in ("accept", "drop"):
                raise ApiError(400, "действие: accept или drop")
            lines.append(f'app user "{it["user"]}" {it["action"]}' if it.get("user")
                         else f'app path "{it["path"]}" {it["action"]}')
        if not lines:
            raise ApiError(400, "не выбрано ни одной программы")
        with self.lock:
            text = self.text
            k = text.find("hook output")
            k = text.find("\n", k) + 1 if k >= 0 else len(text)
            new = text[:k] + "".join(f"\t\t{ln}\n" for ln in lines) + text[k:]
        r = self.apply(new, 60, f"правила для программ: {len(lines)}")
        r["lines"] = lines
        return r

    # ---------- сайты (этап 18) ----------
    def _site_tick(self) -> None:
        """Обновление списков «заканчивается» через несколько секунд после запуска."""
        if self.site_updating and time.time() >= self.site_updating:
            self.site_updating = 0.0
            for s in self.site_src:
                if s["enabled"]:
                    s["updated"], s["status"] = time.time(), "ok"

    def _site_exception(self, name: str) -> dict | None:
        ex = {e["name"]: e for e in self.site_ex}
        return next((ex[p] for p in site_parents(name) if p in ex), None)

    def sites(self) -> dict:
        t = time.time()
        with self.lock:
            self._site_tick()
            out = []
            for name, reg, cat, reason, via, first, last, n, denied, ech, clients, _, _ in SITES:
                ex = self._site_exception(name)
                dec = self.site_dec.get(reg)
                shown = "exception" if ex else cat
                out.append({"name": name, "registrable": reg, "cat": shown, "cat_text": CAT_TEXT[shown],
                            "reason": reason, "via": via, "first": t - first, "last": t - last, "n": n,
                            "denied": denied, "ech": ech,
                            "clients": [{"client": c, "n": k, "last": t - last - i * 60}
                                        for i, (c, k) in enumerate(clients)],
                            "verdict": site_verdict(cat, ex, dec[0] if dec else None, self.mode),
                            "decision": dec[0] if dec else None, "decision_id": dec[1] if dec else None,
                            "exception": {"id": ex["id"], "name": ex["name"], "action": ex["action"]} if ex else None})
            srcs = [{k: s[k] for k in ("id", "name", "url", "fmt", "enabled", "builtin", "updated", "count", "status",
                                       "license")} for s in self.site_src]
            upd = [s["updated"] for s in self.site_src if s["updated"]]
            return {"enabled": self.sites_on, "mode": self.mode, "noquic": self.noquic, "nodoh": self.nodoh,
                    "lists": {"total": sum(s["count"] for s in self.site_src if s["enabled"]),
                              "updating": bool(self.site_updating), "updated": max(upd) if upd else None,
                              "sources": srcs},
                    "psl": True, "refs": 10000, "ref_list": {"source": "Tranco", "list_id": "N4J7W", "date": "2026-12-17", "count": 10000, "url": "https://tranco-list.eu/list/N4J7W/10000"}, "doh_hosts": 37,
                    "protect": [dict(p) for p in self.site_prot], "exceptions": [dict(e) for e in self.site_ex],
                    "domains": out, "counters": {"seen": 2814, "blocked": 41, "waiting": 1, "quic": 17},
                    "blocked24h": 36}

    def site_check(self, name: str) -> dict:
        n = site_norm(name)
        cat, reason, ref = site_classify(n)
        with self.lock:
            ex = self._site_exception(n)
            verdict = site_verdict(cat, ex, None, self.mode)
            text = VERDICT_TEXT[verdict] + ("" if self.sites_on else " (сейчас фильтр выключен)")
            shown = "exception" if ex else cat
        return {"name": n, "registrable": site_registrable(n), "cat": shown, "cat_text": CAT_TEXT[shown],
                "reason": reason, "ref": ref, "verdict": verdict, "verdict_text": text,
                "hash": f"{zlib.crc32(n.encode()):08x}" * 2}

    def set_sites(self, enabled: bool) -> dict:
        self._need("admin")
        with self.lock:
            if bool(enabled) != self.sites_on:
                self.sites_on = bool(enabled)
                self._audit(self.me_login, "фильтр сайтов", "включён" if self.sites_on else "выключен")
            return {"enabled": self.sites_on}

    def site_options(self, noquic: bool | None = None, nodoh: bool | None = None) -> dict:
        self._need("admin")
        with self.lock:
            if noquic is not None:
                self.noquic = bool(noquic)
            if nodoh is not None:
                self.nodoh = bool(nodoh)
            self._audit(self.me_login, "фильтр сайтов: параметры", f"запрет QUIC: {self.noquic}, DoH: {self.nodoh}")
            return {"noquic": self.noquic, "nodoh": self.nodoh}

    def site_trust(self, name: str, action: str) -> dict:
        self._need("admin")
        if action not in ("allow", "deny", "ask"):
            raise ApiError(400, "действие: allow, deny или ask")
        n = site_norm(name)
        with self.lock:
            self.site_ex = [e for e in self.site_ex if e["name"] != n]
            self.site_ex.append({"id": max([e["id"] for e in self.site_ex] + [0]) + 1, "name": n, "action": action,
                                 "who": self.me_login, "created": time.time()})
            self._audit(self.me_login, "фильтр сайтов: исключение", f"{n}: {action}")
            return {"name": n, "action": action}

    def site_trust_del(self, eid: int) -> dict:
        self._need("admin")
        with self.lock:
            e = next((e for e in self.site_ex if e["id"] == int(eid)), None)
            if e is None:
                raise ApiError(400, f"нет исключения {eid}")
            self.site_ex.remove(e)
            self._audit(self.me_login, "фильтр сайтов: исключение удалено", e["name"])
            return {"deleted": int(eid)}

    def site_protect(self, name: str) -> dict:
        self._need("admin")
        n = site_norm(name)
        with self.lock:
            if any(p["name"] == n for p in self.site_prot):
                raise ApiError(400, f"{n} уже в списке защищаемых имён")
            self.site_prot.append({"id": max([p["id"] for p in self.site_prot] + [0]) + 1, "name": n,
                                   "who": self.me_login, "created": time.time()})
            self._audit(self.me_login, "фильтр сайтов: защищаемое имя", n)
            return {"name": n}

    def site_protect_del(self, pid: int) -> dict:
        self._need("admin")
        with self.lock:
            p = next((p for p in self.site_prot if p["id"] == int(pid)), None)
            if p is None:
                raise ApiError(400, f"нет защищаемого имени {pid}")
            self.site_prot.remove(p)
            self._audit(self.me_login, "фильтр сайтов: защищаемое имя удалено", p["name"])
            return {"deleted": int(pid)}

    def _site_new(self, name: str, url: str, fmt: str, count: int, status: str, lic: str) -> dict:
        s = {"id": max([s["id"] for s in self.site_src] + [0]) + 1, "name": name, "url": url, "fmt": fmt,
             "enabled": 1, "builtin": 0, "license": lic, "updated": time.time() if status else None, "count": count,
             "status": status}
        self.site_src.append(s)
        return s

    def site_source_add(self, name: str, url: str, fmt: str = "domains") -> dict:
        self._need("admin")
        if not str(name or "").strip():
            raise ApiError(400, "укажите название списка")
        if not re.match(r"^https?://\S+$", url or ""):
            raise ApiError(400, "адрес списка должен начинаться с http:// или https://")
        if fmt not in ("domains", "hosts", "urls"):
            raise ApiError(400, "формат: domains, hosts или urls")
        with self.lock:
            s = self._site_new(str(name).strip()[:100], url, fmt, 0, "", "")
            self._audit(self.me_login, "фильтр сайтов: список добавлен", s["name"])
            return {"id": s["id"]}

    def _site_source(self, sid: int) -> dict:
        s = next((s for s in self.site_src if s["id"] == int(sid)), None)
        if s is None:
            raise ApiError(400, f"нет списка {sid}")
        return s

    def site_source_toggle(self, sid: int, enabled: bool) -> dict:
        self._need("admin")
        with self.lock:
            s = self._site_source(sid)
            s["enabled"] = 1 if enabled else 0
            self._audit(self.me_login, "фильтр сайтов: список", f"{s['name']}: " + ("включён" if enabled else "выключен"))
            return {"id": s["id"], "enabled": s["enabled"]}

    def site_source_del(self, sid: int) -> dict:
        self._need("admin")
        with self.lock:
            s = self._site_source(sid)
            if s["builtin"]:
                raise ApiError(400, "встроенный список удалить нельзя — только выключить")
            self.site_src.remove(s)
            self._audit(self.me_login, "фильтр сайтов: список удалён", s["name"])
            return {"deleted": int(sid)}

    def site_update(self) -> dict:
        self._need("admin")
        with self.lock:
            self._site_tick()
            started = not self.site_updating
            if started:
                self.site_updating = time.time() + 4
                self._audit(self.me_login, "фильтр сайтов: обновление списков", "запущено")
            return {"started": started, "updating": True}

    def site_import(self, name: str, text: str) -> dict:
        self._need("admin")
        if len(text.encode("utf-8")) > MAX_IMPORT:
            raise ApiError(400, "список больше 20 МБ")
        names = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not names:
            raise ApiError(400, "в списке нет ни одного имени")
        with self.lock:
            s = self._site_new(str(name or "Свой список")[:100], "", "domains", len(names), "ok", "свой список")
            self._audit(self.me_login, "фильтр сайтов: свой список", f"{s['name']}: {len(names)} имён")
            return {"id": s["id"], "count": len(names)}

    def prompts(self) -> dict:
        t = time.time()
        with self.lock:
            self.prompts_ = [p for p in self.prompts_ if t - p["last"] < PROMPT_KEEP]
            lst = sorted(self.prompts_, key=lambda p: (-p["last"], -p["id"]))      # последние попытки — первыми
            return {"keep": PROMPT_KEEP, "prompts": [] if self.mode == "strict" else [dict(p) for p in lst]}

    def _all_decisions(self) -> list[dict]:
        """Все действующие решения: принятые в демо, а также решения, привязанные к программам и сайтам из примеров."""
        t = time.time()
        out = [d for d in self.decisions_ if not d["expires"] or d["expires"] > t]
        for k, a in enumerate(APPS):
            if a[5] is not None and a[5] not in self.forgotten:
                out.append(self._dec(a[5], self.t0 - 3600 * (k + 2), "dorlov" if k % 2 else "kmarina",
                                     f"{a[1]} выходит в сеть", a[4], None, "app", {"path": a[1], "comm": a[0]}))
        for k, (reg, (verdict, did)) in enumerate(self.site_dec.items()):
            out.append(self._dec(did, self.t0 - 1800 * (k + 1), "kmarina", f"Сайт {reg}", verdict, None, "domain",
                                 {"domain": reg, "registrable": reg}))
        return sorted(out, key=lambda d: d["id"])

    def decisions(self, kind: str = "", verdict: str = "") -> dict:
        with self.lock:
            return {"decisions": [dict(d) for d in self._all_decisions()
                                  if (not kind or d["kind"] == kind) and (not verdict or d["verdict"] == verdict)]}

    def blacklist(self) -> dict:
        with self.lock:
            denied = [dict(d) for d in self._all_decisions() if d["verdict"] == "drop"]
            ports, apps, sites = [], [], []
            for d in denied:
                i = d["info"]
                if d["kind"] == "input":
                    ports.append(dict(d, device=i.get("src", ""), port=i.get("dport"), proto=i.get("proto", "tcp"),
                                      target=i.get("dst", ""), hook=i.get("hook", "input")))
                elif d["kind"] == "app":
                    apps.append({"src": "operator", "id": d["id"], "object": d["object"], "scope": "path",
                                 "user": i.get("user", ""), "who": d["who"], "created": d["created"],
                                 "expires": d["expires"], "prompt": d["prompt"] or None})
                elif d["kind"] == "domain":
                    sites.append({"src": "operator", "id": d["id"], "object": d["object"], "who": d["who"],
                                  "created": d["created"], "expires": d["expires"], "prompt": d["prompt"] or None})
            apps += [{"src": "admin", "id": e["id"], "object": e["value"], "scope": e["scope"], "user": "",
                      "who": e["who"], "created": e["created"], "expires": None, "prompt": None}
                     for e in self.app_ex if e["action"] == "deny"]
            sites += [{"src": "admin", "id": e["id"], "object": e["name"], "who": e["who"], "created": e["created"],
                       "expires": None, "prompt": None} for e in self.site_ex if e["action"] == "deny"]
            return {"items": [dict(i) for i in self.bl], "ports": ports, "apps": apps, "sites": sites,
                    "denied": denied}

    def journal(self, kind: str | None = None, verdict: str | None = None, q: str | None = None,
                hook: str | None = None, limit: int = 200, after: int = 0) -> dict:
        with self.lock:
            self._grow()
            ev = [e for e in self.events if e["id"] > after]
        if kind in ("domain", "domask"):
            ev = [e for e in ev if e["kind"] == kind]
        elif kind:                                         # «log» и «ask» не содержат событий фильтра сайтов
            ev = [e for e in ev if e["kind"] not in ("domain", "domask")]
        if kind == "ask":
            ev = [e for e in ev if e["kind"] == "ask"]
        if verdict:
            ev = [e for e in ev if e["verdict"] == verdict]
        if hook:
            ev = [e for e in ev if e["hook"] == hook]
        if q:
            q = q.lower()
            ev = [e for e in ev if q in " ".join(str(e[k]) for k in ("src", "dst", "sport", "dport", "comm", "path",
                                                                     "prefix", "domain")).lower()]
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

    def _early(self) -> dict:
        return {"ifaces": [{"name": n, "on": n in self.xdp_on, "mode": "driver" if n in self.xdp_on else None}
                           for n in ("enp0s3", "enp0s8", "enp0s9")],
                "syn_rate": 200, "syn_burst": 400, "drop_bad": True,
                "drop_syn": 2241905, "drop_bl": 2186644, "drop_bad_n": 86}

    def set_xdp(self, iface: str, enabled: bool) -> dict:
        self._need("admin")
        with self.lock:
            if iface not in ("enp0s3", "enp0s8", "enp0s9"):
                raise ApiError(400, f"интерфейс «{iface}» не найден среди интерфейсов «Рубежа»")
            if enabled and iface not in self.xdp_on:
                self.xdp_on.append(iface)
                self._audit(self.me_login, "ранний отсев (XDP)", f"{iface}: включён, режим в драйвере")
            elif not enabled and iface in self.xdp_on:
                self.xdp_on.remove(iface)
                self._audit(self.me_login, "ранний отсев (XDP)", f"{iface}: выключен")
            return self._early()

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
                        self.bl.insert(0, {"net": victim, "expires": None, "hits": 0, "who": self.me_login,
                                           "created": time.time(), "source": "разрыв соединения",
                                           "reason": f"{proto} {src} → {dst}"})
                    self._audit(self.me_login, "разрыв соединения", f"{proto} {src} → {dst}"
                                + (f"; {victim} в чёрный список" if block else ""))
                    return {"killed": 1, "blocked": victim if block else None}
        raise ApiError(400, "соединение не найдено (уже закрыто?)")

    def decide(self, pid: int, action: str, duration: float | None = None, blacklist: bool = False) -> dict:
        self._need("operator")
        if action not in ("allow", "deny"):
            raise ApiError(400, "решение: allow или deny")
        with self.lock:
            p = next((p for p in self.prompts_ if p["id"] == int(pid)), None)
            if p is None:
                raise ApiError(400, f"запрос {pid} уже решён")
            if blacklist and (action != "deny" or p["kind"] != "input"):
                raise ApiError(400, "в чёрный список вносится только адрес источника запрещённого входящего запроса")
            if duration is None:
                duration = 60 if action == "allow" else 0
            verdict = "accept" if action == "allow" else "drop"
            exp = time.time() + duration if duration else None
            self.prompts_.remove(p)
            d = self._dec(self.next_decision, time.time(), self.me_login, p["title"], verdict, exp, p["kind"],
                          dict(p["info"]), int(pid))
            self.decisions_ = [x for x in self.decisions_ if (x["kind"], x["object"]) != (d["kind"], d["object"])]
            self.decisions_.append(d)
            self.next_decision += 1
            self._audit(self.me_login, "решение по запросу", f"{p['title']}: {verdict}"
                        + (f" на {duration:g} с" if duration else " бессрочно"))
            res = {"prompt": int(pid), "verdict": verdict, "expires": exp, "kind": d["kind"], "where": d["where"],
                   "blacklisted": None}
            if blacklist:
                net = str(ipaddress.ip_network(p["info"]["src"], strict=False))
                self._bl_put(net, duration, p["title"], f"запрос №{pid}")
                res["blacklisted"], res["where"] = net, "Чёрный список → Адреса"
            return res

    def decide_many(self, ids, action: str, duration: float | None = None, blacklist: bool = False) -> dict:
        """Одно решение для нескольких запросов; ошибка по одному не мешает остальным (поле errors)."""
        self._need("operator")
        if action not in ("allow", "deny"):
            raise ApiError(400, "решение: allow или deny")
        done, errors = [], []
        for pid in dict.fromkeys(int(i) for i in ids):
            try:
                done.append(self.decide(pid, action, duration, blacklist))
            except ApiError as e:
                errors.append({"id": pid, "error": e.message})
        return {"done": done, "errors": errors}

    def _bl_put(self, net: str, ttl: float, reason: str, source: str) -> None:
        """Запись чёрного списка с автором, временем и источником (вызывать под self.lock)."""
        self.bl = [i for i in self.bl if str(ipaddress.ip_network(i["net"], strict=False)) != net]
        self.bl.insert(0, {"net": net, "expires": time.time() + ttl if ttl else None, "hits": 0,
                           "who": self.me_login, "created": time.time(), "source": source, "reason": reason})
        self._audit(self.me_login, "чёрный список: добавлен", f"{net}" + (f" на {ttl:g} с" if ttl else " бессрочно")
                    + (f" — {reason}" if reason else ""))

    def forget(self, did: int) -> dict:
        self._need("operator")
        with self.lock:
            d = next((d for d in self.decisions_ if d["id"] == int(did)), None)
            if d is not None:
                self.decisions_.remove(d)
            elif any(i == int(did) for _, i in self.site_dec.values()):
                key = next(k for k, (_, i) in self.site_dec.items() if i == int(did))
                del self.site_dec[key]                    # решение по сайту: оно привязано к основному домену
                d = {"title": f"сайт {key}"}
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
            self._bl_put(str(n), ttl, reason, "вручную")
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

"""Конструктор правил (этапы 12–13): поля формы → строки .rbz и вставка в текст правил.

Общий для настольного приложения и веб-интерфейса (служба: POST /api/rules/build). Без Qt.
Адрес: IP, подсеть (192.168.0.0/24), диапазон через дефис (10.0.0.10-10.0.0.50 — раскладывается на точные
подсети), доменное имя (ru.wikipedia.org — заменяется адресами на момент создания правила).
Порт: номер, диапазон (8000-8080), имя службы (ssh = 22).
"""
from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from dataclasses import asdict, dataclass, fields

HOOKS = (("input", "Входящий (input) — к этому узлу"),
         ("forward", "Транзитный (forward) — через этот узел"),
         ("output", "Исходящий (output) — от этого узла"),
         ("ingress", "Ранний отсев (XDP) — до обработки пакета ядром"))
# ранний отсев (этап 16): в XDP допустимы только два вида правил — оба отбрасывают
EARLY_KINDS = (("block", "Заблокировать адреса источника"),
               ("synlimit", "Ограничить SYN с одного адреса (защита от SYN-флуда)"))
EARLY_CHAIN = "early"


def chain_name(hook: str) -> str:
    """Имя новой цепочки для точки перехвата (ранний отсев — early, остальные — как hook)."""
    return EARLY_CHAIN if hook == "ingress" else hook
PROTOS = (("any", "Любой"), ("tcp", "TCP"), ("udp", "UDP"), ("tcp+udp", "TCP и UDP"), ("icmp", "ICMP"))
VERDICTS = (("drop", "Запретить (молча отбросить)"), ("reject", "Отклонить (ответить отказом)"),
            ("accept", "Разрешить"), ("ask", "Спросить оператора"))
WHERE = (("top", "В начало цепочки — действует сразу, и на уже открытые соединения"),
         ("after_est", "После «ct state established» — только на новые соединения"),
         ("end", "В конец цепочки (перед итоговым запретом)"))

# Распространённые службы → порт (имя можно писать вместо номера; остальное — по /etc/services)
SERVICES = {
    "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "dns": 53, "domain": 53, "dhcp": 67, "tftp": 69,
    "http": 80, "kerberos": 88, "pop3": 110, "ntp": 123, "netbios": 139, "imap": 143, "snmp": 161, "ldap": 389,
    "https": 443, "smb": 445, "smtps": 465, "syslog": 514, "submission": 587, "ldaps": 636, "imaps": 993,
    "pop3s": 995, "mssql": 1433, "openvpn": 1194, "wazuh": 1514, "nfs": 2049, "mysql": 3306, "rdp": 3389,
    "postgresql": 5432, "postgres": 5432, "vnc": 5900, "redis": 6379, "http-alt": 8080, "wireguard": 51820,
}

FIELDS = ("hook", "proto", "saddr", "daddr", "sport", "dport", "iif", "oif", "new_only", "verdict", "log",
          "log_prefix", "comment", "where", "early_kind", "syn_rate", "syn_burst")

_IFNAME = re.compile(r"^[A-Za-z0-9_.:@+-]{1,15}$")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class SpecError(ValueError):
    pass


class DuplicateRule(ValueError):
    def __init__(self, line: int, text: str):
        super().__init__(f"такое правило уже есть в цепочке (строка {line}): {text}")
        self.line = line


@dataclass
class RuleSpec:
    hook: str = "input"
    proto: str = "any"
    saddr: str = ""
    daddr: str = ""
    sport: str = ""
    dport: str = ""
    iif: str = ""
    oif: str = ""
    new_only: bool = False
    verdict: str = "drop"
    log: bool = False
    log_prefix: str = ""
    comment: str = ""
    where: str = "top"
    early_kind: str = "block"           # ранний отсев: block — адреса источника, synlimit — предел SYN
    syn_rate: str = "200"
    syn_burst: str = "400"

    @classmethod
    def from_dict(cls, d: dict) -> "RuleSpec":
        s = cls()
        for f in fields(cls):
            if f.name in d and d[f.name] is not None:
                v = d[f.name]
                setattr(s, f.name, bool(v) if f.type in ("bool", bool) else str(v))
        return s

    def to_dict(self) -> dict:
        return asdict(self)


# ---------- адреса ----------
def _items(text: str) -> list[str]:
    return [x for x in re.split(r"[\s,;]+", str(text).strip()) if x]


def is_domain(x: str) -> bool:
    try:
        a = x.rstrip(".").encode("idna").decode().lower()
    except UnicodeError:
        return False
    parts = a.split(".")
    return len(parts) >= 2 and len(a) <= 253 and all(_LABEL.match(p) for p in parts) and not parts[-1].isdigit()


def _addr_item(x: str) -> tuple[str, object]:
    """('net', [сети]) | ('domain', имя). Ошибка — SpecError."""
    try:
        return "net", [ipaddress.ip_network(x, strict=False)]
    except ValueError:
        pass
    if "-" in x and x.count("-") == 1 and not is_domain(x):
        a, b = x.split("-")
        try:
            lo, hi = ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())
        except ValueError:
            raise SpecError(f"«{x}» — диапазон задаётся двумя адресами через «-»") from None
        if lo.version != hi.version:
            raise SpecError(f"«{x}» — начало и конец диапазона разных семейств")
        if lo > hi:
            raise SpecError(f"«{x}» — начало диапазона больше конца")
        return "net", list(ipaddress.summarize_address_range(lo, hi))
    if is_domain(x):
        return "domain", x.rstrip(".").lower()
    raise SpecError(f"«{x}» — не адрес, не подсеть, не диапазон и не доменное имя")


def domains_of(s: RuleSpec) -> list[str]:
    out = []
    for f in ("saddr", "daddr"):
        for x in _items(getattr(s, f)):
            try:
                kind, v = _addr_item(x)
            except SpecError:
                continue
            if kind == "domain" and v not in out:
                out.append(v)
    return out


_DNS_CACHE: dict[str, tuple[float, list[str]]] = {}
_DNS_LOCK = threading.Lock()


def resolve(name: str, ttl: float = 60.0) -> list[str]:
    """Адреса домена (IPv4, затем IPv6); пусто — не найден. Кэш на ttl секунд."""
    t = time.monotonic()
    with _DNS_LOCK:
        hit = _DNS_CACHE.get(name)
        if hit and t - hit[0] < ttl:
            return hit[1]
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        addrs = sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, ipaddress.ip_address(a)))
    except (socket.gaierror, UnicodeError, OSError):
        addrs = []
    with _DNS_LOCK:
        _DNS_CACHE[name] = (t, addrs)
    return addrs


def resolve_all(names: list[str]) -> dict[str, list[str]]:
    return {n: resolve(n) for n in names}


def parse_addrs(text: str, dns: dict[str, list[str]] | None = None) -> tuple[list, list[str]]:
    """Сети поля и примечания (домен → адреса, диапазон → подсети). Домен без dns — SpecError."""
    nets, notes = [], []
    for x in _items(text):
        kind, v = _addr_item(x)
        if kind == "net":
            if len(v) > 1:
                notes.append(f"{x} → {', '.join(_fmt(n) for n in v)}")
            nets.extend(v)
            continue
        if dns is None or v not in dns:
            raise SpecError(f"адреса домена «{v}» ещё не определены")
        if not dns[v]:
            raise SpecError(f"не удалось определить адреса «{v}» (нет такого домена или нет DNS)")
        notes.append(f"{v} → {', '.join(dns[v])}")
        nets.extend(ipaddress.ip_network(a) for a in dns[v])
    return nets, notes


def _fmt(n) -> str:
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)


# ---------- порты ----------
def port_of(name: str) -> int:
    n = name.lower()
    if n in SERVICES:
        return SERVICES[n]
    try:
        return socket.getservbyname(n)
    except OSError:
        raise SpecError(f"«{name}» — неизвестное имя службы") from None


def parse_ports(text: str) -> tuple[list[str], list[str]]:
    """«80, 443, 8000-8080, ssh» → элементы и примечания (ssh → 22)."""
    out, notes = [], []
    for x in _items(text):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", x)
        if not m:
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", x):
                p = port_of(x)
                notes.append(f"{x} → {p}")
                out.append(str(p))
                continue
            raise SpecError(f"«{x}» — не порт: нужен номер 1–65535, диапазон через «-» или имя службы")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535):
            raise SpecError(f"порт {x}: допустимо 1–65535")
        if lo > hi:
            raise SpecError(f"диапазон {x}: начало больше конца")
        out.append(str(lo) if lo == hi else f"{lo}-{hi}")
    return out, notes


def _set(items: list[str]) -> str:
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


# ---------- проверка и сборка ----------
def validate(s: RuleSpec, dns: dict[str, list[str]] | None = None) -> dict[str, str]:
    """Ошибки по полям: {имя поля: текст}. dns=None — домены проверяются только по написанию."""
    err: dict[str, str] = {}
    for f, opts in (("hook", HOOKS), ("proto", PROTOS), ("verdict", VERDICTS), ("where", WHERE)):
        if getattr(s, f) not in dict(opts):
            err[f] = "недопустимое значение: " + ", ".join(dict(opts))
    if err:
        return err
    if s.hook == "ingress":
        return _validate_early(s, dns)
    nets = {}
    for f in ("saddr", "daddr"):
        try:
            if dns is None:                          # без DNS: семейства сверяются, если доменов нет
                items = [_addr_item(x) for x in _items(getattr(s, f))]
                nets[f] = None if any(k == "domain" for k, _ in items) else [n for _, v in items for n in v]
            else:
                nets[f] = parse_addrs(getattr(s, f), dns)[0]
        except SpecError as e:
            err[f] = str(e)
    if not err and nets.get("saddr") and nets.get("daddr"):
        if not {n.version for n in nets["saddr"]} & {n.version for n in nets["daddr"]}:
            err["daddr"] = "у источника и назначения нет адресов одного семейства (IPv4 / IPv6)"
    for f in ("sport", "dport"):
        try:
            if parse_ports(getattr(s, f))[0] and s.proto not in ("tcp", "udp", "tcp+udp"):
                err[f] = "порты есть только у TCP и UDP — выберите протокол"
        except SpecError as e:
            err[f] = str(e)
    for f, allowed in (("iif", ("input", "forward")), ("oif", ("forward", "output"))):
        v = getattr(s, f).strip()
        if v and not _IFNAME.match(v):
            err[f] = "имя интерфейса: до 15 латинских букв, цифр, . _ - :"
        elif v and s.hook not in allowed:
            err[f] = ("входной интерфейс" if f == "iif" else "выходной интерфейс") + \
                     f" не применим к цепочке {s.hook}"
    if s.verdict == "ask" and s.hook == "output":
        err["verdict"] = "«Спросить» — только во входящей и транзитной цепочках (для исходящих — правила по программам)"
    if s.log and ('"' in s.log_prefix or len(s.log_prefix) > 32 or any(ord(c) < 32 for c in s.log_prefix)):
        err["log_prefix"] = "метка журнала: до 32 символов, без кавычек"
    if any(ord(c) < 32 and c != "\t" for c in s.comment):
        err["comment"] = "комментарий — одной строкой"
    if not err and not any((s.saddr.strip(), s.daddr.strip(), s.sport.strip(), s.dport.strip(), s.iif.strip(),
                            s.oif.strip(), s.proto != "any")):
        err["proto"] = "укажите хотя бы одно условие: иначе правило подействует на весь трафик цепочки"
    return err


def _validate_early(s: RuleSpec, dns: dict[str, list[str]] | None) -> dict[str, str]:
    """Ранний отсев (XDP): «ip|ip6 saddr … drop» или «tcp flags syn limit rate over N/second burst B per saddr drop».
    Остальные поля к XDP не применяются (нет порта назначения, журнала, состояния соединения)."""
    err: dict[str, str] = {}
    if s.early_kind not in dict(EARLY_KINDS):
        return {"early_kind": "недопустимое значение: " + ", ".join(dict(EARLY_KINDS))}
    if s.early_kind == "block":
        if not s.saddr.strip():
            err["saddr"] = "укажите адреса источника, которые отбрасывать"
        else:
            try:
                if dns is None:
                    [_addr_item(x) for x in _items(s.saddr)]
                else:
                    parse_addrs(s.saddr, dns)
            except SpecError as e:
                err["saddr"] = str(e)
    else:
        for f, lo, hi, name in (("syn_rate", 1, 10_000_000, "предел"), ("syn_burst", 1, 10_000_000, "запас")):
            v = str(getattr(s, f)).strip()
            if not v.isdigit() or not lo <= int(v) <= hi:
                err[f] = f"{name}: целое число от {lo} до {hi:,}".replace(",", " ")
        if not err and int(s.syn_burst) < int(s.syn_rate):
            err["syn_burst"] = "запас не меньше предела (сколько SYN пропустить разом, прежде чем ограничивать)"
    if any(ord(c) < 32 and c != "\t" for c in s.comment):
        err["comment"] = "комментарий — одной строкой"
    return err


def notes_of(s: RuleSpec, dns: dict[str, list[str]] | None = None) -> list[str]:
    out = []
    for f in ("saddr", "daddr"):
        try:
            out += parse_addrs(getattr(s, f), dns)[1]
        except SpecError:
            pass
    for f in ("sport", "dport"):
        try:
            out += parse_ports(getattr(s, f))[1]
        except SpecError:
            pass
    return out


def build_rules(s: RuleSpec, dns: dict[str, list[str]] | None = None) -> list[str]:
    """Строки правил .rbz. Несколько строк — для «TCP и UDP» и когда адреса есть в IPv4 и IPv6."""
    err = validate(s, dns if dns is not None else {})
    if err:
        raise SpecError("; ".join(err.values()))
    if s.hook == "ingress":
        return _build_early(s, dns or {})
    src = list(ipaddress.collapse_addresses([n for n in parse_addrs(s.saddr, dns or {})[0] if n.version == 4])) + \
        list(ipaddress.collapse_addresses([n for n in parse_addrs(s.saddr, dns or {})[0] if n.version == 6]))
    dst = list(ipaddress.collapse_addresses([n for n in parse_addrs(s.daddr, dns or {})[0] if n.version == 4])) + \
        list(ipaddress.collapse_addresses([n for n in parse_addrs(s.daddr, dns or {})[0] if n.version == 6]))
    fams = sorted({n.version for n in src + dst}) or [0]
    sp, dp = parse_ports(s.sport)[0], parse_ports(s.dport)[0]
    tail = (["ct state new"] if s.new_only else []) + \
        ([f'log prefix "{s.log_prefix}"' if s.log_prefix else "log"] if s.log else []) + [s.verdict]
    comment = f"   # {s.comment.strip()}" if s.comment.strip() else ""
    out = []
    for fam in fams:
        sf = [_fmt(n) for n in src if n.version == fam]
        df = [_fmt(n) for n in dst if n.version == fam]
        if (src and not sf) or (dst and not df):
            continue
        ip = "ip6" if fam == 6 else "ip"
        head = ([f'iif "{s.iif.strip()}"'] if s.iif.strip() else []) + \
               ([f'oif "{s.oif.strip()}"'] if s.oif.strip() else []) + \
               ([f"{ip} saddr {_set(sf)}"] if sf else []) + ([f"{ip} daddr {_set(df)}"] if df else [])

        def l4(proto: str) -> list[str]:
            if not sp and not dp:
                return [f"meta l4proto {proto}"]
            return ([f"{proto} sport {_set(sp)}"] if sp else []) + ([f"{proto} dport {_set(dp)}"] if dp else [])

        if s.proto in ("tcp", "udp"):
            bodies = [l4(s.proto)]
        elif s.proto == "tcp+udp":
            bodies = [l4("tcp"), l4("udp")]
        elif s.proto == "icmp":
            bodies = [["meta l4proto icmpv6" if fam == 6 else "ip protocol icmp"]] if fam else \
                     [["ip protocol icmp"], ["meta l4proto icmpv6"]]
        else:
            bodies = [[]]
        out += [" ".join(head + b + tail) + comment for b in bodies]
    return out


def _build_early(s: RuleSpec, dns: dict[str, list[str]]) -> list[str]:
    comment = f"   # {s.comment.strip()}" if s.comment.strip() else ""
    if s.early_kind == "synlimit":
        return [f"tcp flags syn limit rate over {int(s.syn_rate)}/second burst {int(s.syn_burst)} packets "
                f"per saddr drop{comment}"]
    nets = parse_addrs(s.saddr, dns)[0]
    out = []
    for fam, ip in ((4, "ip"), (6, "ip6")):
        part = list(ipaddress.collapse_addresses([n for n in nets if n.version == fam]))
        if part:
            out.append(f"{ip} saddr {_set([_fmt(n) for n in part])} drop{comment}")
    return out


_SYN_LIMIT = re.compile(r"^tcp\s+flags\s+syn\s+limit\b")


# ---------- вставка в текст ----------
def _code(line: str) -> str:
    """Строка без комментария (# вне кавычек)."""
    q = False
    for i, ch in enumerate(line):
        if ch == '"':
            q = not q
        elif ch == "#" and not q:
            return line[:i]
    return line


def _norm(line: str) -> str:
    return " ".join(_code(line).split())


def _braces(line: str) -> int:
    c = re.sub(r'"[^"]*"', "", _code(line))
    return c.count("{") - c.count("}")


_CATCH_ALL = re.compile(r'^(?:(?:log(?:\s+prefix\s+"[^"]*")?|counter)\s+)*(?:accept|drop|reject|(?:jump|goto)\s+\S+)$')


def find_chain(lines: list[str], hook: str) -> tuple[int, int, int] | None:
    """(строка заголовка chain, строка с «hook …», строка закрывающей скобки) базовой цепочки hook."""
    i = 0
    while i < len(lines):
        if re.match(r"^\s*chain\s+\S+\s*\{", _code(lines[i])):
            depth, j, hook_line = 0, i, None
            while j < len(lines):
                if hook_line is None and re.search(rf"\bhook\s+{hook}\b", _code(lines[j])):
                    hook_line = j
                depth += _braces(lines[j])
                if depth <= 0:
                    break
                j += 1
            if hook_line is not None:
                return i, hook_line, j
            i = j + 1
            continue
        i += 1
    return None


def _indent(lines: list[str], a: int, b: int, header: int) -> str:
    for k in range(a, b):
        c = _code(lines[k]).strip()
        if c and "hook" not in c and not c.startswith("type"):
            return lines[k][:len(lines[k]) - len(lines[k].lstrip())]
    return lines[header][:len(lines[header]) - len(lines[header].lstrip())] + "\t"


def insert_rule(text: str, hook: str, rules: list[str], where: str = "top") -> tuple[str, int]:
    """Вставить строки правил в базовую цепочку hook. Нет такой цепочки — создать (policy accept) в первой
    таблице (нет таблицы — создать «table inet rubezh»). Строки, которые в цепочке уже есть, пропускаются;
    если есть все — DuplicateRule. Возврат: новый текст и номер (с 1) первой вставленной строки."""
    lines = text.split("\n")
    found = find_chain(lines, hook)
    name = chain_name(hook)
    head_line = ("type filter hook ingress priority -100;" if hook == "ingress"
                 else f"type filter hook {hook} priority 0; policy accept;")
    if found is None:
        tbl = next((i for i, ln in enumerate(lines) if re.match(r"^\s*table\s+\S+\s+\S+\s*\{", _code(ln))), None)
        if tbl is None:
            block = ["table inet rubezh {", f"\tchain {name} {{", f"\t\t{head_line}"] + \
                    [f"\t\t{r}" for r in rules] + ["\t}", "}"]
            pre = lines if text.strip() else []
            if pre and pre[-1].strip():
                pre = pre + [""]
            return "\n".join(pre + block) + "\n", len(pre) + 4
        depth, end = 0, tbl
        for j in range(tbl, len(lines)):
            depth += _braces(lines[j])
            if depth <= 0:
                end = j
                break
        ind = lines[tbl][:len(lines[tbl]) - len(lines[tbl].lstrip())] + "\t"
        block = ([""] if lines[end - 1].strip() else []) + [f"{ind}chain {name} {{", f"{ind}\t{head_line}"] + \
                [f"{ind}\t{r}" for r in rules] + [f"{ind}}}"]
        out = lines[:end] + block + lines[end:]
        return "\n".join(out), end + len(block) - len(rules)
    head, hook_line, end = found
    have = {_norm(lines[k]): k + 1 for k in range(hook_line + 1, end)}
    new = [r for r in rules if _norm(r) not in have]
    if not new:
        raise DuplicateRule(have[_norm(rules[0])], rules[0])
    ind = _indent(lines, hook_line + 1, end, head)
    if hook == "ingress" and len(new) == 1 and _SYN_LIMIT.match(_norm(new[0])):
        # предел SYN в раннем отсеве может быть только один — прежний заменяется
        old = next((k for k in range(hook_line + 1, end) if _SYN_LIMIT.match(_norm(lines[k]))), None)
        if old is not None:
            lines[old] = ind + new[0]
            return "\n".join(lines), old + 1
    pos = hook_line + 1
    if where == "after_est":
        for k in range(hook_line + 1, end):
            c = _code(lines[k])
            if re.search(r"\bct\s+state\b", c) and "established" in c and re.search(r"\baccept\b", c):
                pos = k + 1
                break
    elif where == "end":
        pos = end
        k = end - 1
        while k > hook_line and not _code(lines[k]).strip():
            k -= 1
        if k > hook_line and _CATCH_ALL.match(_code(lines[k]).strip()):
            pos = k
    out = lines[:pos] + [ind + r for r in new] + lines[pos:]
    return "\n".join(out), pos + 1


def build_and_insert(spec: RuleSpec, text: str | None = None, resolver=resolve_all) -> dict:
    """Всё за один вызов (служба, /api/rules/build): домены → адреса, проверка, строки, вставка в text.
    Ответ: errors, notes, lines, а при text — text и line (или errors["duplicate"])."""
    dns = resolver(domains_of(spec))
    errs = validate(spec, dns)
    out: dict = {"errors": errs, "notes": [], "lines": [], "dns": dns}
    if errs:
        return out
    out["notes"] = notes_of(spec, dns)
    out["lines"] = build_rules(spec, dns)
    if text is not None:
        try:
            out["text"], out["line"] = insert_rule(text, spec.hook, out["lines"], spec.where)
        except DuplicateRule as e:
            out["errors"] = {"duplicate": str(e)}
            out["duplicate_line"] = e.line
    return out


def spec_from_conn(c: dict) -> RuleSpec:
    """Заготовка правила по строке раздела «Соединения»: запрет этого направления к удалённой стороне."""
    def host(hp: str) -> tuple[str, str]:
        if hp.startswith("["):
            a, _, p = hp[1:].partition("]:")
            return a, p
        a, _, p = hp.rpartition(":")
        return (a, p) if a and ":" not in a else (hp, "")
    hook = {"connect": "output"}.get(c.get("hook"), c.get("hook") or "input")
    proto = c.get("proto") if c.get("proto") in ("tcp", "udp") else ("icmp" if "icmp" in str(c.get("proto")) else "any")
    sa, _ = host(str(c.get("src") or ""))
    da, dp = host(str(c.get("dst") or ""))
    s = RuleSpec(hook=hook, proto=proto, verdict="drop", where="top", log=True, log_prefix="блок")
    if hook == "input":
        s.saddr = sa
    elif hook == "output":
        s.daddr = da
    else:
        s.saddr, s.daddr = sa, da
    if proto in ("tcp", "udp") and dp.isdigit():
        s.dport = dp
    return s

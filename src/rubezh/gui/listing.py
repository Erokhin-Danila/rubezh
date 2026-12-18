"""Разбор листинга правил службы (текст с handle и счётчиками) в цепочки и правила — для вида «Структура».
Порт parseListing/parseRule из web/app.js. Без Qt."""
from __future__ import annotations

import re

RULE_KEYS = {"iifname", "oifname", "iif", "oif", "ip", "ip6", "tcp", "udp", "icmp", "icmpv6", "ct", "meta", "limit",
             "app", "ether", "vlan", "sctp", "fib", "socket", "log", "mark", "meter", "frag"}
VERBS = {"accept", "drop", "reject", "ask", "jump", "goto", "return", "continue"}


def split_top(s: str) -> list[str]:
    """Слова строки; пробелы внутри {…} и кавычек не разделяют."""
    out, cur, depth, quoted, i = [], "", 0, False, 0
    while i < len(s):
        c = s[i]
        if quoted:
            cur += c
            if c == "\\" and i + 1 < len(s):
                i += 1
                cur += s[i]
            elif c == '"':
                quoted = False
        elif c == '"':
            quoted = True
            cur += c
        else:
            if c == "{":
                depth += 1
            elif c == "}":
                depth = max(0, depth - 1)
            if c.isspace() and depth == 0:
                if cur:
                    out.append(cur)
                    cur = ""
            else:
                cur += c
        i += 1
    if cur:
        out.append(cur)
    return out


def parse_rule(line: str) -> dict:
    s, handle, comment, pkts, nbytes = line, None, "", None, None
    m = re.search(r"#\s*handle\s+(\d+)\s*$", s)
    if m:
        handle, s = m.group(1), s[:m.start()].strip()
    m = re.search(r"#\s*пакетов\s+(\d+),\s*байт\s+(\d+)\s*$", s)
    if m:
        pkts, nbytes, s = int(m.group(1)), int(m.group(2)), s[:m.start()].strip()
    else:
        m = re.search(r"#\s*XDP\s*$", s)
        if m:
            comment, s = "ранний отсев (XDP)", s[:m.start()].strip()
    m = re.search(r'\bcomment\s+"((?:[^"\\]|\\.)*)"', s)
    if m:
        comment = re.sub(r"\\(.)", r"\1", m.group(1))
        s = s.replace(m.group(0), " ", 1).strip()
    m = re.search(r"\bcounter\s+packets\s+(\d+)\s+bytes\s+(\d+)", s)
    if m:
        pkts, nbytes = int(m.group(1)), int(m.group(2))
        s = s.replace(m.group(0), " ", 1).strip()
    else:
        s = re.sub(r"\bcounter\b", " ", s, count=1).strip()
    tok = split_top(s)
    vi = -1
    for i, t in enumerate(tok):
        if t in VERBS:
            vi = i
    verb = tok[vi] if vi >= 0 else None
    target = tok[vi + 1] if verb in ("jump", "goto") and vi + 1 < len(tok) else ""
    rest = " ".join(tok[vi + (2 if target else 1):]) if vi >= 0 else ""
    chips: list[str] = []
    for t in (tok[:vi] if vi >= 0 else tok):
        if not chips or t in RULE_KEYS:
            chips.append(t)
        else:
            chips[-1] += " " + t
    return {"handle": handle, "pkts": pkts, "bytes": nbytes, "chips": chips, "verb": verb, "target": target,
            "rest": rest, "comment": comment}


def parse_listing(text: str) -> list[dict]:
    chains: list[dict] = []
    cur, skip, table = None, 0, ""
    for raw in (text or "").split("\n"):
        line = raw.strip()
        if not line:
            continue
        if skip > 0:
            if line.endswith("{"):
                skip += 1
            if line.startswith("}"):
                skip -= 1
            continue
        m = re.match(r"^table\s+(\S+)\s+(\S+)\s*\{$", line)
        if m:
            table = f"{m.group(1)} {m.group(2)}"
            continue
        m = re.match(r"^chain\s+(\S+)\s*\{$", line)
        if m:
            cur = {"table": table, "name": m.group(1), "hook": None, "prio": None, "policy": None, "rules": []}
            chains.append(cur)
            continue
        if line == "}":
            cur = None
            continue
        if cur is None:
            if line.endswith("{"):
                skip = 1
            continue
        m = re.match(r"^type\s+(\w+)\s+hook\s+(\w+)\s+priority\s+([^;]+?)\s*;(?:\s*policy\s+(\w+)\s*;)?", line)
        if m:
            cur["hook"], cur["prio"] = m.group(2), f"{m.group(1)} ({m.group(3)})"
            cur["policy"] = m.group(4) or cur["policy"]
            continue
        m = re.match(r"^policy\s+(\w+)\s*;?$", line)
        if m:
            cur["policy"] = m.group(1)
            continue
        if line.startswith("#"):
            continue
        cur["rules"].append(parse_rule(line))
    return chains


def early_text(r: dict) -> tuple[str, str]:
    """Правило раннего отсева (XDP) → (понятное описание, вид: synlimit / block / ""). Порт earlyText из app.js."""
    src = " ".join(r.get("chips") or [])
    m = re.search(r"limit\s+rate\s+over\s+(\d+)/second(?:\s+burst\s+(\d+)\s+packets)?", src)
    if src.startswith("tcp flags syn") and m:
        burst = m.group(2) or m.group(1)
        return f"SYN: больше {m.group(1)}/с с одного адреса (запас {burst})", "synlimit"
    m = re.match(r"^ip6?\s+saddr\s+(.+)$", src)
    if m:
        v = m.group(1).strip()
        if v.startswith("{") and v.endswith("}"):
            v = v[1:-1].strip()
        if v.startswith("@"):
            return f"источник из набора {v}", "block"
        return f"источник: {v}", "block"
    return src, ""

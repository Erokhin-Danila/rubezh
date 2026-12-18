"""Тесты языка .rbz (этап 5): разбор, семантика, анализ, печать. Root не нужен."""
import ipaddress
import os
import textwrap

import pytest

from rubezh import codegen, ir
from rubezh.lang import RbzError
from rubezh.lang.compiler import compile_text
from rubezh.lang.optimizer import analyze
from rubezh.lang.printer import fmt_table

IFACES = {"lo": 1, "enp0s3": 2, "enp0s9": 4, "rz-lan": 10, "rz-wan": 11}
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))


def fake_ifindex(name):
    return IFACES[name]


def comp(text):
    return compile_text(textwrap.dedent(text), "t.rbz", fake_ifindex)


def wrap(chain_body, sets="", hook="input", policy="accept"):
    return f"""table inet rubezh {{
{sets}
chain c {{ type filter hook {hook} priority 0; policy {policy};
{chain_body}
}}
chain aux {{ counter }}
}}
"""


# ---------- П5.1 ----------
ARCH_EXAMPLE = """
# /etc/rubezh/rules.rbz — пример из раздела 5.1 архитектуры (без ask и app — этап 7)
table inet rubezh {

    set blacklist { type ipv4_addr; flags interval, timeout;
                    elements = { 203.0.113.0/24 } }
    set trusted   { type ipv4_addr; elements = { 192.168.56.1 } }
    set web       { type inet_service; elements = { 80, 443 } }

    chain early { hook ingress priority -100;            # → XDP
        ip saddr @blacklist drop
        tcp flags syn limit rate over 200/second per saddr drop
    }

    chain input { hook input priority 0; policy drop;    # ВХОДЯЩИЙ
        ct state established,related accept
        ct state invalid drop
        iif "lo" accept
        ip saddr @trusted tcp dport 22 accept
        tcp dport @web ct state new counter accept
        icmp type echo-request limit rate 5/second accept
        log prefix "IN-DROP " drop
    }

    chain forward { hook forward priority 0; policy drop; # ПРОХОДЯЩИЙ
        ct state established,related accept
        iif "enp0s9" oif "enp0s3" ct state new accept     # ЛВС → интернет
        jump fwd_audit
    }
    chain fwd_audit { log prefix "FWD " counter }

    chain output { hook output priority 0; policy accept;  # ИСХОДЯЩИЙ
        tcp dport 25 drop
    }
}
"""


def test_architecture_example():
    c = comp(ARCH_EXAMPLE)
    rs = c.ruleset
    assert set(rs.chains) == {"input", "forward", "fwd_audit", "output"}
    assert rs.chains["input"].policy == "drop" and rs.chains["input"].hook == "input"
    assert len(rs.chains["input"].rules) == 7
    r = rs.chains["input"].rules[3]          # ip saddr @trusted tcp dport 22 accept
    assert ir.Cmp("family", "==", 4) in r.exprs and ir.InSet("saddr", "trusted") in r.exprs
    assert ir.Cmp("l4proto", "==", 6) in r.exprs and ir.Cmp("dport", "==", 22) in r.exprs
    assert ir.Cmp("iif", "==", 1) in rs.chains["input"].rules[2].exprs
    assert c.early.present and c.early.syn_rate == 200
    assert c.early.blacklist == [(ipaddress.ip_network("203.0.113.0/24"), 0)]
    prog = codegen.compile_ruleset(rs, 1)
    assert prog.chains[1][1] == codegen.V["drop"] and len(prog.insns) < 200
    assert [r.handle for ch in c.table.chains.values() for r in ch.rules] == list(range(1, 15))


def test_lab_file():
    with open(os.path.join(ROOT, "examples", "lab.rbz"), encoding="utf-8") as f:
        c = compile_text(f.read(), "lab.rbz", fake_ifindex)
    fwd = c.ruleset.chains["forward"].rules[1].exprs
    assert ir.Cmp("iif", "==", 10) in fwd and ir.Cmp("oif", "==", 11) in fwd   # define $LAN/$WAN
    assert c.early.syn_rate == 200 and c.early.syn_burst == 400
    assert (ipaddress.ip_network("203.0.113.0/24"), 3600) in c.early.blacklist
    assert analyze(c.ruleset) == []


def test_values_and_operators():
    c = comp(wrap("""
        tcp dport { 22, 80, 1000-2000 } accept
        udp sport != 53 drop
        tcp dport >= 1024 counter
        ip6 saddr 2001:db8::/32 drop
        ip daddr != { 10.0.0.0/8, 192.168.0.0/16 } drop
        tcp flags & (syn|ack) == syn counter
        tcp flags syn,fin drop
        icmpv6 type { echo-request, nd-neighbor-solicit } accept
        meta l4proto { tcp, udp } counter
        limit rate 10/minute burst 5 packets accept
        meta mark 0x40 accept
    """))
    rs = c.ruleset
    r = rs.chains["c"].rules
    anon = rs.sets[r[0].exprs[-2].set]
    assert anon.elements == ["22", "80", "1000-2000"] and anon.is_port
    assert ir.Cmp("sport", "!=", 53) in r[1].exprs
    assert ir.Cmp("dport", ">=", 1024) in r[2].exprs
    assert ir.Cmp("saddr", "==", ipaddress.ip_network("2001:db8::/32")) in r[3].exprs
    assert r[4].exprs[1].neg and rs.sets[r[4].exprs[1].set].type == "ipv4_addr"
    assert ir.Mask("tcpflags", 0x12, "==", 0x02) in r[5].exprs
    assert ir.Mask("tcpflags", 0x03, "!=", 0) in r[6].exprs
    assert rs.sets[r[7].exprs[-2].set].elements == ["128", "135"]
    assert ir.Limit(10, 5, False, False, "minute") in r[9].exprs
    assert ir.Cmp("mark", "==", 0x40) in r[10].exprs
    prog = codegen.compile_ruleset(rs, 0)
    lim = [codegen.INSN.unpack(i) for i in prog.insns if i[0] == codegen.OP["LIMIT"]]
    assert lim[0][3] & codegen.LIM_UNIT["minute"]


# ---------- П5.2 ----------
ERRORS = [
    (wrap("ip saddr @nope drop"), "нет набора @nope", 4),
    (wrap("tcp dport @a drop", sets="set a { type ipv4_addr; elements = { 1.2.3.4 } }"),
     "имеет тип ipv4_addr, а здесь нужен inet_service", 4),
    ("table inet t {\n set p { type inet_service; elements = { 80, 10.0.0.1 } }\n}", "не порт", 2),
    (wrap("ip saddr 2001:db8::1 drop"), "IPv6, а набор ipv4_addr", 4),
    (wrap("jump aux2"), "нет такой цепочки", 4),
    (wrap("iif \"eth9\" accept"), "нет интерфейса «eth9»", 4),
    (wrap("drop counter"), "после вердикта «drop»", 4),
    (wrap("tcp dport 22 ask", hook="output"), "ask без «app …»", 4),
    (wrap("app path \"/bin/sh\" drop"), "только в базовой цепочке output", 4),
    (wrap("app path \"/нет/такого\" drop", hook="output"), "app path", 4),
    (wrap("app user root ip saddr 10.0.0.1 drop", hook="output"), "нельзя проверять saddr", 4),
    (wrap("app user nosuchuser42 drop", hook="output"), "нет такого: пользователь", 4),
    (wrap("app unknown jump aux", hook="output"), "jump не поддерживается", 4),
    (wrap("tcp dport 70000 drop"), "вне диапазона", 4),
    (wrap("ct state sleeping drop"), "неизвестное значение «sleeping»", 4),
    (wrap("tcp sport 1 tcp dport"), "ожидалось значение", 4),
    ("table ip t { }", "используйте table inet", 1),
    ("table inet t {\n chain a { jump b }\n chain b { goto a }\n}", "цикл переходов", 2),
    ("table inet t {\n chain a { hook input; policy drop; }\n chain b { hook input; }\n}", "уже занят", 3),
    ("table inet t {\n chain a { policy drop; }\n}", "только у базовой", 2),
    ("table inet t {\n chain i { hook input; jump i2 }\n chain i2 { hook output; }\n}", "в базовую цепочку", 2),
    ("table inet t {\n chain e { hook ingress; tcp dport 22 drop }\n}", "в hook ingress допустимы", 2),
    ("table inet t { chain c { tcp dport $X drop } }", "неизвестная переменная $X", 1),
]


@pytest.mark.parametrize("text,msg,line", ERRORS, ids=[e[1][:25] for e in ERRORS])
def test_errors(text, msg, line):
    with pytest.raises(RbzError) as ei:
        compile_text(text, "t.rbz", fake_ifindex)
    assert msg in ei.value.msg, str(ei.value)
    assert ei.value.line == line, str(ei.value)


# ---------- П5.3 ----------
def test_contradiction():
    ws = analyze(comp(wrap("tcp dport { 22, 80 } drop\ntcp dport 22 accept")).ruleset)
    assert len(ws) == 1 and ws[0].kind == "contradiction" and ws[0].line == 5
    assert "никогда не сработает" in ws[0].text


def test_shadowed():
    ws = analyze(comp(wrap("ip saddr 10.0.0.0/8 accept\nip saddr 10.1.0.0/16 tcp dport 22 accept")).ruleset)
    assert len(ws) == 1 and ws[0].kind == "shadowed"


@pytest.mark.parametrize("body", [
    "tcp dport 22 accept\ntcp dport 23 accept",                    # разные порты
    "ip saddr 10.1.0.0/16 accept\nip saddr 10.0.0.0/8 drop",       # шире — не затенено
    "tcp dport 22 limit rate 1/second accept\ntcp dport 22 drop",  # limit — не безусловно
    "tcp dport 22 counter\ntcp dport 22 drop",                     # нет вердикта
    "ct state new tcp dport 22 accept\ntcp dport 22 drop",
    "ip saddr != 10.0.0.0/8 drop\nip saddr 10.1.2.3 accept",
])
def test_no_false_warnings(body):
    assert analyze(comp(wrap(body)).ruleset) == []


def test_more_shadows():
    cases = {
        "drop\ntcp dport 22 accept": "contradiction",                                # безусловный drop
        "tcp dport 1-1024 accept\ntcp dport { 22, 80 } accept": "shadowed",
        "ct state established,related accept\nct state established accept": "shadowed",
        "ip saddr != 10.0.0.0/8 drop\nip saddr 192.168.1.1 accept": "contradiction",
        "tcp dport 22 tcp dport 23 accept": "shadowed",                              # само противоречиво
    }
    for body, kind in cases.items():
        ws = analyze(comp(wrap(body)).ruleset)
        assert [w.kind for w in ws] == [kind], body


# ---------- П5.4 ----------
def strip(rs: ir.Ruleset):
    return ({n: (c.hook, c.policy, [(r.exprs, r.text) for r in c.rules]) for n, c in rs.chains.items()},
            rs.sets)


@pytest.mark.parametrize("text", [ARCH_EXAMPLE, "lab"])
def test_roundtrip(text):
    if text == "lab":
        with open(os.path.join(ROOT, "examples", "lab.rbz"), encoding="utf-8") as f:
            text = f.read()
    a = compile_text(text, "a", fake_ifindex)
    printed = fmt_table(a.table)
    b = compile_text(printed, "b", fake_ifindex)
    assert strip(a.ruleset) == strip(b.ruleset)
    assert a.early == b.early
    assert fmt_table(b.table) == printed


# ---------- этап 7: программы и ask ----------
def test_app_rules():
    c = comp(wrap("""
        tcp dport 25 drop
        app path "/bin/sh" tcp dport 80 drop
        app user root ip daddr 10.0.0.0/8 accept
        app name "curl" reject
        app unknown ask
    """, hook="output"))
    rs = c.ruleset
    assert [r.text for r in rs.chains["c"].rules] == ["tcp dport 25 drop"], "app-правила вынесены"
    app = rs.chains["@app"]
    assert app.hook == "connect" and app.policy == "accept" and len(app.rules) == 4
    st = os.stat("/bin/sh")
    assert ir.Cmp("appino", "==", st.st_ino) in app.rules[0].exprs
    assert ir.Cmp("uid", "==", 0) in app.rules[1].exprs
    assert ir.Cmp("comm", "==", "curl") in app.rules[2].exprs
    assert app.rules[3].exprs == [ir.Cmp("appknown", "==", 0), ir.Verdict("ask")]
    prog = codegen.compile_ruleset(rs, 1)
    assert 4 in prog.chains, "цепочка хука connect"
    assert [r["handle"] for r in prog.rule_counters if r["chain"] == "@app"] == [2, 3, 4, 5]


def test_ask_input():
    c = comp(wrap("tcp dport 22 ct state new ask", policy="drop"))
    r = c.ruleset.chains["c"].rules[0]
    assert r.verdict.kind == "ask"
    prog = codegen.compile_ruleset(c.ruleset, 0)
    assert any(codegen.INSN.unpack(i)[0] == codegen.OP["VERDICT"] and codegen.INSN.unpack(i)[3] == 7
               for i in prog.insns)


# ---------- этап 18: domain ----------
def test_domain_selector():
    from rubezh.domains import dhash
    c = comp(wrap('domain "VK.com" reject\ndomain {"a.ru", "b.ru"} drop\ndomain @soc accept\n'
                  'domain listed drop\ndomain != suspicious accept',
                  sets='set soc { type domain; elements = { "ok.ru", "xn--80ak6aa92e.xn--p1ai" } }',
                  hook="output"))
    rules = c.ruleset.chains["c"].rules
    assert rules[0].exprs[0] == ir.Cmp("domhas", "==", 1)
    assert isinstance(rules[0].exprs[1], ir.InSet) and rules[0].exprs[1].field == "domain"
    anon = c.ruleset.sets[rules[0].exprs[1].set]
    assert anon.type == "domain" and anon.elements == ["vk.com"]
    assert rules[3].exprs[1] == ir.Cmp("domcat", "==", 1)
    assert rules[4].exprs[1] == ir.Cmp("domcat", "!=", 2)
    p = codegen.compile_ruleset(c.ruleset, 0)
    keys = {k for k, _ in p.set_addr}
    assert codegen.set_key_domain(p.set_ids["soc"], dhash("ok.ru")) in keys
    assert len(fmt_table(c.table)) > 0


@pytest.mark.parametrize("body,msg", [
    ('domain "bad name.ru" drop', "не имя сайта"),
    ("domain bogus drop", "категория"),
    ('domain > "a.ru" drop', "== и !="),
    ("domain @nope drop", "нет набора"),
])
def test_domain_errors(body, msg):
    with pytest.raises(RbzError) as ei:
        comp(wrap(body, hook="output"))
    assert msg in str(ei.value)


def test_domain_set_type_checked():
    with pytest.raises(RbzError):
        comp(wrap("ip saddr @s drop", sets='set s { type domain; elements = { "a.ru" } }'))

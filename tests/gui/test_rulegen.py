"""Этап 12 (П12.2): конструктор правил — строки .rbz, ошибки ввода, вставка в текст; без Qt и root."""
import pathlib

import pytest

from rubezh.gui.rulegen import (DuplicateRule, RuleSpec, SpecError, build_and_insert, build_rules, find_chain,
                                insert_rule, spec_from_conn, validate)
from rubezh.lang.compiler import compile_text

ROOT = pathlib.Path(__file__).resolve().parents[2]
GATEWAY = (ROOT / "tests/deploy/fw-gateway.rbz").read_text(encoding="utf-8")
LAB = (ROOT / "examples/lab.rbz").read_text(encoding="utf-8")


def compiles(text: str) -> None:
    compile_text(text, "test.rbz", ifindex=lambda _name: 7)


@pytest.mark.parametrize("spec,expect", [
    (RuleSpec(hook="input", proto="tcp", dport="22", saddr="192.168.0.0/24", verdict="accept"),
     ["ip saddr 192.168.0.0/24 tcp dport 22 accept"]),
    (RuleSpec(hook="forward", proto="tcp", daddr="185.15.59.224", dport="80, 443", verdict="drop",
              log=True, log_prefix="блок", iif="wlo1"),
     ['iif "wlo1" ip daddr 185.15.59.224 tcp dport { 80, 443 } log prefix "блок" drop']),
    (RuleSpec(hook="output", proto="udp", dport="53", daddr="1.1.1.1/32", verdict="reject", comment="без DNS"),
     ["ip daddr 1.1.1.1 udp dport 53 reject   # без DNS"]),
    (RuleSpec(hook="input", proto="tcp+udp", dport="5000-5010", verdict="drop", new_only=True),
     ["tcp dport 5000-5010 ct state new drop", "udp dport 5000-5010 ct state new drop"]),
    (RuleSpec(hook="input", proto="icmp", verdict="drop"),
     ["ip protocol icmp drop", "meta l4proto icmpv6 drop"]),
    (RuleSpec(hook="input", proto="tcp", dport="ssh, https, 8000-8080", verdict="accept"),
     ["tcp dport { 22, 443, 8000-8080 } accept"]),
    (RuleSpec(hook="input", saddr="10.0.0.10-10.0.0.20", verdict="drop"),
     ["ip saddr { 10.0.0.10/31, 10.0.0.12/30, 10.0.0.16/30, 10.0.0.20 } drop"]),
    (RuleSpec(hook="input", saddr="10.0.0.0/24, 2001:db8::/32", proto="tcp", dport="22", verdict="drop"),
     ["ip saddr 10.0.0.0/24 tcp dport 22 drop", "ip6 saddr 2001:db8::/32 tcp dport 22 drop"]),
    (RuleSpec(hook="input", proto="icmp", saddr="10.0.0.0/8", verdict="drop"),
     ["ip saddr 10.0.0.0/8 ip protocol icmp drop"]),
    (RuleSpec(hook="input", proto="icmp", saddr="2001:db8::/32", verdict="drop"),
     ["ip6 saddr 2001:db8::/32 meta l4proto icmpv6 drop"]),
    (RuleSpec(hook="forward", proto="tcp", verdict="ask", new_only=True, dport="3389"),
     ["tcp dport 3389 ct state new ask"]),
    (RuleSpec(hook="forward", proto="tcp", saddr="192.168.0.50", verdict="drop"),
     ["ip saddr 192.168.0.50 meta l4proto tcp drop"]),
    (RuleSpec(hook="input", proto="any", saddr="203.0.113.5, 198.51.100.0/24", verdict="drop"),
     ["ip saddr { 198.51.100.0/24, 203.0.113.5 } drop"]),
])
def test_build_and_compile(spec, expect):
    lines = build_rules(spec)
    assert lines == expect
    text, ln = insert_rule(GATEWAY, spec.hook, lines, spec.where)
    compiles(text)                                     # собранное правило принимает настоящий компилятор
    assert text.split("\n")[ln - 1].strip() == lines[0]


@pytest.mark.parametrize("spec,field", [
    (RuleSpec(saddr="300.1.1.1"), "saddr"),
    (RuleSpec(saddr="10.0.0.1", daddr="2001:db8::1"), "daddr"),
    (RuleSpec(proto="icmp", dport="80"), "dport"),
    (RuleSpec(dport="70000"), "dport"),
    (RuleSpec(dport="90-80"), "dport"),
    (RuleSpec(proto="tcp", dport="nosuchservice"), "dport"),
    (RuleSpec(saddr="10.0.0.9-10.0.0.1"), "saddr"),
    (RuleSpec(saddr="10.0.0.1-2001:db8::1"), "saddr"),
    (RuleSpec(saddr="bad_name!"), "saddr"),
    (RuleSpec(saddr="10.0.0.1", verdict="accept; drop"), "verdict"),     # значения — только из списков
    (RuleSpec(hook="prerouting", saddr="10.0.0.1"), "hook"),
    (RuleSpec(saddr="10.0.0.1", log=True, log_prefix="a\nb"), "log_prefix"),
    (RuleSpec(saddr="10.0.0.1", comment="a\nb"), "comment"),
    (RuleSpec(hook="output", verdict="ask", dport="1"), "verdict"),
    (RuleSpec(hook="output", iif="eth0", dport="1"), "iif"),
    (RuleSpec(hook="input", oif="eth0", dport="1"), "oif"),
    (RuleSpec(iif="bad name!", dport="1"), "iif"),
    (RuleSpec(dport="1", log=True, log_prefix='a"b'), "log_prefix"),
    (RuleSpec(proto="any"), "proto"),                  # нет ни одного условия
])
def test_validation_errors(spec, field):
    assert field in validate(spec)
    with pytest.raises(SpecError):
        build_rules(spec)


def test_insert_positions_gateway():
    rule = ["ip daddr 203.0.113.9 drop"]
    lines = GATEWAY.split("\n")
    head, hook_line, end = find_chain(lines, "forward")
    assert "hook forward" in lines[hook_line] and lines[end].strip() == "}"

    t, ln = insert_rule(GATEWAY, "forward", rule, "top")
    assert ln == hook_line + 2
    t, ln = insert_rule(GATEWAY, "forward", rule, "after_est")
    out = t.split("\n")
    assert "ct state established" in out[ln - 2] and out[ln - 1].strip() == rule[0]
    t, ln = insert_rule(GATEWAY, "forward", rule, "end")
    out = t.split("\n")
    assert out[ln - 1].strip() == rule[0]
    assert out[ln].strip() == "}"                       # последнее правило с условиями — не итоговое
    assert "шлюз-ВМ-запрет" in out[ln - 2]
    compiles(t)
    # во входящей цепочке последняя строка — итоговый запрет «log prefix … drop»: вставка перед ним
    t, ln = insert_rule(GATEWAY, "input", rule, "end")
    out = t.split("\n")
    assert out[ln - 1].strip() == rule[0] and out[ln].strip() == 'log prefix "вход-запрещён" drop'
    compiles(t)


def test_insert_end_before_jump_and_indent():
    t, ln = insert_rule(LAB, "forward", ["tcp dport 25 drop"], "end")
    out = t.split("\n")
    assert out[ln].strip() == "jump fwd_audit"
    assert out[ln - 1] == "\t\ttcp dport 25 drop"      # отступ как у соседних правил
    compiles(t)


def test_insert_creates_missing_chain():
    text = 'table inet rubezh {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n' \
           '\t\ttcp dport 22 accept\n\t}\n}\n'
    t, ln = insert_rule(text, "forward", ["tcp dport 80 drop"], "top")
    out = t.split("\n")
    assert out[ln - 1].strip() == "tcp dport 80 drop"
    assert "hook forward" in out[ln - 2] and "policy accept" in out[ln - 2]
    compiles(t)
    t2, ln2 = insert_rule("", "input", ["tcp dport 80 drop"], "top")
    assert t2.split("\n")[ln2 - 1].strip() == "tcp dport 80 drop"
    compiles(t2)


def test_spec_from_conn():
    s = spec_from_conn({"hook": "forward", "proto": "tcp", "src": "192.168.0.50:50946", "dst": "185.15.59.224:443"})
    assert (s.hook, s.saddr, s.daddr, s.dport, s.verdict, s.where) == \
        ("forward", "192.168.0.50", "185.15.59.224", "443", "drop", "top")
    s = spec_from_conn({"hook": "input", "proto": "tcp", "src": "[2001:db8::5]:40000", "dst": "[2001:db8::1]:22"})
    assert (s.saddr, s.daddr, s.dport) == ("2001:db8::5", "", "22")
    s = spec_from_conn({"hook": "connect", "proto": "udp", "src": "10.0.0.2:5353", "dst": "8.8.8.8:53"})
    assert (s.hook, s.daddr, s.dport) == ("output", "8.8.8.8", "53")
    assert build_rules(s) == ['ip daddr 8.8.8.8 udp dport 53 log prefix "блок" drop']


DNS = {"example.org": ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"], "v4only.test": ["198.51.100.7"],
       "nx.test": []}


def test_domains_resolved_by_family():
    s = RuleSpec(hook="forward", proto="tcp", daddr="example.org", dport="443", verdict="drop")
    assert "daddr" in validate(s, {})                 # ещё не определён
    assert validate(s) == {}                           # без dns — проверка только написания
    lines = build_rules(s, DNS)
    assert lines == ["ip daddr 93.184.215.14 tcp dport 443 drop",
                     "ip6 daddr 2606:2800:21f:cb07:6820:80da:af6b:8b2c tcp dport 443 drop"]
    text, _ = insert_rule(GATEWAY, "forward", lines, "top")
    compiles(text)
    # источник IPv4 + домен с обоими семействами → только IPv4-строка
    s2 = RuleSpec(hook="forward", saddr="192.168.0.50", daddr="example.org", verdict="drop")
    assert build_rules(s2, DNS) == ["ip saddr 192.168.0.50 ip daddr 93.184.215.14 drop"]
    assert "daddr" in validate(RuleSpec(saddr="2001:db8::1", daddr="v4only.test"), DNS)
    assert "не удалось" in validate(RuleSpec(daddr="nx.test"), DNS)["daddr"]


def test_duplicate_rejected():
    line = "ip saddr 203.0.113.5 drop"
    text, ln = insert_rule(GATEWAY, "input", [line], "top")
    with pytest.raises(DuplicateRule) as e:
        insert_rule(text, "input", ["ip  saddr 203.0.113.5 drop   # другой комментарий"], "end")
    assert e.value.line == ln
    # в другой цепочке — не дубль
    insert_rule(text, "forward", [line], "top")
    # из двух строк одна уже есть — добавляется только новая
    t2, ln2 = insert_rule(text, "input", [line, "ip6 saddr 2001:db8::5 drop"], "top")
    assert t2.count(line) == 1 and t2.split("\n")[ln2 - 1].strip() == "ip6 saddr 2001:db8::5 drop"


def test_build_and_insert():
    spec = RuleSpec(hook="input", proto="tcp", saddr="example.org", dport="ssh", verdict="drop")
    r = build_and_insert(spec, GATEWAY, resolver=lambda names: {n: DNS[n] for n in names})
    assert r["errors"] == {} and r["line"] > 0 and "ssh → 22" in r["notes"]
    compiles(r["text"])
    again = build_and_insert(spec, r["text"], resolver=lambda names: {n: DNS[n] for n in names})
    assert "duplicate" in again["errors"] and again["duplicate_line"] == r["line"]
    bad = build_and_insert(RuleSpec(daddr="nx.test"), GATEWAY, resolver=lambda names: {n: [] for n in names})
    assert "daddr" in bad["errors"] and "text" not in bad


def test_early_rules():
    """Этап 16: ранний отсев (XDP) — адреса источника и предел SYN; цепочка early создаётся, предел заменяется."""
    s = RuleSpec(hook="ingress", early_kind="block", saddr="203.0.113.0/24, 198.51.100.7, 2001:db8::1", comment="скан")
    assert build_rules(s) == ["ip saddr { 198.51.100.7, 203.0.113.0/24 } drop   # скан", "ip6 saddr 2001:db8::1 drop   # скан"]
    r = build_and_insert(s, GATEWAY, resolver=lambda names: {})
    assert r["errors"] == {} and "chain early {" in r["text"] and "type filter hook ingress priority -100;" in r["text"]
    compiles(r["text"])
    syn = RuleSpec(hook="ingress", early_kind="synlimit", syn_rate="300", syn_burst="600")
    assert build_rules(syn) == ["tcp flags syn limit rate over 300/second burst 600 packets per saddr drop"]
    t2, ln = insert_rule(r["text"], "ingress", build_rules(syn))
    syn2 = RuleSpec(hook="ingress", early_kind="synlimit", syn_rate="100", syn_burst="200")
    t3, ln3 = insert_rule(t2, "ingress", build_rules(syn2))             # предел один: прежний заменён
    assert ln3 == ln and t3.count("tcp flags syn limit") == 1 and "over 100/second burst 200" in t3
    compiles(t3)
    with pytest.raises(DuplicateRule):
        insert_rule(t3, "ingress", build_rules(syn2))
    # в lab.rbz цепочка early уже есть — предел заменяется в ней же
    t4, _ = insert_rule(LAB, "ingress", build_rules(syn2))
    assert t4.count("chain early") == 1 and t4.count("tcp flags syn limit") == 1
    compiles(t4)


@pytest.mark.parametrize("spec,field", [
    (RuleSpec(hook="ingress", early_kind="block"), "saddr"),
    (RuleSpec(hook="ingress", early_kind="block", saddr="не-адрес!"), "saddr"),
    (RuleSpec(hook="ingress", early_kind="synlimit", syn_rate="0"), "syn_rate"),
    (RuleSpec(hook="ingress", early_kind="synlimit", syn_rate="500", syn_burst="10"), "syn_burst"),
    (RuleSpec(hook="ingress", early_kind="xx"), "early_kind"),
])
def test_early_errors(spec, field):
    assert field in validate(spec)

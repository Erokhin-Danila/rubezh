"""Тесты байт-кода и интерпретатора (этап 4): BPF_PROG_TEST_RUN через tc_ingress/tc_egress."""
import ipaddress
import os
import struct
import sys

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6

sys.path.insert(0, os.path.dirname(__file__))
from pkt import E  # noqa: E402

from rubezh import codegen, events, ir, libbpf, loader, netwatch, txn  # noqa: E402
from rubezh.ir import Counter, Limit, Log, Verdict  # noqa: E402
from rubezh.maps import CNT_VERDICT, DEFAULT_CONFIG, Maps  # noqa: E402

if os.geteuid() != 0:
    pytest.skip("нужен root (BPF_PROG_TEST_RUN)", allow_module_level=True)

ME = "10.20.0.1"
OK, SHOT = 0, 2


class Env:
    def __init__(self):
        self.obj = loader.load_tc(pinned=False)
        self.ing = self.obj.program("tc_ingress")
        self.egr = self.obj.program("tc_egress")
        self.m = Maps.from_object(self.obj)
        self.m.set_config(DEFAULT_CONFIG)
        for a in (ME, "2001:db8::1"):
            self.m.local_addrs.update(netwatch.addr_key(ipaddress.ip_address(a)), struct.pack("<I", 1))

    def apply(self, rs):
        return txn.apply(self.m, rs, meta_dir=None)

    def run(self, l3, egress=False) -> int:
        prog = self.egr if egress else self.ing
        return prog.test_run(bytes(E / l3), ctx=bytes(192))

    def rule_hits(self, prog: codegen.Program, chain: str, index: int) -> int:
        cid = next(r["id"] for r in prog.rule_counters if r["chain"] == chain and r["index"] == index)
        return self.m.counter(64 + cid).packets


@pytest.fixture
def e():
    env = Env()
    yield env
    env.obj.close()


def syn(src, dport, sport=40000, dst=ME, flags="S"):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)


def test_input_ruleset(e):
    rs = ir.Ruleset()
    rs.set("trusted", "ipv4_addr", ["10.20.0.5"])
    rs.set("web", "inet_service", [80, 443])
    c = rs.chain("input", "input", "drop")
    c.add(ir.ct_state("established", "related"), Verdict("accept"))
    c.add(ir.addr_set("saddr", "trusted", 4), ir.port("tcp", "dport", 22), Verdict("accept"))
    c.add(ir.port("tcp", "dport", "@web"), Counter(), Verdict("accept"))
    c.add(ir.icmp_type("echo-request"), Limit(2), Verdict("accept"))
    c.add(ir.addr("saddr", "10.66.0.0/16"), Log("BAD-NET"), Verdict("drop"))
    prog = e.apply(rs)

    assert e.run(syn("10.20.0.5", 22)) == OK, "доверенный → 22"
    assert e.run(syn("10.20.0.6", 22, 40001)) == SHOT, "чужой → 22"
    assert e.run(syn("10.20.0.6", 443, 40002)) == OK, "→ 443 из набора"
    assert e.run(syn("10.20.0.6", 8080, 40003)) == SHOT, "→ 8080 политика drop"
    assert e.rule_hits(prog, "input", 2) == 1, "счётчик правила web"

    pings = [e.run(IP(src="10.20.0.9", dst=ME) / ICMP(type=8, id=100 + i)) for i in range(5)]
    assert pings.count(OK) == 2, f"лимит 2/с: {pings}"

    # established: ответ на исходящее соединение принимается, хотя порт не разрешён
    assert e.run(syn(ME, 9999, 3333, dst="10.20.0.7"), egress=True) == OK
    assert e.run(syn("10.20.0.7", 3333, 9999, flags="SA")) == OK, "ответ (ct established)"

    got = []
    rb = libbpf.RingBuffer(e.m.events, lambda raw: got.append(events.decode(raw)))
    assert e.run(syn("10.66.1.1", 25, 40004)) == SHOT
    rb.poll(100)
    rb.close()
    assert len(got) == 1 and got[0].src == "10.66.1.1" and got[0].verdict == "drop"
    assert prog.logs[got[0].log_id] == "BAD-NET"
    assert e.m.counter(CNT_VERDICT + 1).packets >= 4   # input drop


def test_jump_goto_return(e):
    rs = ir.Ruleset()
    i = rs.chain("input", "input", "drop")
    i.add(ir.proto("udp"), Verdict("jump", "udp_chk"))
    i.add(ir.proto("tcp"), Verdict("goto", "tcp_chk"))
    i.add(Verdict("accept"))
    rs.chain("udp_chk").add(ir.port("udp", "dport", 53), Verdict("drop"))
    rs.chain("tcp_chk").add(ir.port("tcp", "dport", 22), Verdict("accept"))
    e.apply(rs)
    assert e.run(IP(src="10.20.0.2", dst=ME) / UDP(dport=53)) == SHOT, "jump → drop"
    assert e.run(IP(src="10.20.0.2", dst=ME) / UDP(sport=1, dport=54)) == OK, "jump → return → accept"
    assert e.run(syn("10.20.0.2", 22)) == OK, "goto → accept"
    assert e.run(syn("10.20.0.2", 23, 40001)) == SHOT, "goto → конец цепочки → политика"
    assert e.run(IP(src="10.20.0.2", dst=ME) / ICMP(type=8, id=5)) == OK


@pytest.mark.parametrize("depth,want", [(16, OK), (17, SHOT)])
def test_jump_depth(e, depth, want):
    rs = ir.Ruleset()
    rs.chain("input", "input", "drop").add(Verdict("jump", "c1"))
    for k in range(1, depth):
        rs.chain(f"c{k}").add(Verdict("jump", f"c{k + 1}"))
    rs.chain(f"c{depth}").add(Verdict("accept"))
    e.apply(rs)
    assert e.run(syn("10.20.0.2", 80)) == want


def test_loop_rejected():
    rs = ir.Ruleset()
    rs.chain("input", "input").add(Verdict("jump", "a"))
    rs.chain("a").add(Verdict("jump", "b"))
    rs.chain("b").add(Verdict("goto", "a"))
    with pytest.raises(codegen.CompileError, match="цикл"):
        codegen.compile_ruleset(rs, 0)


def test_subnets_ranges_negation(e):
    rs = ir.Ruleset()
    rs.set("trusted", "ipv4_addr", ["10.20.0.0/29"])
    c = rs.chain("input", "input", "accept")
    c.add(ir.addr("saddr", "10.66.0.0/16"), Verdict("drop"))
    c.add(ir.addr("saddr", "2001:db8:1::/48"), Verdict("drop"))
    c.add(ir.addr_set("saddr", "trusted", 4, neg=True), ir.port("tcp", "dport", 22), Verdict("drop"))
    c.add(ir.port("tcp", "dport", (1000, 2000)), Verdict("drop"))
    e.apply(rs)
    assert e.run(syn("10.66.200.1", 80)) == SHOT
    assert e.run(syn("10.67.0.1", 80)) == OK
    assert e.run(IPv6(src="2001:db8:1:ff::1", dst="2001:db8::1") / TCP(dport=80, flags="S")) == SHOT
    assert e.run(IPv6(src="2001:db8:2::1", dst="2001:db8::1") / TCP(dport=80, flags="S")) == OK
    assert e.run(syn("10.20.0.3", 22)) == OK, "доверенный (/29) → 22"
    assert e.run(syn("10.20.0.9", 22, 40001)) == SHOT, "!= @trusted → 22"
    assert e.run(syn("10.20.0.3", 1500, 40002)) == SHOT, "диапазон 1000-2000"
    assert e.run(syn("10.20.0.3", 2001, 40003)) == OK


def test_generations(e):
    a = ir.Ruleset()
    a.chain("input", "input").add(ir.port("tcp", "dport", 80), Verdict("drop"))
    b = ir.Ruleset()
    b.chain("input", "input").add(ir.port("tcp", "dport", 81), Verdict("drop"))
    g0 = e.m.get_config().active_gen
    e.apply(a)
    g1 = e.m.get_config().active_gen
    assert e.run(syn("10.20.0.2", 80)) == SHOT
    e.apply(b)
    g2 = e.m.get_config().active_gen
    assert e.run(syn("10.20.0.2", 80, 40001)) == OK
    assert e.run(syn("10.20.0.2", 81, 40002)) == SHOT
    assert g1 == 1 - g0 and g2 == g0, "поколения чередуются"
    txn.flush(e.m, meta_dir=None)
    assert e.run(syn("10.20.0.2", 81, 40003)) == OK, "после flush правил нет"

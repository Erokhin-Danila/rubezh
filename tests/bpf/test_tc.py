"""Тесты tc_ingress/tc_egress и conntrack: BPF_PROG_TEST_RUN (запуск от root)."""
import ipaddress
import os
import struct
import sys

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6

sys.path.insert(0, os.path.dirname(__file__))
from pkt import E  # noqa: E402

from rubezh import ct, loader, netwatch  # noqa: E402
from rubezh.maps import (CNT_CT_ESTABLISHED, CNT_CT_INVALID, CNT_CT_NEW,  # noqa: E402
                         CNT_CT_RELATED, CNT_TC_FORWARD, CNT_TC_INPUT, CNT_TC_OUTPUT,
                         DEFAULT_CONFIG, Maps)

if os.geteuid() != 0:
    pytest.skip("нужен root (BPF_PROG_TEST_RUN)", allow_module_level=True)

SRV, CLI = "10.20.0.1", "10.20.0.2"   # SRV — адрес «этого узла»
MARK_FWD = 0x40000000
TC_ACT_OK = 0


class Env:
    def __init__(self):
        self.obj = loader.load_tc(pinned=False)
        self.ing = self.obj.program("tc_ingress")
        self.egr = self.obj.program("tc_egress")
        self.m = Maps.from_object(self.obj)
        self.m.set_config(DEFAULT_CONFIG)
        for a in (SRV, "2001:db8::1"):
            self.m.local_addrs.update(netwatch.addr_key(ipaddress.ip_address(a)), struct.pack("<I", 1))

    def run(self, prog, data: bytes, mark: int = 0) -> int:
        ctx = bytearray(192)                       # struct __sk_buff
        struct.pack_into("<I", ctx, 8, mark)       # mark
        ret = prog.test_run(bytes(E / data), ctx=bytes(ctx))
        assert ret == TC_ACT_OK
        self.out_mark = struct.unpack_from("<I", prog.ctx_out, 8)[0]
        return ret

    def cnt(self, cid: int) -> int:
        return self.m.counter(cid).packets

    def conns(self):
        return ct.entries(self.m.ct_table)

    def conn(self, proto: int, port: int):
        found = [c for c in self.conns() if c.proto == proto and port in (c.sport, c.dport)]
        assert len(found) == 1, f"записей с портом {port}: {len(found)}"
        return found[0]


@pytest.fixture
def e():
    env = Env()
    yield env
    env.obj.close()


def tcp(src, dst, sport, dport, flags):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)


def test_tcp_state_machine(e):
    steps = [
        (e.ing, tcp(CLI, SRV, 40000, 80, "S"), CNT_CT_NEW, "SYN_SENT"),
        (e.egr, tcp(SRV, CLI, 80, 40000, "SA"), CNT_CT_ESTABLISHED, "SYN_RECV"),
        (e.ing, tcp(CLI, SRV, 40000, 80, "A"), CNT_CT_ESTABLISHED, "ESTABLISHED"),
        (e.ing, tcp(CLI, SRV, 40000, 80, "FA"), CNT_CT_ESTABLISHED, "FIN_WAIT"),
        (e.egr, tcp(SRV, CLI, 80, 40000, "FA"), CNT_CT_ESTABLISHED, "TIME_WAIT"),
        (e.egr, tcp(SRV, CLI, 80, 40000, "R"), CNT_CT_ESTABLISHED, "CLOSE"),
    ]
    for prog, p, cid, tstate in steps:
        before = e.cnt(cid)
        e.run(prog, p)
        assert e.cnt(cid) == before + 1, f"{p.summary()}: ct state"
        c = e.conn(6, 40000)
        assert ct.TCP_STATES[c.tcp_state] == tstate, f"{p.summary()}: {ct.TCP_STATES[c.tcp_state]}"
    c = e.conn(6, 40000)
    assert (c.src, c.sport, c.dst, c.dport) == (CLI, 40000, SRV, 80)   # инициатор — клиент
    assert c.pkts == (3, 3) and ct.HOOKS[c.hook] == "input"
    # новый SYN на закрытую запись начинает соединение заново
    e.run(e.ing, tcp(CLI, SRV, 40000, 80, "S"))
    c = e.conn(6, 40000)
    assert ct.TCP_STATES[c.tcp_state] == "SYN_SENT" and c.pkts == (1, 0)


def test_pickup_and_invalid(e):
    e.run(e.ing, tcp("10.20.0.3", SRV, 50000, 22, "A"))
    c = e.conn(6, 50000)
    assert c.flags & ct.CTF_PICKUP and c.seen_reply and ct.TCP_STATES[c.tcp_state] == "ESTABLISHED"
    assert e.cnt(CNT_CT_ESTABLISHED) == 1
    e.run(e.ing, tcp("10.20.0.4", SRV, 50001, 22, "R"))
    assert e.cnt(CNT_CT_INVALID) == 1
    assert not [c for c in e.conns() if c.sport == 50001]


def test_udp_icmp_related(e):
    e.run(e.ing, IP(src=CLI, dst=SRV) / UDP(sport=5353, dport=53))
    e.run(e.egr, IP(src=SRV, dst=CLI) / UDP(sport=53, dport=5353))
    c = e.conn(17, 5353)
    assert c.seen_reply and c.pkts == (1, 1)

    e.run(e.egr, IP(src=SRV, dst=CLI) / ICMP(type=8, id=777))
    e.run(e.ing, IP(src=CLI, dst=SRV) / ICMP(type=0, id=777))
    c = e.conn(1, 777)
    assert c.seen_reply and ct.HOOKS[c.hook] == "output" and c.src == SRV
    inv = e.cnt(CNT_CT_INVALID)
    e.run(e.ing, IP(src=CLI, dst=SRV) / ICMP(type=0, id=999))   # ответ без запроса
    assert e.cnt(CNT_CT_INVALID) == inv + 1

    # «порт недоступен» о нашем UDP-потоке → related; о неизвестном → invalid
    e.run(e.egr, IP(src=SRV, dst=CLI) / UDP(sport=33000, dport=9999))
    err = IP(src=CLI, dst=SRV) / ICMP(type=3, code=3) / bytes(IP(src=SRV, dst=CLI) / UDP(sport=33000, dport=9999))
    e.run(e.ing, err)
    assert e.cnt(CNT_CT_RELATED) == 1
    err2 = IP(src=CLI, dst=SRV) / ICMP(type=3, code=3) / bytes(IP(src=SRV, dst=CLI) / UDP(sport=33001, dport=9999))
    e.run(e.ing, err2)
    assert e.cnt(CNT_CT_INVALID) == inv + 2


def test_forward_marked_once(e):
    e.run(e.ing, tcp("10.10.0.2", "8.8.8.8", 41000, 443, "S"))
    assert e.cnt(CNT_TC_FORWARD) == 1 and e.out_mark & MARK_FWD
    assert ct.HOOKS[e.conn(6, 41000).hook] == "forward"
    out_before, n_before = e.cnt(CNT_TC_OUTPUT), len(e.conns())
    e.run(e.egr, tcp("10.10.0.2", "8.8.8.8", 41000, 443, "S"), mark=MARK_FWD)
    assert e.cnt(CNT_TC_OUTPUT) == out_before and len(e.conns()) == n_before
    assert not e.out_mark & MARK_FWD and e.conn(6, 41000).pkts == (1, 0)


def test_ipv6_input(e):
    e.run(e.ing, IPv6(src="2001:db8::5", dst="2001:db8::1") / TCP(sport=42000, dport=22, flags="S"))
    assert e.cnt(CNT_TC_INPUT) == 1
    c = e.conn(6, 42000)
    assert c.family == 6 and c.src == "2001:db8::5" and c.dport == 22


def test_gc(e):
    e.run(e.ing, IP(src=CLI, dst=SRV) / UDP(sport=6000, dport=53))
    c = e.conn(17, 6000)
    assert ct.gc(e.m.ct_table, now=c.last + 10 * ct.SEC) == 0     # UDP без ответа живёт 30 с
    assert ct.gc(e.m.ct_table, now=c.last + 31 * ct.SEC) == 1


def test_broadcast_multicast_are_input(e):
    """Этап 9: широковещательные и групповые пакеты — входящие, не транзит (иначе forward policy drop
    режет ответы DHCP и объявления маршрутизатора IPv6 — ноутбук не получал адрес по Wi-Fi)."""
    e.run(e.ing, IP(src="192.168.0.1", dst="255.255.255.255") / UDP(sport=67, dport=68))
    e.run(e.ing, IPv6(src="fe80::1", dst="ff02::1") / UDP(sport=547, dport=546))
    assert e.cnt(CNT_TC_INPUT) == 2 and e.cnt(CNT_TC_FORWARD) == 0
    hooks = {ct.HOOKS[c.hook] for c in e.conns()}
    assert hooks <= {"input"}

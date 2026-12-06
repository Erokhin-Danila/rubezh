"""Этап 12 (П12.1): разрыв соединения (ct_killed) и чёрный список в TC — BPF_PROG_TEST_RUN, от root."""
import ipaddress
import os
import struct
import sys

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

sys.path.insert(0, os.path.dirname(__file__))
from pkt import E  # noqa: E402

from rubezh import ct, loader, netwatch  # noqa: E402
from rubezh.maps import CNT_CT_KILLED, CNT_TC_DROP_BL, DEFAULT_CONFIG, Maps, boot_now_ns  # noqa: E402

if os.geteuid() != 0:
    pytest.skip("нужен root (BPF_PROG_TEST_RUN)", allow_module_level=True)

ME, CLI = "10.20.0.1", "10.20.0.2"
OK, SHOT, REDIRECT = 0, 2, 7


class Env:
    def __init__(self):
        self.obj = loader.load_tc(pinned=False)
        self.ing = self.obj.program("tc_ingress")
        self.egr = self.obj.program("tc_egress")
        self.m = Maps.from_object(self.obj)
        self.m.set_config(DEFAULT_CONFIG)
        self.m.local_addrs.update(netwatch.addr_key(ipaddress.ip_address(ME)), struct.pack("<I", 1))

    def run(self, l3, egress=False):
        prog = self.egr if egress else self.ing
        rc = prog.test_run(bytes(E / l3), ctx=bytes(192))
        return rc, Ether(prog.data_out)

    def conn(self, port):
        found = [c for c in ct.entries(self.m.ct_table) if port in (c.sport, c.dport)]
        return found[0] if found else None

    def kill(self, port, ttl=120):
        c = self.conn(port)
        self.m.ct_table.delete(c.key)
        self.m.kill_mark(c.key, ttl)
        return c

    def killed(self) -> int:
        return len(list(self.m.ct_killed.items()))

    def cnt(self, cid):
        return self.m.counter(cid).packets


@pytest.fixture
def e():
    env = Env()
    yield env
    env.obj.close()


def tcp(src, dst, sport, dport, flags, seq=100, ack=0):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)


def handshake(e, sport):
    assert e.run(tcp(CLI, ME, sport, 80, "S"))[0] == OK
    assert e.run(tcp(ME, CLI, 80, sport, "SA"), egress=True)[0] == OK
    assert e.run(tcp(CLI, ME, sport, 80, "A"))[0] == OK


def test_kill_tcp_input_rst_then_new_syn_passes(e):
    handshake(e, 41000)
    e.kill(41000)
    rc, out = e.run(tcp(CLI, ME, 41000, 80, "PA", seq=101, ack=555))
    assert rc == REDIRECT and out[TCP].flags == "R" and out[IP].dst == CLI, "отправителю — сброс"
    assert e.cnt(CNT_CT_KILLED) == 1
    assert e.conn(41000) is None, "запись conntrack не создаётся заново (нет подхвата)"
    rc, out = e.run(tcp(ME, CLI, 80, 41000, "PA"), egress=True)
    assert rc == REDIRECT and out[TCP].flags == "R", "своей программе (источник — адрес узла) — сброс"
    # новое соединение с тем же набором адресов и портов — проходит, отметка снята
    assert e.run(tcp(CLI, ME, 41000, 80, "S", seq=9000))[0] == OK
    assert e.killed() == 0 and e.conn(41000) is not None


def test_kill_other_connection_untouched(e):
    handshake(e, 41001)
    handshake(e, 41002)
    e.kill(41001)
    assert e.run(tcp(CLI, ME, 41002, 80, "A"))[0] == OK
    assert e.run(tcp(CLI, ME, 41001, 80, "A"))[0] == REDIRECT


def test_kill_udp_drop(e):
    assert e.run(IP(src=CLI, dst=ME) / UDP(sport=5300, dport=53))[0] == OK
    e.kill(5300, ttl=30)
    assert e.run(IP(src=CLI, dst=ME) / UDP(sport=5300, dport=53))[0] == SHOT
    assert e.run(IP(src=CLI, dst=ME) / UDP(sport=5301, dport=53))[0] == OK, "другой поток проходит"


def test_kill_egress_not_local_is_drop(e):
    """Пакет, вернувшийся после NAT (источник — не адрес узла), не порождает сброс наружу."""
    assert e.run(tcp("10.10.0.2", "8.8.8.8", 42000, 443, "S"))[0] == OK            # транзит
    e.kill(42000)
    rc, _ = e.run(tcp("8.8.8.8", "10.10.0.2", 443, 42000, "SA"), egress=True)
    assert rc == SHOT
    rc, out = e.run(tcp("10.10.0.2", "8.8.8.8", 42000, 443, "A"))
    assert rc == REDIRECT and out[IP].dst == "10.10.0.2", "клиенту за шлюзом — сброс"


def test_kill_mark_expired(e):
    handshake(e, 41003)
    c = e.conn(41003)
    e.m.ct_table.delete(c.key)
    e.m.kill_mark(c.key, 1, now_ns=boot_now_ns() - 5 * 10**9)                     # срок вышел 4 с назад
    assert e.run(tcp(CLI, ME, 41003, 80, "A"))[0] == OK
    assert e.killed() == 0


def test_blacklist_in_tc_input(e):
    e.m.blacklist_add("10.20.0.66", 0)
    assert e.run(tcp("10.20.0.66", ME, 43000, 22, "S"))[0] == SHOT, "без XDP — отброс в tc_ingress"
    assert e.run(tcp("10.20.0.67", ME, 43000, 22, "S"))[0] == OK
    assert e.cnt(CNT_TC_DROP_BL) == 1
    assert e.conn(43000).src == "10.20.0.67", "отброшенный пакет не попал в conntrack"
    assert [x.hits for x in e.m.blacklist_list() if str(x.prefix) == "10.20.0.66/32"] == [1]
    e.m.blacklist_add("10.20.0.0/24", 0)
    assert e.run(tcp("10.20.0.67", ME, 43000, 22, "A"))[0] == SHOT, "подсеть рвёт и открытое соединение"


def test_blacklist_forward_destination(e):
    e.m.blacklist_add("185.15.59.0/24", 0)
    rc, out = e.run(tcp("10.10.0.2", "185.15.59.224", 44000, 443, "S"))
    assert rc == REDIRECT and out[TCP].flags == "RA", "клиенту за шлюзом — отказ"
    assert e.run(tcp("10.10.0.2", "8.8.8.8", 44001, 443, "S"))[0] == OK
    rc, _ = e.run(tcp("185.15.59.224", "10.10.0.2", 443, 44002, "SA"))
    assert rc == SHOT, "от адреса из списка — молча"


def test_blacklist_output_destination(e):
    e.m.blacklist_add("203.0.113.9", 0)
    rc, out = e.run(tcp(ME, "203.0.113.9", 45000, 443, "S"), egress=True)
    assert rc == REDIRECT and out[TCP].flags == "RA", "своей программе — сразу отказ"
    assert e.run(tcp(ME, "203.0.113.10", 45001, 443, "S"), egress=True)[0] == OK


def test_blacklist_expired_ignored(e):
    e.m.blacklist_add("10.20.0.70", 1, now_ns=boot_now_ns() - 5 * 10**9)
    assert e.run(tcp("10.20.0.70", ME, 46000, 22, "S"))[0] == OK

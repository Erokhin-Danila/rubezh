"""Тесты xdp_ingress без сети: BPF_PROG_TEST_RUN (запуск от root)."""
import ipaddress
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import pkt  # noqa: E402

from rubezh import loader  # noqa: E402
from rubezh.libbpf import XDP_DROP, XDP_PASS  # noqa: E402
from rubezh.maps import (CNT_XDP_DROP_BAD, CNT_XDP_DROP_BL, CNT_XDP_DROP_SYN,  # noqa: E402
                         CNT_XDP_NONIP, DEFAULT_CONFIG, CFG_DROP_BAD, Config, Maps, boot_now_ns)

if os.geteuid() != 0:
    pytest.skip("нужен root (BPF_PROG_TEST_RUN)", allow_module_level=True)


class Env:
    def __init__(self):
        self.obj = loader.load_xdp(pinned=False)
        self.prog = self.obj.program("xdp_ingress")
        self.m = Maps.from_object(self.obj)
        self.m.set_config(DEFAULT_CONFIG)

    def run(self, data: bytes) -> int:
        return self.prog.test_run(data)

    def expect(self, name: str, data: bytes, want: int) -> None:
        got = self.run(data)
        assert got == want, f"{name}: вердикт {got}, ожидался {want}"

    def cnt(self, cid: int) -> int:
        return self.m.counter(cid).packets


@pytest.fixture
def e():
    env = Env()
    yield env
    env.obj.close()


def test_blacklist_v4(e):
    e.m.blacklist_add("10.66.0.0/16")
    e.expect("10.66.3.4 в списке", pkt.tcp4("10.66.3.4"), XDP_DROP)
    e.expect("10.67.0.1 вне списка", pkt.tcp4("10.67.0.1"), XDP_PASS)
    e.expect("UDP из списка", pkt.udp4("10.66.255.1"), XDP_DROP)
    assert e.cnt(CNT_XDP_DROP_BL) == 2
    lst = e.m.blacklist_list()
    assert len(lst) == 1 and lst[0].hits == 2 and lst[0].expires is None
    assert lst[0].prefix == ipaddress.ip_network("10.66.0.0/16")
    e.m.blacklist_del("10.66.0.0/16")
    e.expect("после удаления", pkt.tcp4("10.66.3.4"), XDP_PASS)


def test_blacklist_v6(e):
    e.m.blacklist_add("2001:db8:1:2::/64")
    e.expect("в /64", pkt.tcp6("2001:db8:1:2::5"), XDP_DROP)
    e.expect("вне /64", pkt.tcp6("2001:db8:1:3::5"), XDP_PASS)


def test_blacklist_expired(e):
    e.m.blacklist_add("10.66.0.0/16", ttl=1, now_ns=boot_now_ns() - 10 * 10**9)
    e.m.blacklist_add("10.77.0.0/16", ttl=3600)
    e.expect("истёкший", pkt.tcp4("10.66.0.1"), XDP_PASS)
    e.expect("действующий", pkt.tcp4("10.77.0.1"), XDP_DROP)


def test_bad_packets(e):
    ok = pkt.tcp4("10.1.1.1")
    ihl3 = bytearray(ok)
    ihl3[14] = 0x43
    doff2 = bytearray(ok)
    doff2[14 + 20 + 12] = 2 << 4
    cases = [
        ("обрезанный IPv4", ok[:14 + 10]),
        ("ihl=3", bytes(ihl3)),
        ("TCP doff=2", bytes(doff2)),
        ("SYN+FIN", pkt.tcp4("10.1.1.1", flags="SF")),
        ("SYN+RST", pkt.tcp4("10.1.1.1", flags="SR")),
        ("NULL", pkt.tcp4("10.1.1.1", flags="")),
        ("Xmas", pkt.tcp4("10.1.1.1", flags="FPU")),
        ("FIN без ACK", pkt.tcp4("10.1.1.1", flags="F")),
    ]
    for name, data in cases:
        e.expect(name, data, XDP_DROP)
    assert e.cnt(CNT_XDP_DROP_BAD) == len(cases)
    e.expect("нормальный SYN", ok, XDP_PASS)
    e.expect("FIN+ACK", pkt.tcp4("10.1.1.1", flags="FA"), XDP_PASS)
    e.m.set_config(Config(flags=0))
    e.expect("Xmas при dropbad off", pkt.tcp4("10.1.1.1", flags="FPU"), XDP_PASS)


def test_pass_through(e):
    e.expect("ARP", pkt.arp(), XDP_PASS)
    assert e.cnt(CNT_XDP_NONIP) == 1
    e.expect("не первый фрагмент", pkt.frag4("10.1.1.1"), XDP_PASS)
    # флаги TCP за заголовком расширения IPv6 разбираются:
    e.expect("IPv6 hop-by-hop + SYN+FIN", pkt.tcp6("2001:db8::5", flags="SF", hbh=True), XDP_DROP)
    e.expect("IPv6 hop-by-hop + SYN", pkt.tcp6("2001:db8::5", hbh=True), XDP_PASS)


def test_syn_limit(e):
    e.m.set_config(Config(flags=CFG_DROP_BAD, syn_rate=10, syn_burst=10))
    passed = sum(e.run(pkt.tcp4("10.9.9.9")) == XDP_PASS for _ in range(30))
    assert 10 <= passed <= 11, f"пропущено {passed} SYN из 30, ожидалось 10"
    e.expect("ACK не ограничивается", pkt.tcp4("10.9.9.9", flags="A"), XDP_PASS)
    e.expect("другой источник", pkt.tcp4("10.9.9.10"), XDP_PASS)
    assert e.cnt(CNT_XDP_DROP_SYN) == 30 - passed

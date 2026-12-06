"""Этап 7: вердикты reject (TCP RST, ICMP/ICMPv6 «порт недоступен») и ask в TC.
BPF_PROG_TEST_RUN возвращает изменённый пакет — проверяем его поля и контрольные суммы."""
import os
import struct
import sys

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP, IPerror, UDPerror
from scapy.layers.inet6 import ICMPv6DestUnreach, IPv6
from scapy.layers.l2 import Ether

sys.path.insert(0, os.path.dirname(__file__))
from pkt import E  # noqa: E402
from test_vm import ME, OK, SHOT, Env  # noqa: E402

from rubezh import events, ir, libbpf  # noqa: E402
from rubezh.ir import Verdict  # noqa: E402

if os.geteuid() != 0:
    pytest.skip("нужен root (BPF_PROG_TEST_RUN)", allow_module_level=True)

REDIRECT = 7
ME6 = "2001:db8::1"
ASK_KEY = struct.Struct("<BBHIQ16s")
ASK_DEC = struct.Struct("<QII")


@pytest.fixture
def e():
    env = Env()
    rs = ir.Ruleset()
    c = rs.chain("input", "input", "accept")
    c.add(ir.port("tcp", "dport", 9), Verdict("reject"))
    c.add(ir.port("udp", "dport", 9), Verdict("reject"))
    c.add(ir.port("tcp", "dport", 22), Verdict("ask"))
    c.add(ir.proto("icmp"), Verdict("reject"))
    env.apply(rs)
    yield env
    env.obj.close()


def run(e, pkt):
    rc = e.ing.test_run(bytes(pkt), ctx=bytes(192))
    return rc, Ether(e.ing.data_out)


def csum_ok(pkt, cls) -> bool:
    """Контрольная сумма слоя cls совпадает с пересчитанной scapy по всему пакету
    (для TCP/UDP/ICMPv6 нужен псевдозаголовок IP)."""
    fld = "cksum" if cls is ICMPv6DestUnreach else "chksum"
    got = getattr(pkt[cls], fld)
    c = pkt.copy()
    setattr(c[cls], fld, None)
    return got == getattr(Ether(bytes(c))[cls], fld)


def test_rst4_for_syn(e):
    pkt = E / IP(src="10.20.0.7", dst=ME) / TCP(sport=40000, dport=9, seq=1000, flags="S")
    rc, out = run(e, pkt)
    assert rc == REDIRECT
    ip, t = out[IP], out[TCP]
    assert (ip.src, ip.dst, t.sport, t.dport) == (ME, "10.20.0.7", 9, 40000)
    assert t.flags == "RA" and t.seq == 0 and t.ack == 1001, "ack = seq + 1 (SYN)"
    assert out.dst == pkt.src and out.src == pkt.dst, "MAC-адреса переставлены"
    assert ip.len == 40 and len(out) == 14 + 40
    assert csum_ok(out, IP) and csum_ok(out, TCP)


def test_rst4_for_ack(e):
    pkt = E / IP(src="10.20.0.7", dst=ME) / TCP(sport=40001, dport=9, seq=5, ack=777, flags="PA") / (b"x" * 30)
    rc, out = run(e, pkt)
    assert rc == REDIRECT and out[TCP].flags == "R" and out[TCP].seq == 777
    assert csum_ok(out, TCP)


def test_rst6(e):
    pkt = E / IPv6(src="2001:db8::7", dst=ME6) / TCP(sport=40002, dport=9, seq=10, flags="S")
    rc, out = run(e, pkt)
    assert rc == REDIRECT
    assert (out[IPv6].src, out[IPv6].dst) == (ME6, "2001:db8::7") and out[IPv6].plen == 20
    assert out[TCP].flags == "RA" and out[TCP].ack == 11
    assert csum_ok(out, TCP)


def test_icmp4_port_unreachable(e):
    pkt = E / IP(src="10.20.0.7", dst=ME) / UDP(sport=5000, dport=9) / (b"q" * 100)
    rc, out = run(e, pkt)
    assert rc == REDIRECT
    ip, ic = out[IP], out[ICMP]
    assert (ip.src, ip.dst, ip.proto, ip.len) == (ME, "10.20.0.7", 1, 56)
    assert (ic.type, ic.code) == (3, 3)
    assert out[IPerror].src == "10.20.0.7" and out[UDPerror].dport == 9, "цитата исходного пакета"
    assert csum_ok(out, IP) and csum_ok(out, ICMP)


def test_icmp6_port_unreachable(e):
    pkt = E / IPv6(src="2001:db8::7", dst=ME6) / UDP(sport=5000, dport=9) / (b"q" * 100)
    rc, out = run(e, pkt)
    assert rc == REDIRECT
    ic = out[ICMPv6DestUnreach]
    assert (out[IPv6].src, out[IPv6].dst, out[IPv6].nh, out[IPv6].plen) == (ME6, "2001:db8::7", 58, 56)
    assert (ic.type, ic.code) == (1, 4)
    assert csum_ok(out, ICMPv6DestUnreach)


def test_reject_other_proto_is_drop(e):
    rc, _ = run(e, E / IP(src="10.20.0.7", dst=ME) / ICMP(type=8))
    assert rc == SHOT


def test_reply_mark_skipped(e):
    """Собранный ответ помечен RZ_MARK_REJ — на другом хуке он не проверяется повторно."""
    ctx = bytearray(192)
    struct.pack_into("<I", ctx, 8, 0x20000000)            # __sk_buff.mark
    pkt = E / IP(src="10.20.0.7", dst=ME) / TCP(dport=9, flags="S")
    assert e.ing.test_run(bytes(pkt), ctx=bytes(ctx)) == OK


def test_ask_input(e):
    got = []
    rb = libbpf.RingBuffer(e.m.events, lambda raw: got.append(events.decode(raw)))
    syn = E / IP(src="10.20.0.8", dst=ME) / TCP(sport=40010, dport=22, flags="S")
    assert e.ing.test_run(bytes(syn), ctx=bytes(192)) == SHOT, "решения нет → drop"
    assert e.ing.test_run(bytes(syn), ctx=bytes(192)) == SHOT
    rb.poll(100)
    assert len(got) == 1, "запрос не чаще раза в 5 с"
    assert got[0].kind == "ask" and got[0].src == "10.20.0.8" and got[0].dport == 22
    key = ASK_KEY.pack(1, 4, 22, 0, 0, bytes([10, 20, 0, 8]).ljust(16, b"\0"))
    e.m.need("ask_dec").update(key, ASK_DEC.pack(0, 1, 0))           # «разрешить всегда»
    assert e.ing.test_run(bytes(syn), ctx=bytes(192)) == OK
    other = E / IP(src="10.20.0.9", dst=ME) / TCP(sport=40011, dport=22, flags="S")
    assert e.ing.test_run(bytes(other), ctx=bytes(192)) == SHOT, "решение — только для этого источника"
    e.m.need("ask_dec").update(key, ASK_DEC.pack(0, 2, 0))           # «запретить»
    syn2 = E / IP(src="10.20.0.8", dst=ME) / TCP(sport=40012, dport=22, flags="S")
    assert e.ing.test_run(bytes(syn2), ctx=bytes(192)) == SHOT
    rb.close()


def _set_mode(e, mode):
    from rubezh.maps import with_mode
    c = e.m.get_config()
    c.flags = with_mode(c.flags, mode)
    e.m.set_config(c)


def test_mode_strict(e):
    """Этап 8: строгий режим — ask = drop без запроса; сохранённое «разрешить» не действует."""
    got = []
    rb = libbpf.RingBuffer(e.m.events, lambda raw: got.append(events.decode(raw)))
    _set_mode(e, "strict")
    key = ASK_KEY.pack(1, 4, 22, 0, 0, bytes([10, 20, 0, 21]).ljust(16, b"\0"))
    e.m.need("ask_dec").update(key, ASK_DEC.pack(0, 1, 0))
    for src, sp in (("10.20.0.20", 40100), ("10.20.0.21", 40101)):
        syn = E / IP(src=src, dst=ME) / TCP(sport=sp, dport=22, flags="S")
        assert e.ing.test_run(bytes(syn), ctx=bytes(192)) == SHOT
    rb.poll(100)
    assert got == [], "в строгом режиме запросы не создаются"
    _set_mode(e, "interactive")
    syn = E / IP(src="10.20.0.21", dst=ME) / TCP(sport=40102, dport=22, flags="S")
    assert e.ing.test_run(bytes(syn), ctx=bytes(192)) == OK, "в интерактивном решение снова действует"
    rb.close()


def test_mode_learning(e):
    """Этап 8: обучение — ask = accept и событие журнала с префиксом «обучение»."""
    got = []
    rb = libbpf.RingBuffer(e.m.events, lambda raw: got.append(events.decode(raw)))
    _set_mode(e, "learning")
    syn = E / IP(src="10.20.0.30", dst=ME) / TCP(sport=40200, dport=22, flags="S")
    assert e.ing.test_run(bytes(syn), ctx=bytes(192)) == OK
    assert e.ing.test_run(bytes(syn), ctx=bytes(192)) == OK
    rb.poll(100)
    assert len(got) == 1, "событие обучения — не чаще раза в 5 с на ключ"
    ev = got[0]
    assert ev.kind == "log" and ev.verdict == "accept" and ev.src == "10.20.0.30"
    assert events.prefix_of(ev, {}) == "обучение"
    _set_mode(e, "interactive")
    rb.close()

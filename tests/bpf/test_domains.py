"""Фильтр сайтов в ядре (этап 18): разбор DNS, TLS SNI, HTTP Host; решения dom_dec; режимы; QUIC."""
import os
import struct
import sys
import time

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.dns import DNS, DNSQR

sys.path.insert(0, os.path.dirname(__file__))
from pkt import E  # noqa: E402
from test_vm import Env  # noqa: E402

from rubezh import events, libbpf  # noqa: E402
from rubezh.domains import DF_HELD, DOM_DEC, DOM_KEY, DOM_STAT, KNOWN, dhash  # noqa: E402
from rubezh.maps import (CFG_DOMAINS, CFG_DROP_BAD, CFG_LEARNING, CFG_NOQUIC, CFG_STRICT, CNT_DOM_BLOCK,  # noqa: E402
                         CNT_DOM_SEEN, CNT_QUIC_BLOCK, Config)
from rubezh.prompts import ASK_DEC, ASK_KEY  # noqa: E402

if os.geteuid() != 0:
    pytest.skip("нужен root (BPF_PROG_TEST_RUN)", allow_module_level=True)

ME, WEB = "10.20.0.1", "93.184.216.34"
OK, SHOT, REDIRECT = 0, 2, 7


def ext(t: int, body: bytes) -> bytes:
    return struct.pack(">HH", t, len(body)) + body


def client_hello(sni: str | None, pad: int = 0, ech: bool = False, after: int = 0) -> bytes:
    exts = b""
    if pad:
        exts += ext(0x0015, b"\0" * pad)                       # padding — до SNI
    if sni is not None:
        sn = sni.encode()
        exts += ext(0, struct.pack(">HBH", len(sn) + 3, 0, len(sn)) + sn)
    if ech:
        exts += ext(0xfe0d, b"\0" * 8)
    if after:
        exts += ext(0x002b, b"\x02\x03\x04" + b"\0" * (after - 3))
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + struct.pack(">H", 4) + b"\x13\x01\x13\x02"
            + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


class D(Env):
    def __init__(self, flags=CFG_DROP_BAD | CFG_DOMAINS):
        super().__init__()
        self.m.set_config(Config(flags=flags))
        self.dec = self.m.need("dom_dec")
        self.seen = self.m.need("dom_seen")
        self.got = []
        self.rb = libbpf.RingBuffer(self.m.events, lambda raw: self.got.append(events.decode(raw)))
        self.sport = 41000

    def flags(self, f):
        self.m.set_config(Config(flags=f))

    def put(self, name, cat, action, src=0):
        self.dec.update(struct.pack("<Q", dhash(name)), DOM_DEC.pack(cat, action, 0, src))

    def known(self, name, ns=None):
        """Имя проверено службой (dom_known): ядро не придерживает соединение."""
        v = ns if ns is not None else KNOWN | time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        self.m.need("dom_known").update(struct.pack("<Q", dhash(name.lower())), struct.pack("<Q", v))

    def tls(self, sni, dport=443, hold=False, **kw):
        """Новое соединение: SYN, затем ClientHello. Возврат: результат для ClientHello.
        hold=False — имя заранее «проверено службой» (иначе незнакомое имя придерживается)."""
        if sni and not hold:
            self.known(sni)
        self.sport += 1
        sp = self.sport
        assert self.run(IP(src=ME, dst=WEB) / TCP(sport=sp, dport=dport, flags="S", seq=999), egress=True) == OK
        return self.run(IP(src=ME, dst=WEB) / TCP(sport=sp, dport=dport, flags="PA", seq=1000)
                        / client_hello(sni, **kw), egress=True)

    def again(self, data, seq=1000, dport=443):
        """Тот же порт источника (повтор пакета того же соединения)."""
        return self.run(IP(src=ME, dst=WEB) / TCP(sport=self.sport, dport=dport, flags="PA", seq=seq) / data,
                        egress=True)

    def seen_names(self):
        out = {}
        for k, v in self.seen.items():
            h, fam, src, hook, cl = DOM_KEY.unpack(k)
            n, denied, _l, _da, dport, cat, action, flags, nl, name = DOM_STAT.unpack(v)
            out[name[:nl].decode()] = {"src": src, "hook": hook, "n": n, "denied": denied, "cat": cat,
                                       "action": action, "flags": flags, "hash": h}
        return out

    def poll(self):
        self.rb.poll(0)
        r, self.got = self.got, []
        return r


@pytest.fixture
def d():
    env = D()
    yield env
    env.rb.close()
    env.obj.close()


def test_sni_seen_and_hash(d):
    assert d.tls("WWW.Example.COM") == OK
    s = d.seen_names()
    assert "www.example.com" in s
    assert s["www.example.com"]["hash"] == dhash("www.example.com")
    assert s["www.example.com"]["src"] == 2 and s["www.example.com"]["hook"] == 3
    ev = d.poll()
    assert ev and ev[0].kind == "domain" and ev[0].domain == "www.example.com" and ev[0].dflags & 16, \
        "новое имя — событие для классификации"
    assert d.m.counter(CNT_DOM_SEEN).packets == 1


def test_listed_suffix_blocks_with_rst(d):
    d.put("evil.com", 1, 2, src=3)
    assert d.tls("login.evil.com") == REDIRECT, "опасный сайт — сброс"
    assert d.tls("notevil.com") == OK, "суффикс по границе метки"
    assert d.m.counter(CNT_DOM_BLOCK).packets == 1
    ev = [e for e in d.poll() if e.verdict == "reject"]
    assert ev and ev[0].domain == "login.evil.com" and ev[0].dcat == 1 and ev[0].dhit == dhash("evil.com")
    assert events.prefix_of(ev[0], {}) == "сайт: опасный"


def test_admin_allow_beats_listed_child(d):
    d.put("bad.example.org", 1, 2)
    d.put("example.org", 4, 1)
    assert d.tls("bad.example.org") == OK, "исключение администратора важнее списка"
    d.put("example.org", 4, 2)
    assert d.tls("www.example.org") == REDIRECT, "исключение «запретить»"


def test_ask_modes(d):
    d.put("gogle.com", 2, 7)
    key = ASK_KEY.pack(3, 0, 0, 0, dhash("gogle.com"), bytes(16))
    assert d.tls("www.gogle.com") == SHOT, "интерактивный: ждём решения (молча)"
    ev = d.poll()
    assert [e.kind for e in ev] == ["domask"] and ev[0].dhit == dhash("gogle.com")
    assert d.again(client_hello("www.gogle.com")) == SHOT, "повтор до решения — снова ждём, без нового запроса"
    assert d.poll() == []
    for _ in range(15):                                # повторов больше лимита разбираемых пакетов — всё равно ждём
        assert d.again(client_hello("www.gogle.com")) == SHOT
    d.m.need("ask_dec").update(key, ASK_DEC.pack(0, 1, 0))
    assert d.again(client_hello("www.gogle.com")) == OK, "оператор разрешил"
    d.m.need("ask_dec").update(key, ASK_DEC.pack(0, 2, 0))
    assert d.tls("gogle.com") == REDIRECT, "оператор запретил"
    d.flags(CFG_DROP_BAD | CFG_DOMAINS | CFG_STRICT)
    d.m.need("ask_dec").delete(key)
    assert d.tls("gogle.com") == REDIRECT, "строгий"
    d.flags(CFG_DROP_BAD | CFG_DOMAINS | CFG_LEARNING)
    d.m.need("ask_seen").delete(key)                  # запрос был меньше 5 с назад — событие ограничено
    d.poll()
    assert d.tls("mail.gogle.com") == OK, "обучение"
    ev = d.poll()
    assert ev and ev[0].kind == "domain" and ev[0].verdict == "accept" and ev[0].dflags & 4
    assert events.prefix_of(ev[0], {}) == "сайт: обучение"
    assert d.tls("www.gogle.com") == OK and d.poll() == [], "повтор в течение 5 с — без нового события"


def test_http_host(d):
    d.put("bad.test", 1, 2)
    req = b"GET /x HTTP/1.1\r\nUser-Agent: t\r\nHost: Bad.Test:8080\r\nAccept: */*\r\n\r\n"
    d.sport += 1
    d.run(IP(src=ME, dst=WEB) / TCP(sport=d.sport, dport=80, flags="S", seq=1), egress=True)
    assert d.again(req, seq=2, dport=80) == REDIRECT
    assert d.seen_names()["bad.test"]["src"] == 3


def test_dns_query_seen_not_blocked(d):
    d.put("evil.com", 1, 2)
    q = IP(src=ME, dst="10.20.0.53") / UDP(sport=5353, dport=53) / DNS(rd=1, qd=DNSQR(qname="Mail.Evil.com"))
    assert d.run(q, egress=True) == OK, "DNS — только учёт"
    s = d.seen_names()["mail.evil.com"]
    assert s["src"] == 1 and s["cat"] == 1


def test_quic_rejected(d):
    q = IP(src=ME, dst=WEB) / UDP(sport=5555, dport=443) / (b"\xc0" + b"\0" * 40)
    assert d.run(q, egress=True) == OK, "запрет QUIC выключен"
    d.flags(CFG_DROP_BAD | CFG_DOMAINS | CFG_NOQUIC)
    q = IP(src=ME, dst=WEB) / UDP(sport=5557, dport=443) / (b"\xc0" + b"\0" * 40)
    assert d.run(q, egress=True) == REDIRECT, "QUIC — ICMP «порт недоступен»"
    assert d.m.counter(CNT_QUIC_BLOCK).packets == 1
    d.flags(CFG_DROP_BAD | CFG_NOQUIC)                     # фильтр выключен — QUIC пропускается
    assert d.run(IP(src=ME, dst=WEB) / UDP(sport=5556, dport=443) / b"x", egress=True) == OK


def test_disabled_does_nothing(d):
    d.flags(CFG_DROP_BAD)
    d.put("evil.com", 1, 2)
    assert d.tls("evil.com") == OK
    assert d.seen_names() == {}


def test_split_client_hello(d):
    d.put("split.example", 1, 2)
    ch = client_hello("split.example", pad=1400)
    cut = 5 + 4 + 2 + 32 + 33 + 2 + 4 + 2 + 2 + 4 + 1400            # сразу после расширения padding
    d.sport += 1
    d.run(IP(src=ME, dst=WEB) / TCP(sport=d.sport, dport=443, flags="S", seq=999), egress=True)
    assert d.again(ch[:cut], seq=1000) == OK, "первый сегмент — имени ещё нет"
    assert d.again(ch[cut:], seq=1000 + cut) == REDIRECT, "SNI во втором сегменте"


def test_ech_flag_and_done(d):
    assert d.tls("cover.example.net", ech=True) == OK
    assert d.seen_names()["cover.example.net"]["flags"] & 1
    d.put("other.test", 1, 2)
    assert d.again(client_hello("other.test"), seq=2000) == OK, "имя соединения уже обработано"


def test_no_sni_and_garbage(d):
    assert d.tls(None) == OK
    d.sport += 1
    d.run(IP(src=ME, dst=WEB) / TCP(sport=d.sport, dport=22, flags="S", seq=1), egress=True)
    assert d.again(b"SSH-2.0-OpenSSH_9.6\r\n", seq=2, dport=22) == OK
    assert d.again(b"\x16\x03\x01\x00\x05\x01" + b"\xff" * 64, seq=30, dport=22) == OK
    assert d.seen_names() == {}


def test_domain_rules(d):
    from rubezh.lang.compiler import compile_text
    from rubezh.maps import CFG_DOMRULES
    text = """
    table inet t {
        set social { type domain; elements = { "vk.com", "ok.ru" } }
        chain output { type filter hook output priority 0; policy accept;
            domain @social reject
            domain "blocked.test" drop
            domain listed counter accept
            domain != "keep.test" tcp dport 8443 drop
        }
    }
    """
    rs = compile_text(text, "t.rbz").ruleset
    d.flags(CFG_DROP_BAD)                       # фильтр сайтов выключен: имена разбираются ради правил
    d.apply(rs)
    assert d.m.get_config().flags & CFG_DOMRULES
    assert d.tls("m.vk.com") == REDIRECT, "набор доменов, поддомен"
    assert d.tls("vk.company.test") == OK
    assert d.tls("blocked.test") == SHOT
    assert d.tls("keep.test", dport=8443) == OK
    assert d.tls("other.test", dport=8443) == SHOT
    d.put("evil.com", 1, 2)
    assert d.tls("evil.com") == OK, "domain listed accept (фильтр выключен — категория только для правил)"
    rs2 = compile_text("table inet t { chain output { type filter hook output priority 0; policy accept; } }",
                       "t.rbz").ruleset
    d.apply(rs2)
    assert not d.m.get_config().flags & CFG_DOMRULES


def test_unknown_name_held_until_classified(d):
    """Незнакомое имя придерживается, пока служба не определит категорию (иначе первое
    соединение к подозрительному сайту успевает пройти)."""
    assert d.tls("www.new-site.test", hold=True) == SHOT, "первая встреча — ждём классификации"
    ev = d.poll()
    assert len(ev) == 1 and ev[0].domain == "www.new-site.test" and ev[0].dflags & 16 and ev[0].dflags & DF_HELD
    assert d.again(client_hello("www.new-site.test")) == SHOT, "повтор до ответа службы — снова ждём"
    assert d.poll() == [], "событие — одно"
    for _ in range(12):                                # и после лимита разбираемых пакетов
        assert d.again(client_hello("www.new-site.test")) == SHOT
    d.known("www.new-site.test")
    assert d.again(client_hello("www.new-site.test")) == OK, "служба проверила — пропускаем"
    # подозрительное: служба записала категорию — повтор идёт по режиму работы
    assert d.tls("www.gogle.com", hold=True) == SHOT
    d.put("gogle.com", 2, 7)
    d.known("www.gogle.com")
    d.flags(CFG_DROP_BAD | CFG_DOMAINS | CFG_STRICT)
    assert d.again(client_hello("www.gogle.com")) == REDIRECT, "строгий — сброс"
    # служба не ответила за 2 с — пропускаем, чтобы не держать сеть
    d.flags(CFG_DROP_BAD | CFG_DOMAINS)
    assert d.tls("slow.test", hold=True) == SHOT
    d.known("slow.test", time.clock_gettime_ns(time.CLOCK_BOOTTIME) - 3_000_000_000)
    assert d.again(client_hello("slow.test")) == OK
    # обучение — не придерживается
    d.flags(CFG_DROP_BAD | CFG_DOMAINS | CFG_LEARNING)
    assert d.tls("learn-new.test", hold=True) == OK

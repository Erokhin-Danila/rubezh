"""Этап 18: фильтр сайтов в службе — имена, PSL, похожие имена, списки, карта dom_dec, учёт, события.
Карты ядра подменены словарями (root не нужен)."""
import contextlib
import struct
from datetime import datetime

import pytest

from rubezh import domains as D
from rubezh import events
from rubezh.maps import CFG_DOMAINS, CFG_NOQUIC, CFG_STRICT
from rubezh.store import Store

from test_manager import FakeMaps

PSL_TEXT = "com\nru\nnet\norg\nxyz\nco.uk\nuk\nio\ngithub.io\n*.ck\n!www.ck\nрф\n"
TOP = ["google.com", "yandex.ru", "sberbank.ru", "paypal.com", "github.com", "apple.com", "mail.ru", "office.com"]


@pytest.fixture
def env(tmp_path):
    fm = FakeMaps()
    st = Store(str(tmp_path / "r.db"))
    feeds = {}
    f = D.DomainFilter(st, lambda: contextlib.nullcontext(fm), base=str(tmp_path / "dom"),
                       psl=D.PSL(text=PSL_TEXT), top=TOP, fetch=lambda url: feeds[url])
    yield f, st, fm, feeds
    st.close()


def kmap(fm):
    return {int.from_bytes(k, "little"): D.DOM_DEC.unpack(v) for k, v in fm.need("dom_dec").items()}


def test_norm_and_hash():
    assert D.norm("WWW.Example.COM.") == "www.example.com"
    assert D.norm("пример.рф") == "xn--e1afmkfd.xn--p1ai"
    for bad in ("", "localhost", "1.2.3.4", "a..b", "a b.com", "x" * 64 + ".com"):
        assert D.norm(bad) is None, bad
    # FNV-1a 64 по перевёрнутой строке; суффикс «com» — хэш «moc»
    h = 0xcbf29ce484222325
    for c in b"moc":
        h = ((h ^ c) * 0x100000001b3) & (2**64 - 1)
    assert D.dhash("com") == h
    assert D.parents("a.b.c") == ["a.b.c", "b.c", "c"]


def test_psl():
    p = D.PSL(text=PSL_TEXT)
    assert p.registrable("a.b.example.co.uk") == "example.co.uk"
    assert p.registrable("user.github.io") == "user.github.io"
    assert p.registrable("x.y.ck") == "x.y.ck" and p.registrable("a.www.ck") == "www.ck"
    assert p.registrable("сайт.рф".encode("idna").decode()) == "xn--80aswg.xn--p1ai"
    assert p.split("google.com") == ("google", "com")


@pytest.mark.parametrize("name,part", [
    ("gogle.com", "пропущена буква"), ("gooogle.com", "лишняя буква"), ("googel.com", "переставлены"),
    ("goog1e.com", "подмена символов"), ("yamdex.ru", "заменена"), ("sberbank.xyz", "другой зоне"),
    ("sberbank-online.xyz", "содержит название sberbank.ru"), ("google.com.login-portal.net", "google.com"),
    ("paypa1.com", "paypal.com"), ("g\u043e\u043egle.com", "смешение алфавитов"),
    ("\u0430\u0440\u0440\u04cf\u0435.com", "подмена символов"),
])
def test_lookalikes(name, part):
    r = D.Refs(D.PSL(text=PSL_TEXT), TOP)
    res = r.check(D.norm(name))
    assert res and part in res[0], (name, res)


@pytest.mark.parametrize("name", ["google.com", "mail.google.com", "kotiki-shop.ru", "postoffice.co.uk",
                                  "mail.ru", "example.org"])
def test_not_lookalike(name):
    assert D.Refs(D.PSL(text=PSL_TEXT), TOP).check(name) is None


def test_parse_formats():
    assert D.parse_list("# c\nevil.com\n||ads.example.org^\n*.wild.net\n1.2.3.4\n", "domains") == \
        ["evil.com", "ads.example.org", "wild.net"]
    assert D.parse_list("0.0.0.0 bad.ru\n127.0.0.1 localhost\n::1 v6.bad.ru\n", "hosts") == ["bad.ru", "v6.bad.ru"]
    assert D.parse_list("https://Login.Phish.com:8443/a?b\nhttp://1.2.3.4/x\nphish2.net/path\n", "urls") == \
        ["login.phish.com", "phish2.net"]


def test_lists_to_kernel_and_classify(env):
    f, st, fm, feeds = env
    src = f.sources()
    assert [s["fmt"] for s in src] == ["urls", "domains", "hosts", "domains"]
    feeds[src[0]["url"]] = "https://login.phish.com/x\n"
    feeds[src[1]["url"]] = "evil.com\nbad.example.org\n"
    feeds[src[2]["url"]] = "0.0.0.0 malware.net\n"
    res = f.update("admin")
    assert res[src[1]["name"]] == 2
    km = kmap(fm)
    assert km[D.dhash("evil.com")] == (D.CAT_LISTED, D.V_DROP, 0, src[1]["id"])
    assert km[D.dhash("dns.google")][:2] == (D.CAT_DOH, D.V_DROP), "DoH запрещён по умолчанию"
    assert f.classify("a.evil.com")[0] == D.CAT_LISTED
    assert f.classify("gogle.com")[0] == D.CAT_SUSP
    assert f.classify("www.google.com")[0] == D.CAT_REF
    assert f.classify("kotiki.ru")[0] == D.CAT_NORMAL
    # исключение важнее списка; запись в ядре — тоже
    f.set_exception("example.org", "allow", "admin")
    assert f.classify("bad.example.org")[0] == D.CAT_ADMIN
    assert kmap(fm)[D.dhash("example.org")] == (D.CAT_ADMIN, D.V_ACCEPT, 0, 0)
    # выключенный список уходит из ядра
    f.toggle_source(src[1]["id"], False, "admin")
    assert D.dhash("evil.com") not in kmap(fm)
    assert f.classify("evil.com")[0] != D.CAT_LISTED
    f.toggle_source(src[1]["id"], True, "admin")
    assert D.dhash("evil.com") in kmap(fm)
    # DoH разрешён — записи уходят
    f.set_options("admin", nodoh=False)
    assert D.dhash("dns.google") not in kmap(fm)
    # ошибка загрузки — прежняя копия остаётся
    feeds.pop(src[1]["url"])
    f.update("admin")
    assert D.dhash("evil.com") in kmap(fm)
    assert "ошибка" in [s for s in f.sources() if s["id"] == src[1]["id"]][0]["status"]


def test_full_sync_removes_stale(env):
    f, st, fm, feeds = env
    fm.need("dom_dec").update((12345).to_bytes(8, "little"), D.DOM_DEC.pack(1, 2, 0, 0))
    f.import_list("Свой", "one.test\ntwo.test\n", "admin")
    r = f.restore()
    km = kmap(fm)
    assert 12345 not in km and D.dhash("one.test") in km and r["listed"] == 2


def test_protected_names(env):
    f, st, fm, feeds = env
    assert f.classify("zavod-rubez.ru")[0] == D.CAT_NORMAL
    f.add_protect("www.zavod-rubezh.ru", "admin")
    assert [p["name"] for p in f.protected()] == ["zavod-rubezh.ru"]
    assert f.classify("zavod-rubezh.ru")[0] == D.CAT_REF
    assert f.classify("zavod-rubez.ru")[0] == D.CAT_SUSP
    assert f.classify("zavod-rubezh.com")[0] == D.CAT_SUSP
    c = f.check("portal.zavod-rubezh.ru")
    assert c["verdict"] == "allow" and "защищаемое" in c["reason"]


def ev(kind, name, flags=16, src="10.20.0.1", dst="93.184.216.34", dsrc="tls", verdict="accept", hit=0, cat=0,
       sport=41000):
    return events.Event(datetime.now(), 0, 1, 60, "output", verdict, 4, "tcp", sport, 443, "new", src, dst, kind,
                        domain=name, dhash=D.dhash(name), dhit=hit, dsrc=dsrc, dcat=cat, dflags=flags)


def test_new_name_event_suspicious_kills(env):
    f, st, fm, feeds = env
    assert f.on_event(ev("domain", "www.gogle.com")) is False, "новое имя — не в журнал"
    assert kmap(fm)[D.dhash("gogle.com")][:2] == (D.CAT_SUSP, D.V_ASK), "решение — на уровне регистрируемого имени"
    killed = fm.need("ct_killed")
    assert D.ct_key(4, 6, "10.20.0.1", 41000, "93.184.216.34", 443) in killed
    assert st.db.execute("SELECT cat FROM domains WHERE name = 'www.gogle.com'").fetchone()[0] == D.CAT_SUSP
    # обычное имя — в dom_dec ничего не пишется, но ядро узнаёт, что имя проверено
    f.on_event(ev("domain", "kotiki.ru"))
    assert D.dhash("kotiki.ru") not in kmap(fm)
    known = {int.from_bytes(k, "little"): int.from_bytes(v, "little") for k, v in fm.need("dom_known").items()}
    assert known[D.dhash("kotiki.ru")] & D.KNOWN and known[D.dhash("www.gogle.com")] & D.KNOWN
    # придержанное ядром соединение не разрывается: повтор ClientHello получит решение по режиму
    fm.need("ct_killed").clear()
    f.on_event(ev("domain", "www.gooogle.com", sport=41001, flags=16 | D.DF_HELD))
    assert not fm.need("ct_killed")
    # блокировка и запрос — в журнал
    assert f.on_event(ev("domain", "evil.com", flags=0, verdict="reject", cat=1)) is True
    assert f.on_event(ev("domask", "gogle.com", flags=0, verdict="ask")) is True


def test_learning_does_not_kill(env):
    f, st, fm, feeds = env
    from rubezh.maps import CFG_LEARNING
    fm.cfg.flags = CFG_LEARNING
    f.on_event(ev("domain", "gogle.com"))
    assert not fm.need("ct_killed")


def test_poll_records_and_ipname(env):
    f, st, fm, feeds = env
    st.db.execute("INSERT INTO app_dests (path, dst, dport, proto, n, last) VALUES "
                  "('/usr/bin/firefox', '93.184.216.34', 443, 'tcp', 1, 1)")
    seen = fm.need("dom_seen")
    ip = lambda a: bytes(map(int, a.split("."))).ljust(16, b"\0")      # noqa: E731
    for name, src, hook, cl in (("www.example.com", 2, 3, "10.20.0.1"), ("www.example.com", 1, 3, "10.20.0.1"),
                                ("vk.com", 2, 2, "10.10.0.2")):
        k = D.DOM_KEY.pack(D.dhash(name), 4, src, hook, ip(cl))
        nm = name.encode()
        seen[k] = D.DOM_STAT.pack(3, 1, 0, ip("93.184.216.34"), 443, 0, 1, 0, len(nm), nm.ljust(128, b"\0"))
    assert f.poll() == 3
    assert not seen, "прочитанное удаляется из карты"
    r = st.db.execute("SELECT * FROM domains WHERE name = 'www.example.com'").fetchone()
    assert r["n"] == 6 and r["src"] == "dns,tls" and r["denied"] == 2
    cl = {x["client"] for x in st.db.execute("SELECT client FROM domain_clients")}
    assert cl == {"/usr/bin/firefox", "этот компьютер (DNS)", "10.10.0.2"}
    assert f.name_of("93.184.216.34") in ("www.example.com", "vk.com")
    inv = f.inventory()
    assert {d["name"] for d in inv["domains"]} == {"www.example.com", "vk.com"}
    assert inv["lists"]["sources"][0]["builtin"] == 1


def test_title_and_flags(env):
    f, st, fm, feeds = env
    t, info = f.title_of(ev("domask", "gogle.com", flags=0, verdict="ask", hit=D.dhash("gogle.com")))
    assert "открывает gogle.com" in t and "google.com" in t and info["registrable"] == "gogle.com"
    f.update_async = lambda *a: False
    f.set_enabled(True, "admin")
    assert fm.cfg.flags & CFG_DOMAINS and fm.cfg.flags & CFG_NOQUIC
    fm.cfg.flags |= CFG_STRICT
    f.set_options("admin", noquic=False)
    assert fm.cfg.flags & CFG_STRICT and not fm.cfg.flags & CFG_NOQUIC, "остальные биты не трогаются"
    assert f.check("gogle.com")["verdict"] == "block"
    f.set_enabled(False, "admin")
    assert not fm.cfg.flags & CFG_DOMAINS


def test_prompt_for_domain(env):
    f, st, fm, feeds = env
    from rubezh.prompts import ASK_KEY, Prompts
    p = Prompts(st, lambda: contextlib.nullcontext(fm))
    p.domain_title = f.title_of
    e = ev("domask", "www.gogle.com", flags=0, verdict="ask", hit=D.dhash("gogle.com"))
    p.on_event(e, "сайт: запрос")
    pend = p.pending()
    assert len(pend) == 1 and pend[0]["kind"] == "domain"
    assert pend[0]["akey"] == ASK_KEY.pack(3, 0, 0, 0, D.dhash("gogle.com"), bytes(16)).hex()
    p.decide(pend[0]["id"], "allow", "operator", 0)
    v = fm.need("ask_dec")[bytes.fromhex(pend[0]["akey"])]
    assert struct.unpack("<QII", v)[1] == 1
    assert st.db.execute("SELECT domain FROM events").fetchone()[0] == "www.gogle.com"


def test_bundled_reference_list(tmp_path):
    """Эталон в пакете — Tranco top-10k с номером списка (воспроизводимость)."""
    st = Store(str(tmp_path / "r.db"))
    f = D.DomainFilter(st, lambda: contextlib.nullcontext(FakeMaps()), base=str(tmp_path / "dom"),
                       psl=D.PSL(text=PSL_TEXT), fetch=lambda url: b"")
    r = f.ref_info()
    assert r["count"] == 10000 and r["list_id"] and r["date"] and r["url"].startswith("https://tranco-list.eu/list/")
    top = f.top()
    assert top[0] == "google.com" and len(set(top)) == 10000 and not any(t.startswith("#") for t in top)
    assert "gogle.com" not in top, "опечатки не должны попадать в эталон"


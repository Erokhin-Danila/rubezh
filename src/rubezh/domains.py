"""Фильтр сайтов (этап 18, specs/18-domains.md): имена сайтов, категории, списки, учёт.

Ядро (bpf/domain.h) извлекает имя сайта из первых пакетов соединения (DNS, TLS SNI, HTTP Host),
считает хэш FNV-1a 64 по перевёрнутому имени и ищет решение в карте `dom_dec` — по полному имени и
по суффиксам. Служба решает, что записать в эту карту:

  опасные      — имена из списков фишинговых и вредоносных сайтов (OpenPhish, Phishing.Database,
                 URLhaus) → запрет (сброс соединения);
  DoH          — известные серверы DNS-over-HTTPS (если включён запрет DoH) → запрет: браузер
                 возвращается к обычному DNS, и имена снова видны;
  исключения   — решения администратора: разрешить / запретить / по режиму работы; важнее списков;
  подозрительные — имена, похожие на известные сайты или на защищаемые имена организации
                 (опечатка, подмена символов, смешение алфавитов, чужой бренд, другая зона) →
                 по режиму работы: обучение — пропустить и записать, интерактивный — спросить
                 оператора, строгий — запретить.

Обычные имена в ядро не пишутся. Новое имя ядро сообщает событием; служба классифицирует его сразу
и, если оно подозрительное, записывает решение и разрывает уже открытое соединение (карта ct_killed),
так что следующая попытка идёт по режиму работы.
"""
from __future__ import annotations

import bisect
import heapq
import itertools
import ipaddress
import os
import re
import struct
import threading
import time
import unicodedata
import urllib.parse
import urllib.request
from array import array

from .maps import CFG_DOMAINS, CFG_NOQUIC, mode_of

# ---------------------------------------------------------------- форматы карт (bpf/domain.h)
DOM_DEC = struct.Struct("<BBHI")                 # struct rz_dom_dec, 8 байт
DOM_KEY = struct.Struct("<QBBB5x16s")            # struct rz_dom_key, 32 байта
DOM_STAT = struct.Struct("<QQQ16sHBBBBxx128s")   # struct rz_dom_stat, 176 байт
CT_KEY = struct.Struct("<BBHHH16s16s")           # struct rz_ct_key

CAT_NONE, CAT_LISTED, CAT_SUSP, CAT_DOH, CAT_ADMIN, CAT_NORMAL, CAT_REF = range(7)
CAT_NAME = {CAT_LISTED: "listed", CAT_SUSP: "suspicious", CAT_DOH: "doh", CAT_ADMIN: "exception",
            CAT_NORMAL: "normal", CAT_REF: "normal"}
CAT_RU = {CAT_LISTED: "опасный", CAT_SUSP: "подозрительный", CAT_DOH: "сервер DoH", CAT_ADMIN: "исключение",
          CAT_NORMAL: "обычный", CAT_REF: "обычный (известный сайт)", CAT_NONE: "—"}
V_ACCEPT, V_DROP, V_ASK = 1, 2, 7
ACTION_RU = {"allow": "разрешить", "deny": "запретить", "ask": "по режиму работы"}
ACTION_V = {"allow": V_ACCEPT, "deny": V_DROP, "ask": V_ASK}
SRC_KIND = {1: "dns", 2: "tls", 3: "http"}
HOOK = {1: "input", 2: "forward", 3: "output"}
DF_ECH, DF_TRUNC, DF_LEARN, DF_DNS, DF_NEW, DF_HELD = 1, 2, 4, 8, 16, 32
KNOWN = 1 << 63           # dom_known: имя проверено службой (ядро больше не придерживает соединение)

FNV_OFF = 0xcbf29ce484222325
FNV_PRIME = 0x100000001b3
M64 = (1 << 64) - 1

DATA_DIR = "/var/lib/rubezh/domains"
PSL_PATH = "/usr/share/publicsuffix/public_suffix_list.dat"
TOP_PATH = os.path.join(os.path.dirname(__file__), "data", "tranco-top10k.txt")
UPDATE_EVERY = 24 * 3600
RETRY_AFTER = 3600              # повтор после попытки обновления, если какой-то источник не скачался
MAX_DOWNLOAD = 64 << 20
MAX_SUSP_KERNEL = 50_000
KEEP_DAYS = 30
KEEP_ROWS = 20_000

# Известные серверы DNS-over-HTTPS (браузеры и системы, включаемые по умолчанию или в одно нажатие).
DOH_HOSTS = (
    "dns.google", "dns.google.com", "8888.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
    "security.cloudflare-dns.com", "family.cloudflare-dns.com", "dns.quad9.net", "dns9.quad9.net",
    "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com", "doh.familyshield.opendns.com",
    "dns.adguard.com", "dns.adguard-dns.com", "unfiltered.adguard-dns.com", "family.adguard-dns.com",
    "dns-unfiltered.adguard.com", "doh.cleanbrowsing.org", "dns.nextdns.io", "doh.dns.sb", "dns.sb",
    "doh.mullvad.net", "dns.mullvad.net", "dns.controld.com", "freedns.controld.com", "dns0.eu",
    "doh.libredns.gr", "ordns.he.net", "common.dot.dns.yandex.net", "safe.dot.dns.yandex.net",
    "family.dot.dns.yandex.net", "dns.alidns.com", "doh.pub", "doh.360.cn", "dns.twnic.tw",
)

DEFAULT_SOURCES = (
    # имя, адрес, формат, включён, лицензия
    ("OpenPhish (бесплатная лента)", "https://openphish.com/feed.txt", "urls", 1, "OpenPhish Community"),
    ("Phishing.Database (активные)",
     "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
     "domains", 1, "MIT"),
    ("URLhaus — вредоносные сайты", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
     "hosts", 1, "CC0 / MIT"),
    ("Phishing Army", "https://phishing.army/download/phishing_army_blocklist.txt", "domains", 0, "CC BY-NC 4.0"),
)
FORMATS = ("domains", "hosts", "urls")

_NAME_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
_IPLIKE = re.compile(r"[0-9.]+")


# ---------------------------------------------------------------- имена и хэши
def dhash(name: str) -> int:
    """FNV-1a 64 по перевёрнутому имени — как rz_hash_step в ядре."""
    h = FNV_OFF
    for c in reversed(name.encode("ascii")):
        h = ((h ^ c) * FNV_PRIME) & M64
    return h


def parents(name: str) -> list[str]:
    """«a.b.example.com» → [«a.b.example.com», «b.example.com», «example.com», «com»]."""
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def norm(name: str) -> str | None:
    """Привести имя к виду, в каком его видит ядро: нижний регистр, punycode, без точки в конце."""
    n = (name or "").strip().strip(".").lower()
    if not n or len(n) > 253:
        return None
    if not n.isascii():
        try:
            n = n.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not _NAME_RE.fullmatch(n) or _IPLIKE.fullmatch(n) or ".." in n:
        return None
    if any(len(lb) > 63 for lb in n.split(".")):
        return None
    return n


def to_unicode(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except UnicodeError:
            return label
    return label


def ct_key(family: int, proto: int, src: str, sport: int, dst: str, dport: int) -> bytes:
    """Нормализованный ключ conntrack (rz_ct_make_key) — для разрыва соединения."""
    sa = ipaddress.ip_address(src).packed.ljust(16, b"\0")
    da = ipaddress.ip_address(dst).packed.ljust(16, b"\0")
    if sa < da or (sa == da and sport <= dport):
        return CT_KEY.pack(family, proto, sport, dport, 0, sa, da)
    return CT_KEY.pack(family, proto, dport, sport, 0, da, sa)


# ---------------------------------------------------------------- список публичных суффиксов
class PSL:
    """Public Suffix List: «example.co.uk» → суффикс «co.uk», регистрируемое имя «example.co.uk»."""

    def __init__(self, path: str = PSL_PATH, text: str | None = None):
        self.rules: set[str] = set()
        self.wild: set[str] = set()
        self.exc: set[str] = set()
        if text is None:
            try:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
            except OSError:
                text = ""
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            r = line.split()[0].lower()
            kind = self.rules
            if r.startswith("!"):
                kind, r = self.exc, r[1:]
            elif r.startswith("*."):
                kind, r = self.wild, r[2:]
            try:
                r = ".".join(lb if lb.isascii() else lb.encode("idna").decode("ascii") for lb in r.split("."))
            except UnicodeError:
                continue
            kind.add(r)
        self.loaded = bool(self.rules)

    def suffix(self, name: str) -> str:
        labels = name.split(".")
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exc:
                return ".".join(labels[i + 1:])
            if cand in self.rules:
                return cand
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wild:
                return cand
        return labels[-1]

    def registrable(self, name: str) -> str:
        suf = self.suffix(name)
        if name == suf:
            return name
        head = name[:-len(suf) - 1]
        return head.rsplit(".", 1)[-1] + "." + suf

    def split(self, name: str) -> tuple[str, str]:
        """Регистрируемое имя → (метка, суффикс): «google.com» → («google», «com»)."""
        suf = self.suffix(name)
        if name == suf:
            return name, ""
        return name[:-len(suf) - 1].rsplit(".", 1)[-1], suf


# ---------------------------------------------------------------- похожие имена
# Похожие символы (подмножество Unicode TR39 confusables): кириллица, греческий, цифры → латиница.
_CONF = {
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "ɡ": "g", "ӏ": "l", "һ": "h", "ь": "b", "п": "n", "г": "r", "з": "3",
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ω": "w",
    "0": "o", "1": "l", "3": "e", "5": "s", "!": "i", "|": "l",
}
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))
# классические общие зоны: домены в них компании обычно регистрируют сами (не признак Ч5)
_CLASSIC_TLD = {"com", "net", "org", "edu", "gov", "mil", "int"}
# короткие общие слова — не «бренды» (иначе postoffice.example подозревался бы из-за office.com)
_GENERIC = {"office", "store", "cloud", "online", "music", "video", "games", "media", "global", "world",
            "radio", "money", "photo", "files", "drive", "maps", "health", "smart", "digital", "travel",
            "booking", "market", "search", "share", "social", "stream", "studio", "support", "system",
            "update", "weather", "academy", "center", "service", "network", "server", "static", "images",
            "content", "connect", "secure", "login", "account", "portal", "mobile", "email", "people",
            "sports", "school"}


def skeleton(label: str) -> str:
    s = "".join(_CONF.get(ch, ch) for ch in unicodedata.normalize("NFKC", label.lower()))
    s = "".join(ch for ch in unicodedata.normalize("NFKD", s) if not unicodedata.combining(ch))
    for a, b in _MULTI:
        s = s.replace(a, b)
    return s


def scripts(label: str) -> set[str]:
    out = set()
    for ch in label:
        if ch.isascii():
            if ch.isalpha():
                out.add("Latin")
            continue
        try:
            out.add(unicodedata.name(ch).split()[0])
        except ValueError:
            out.add("?")
    return out


def _deletions(s: str) -> set[str]:
    return {s[:i] + s[i + 1:] for i in range(len(s))}


def edit_kind(a: str, b: str) -> str | None:
    """Расстояние Дамерау — Левенштейна ровно 1: вид отличия a от эталона b, иначе None."""
    if a == b:
        return None
    la, lb = len(a), len(b)
    if la == lb - 1:
        return "пропущена буква" if any(b[:i] + b[i + 1:] == a for i in range(lb)) else None
    if la == lb + 1:
        return "лишняя буква" if any(a[:i] + a[i + 1:] == b for i in range(la)) else None
    if la != lb:
        return None
    diff = [i for i in range(la) if a[i] != b[i]]
    if len(diff) == 1:
        return "заменена буква"
    if len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]:
        return "переставлены буквы"
    return None


REFS_RULES = 2   # версия правил признаков похожих имён (0.17.2: название отдельным словом, опечатка в зоне)


class Refs:
    """Эталонные имена: популярные сайты (Tranco) и защищаемые имена организации."""

    MIN_LABEL = 5
    # Сколько первых мест рейтинга участвует в признаке (защищаемые имена — всегда). Подмена символов (Ч2)
    # и смешение алфавитов (Ч3) — по всему эталону. Опечатки и «содержит название» — для самых известных:
    # их и подделывают, а в середине рейтинга совпадения на одну букву обычно случайны (hotpic2.cc / hotpic.cc).
    # Значения подобраны замером (tests/bench/domains_fp.py, specs/18-domains.md п. 8.2).
    TYPO_TOP = 1000      # Ч1
    ZONE_TOP = 10000     # Ч5 (только опечатка в зоне: youtube.co, но не google.ge)
    BRANDS = 1000        # Ч4 (название отдельным словом: sberbank-online, но не windowscentral)

    def __init__(self, psl: PSL, top: list[str], protected: list[str] = (), typo_top: int | None = None,
                 zone_top: int | None = None, brands: int | None = None):
        self.psl = psl
        if typo_top is not None:
            self.TYPO_TOP = typo_top
        if zone_top is not None:
            self.ZONE_TOP = zone_top
        if brands is not None:
            self.BRANDS = brands
        self.rank: dict[str, int] = {}      # метка → место в эталоне (защищаемые — -1)
        self.reg: set[str] = set()          # регистрируемые эталонные имена
        self.label: dict[str, str] = {}     # метка → эталонное имя (первое по рейтингу)
        self.dels: dict[str, set[str]] = {}  # вариант без одной буквы → метки
        self.skel: dict[str, str] = {}      # скелет метки → метка
        self.tokens: list[tuple[str, str]] = []   # (метка-бренд, эталонное имя)
        self.protected = [p for p in protected]
        for i, n in enumerate(list(protected) + list(top)):
            prot = i < len(protected)
            self._add(n, brand=prot or i - len(protected) < self.BRANDS, prot=prot,
                      rank=-1 if prot else i - len(protected))

    def _top(self, lab: str, limit: int) -> bool:
        return self.rank.get(lab, limit) < limit

    def _add(self, name: str, brand: bool, prot: bool, rank: int = 0) -> None:
        n = norm(name)
        if not n:
            return
        reg = self.psl.registrable(n)
        lab, _suf = self.psl.split(reg)
        self.reg.add(reg)
        if not lab or lab in self.label:
            return
        self.label[lab] = reg
        self.rank[lab] = rank
        if len(lab) >= self.MIN_LABEL or (prot and len(lab) >= 4):
            for d in _deletions(lab):
                self.dels.setdefault(d, set()).add(lab)
            self.skel.setdefault(skeleton(lab), lab)
            if brand and (prot or lab not in _GENERIC):
                self.tokens.append((lab, reg))

    def check(self, name: str) -> tuple[str, str] | None:
        """(причина, на что похоже) — если имя подозрительное; None — нет признаков."""
        reg = self.psl.registrable(name)
        if reg in self.reg:
            return None
        lab, suf = self.psl.split(reg)
        if not lab:
            return None
        u = to_unicode(lab)
        # Ч3: смешение алфавитов в одной метке
        sc = scripts(u) - {"?"}
        if len(sc) > 1:
            sk = skeleton(u)
            ref = self.label.get(self.skel.get(sk, ""), "")
            return ("смешение алфавитов (" + ", ".join(sorted(sc)) + ")" + (f", похож на {ref}" if ref else ""),
                    ref)
        # Ч2: подмена символов (кириллическая «о», «0» вместо «o», «rn» вместо «m»)
        sk = skeleton(u)
        if sk != u or u != lab:
            ref_lab = self.skel.get(sk) or (sk if sk in self.label else None)
            if ref_lab and ref_lab != lab and len(ref_lab) >= self.MIN_LABEL - 1:
                return f"подмена символов: похож на {self.label[ref_lab]}", self.label[ref_lab]
        # Ч1: опечатка — одна буква пропущена, лишняя, заменена или переставлена
        if len(lab) >= self.MIN_LABEL - 1:
            cands = set(self.dels.get(lab, ()))                 # lab = эталон без буквы
            for d in _deletions(lab):
                if d in self.label and len(d) >= self.MIN_LABEL:  # лишняя буква (к короткому эталону — нет)
                    cands.add(d)
                cands |= self.dels.get(d, set())                # замена, перестановка
            best = None
            cands = {c for c in cands if self._top(c, self.TYPO_TOP)}
            for c in sorted(cands, key=lambda x: (self.label[x].rsplit(".", 1)[-1] != suf, x)):
                kind = edit_kind(lab, c)
                if kind:
                    best = (f"похож на {self.label[c]} ({kind})", self.label[c])
                    break
            if best:
                return best
        # Ч5: то же название в другой зоне. Для защищаемых имён — в любой. Для известных сайтов — опечатка в зоне
        # (youtube.co вместо .com); для брендов (первая тысяча) — ещё и новая общая зона (sberbank.xyz).
        # Национальные зоны (google.ge, pinterest.de) и классические .com/.net/.org (awsdns-16.net) — обычно
        # собственные домены компании, не признак
        if lab in self.label:
            ref = self.label[lab]
            ref_suf = self.psl.split(ref)[1]
            if ref in self.protected and len(lab) >= self.MIN_LABEL - 1:
                return f"то же название, что у {ref}, но в другой зоне", ref
            if self._top(lab, self.ZONE_TOP) and len(lab) >= self.MIN_LABEL - 1:
                cc = len(suf.rsplit(".", 1)[-1]) == 2
                if edit_kind(suf, ref_suf) and not (cc and len(ref_suf) == 2):
                    return f"то же название, что у {ref}, но опечатка в зоне (.{suf} вместо .{ref_suf})", ref
                if not cc and suf.rsplit(".", 1)[-1] not in _CLASSIC_TLD and self._top(lab, self.BRANDS):
                    return f"то же название, что у {ref}, но в другой зоне (.{suf} вместо .{ref_suf})", ref
        # Ч4: чужое название отдельным словом (sberbank-online.xyz, google.com.login-portal.net);
        # внутри другого слова (windowscentral.com, 9to5google.com) — не признак
        head = name[:-len(suf) - 1] if suf else name
        words = set(re.split(r"[.\-_]+", head))
        for tok, ref in self.tokens:
            if tok in words and tok != lab:
                return f"содержит название {ref}", ref
        return None


# ---------------------------------------------------------------- разбор списков
def parse_list(text: str, fmt: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!;[":
            continue
        name = None
        if fmt == "urls":
            u = line if "://" in line else "http://" + line
            try:
                name = urllib.parse.urlsplit(u).hostname
            except ValueError:
                continue
        elif fmt == "hosts":
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1", "0"):
                name = parts[1]
            elif len(parts) == 1:
                name = parts[0]
        else:
            name = line.split()[0]
            if name.startswith("||"):
                name = name[2:].split("^", 1)[0]
            if name.startswith("*."):
                name = name[2:]
        n = norm(name or "")
        if n and n not in ("localhost", "localhost.localdomain", "local", "broadcasthost"):
            out.append(n)
    return out


def hashes_of(names) -> array:
    return array("Q", sorted({dhash(n) for n in names}))


def _has(arr: array, h: int) -> bool:
    i = bisect.bisect_left(arr, h)
    return i < len(arr) and arr[i] == h


# ---------------------------------------------------------------- фильтр
class DomainFilter:
    def __init__(self, store, open_maps, base: str = DATA_DIR, psl: PSL | None = None,
                 top: list[str] | None = None, fetch=None, app_of=None):
        self.store, self.open_maps = store, open_maps
        self.base = base
        self.psl = psl or PSL()
        self._top = top
        self._top_meta: dict = {}
        self.fetch = fetch or self._fetch
        self.app_of = app_of                # (адрес, порт) → путь программы (учёт этапа 17)
        self.lock = threading.RLock()
        self.src_arr: dict[int, array] = {}  # источник → отсортированные хэши
        self.listed = array("Q")             # объединение включённых источников
        self.listed_src = array("H")
        self.k_listed = array("Q")           # что из списков записано в ядро
        self.k_small: dict[int, bytes] = {}  # остальное в ядре: хэш → значение
        self.cache: dict[str, tuple[int, str, str]] = {}
        self.ipname: dict[str, str] = {}     # адрес → имя сайта (для «Соединений» и «Приложений»)
        self.refs: Refs | None = None
        self.updating = False
        self.last_sync = 0.0
        self.gen = ""                        # поколение настроек (settings domains.gen), см. sync / poll
        self.verdicts = None                 # verdicts.Verdicts (этап 20)

    @property
    def db(self):
        return self.store.db

    # ---------- настройки ----------
    def setting(self, key: str, default: str) -> str:
        return self.store.get_setting("domains." + key, default)

    def enabled(self) -> bool:
        return self.setting("enabled", "0") == "1"

    def options(self) -> dict:
        return {"noquic": self.setting("noquic", "1") == "1", "nodoh": self.setting("nodoh", "1") == "1"}

    def mode(self) -> str:
        try:
            with self.open_maps() as m:
                return mode_of(m.get_config().flags)
        except (OSError, RuntimeError):
            return "interactive"

    def apply_flags(self) -> None:
        """Настройки из БД → флаги rz_config (остальные биты не трогаются)."""
        on, opt = self.enabled(), self.options()
        with self.open_maps() as m:
            c = m.get_config()
            f = c.flags & ~(CFG_DOMAINS | CFG_NOQUIC)
            if on:
                f |= CFG_DOMAINS | (CFG_NOQUIC if opt["noquic"] else 0)
            if f != c.flags:
                c.flags = f
                m.set_config(c)

    def set_enabled(self, on: bool, who: str) -> dict:
        self.store.set_setting("domains.enabled", "1" if on else "0")
        self.store.audit(who, "фильтр сайтов", "включён" if on else "выключен")
        if on:
            self.load()
            self.sync()
        self.apply_flags()
        if on and not self._fresh():
            self.update_async()
        return {"enabled": on}

    def set_options(self, who: str, noquic: bool | None = None, nodoh: bool | None = None) -> dict:
        if noquic is not None:
            self.store.set_setting("domains.noquic", "1" if noquic else "0")
            self.store.audit(who, "фильтр сайтов: QUIC", "запрещён" if noquic else "разрешён")
        if nodoh is not None:
            self.store.set_setting("domains.nodoh", "1" if nodoh else "0")
            self.store.audit(who, "фильтр сайтов: DoH", "запрещён" if nodoh else "разрешён")
        self.apply_flags()
        self.cache.clear()
        self.sync()
        return self.options()

    # ---------- эталоны ----------
    def top(self) -> list[str]:
        if self._top is None:
            try:
                with open(TOP_PATH, encoding="utf-8") as f:
                    lines = [ln.strip() for ln in f if ln.strip()]
            except OSError:
                lines = []
            self._top = [ln for ln in lines if not ln.startswith("#")]
            meta = {}
            for ln in lines:
                if ln.startswith("#") and ":" in ln:
                    k, _, v = ln[1:].partition(":")
                    meta[k.strip()] = v.strip()
            self._top_meta = {"source": "Tranco", "list_id": meta.get("list_id", ""), "date": meta.get("date", ""),
                              "count": len(self._top),
                              "url": f"https://tranco-list.eu/list/{meta['list_id']}/10000" if meta.get("list_id") else ""}
        return self._top

    def ref_info(self) -> dict:
        """Откуда эталон известных сайтов: источник, номер списка, дата, число имён."""
        top = self.top()
        return {"source": "Tranco", "list_id": "", "date": "", "url": "", **self._top_meta, "count": len(top)}

    def protected(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM dom_protect ORDER BY name")]

    def get_refs(self) -> Refs:
        if self.refs is None:
            self.refs = Refs(self.psl, self.top(), [r["name"] for r in self.protected()])
        return self.refs

    def add_protect(self, name: str, who: str) -> dict:
        n = norm(name)
        if not n:
            raise ValueError("недопустимое имя сайта")
        n = self.psl.registrable(n)
        with self.store.lock:
            self.db.execute("INSERT OR IGNORE INTO dom_protect (name, who, created) VALUES (?,?,?)",
                            (n, who, time.time()))
        self.store.audit(who, "фильтр сайтов: защищаемое имя", n)
        self._changed()
        return {"name": n}

    def del_protect(self, pid: int, who: str) -> dict:
        r = self.db.execute("SELECT name FROM dom_protect WHERE id = ?", (pid,)).fetchone()
        if r is None:
            raise KeyError(f"нет защищаемого имени {pid}")
        with self.store.lock:
            self.db.execute("DELETE FROM dom_protect WHERE id = ?", (pid,))
        self.store.audit(who, "фильтр сайтов: защищаемое имя удалено", r["name"])
        self._changed()
        return {"deleted": pid}

    # ---------- исключения ----------
    def exceptions(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM dom_trust ORDER BY name")]

    def _v(self):
        """Единые решения (этап 20). В службе задаёт Panel (общий экземпляр Manager.verdicts)."""
        if self.verdicts is None:
            from .verdicts import Verdicts
            self.verdicts = Verdicts(self.store, self.open_maps)
            self.verdicts.domains_of = lambda: self
        return self.verdicts

    def set_exception(self, name: str, action: str, who: str) -> dict:
        """Решение по сайту (этап 20: строка verdicts). ask — «по режиму работы»: решение снимается."""
        if action not in ACTION_RU:
            raise ValueError("действие: allow, deny или ask")
        n = norm(name)
        if not n:
            raise ValueError("недопустимое имя сайта")
        if action == "ask":
            v = self._v().find("site", n)
            if v is not None:
                self._v().remove(v["id"], who)
            return {"name": n, "action": action}
        v = self._v().put("site", n, action, who, origin="manual")
        return {"name": n, "action": action, "id": v["id"]}

    def del_exception(self, eid: int, who: str) -> dict:
        v = self._v().get(eid)
        if v is None or v["kind"] != "site":
            raise KeyError(f"нет исключения {eid}")
        self._v().remove(eid, who)
        return {"deleted": eid}

    def _changed(self) -> None:
        """Изменились исключения или эталоны: пересчитать категории известных имён и ядро."""
        self.refs = None
        self.cache.clear()
        with self.store.lock:
            for r in self.db.execute("SELECT name FROM domains").fetchall():
                cat, reason, _ = self.classify(r["name"])
                self.db.execute("UPDATE domains SET cat = ?, reason = ? WHERE name = ?", (cat, reason, r["name"]))
        self.sync()

    # ---------- классификация ----------
    def _admin(self, name: str) -> tuple[str, str] | None:
        ex = {r["name"]: r["action"] for r in self.db.execute("SELECT name, action FROM dom_trust")}
        for p in parents(name):
            if p in ex:
                return ex[p], p
        return None

    def listed_source(self, name: str) -> int:
        for p in parents(name):
            h = dhash(p)
            for sid, arr in self.src_arr.items():
                if _has(arr, h) and self._src_enabled(sid):
                    return sid
        return 0

    def _src_enabled(self, sid: int) -> bool:
        r = self.db.execute("SELECT enabled FROM dom_sources WHERE id = ?", (sid,)).fetchone()
        return bool(r and r[0])

    def classify(self, name: str) -> tuple[int, str, str]:
        """(категория, причина, источник/эталон)."""
        c = self.cache.get(name)
        if c is not None:
            return c
        res = self._classify(name)
        if len(self.cache) > 20000:
            self.cache.clear()
        self.cache[name] = res
        return res

    def _classify(self, name: str) -> tuple[int, str, str]:
        a = self._admin(name)
        if a:
            return CAT_ADMIN, f"исключение администратора для {a[1]}: {ACTION_RU[a[0]]}", a[0]
        sid = self.listed_source(name)
        if sid:
            r = self.db.execute("SELECT name FROM dom_sources WHERE id = ?", (sid,)).fetchone()
            return CAT_LISTED, f"в списке «{r['name'] if r else sid}»", str(sid)
        if self.options()["nodoh"] and any(p in DOH_HOSTS for p in parents(name)):
            return CAT_DOH, "сервер DNS-over-HTTPS: скрывает имена сайтов от фильтра", ""
        refs = self.get_refs()
        reg = self.psl.registrable(name)
        if reg in refs.reg:
            prot = reg in refs.protected
            return CAT_REF, "защищаемое имя организации" if prot else "известный сайт (рейтинг Tranco)", reg
        s = refs.check(name)
        if s:
            return CAT_SUSP, s[0], s[1]
        return CAT_NORMAL, "нет в списках, не похож на известные сайты", ""

    def check(self, name: str) -> dict:
        """«Проверить имя» в интерфейсе: категория, причина, что сделает фильтр в текущем режиме."""
        n = norm(name)
        if not n:
            raise ValueError("недопустимое имя сайта")
        cat, reason, ref = self.classify(n)
        mode = self.mode()
        verdict = {CAT_LISTED: "block", CAT_DOH: "block", CAT_NORMAL: "allow", CAT_REF: "allow"}.get(cat)
        if cat == CAT_ADMIN:
            verdict = {"allow": "allow", "deny": "block"}.get(ref)
        if verdict is None:
            verdict = "allow+log" if mode == "learning" else "block"      # этап 20: по сайтам не спрашивают
        text = {"block": "соединение будет сброшено", "allow": "разрешён",
                "allow+log": "режим «Обучение»: пропускается и записывается в журнал",
                "ask": "режим «Интерактивный»: оператор получит запрос",
                }[verdict]
        if not self.enabled():
            text += " (сейчас фильтр выключен)"
        return {"name": n, "registrable": self.psl.registrable(n), "cat": CAT_NAME.get(cat, ""),
                "cat_text": CAT_RU.get(cat, ""), "reason": reason, "ref": ref if cat == CAT_SUSP else "",
                "verdict": verdict, "verdict_text": text, "hash": f"{dhash(n):016x}"}

    # ---------- списки ----------
    def sources(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM dom_sources ORDER BY id")]

    def _path(self, sid: int, ext: str) -> str:
        return os.path.join(self.base, f"src-{sid}.{ext}")

    def load(self) -> int:
        """Кэш хэшей источников с диска → память; объединение включённых."""
        with self.lock:
            for s in self.sources():
                sid = s["id"]
                if sid in self.src_arr:
                    continue
                arr = array("Q")
                try:
                    with open(self._path(sid, "bin"), "rb") as f:
                        arr.frombytes(f.read())
                except (OSError, ValueError):
                    txt = self._read_text(sid)
                    if txt is not None:
                        arr = self._build(sid, txt, s["fmt"])
                self.src_arr[sid] = arr
            self._union()
            return len(self.listed)

    def _read_text(self, sid: int) -> str | None:
        try:
            with open(self._path(sid, "txt"), encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def _build(self, sid: int, text: str, fmt: str) -> array:
        arr = hashes_of(parse_list(text, fmt))
        os.makedirs(self.base, mode=0o700, exist_ok=True)
        tmp = self._path(sid, "bin.tmp")
        with open(tmp, "wb") as f:
            arr.tofile(f)
        os.replace(tmp, self._path(sid, "bin"))
        return arr

    def _union(self) -> None:
        on = {s["id"] for s in self.sources() if s["enabled"]}
        merged = heapq.merge(*[zip(arr, itertools.repeat(sid)) for sid, arr in sorted(self.src_arr.items())
                               if sid in on])
        hs, ss, last = array("Q"), array("H"), None
        for h, sid in merged:
            if h != last:
                hs.append(h)
                ss.append(sid)
                last = h
        self.listed, self.listed_src = hs, ss
        self.cache.clear()

    def add_source(self, name: str, url: str, fmt: str, who: str) -> dict:
        if fmt not in FORMATS:
            raise ValueError("формат: domains, hosts или urls")
        name = (name or "").strip()[:100]
        url = (url or "").strip()
        if url and not url.startswith(("https://", "http://")):
            raise ValueError("адрес списка: http:// или https://")
        if not name:
            raise ValueError("нужно название списка")
        with self.store.lock:
            cur = self.db.execute("INSERT INTO dom_sources (name, url, fmt, enabled, builtin) VALUES (?,?,?,1,0)",
                                  (name, url, fmt))
        self.store.audit(who, "фильтр сайтов: список добавлен", f"{name} {url}")
        return {"id": cur.lastrowid}

    def import_list(self, name: str, text: str, who: str, fmt: str = "domains") -> dict:
        """Свой список (загружен через интерфейс): сохраняется как источник без адреса."""
        if len(text) > 20 << 20:
            raise ValueError("список больше 20 МБ")
        r = self.db.execute("SELECT id FROM dom_sources WHERE name = ? AND url = ''", (name,)).fetchone()
        sid = r["id"] if r else self.add_source(name, "", fmt, who)["id"]
        n = self._store_text(sid, text, fmt)
        self.store.audit(who, "фильтр сайтов: свой список загружен", f"{name}: {n} имён")
        self.sync()
        return {"id": sid, "count": n}

    def _store_text(self, sid: int, text: str, fmt: str) -> int:
        os.makedirs(self.base, mode=0o700, exist_ok=True)
        tmp = self._path(sid, "txt.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, self._path(sid, "txt"))
        arr = self._build(sid, text, fmt)
        with self.lock:
            self.src_arr[sid] = arr
            self._union()
        with self.store.lock:
            self.db.execute("UPDATE dom_sources SET updated = ?, count = ?, status = 'ok' WHERE id = ?",
                            (time.time(), len(arr), sid))
        return len(arr)

    def toggle_source(self, sid: int, enabled: bool, who: str) -> dict:
        with self.store.lock:
            cur = self.db.execute("UPDATE dom_sources SET enabled = ? WHERE id = ?", (1 if enabled else 0, sid))
        if not cur.rowcount:
            raise KeyError(f"нет списка {sid}")
        self.store.audit(who, "фильтр сайтов: список", f"{sid}: {'включён' if enabled else 'выключен'}")
        with self.lock:
            self._union()
        self.sync()
        return {"id": sid, "enabled": enabled}

    def del_source(self, sid: int, who: str) -> dict:
        r = self.db.execute("SELECT * FROM dom_sources WHERE id = ?", (sid,)).fetchone()
        if r is None:
            raise KeyError(f"нет списка {sid}")
        if r["builtin"]:
            raise ValueError("встроенный список можно только выключить")
        with self.store.lock:
            self.db.execute("DELETE FROM dom_sources WHERE id = ?", (sid,))
        for ext in ("txt", "bin"):
            try:
                os.unlink(self._path(sid, ext))
            except OSError:
                pass
        with self.lock:
            self.src_arr.pop(sid, None)
            self._union()
        self.store.audit(who, "фильтр сайтов: список удалён", r["name"])
        self.sync()
        return {"deleted": sid}

    @staticmethod
    def _fetch(url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "rubezh-firewall/0.17"})
        with urllib.request.urlopen(req, timeout=60) as r:    # noqa: S310 — адрес задаёт администратор
            data = r.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise ValueError("список больше 64 МБ")
        return data.decode("utf-8", "replace")

    def _fresh(self) -> bool:
        # после неудачной попытки (источник недоступен) — следующая не раньше чем через RETRY_AFTER, а не на каждом
        # цикле службы: иначе все списки перекачиваются каждые 2 минуты из-за одного сломанного источника
        if time.time() - getattr(self, "last_try", 0) < RETRY_AFTER:
            return True
        r = self.db.execute("SELECT MIN(COALESCE(updated, 0)) FROM dom_sources WHERE enabled = 1 AND url != ''") \
            .fetchone()
        return bool(r and r[0] and time.time() - r[0] < UPDATE_EVERY)

    def update(self, who: str = "rubezhd") -> dict:
        """Скачать включённые списки (с адресом); при ошибке остаётся прежняя копия."""
        res = {}
        self.updating = True
        self.last_try = time.time()
        try:
            for s in self.sources():
                if not s["enabled"] or not s["url"]:
                    continue
                try:
                    n = self._store_text(s["id"], self.fetch(s["url"]), s["fmt"])
                    res[s["name"]] = n
                except Exception as e:      # noqa: BLE001 — сеть, формат: отметить и продолжить
                    with self.store.lock:
                        self.db.execute("UPDATE dom_sources SET status = ? WHERE id = ?",
                                        (f"ошибка: {e}"[:200], s["id"]))
                    res[s["name"]] = f"ошибка: {e}"
            self.sync()
        finally:
            self.updating = False
        self.store.audit(who, "фильтр сайтов: списки обновлены",
                         ", ".join(f"{k}: {v}" for k, v in res.items())[:500])
        return res

    def update_async(self, who: str = "rubezhd") -> bool:
        if self.updating:
            return False
        self.updating = True
        threading.Thread(target=self.update, args=(who,), daemon=True, name="rubezh-domlists").start()
        return True

    def tick(self) -> None:
        """Из основного цикла службы: обновление раз в сутки."""
        if self.enabled() and not self.updating and not self._fresh():
            self.update_async()

    # ---------- ядро ----------
    def _small(self) -> dict[int, bytes]:
        """Решения, кроме списков: исключения, DoH, подозрительные имена."""
        out: dict[int, bytes] = {}
        if self.options()["nodoh"]:
            for h in DOH_HOSTS:
                out[dhash(h)] = DOM_DEC.pack(CAT_DOH, V_DROP, 0, 0)
        for r in self.db.execute("SELECT name FROM domains WHERE cat = ? ORDER BY last DESC LIMIT ?",
                                 (CAT_SUSP, MAX_SUSP_KERNEL)).fetchall():
            reg = self.psl.registrable(r["name"])
            out[dhash(reg)] = DOM_DEC.pack(CAT_SUSP, V_ASK, 0, 0)
        for r in self.exceptions():
            out[dhash(r["name"])] = DOM_DEC.pack(CAT_ADMIN, ACTION_V[r["action"]], 0, 0)
        return out

    def _listed_val(self, i: int) -> bytes:
        return DOM_DEC.pack(CAT_LISTED, V_DROP, 0, self.listed_src[i])

    def sync(self, full: bool = False) -> dict:
        """Привести карту dom_dec к нужному содержимому. full — сверить с картой (старт службы)."""
        with self.lock:
            small = self._small()
            listed = self.listed
            try:
                with self.open_maps() as m:
                    t = m.need("dom_dec")
                    if full:
                        have = set(int.from_bytes(k, "little") for k in t.keys())
                        want = set(listed) | set(small)
                        extra = have - want
                        if extra:
                            t.delete_batch(b"".join(h.to_bytes(8, "little") for h in extra))
                        self._write(t, listed, range(len(listed)), small)
                        added, removed = len(want - have), len(extra)
                    else:
                        added, removed = self._diff(t, listed, small)
            except (OSError, RuntimeError) as e:
                return {"error": str(e)}
            self.k_listed = array("Q", listed)
            self.k_small = small
            self.last_sync = time.time()
            # другой экземпляр (служба, сценарий стенда) увидит новое поколение и перечитает списки
            self.gen = f"{os.getpid()}-{time.time_ns()}"
            self.store.set_setting("domains.gen", self.gen)
            return {"listed": len(listed), "other": len(small), "added": added, "removed": removed}

    def _write(self, t, listed, idx, small) -> None:
        ks, vs = bytearray(), bytearray()
        for i in idx:
            h = listed[i]
            if h in small:
                continue
            ks += h.to_bytes(8, "little")
            vs += self._listed_val(i)
        for h, v in small.items():
            ks += h.to_bytes(8, "little")
            vs += v
        if ks:
            t.update_batch(bytes(ks), bytes(vs))

    def _diff(self, t, listed, small) -> tuple[int, int]:
        old, olds = self.k_listed, self.k_small
        add_i, dels = [], []
        i = j = 0
        while i < len(listed) or j < len(old):
            a = listed[i] if i < len(listed) else None
            b = old[j] if j < len(old) else None
            if b is None or (a is not None and a < b):
                add_i.append(i)
                i += 1
            elif a is None or b < a:
                if b not in small:
                    dels.append(b)
                j += 1
            else:
                i += 1
                j += 1
        ks, vs = bytearray(), bytearray()
        for i in add_i:
            h = listed[i]
            if h not in small:
                ks += h.to_bytes(8, "little")
                vs += self._listed_val(i)
        for h, v in small.items():
            if olds.get(h) != v:
                ks += h.to_bytes(8, "little")
                vs += v
        for h in olds:
            if h not in small:
                k = bisect.bisect_left(listed, h)
                if k < len(listed) and listed[k] == h:
                    ks += h.to_bytes(8, "little")
                    vs += self._listed_val(k)
                else:
                    dels.append(h)
        if ks:
            t.update_batch(bytes(ks), bytes(vs))
        if dels:
            t.delete_batch(b"".join(h.to_bytes(8, "little") for h in dels))
        return len(ks) // 8, len(dels)

    # ---------- события ядра ----------
    def on_event(self, ev) -> bool:
        """Событие фильтра сайтов. Возврат: записать ли его в журнал."""
        if ev.kind == "domask":
            return True
        if not (ev.dflags & DF_NEW):
            return True                     # блокировка или обучение
        name = norm(ev.domain.lstrip("…")) if ev.domain else None
        if not name:
            return False
        cat, reason, _ref = self.classify(name)
        self._note(name, cat, reason, ev.dsrc)
        try:
            with self.open_maps() as m:
                if cat == CAT_SUSP:
                    h = dhash(self.psl.registrable(name))
                    v = DOM_DEC.pack(CAT_SUSP, V_ASK, 0, 0)
                    m.need("dom_dec").update(h.to_bytes(8, "little"), v)
                    self.k_small[h] = v
                # имя проверено: ядро отпускает придержанное соединение (повтор ClientHello пройдёт
                # по категории — подозрительное решит режим работы, обычное пропустит)
                try:
                    m.need("dom_known").update((ev.dhash or dhash(name)).to_bytes(8, "little"),
                                               (KNOWN | time.clock_gettime_ns(time.CLOCK_BOOTTIME)).to_bytes(8, "little"))
                except RuntimeError:
                    pass                    # старое ядро без dom_known
                if cat != CAT_SUSP:
                    return False
                mode = mode_of(m.get_config().flags)
                # соединение уже прошло (обучение или старое ядро) — разорвать:
                # следующая попытка пойдёт по режиму работы
                if not (ev.dflags & DF_HELD) and ev.dsrc != "dns" and mode != "learning" and \
                        ev.proto in ("tcp", "udp"):
                    m.kill_mark(ct_key(ev.family, 6 if ev.proto == "tcp" else 17, ev.src, ev.sport,
                                       ev.dst, ev.dport), 10)
        except (OSError, RuntimeError):
            return False
        return False

    def _note(self, name: str, cat: int, reason: str, src: str, now: float | None = None) -> None:
        now = now or time.time()
        with self.store.lock:
            self.db.execute("INSERT INTO domains (name, cat, reason, src, first, last, n, denied) "
                            "VALUES (?,?,?,?,?,?,0,0) ON CONFLICT(name) DO UPDATE SET cat = excluded.cat, "
                            "reason = excluded.reason", (name, cat, reason, src, now, now))

    def title_of(self, ev) -> tuple[str, dict]:
        """Заголовок запроса оператору по сайту."""
        name = ev.domain
        n = norm(name.lstrip("…")) or name
        cat, reason, ref = self.classify(n) if n else (CAT_NONE, "", "")
        who = self._client(ev.hook, ev.src, ev.dst, ev.dport)
        title = f"{who} открывает {n}" + (f" — {reason}" if reason else "")
        return title, {"domain": n, "registrable": self.psl.registrable(n) if n else "", "reason": reason,
                       "ref": ref, "client": who, "src": ev.src, "dst": ev.dst, "dport": ev.dport,
                       "proto": ev.proto, "hook": ev.hook, "via": ev.dsrc}

    def _client(self, hook: str, src: str, dst: str, dport: int) -> str:
        if hook == "forward":
            return src
        try:
            if self.app_of is not None:
                p = self.app_of(dst, dport)
            else:                       # учёт программ (этап 17): кто последним подключался к адресу и порту
                r = self.db.execute("SELECT path FROM app_dests WHERE dst = ? AND dport = ? ORDER BY last DESC "
                                    "LIMIT 1", (dst, dport)).fetchone()
                p = r["path"] if r else ""
            if p:
                return p
        except Exception:               # noqa: BLE001
            pass
        return "этот компьютер"

    # ---------- учёт ----------
    def reload_if_changed(self) -> bool:
        """Настройки фильтра изменил другой процесс: перечитать списки и сверить карту ядра целиком."""
        g = self.setting("gen", "")
        if not g or g == self.gen:
            return False
        with self.lock:
            self.src_arr.clear()
            self.refs = None
            self.cache.clear()
            self.load()
            self.sync(full=True)
        return True

    def poll(self) -> int:
        try:
            self.reload_if_changed()
        except (OSError, RuntimeError):
            pass
        rows = []
        try:
            with self.open_maps() as m:
                t = m.need("dom_seen")
                for k, v in list(t.items()):
                    try:
                        t.delete(k)
                    except OSError:
                        pass
                    rows.append((k, v))
        except (OSError, RuntimeError):
            return 0
        items = []
        for k, v in rows:
            h, fam, src, hook, client = DOM_KEY.unpack(k[:DOM_KEY.size])
            n, denied, _last, daddr, dport, cat, action, flags, nl, name = DOM_STAT.unpack(v[:DOM_STAT.size])
            nm = name[:nl].decode("ascii", "replace")
            if flags & DF_TRUNC:
                continue                    # имя длиннее 128 символов — в учёт не берём
            a = lambda raw: str(ipaddress.ip_address(raw[:4] if fam == 4 else raw))   # noqa: E731
            items.append((nm, SRC_KIND.get(src, ""), HOOK.get(hook, ""), a(client), a(daddr), dport, n, denied,
                          flags))
        self.record(items)
        return len(items)

    def record(self, items, now: float | None = None) -> None:
        """items: (имя, источник, хук, клиент, адрес назначения, порт, обращений, отказов, флаги)."""
        now = now or time.time()
        with self.store.lock:
            for name, src, hook, client, daddr, dport, n, denied, flags in items:
                nm = norm(name)
                if not nm:
                    continue
                cat, reason, _ = self.classify(nm)
                if src != "dns":
                    self.ipname[daddr] = nm
                    if len(self.ipname) > 50000:
                        self.ipname.clear()
                who = client if hook == "forward" else (self._client("output", client, daddr, dport)
                                                       if src != "dns" else "этот компьютер (DNS)")
                r = self.db.execute("SELECT src FROM domains WHERE name = ?", (nm,)).fetchone()
                srcs = sorted(set(((r["src"] if r else "") or "").split(",")) - {""} | {src})
                self.db.execute(
                    "INSERT INTO domains (name, cat, reason, src, first, last, n, denied, flags) "
                    "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET cat = excluded.cat, "
                    "reason = excluded.reason, src = excluded.src, last = excluded.last, n = n + excluded.n, "
                    "denied = denied + excluded.denied, flags = flags | excluded.flags",
                    (nm, cat, reason, ",".join(srcs), now, now, n, denied, flags & (DF_ECH | DF_LEARN)))
                self.db.execute("INSERT INTO domain_clients (name, client, n, last) VALUES (?,?,?,?) "
                                "ON CONFLICT(name, client) DO UPDATE SET n = n + excluded.n, last = excluded.last",
                                (nm, who, n, now))

    def prune(self) -> None:
        old = time.time() - KEEP_DAYS * 86400
        with self.store.lock:
            self.db.execute("DELETE FROM domains WHERE last < ? AND cat NOT IN (?)", (old, CAT_SUSP))
            self.db.execute("DELETE FROM domains WHERE name IN (SELECT name FROM domains ORDER BY last DESC "
                            "LIMIT -1 OFFSET ?)", (KEEP_ROWS,))
            self.db.execute("DELETE FROM domain_clients WHERE name NOT IN (SELECT name FROM domains)")

    def name_of(self, ip: str) -> str:
        return self.ipname.get(ip, "")

    # ---------- для интерфейса ----------
    def inventory(self, limit: int = 500) -> dict:
        decs = {r["akey"]: r for r in self.db.execute("SELECT akey, verdict, id, expires FROM decisions")}
        exc = {r["name"]: r for r in self.exceptions()}
        mode = self.mode()
        out = []
        for r in self.db.execute("SELECT * FROM domains ORDER BY last DESC LIMIT ?", (limit,)).fetchall():
            name = r["name"]
            reg = self.psl.registrable(name)
            k = dom_akey(dhash(reg))
            d = decs.get(k)
            if d and d["expires"] and d["expires"] < time.time():
                d = None
            ex = next((exc[p] for p in parents(name) if p in exc), None)
            cat = r["cat"]
            verdict = self._verdict(cat, ex, d, mode)
            clients = [dict(x) for x in self.db.execute(
                "SELECT client, n, last FROM domain_clients WHERE name = ? ORDER BY last DESC LIMIT 10", (name,))]
            out.append({"name": name, "registrable": reg, "cat": CAT_NAME.get(cat, ""), "cat_text": CAT_RU.get(cat, ""),
                        "reason": r["reason"], "via": r["src"], "first": r["first"], "last": r["last"],
                        "n": r["n"], "denied": r["denied"], "ech": bool(r["flags"] & DF_ECH),
                        "clients": clients, "verdict": verdict,
                        "decision": d["verdict"] if d else None, "decision_id": d["id"] if d else None,
                        "exception": ({"id": ex["id"], "name": ex["name"], "action": ex["action"]} if ex else None)})
        srcs = []
        for s in self.sources():
            srcs.append({k: s[k] for k in ("id", "name", "url", "fmt", "enabled", "builtin", "updated", "count",
                                          "status", "license")})
        try:
            with self.open_maps() as m:
                from .maps import CNT_DOM_BLOCK, CNT_DOM_WAIT, CNT_QUIC_BLOCK, CNT_DOM_SEEN
                cnt = {"seen": m.counter(CNT_DOM_SEEN).packets, "blocked": m.counter(CNT_DOM_BLOCK).packets,
                       "waiting": m.counter(CNT_DOM_WAIT).packets, "quic": m.counter(CNT_QUIC_BLOCK).packets}
        except (OSError, RuntimeError):
            cnt = {}
        day = time.time() - 86400
        blocked24 = self.db.execute("SELECT COUNT(*) FROM events WHERE kind = 'domain' AND verdict = 'reject' "
                                    "AND ts > ?", (day,)).fetchone()[0]
        return {"enabled": self.enabled(), "mode": mode, **self.options(),
                "lists": {"total": len(self.listed), "updating": self.updating, "sources": srcs,
                          "updated": max([s["updated"] or 0 for s in srcs] or [0]) or None},
                "psl": self.psl.loaded, "refs": len(self.top()), "ref_list": self.ref_info(),
                "protect": self.protected(), "exceptions": self.exceptions(), "domains": out,
                "counters": cnt, "blocked24h": blocked24, "doh_hosts": len(DOH_HOSTS)}

    @staticmethod
    def _verdict(cat: int, ex, d, mode: str) -> str:
        if ex:
            return {"allow": "allow", "deny": "block"}.get(ex["action"]) or \
                ("allow+log" if mode == "learning" else "block")
        if cat in (CAT_LISTED, CAT_DOH):
            return "block"
        if cat == CAT_SUSP:
            if d:
                return "allow" if d["verdict"] == "accept" else "block"
            return "allow+log" if mode == "learning" else "block"      # этап 20: по сайтам не спрашивают
        return "allow"

    def restore(self) -> dict:
        """Старт службы: кэш списков → память, карта dom_dec — сверка, флаги — из настроек."""
        self.load()
        # сменился эталон или правила похожих имён (обновление пакета) — пересчитать категории учтённых имён
        ver = f"{self.ref_info().get('list_id', '')}/{Refs.TYPO_TOP}/{Refs.ZONE_TOP}/{Refs.BRANDS}/{REFS_RULES}"
        if self.setting("refs", "") != ver:
            self._changed()
            self.store.set_setting("domains.refs", ver)
        r = self.sync(full=True)
        try:
            self.apply_flags()
        except (OSError, RuntimeError):
            pass
        return r


def dom_akey(h: int) -> str:
    """Ключ решения оператора по сайту (struct rz_ask_key, kind = 3), hex."""
    from .prompts import ASK_KEY
    return ASK_KEY.pack(3, 0, 0, 0, h, bytes(16)).hex()


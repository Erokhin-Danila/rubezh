#!/usr/bin/env python3
"""Похожие имена (этап 18): ложные срабатывания и обнаружение при разных границах признаков.

Эталон — Tranco top-10k из пакета. Показатели:
  ЛС  — доля «подозрительных» среди следующих 10 000 сайтов того же рейтинга (места 10 001–20 000):
        настоящие популярные сайты, которых нет в эталоне (среди них встречаются и настоящие
        тайпсквоттинговые домены, так что это оценка сверху);
  опеч. — сколько распознано из набора известных приёмов подделки (KNOWN ниже);
  фиш. — доля «подозрительных» среди регистрируемых доменов из списка фишинга (Phishing.Database):
        какая часть фишинга распознаётся по одному лишь имени, без списков.

    PYTHONPATH=src python3 tests/bench/domains_fp.py ЭТАЛОН.txt TOP20K.csv [ФИШИНГ.txt]
"""
import random
import sys
import time

from rubezh import domains as D

# приёмы подделки известных сайтов (опечатки, подмена символов, бренд в чужом имени, другая зона)
KNOWN = ["gogle.com", "gooogle.com", "googel.com", "yamdex.ru", "yandx.ru", "sberbank-online.xyz", "sbrebank.ru",
         "paypa1.com", "micros0ft.com", "rnicrosoft.com", "faceb00k.com", "facebok.com", "apple-id-login.com",
         "vk-login.ru", "yandex.ru.login-portal.net", "gosuslugi-ru.com", "wildberies.ru", "ozon-sale.ru",
         "avito-dostavka.ru", "amaz0n.com", "netflx.com", "instagran.com", "whatsapp-web.cc", "telegrarn.org",
         "youtube.co", "linkedln.com", "gmial.com", "outlook-verify.com", "аpple.com", "microsoft.co"]

CONFIGS = [  # (подпись, Ч1, Ч5, Ч4); правила Ч4/Ч5 — уточнённые (название отдельным словом, опечатка в зоне)
    ("все 10 000", 10000, 10000, 10000),
    ("1000 / 10000 / 1000 (выбрано)", 1000, 10000, 1000),
    ("2000 / 10000 / 3000", 2000, 10000, 3000),
    ("3000 / 10000 / 5000", 3000, 10000, 5000),
    ("500 / 10000 / 500", 500, 10000, 500),
]


def load(path):
    return [ln.strip() for ln in open(path, encoding="utf-8", errors="replace") if ln.strip()]


def main() -> int:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    top = [ln for ln in load(sys.argv[1]) if not ln.startswith("#")]
    test = [r.split(",", 1)[1] for r in load(sys.argv[2])][len(top):]
    psl = D.PSL()
    phish = []
    if len(sys.argv) > 3:
        regs = {psl.registrable(n) for n in D.parse_list(open(sys.argv[3], encoding="utf-8", errors="replace").read(),
                                                         "domains")}
        regs -= set(top)
        phish = sorted(r for r in regs if r)
        random.Random(18).shuffle(phish)
        phish = phish[:20000]
    print(f"эталон {len(top)}, проверка ЛС {len(test)}, известных подделок {len(KNOWN)}, фишинговых доменов {len(phish)}")
    print(f"{'границы Ч1 / Ч5 / Ч4':30s} {'ЛС':>7s} {'опеч.':>7s} {'фиш.':>7s} {'мкс/имя':>8s}")
    for title, typo, zone, brands in CONFIGS:
        refs = D.Refs(psl, top, typo_top=typo, zone_top=zone, brands=brands)
        t0 = time.perf_counter()
        fp = sum(1 for n in test if refs.check(n))
        us = (time.perf_counter() - t0) / len(test) * 1e6
        miss = [n for n in KNOWN if not refs.check(n)]
        ph = sum(1 for n in phish if refs.check(n))
        print(f"{title:30s} {100 * fp / len(test):6.2f}% {len(KNOWN) - len(miss):3d}/{len(KNOWN):<3d} "
              f"{100 * ph / max(1, len(phish)):6.2f}% {us:8.0f}" + (f"   не распознаны: {', '.join(miss)}" if miss else ""))
    refs = D.Refs(psl, top)
    sus = [(n, refs.check(n)) for n in test]
    sus = [(n, r) for n, r in sus if r]
    print(f"\nвыбранные границы — примеры срабатываний на настоящих сайтах ({len(sus)}):")
    for n, r in sus[:25]:
        print(f"  {n:34s} {r[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

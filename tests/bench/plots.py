"""Этап 10: графики по результатам tests/bench/bench.py (PNG для пояснительной записки).

Запуск:  python3 tests/bench/plots.py [каталог_результатов]   (по умолчанию bench-results)
Графики пишутся в <каталог>/plots/. Повторы (rep) усредняются, разброс — минимум…максимум.
Цвет закреплён за сущностью на всех графиках: «Рубеж» — синий, nftables — оранжевый,
без фильтра — серый. У каждого графика одна ось значений.
"""
from __future__ import annotations

import csv
import os
import statistics as st
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RZ, NFT, NONE = "#257de0", "#f47230", "#8c8c8c"
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
NAMES = {"rz": "«Рубеж» (TC)", "nft": "nftables", "none": "без фильтра",
         "rz-tc": "«Рубеж» TC", "rz-xdp": "«Рубеж» XDP", "nft-input": "nftables input",
         "nft-ingress": "nftables ingress"}


def color(key: str) -> str:
    return RZ if key.startswith("rz") else NFT if key.startswith("nft") else NONE


def read(out: str, name: str) -> list[dict]:
    p = os.path.join(out, name)
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def group(rows, keys, val):
    """→ {ключ: (среднее, минимум, максимум)} по повторам."""
    g = defaultdict(list)
    for r in rows:
        x = num(r.get(val))
        if x is not None:
            g[tuple(r[k] for k in keys)].append(x)
    return {k: (st.mean(v), min(v), max(v)) for k, v in g.items()}


def style(ax, title, ylabel, xlabel=None):
    ax.set_title(title, loc="left", fontsize=12, color=TEXT, pad=10)
    ax.set_ylabel(ylabel, color=TEXT2)
    if xlabel:
        ax.set_xlabel(xlabel, color=TEXT2)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bdbdbd")
    ax.tick_params(colors=TEXT2)


def save(fig, out, name):
    os.makedirs(os.path.join(out, "plots"), exist_ok=True)
    p = os.path.join(out, "plots", name)
    fig.tight_layout()
    fig.savefig(p, dpi=200, facecolor="white")
    plt.close(fig)
    print("  →", p)


def lines(ax, data, cfgs, xs_key=int, label_fmt="{:.1f}"):
    """Линии по конфигурациям: точки ≥ 8 px, полоса разброса, подпись в конце линии."""
    for c in cfgs:
        pts = sorted((xs_key(k[1]), v) for k, v in data.items() if k[0] == c)
        if not pts:
            continue
        xs = [p[0] for p in pts]
        m = [p[1][0] for p in pts]
        ax.fill_between(xs, [p[1][1] for p in pts], [p[1][2] for p in pts], color=color(c), alpha=0.15, linewidth=0)
        ax.plot(xs, m, color=color(c), linewidth=2, marker="o", markersize=7,
                markeredgecolor="white", markeredgewidth=2, label=NAMES[c])
        ax.annotate(f"{NAMES[c]}: {label_fmt.format(m[-1])}", (xs[-1], m[-1]), xytext=(8, 0),
                    textcoords="offset points", va="center", fontsize=9, color=TEXT)


def baseline(ax, data, label):
    v = [val[0] for k, val in data.items() if k[0] == "none"]
    if v:
        ax.axhline(v[0], color=NONE, linewidth=1.5, linestyle="--", label=label)


# ---------------------------------------------------------------- E1

def e1(out):
    rows = read(out, "e1_throughput.csv")
    if not rows:
        return
    for val, title, ylab, fname, f in (
            ("gbps", "E1. Пропускная способность TCP при транзите lan → wan", "Гбит/с", "e1_tcp.png", "{:.1f}"),
            ("pps", "E1. Пакеты UDP 64 байта при транзите lan → wan", "тыс. пакетов/с", "e1_udp.png", "{:.0f}"),
            ("rtt_avg_ms", "E1. Задержка (RTT, ping) при транзите", "мс", "e1_rtt.png", "{:.3f}")):
        d = group(rows, ("config", "rules"), val)
        if val == "pps":
            d = {k: tuple(x / 1000 for x in v) for k, v in d.items()}
        fig, ax = plt.subplots(figsize=(8, 4.5))
        baseline(ax, d, "без фильтра")
        lines(ax, d, ("nft", "rz"), label_fmt=f)
        style(ax, title, ylab, "число правил в цепочке forward")
        ax.set_ylim(bottom=0)
        ax.set_xlim(right=ax.get_xlim()[1] * 1.25)
        ax.legend(frameon=False, loc="lower left")
        save(fig, out, fname)


# ---------------------------------------------------------------- E2

def bars(ax, cats, vals, errs=None, fmt="{:.0f}"):
    xs = range(len(cats))
    ax.bar(xs, vals, width=0.6, color=[color(c) for c in cats], edgecolor="white", linewidth=2)
    tops = list(vals)
    if errs:
        ax.errorbar(xs, vals, yerr=errs, fmt="none", ecolor=TEXT2, elinewidth=1, capsize=3)
        tops = [v + e for v, e in zip(vals, errs[1])]
    for x, v, t in zip(xs, vals, tops):
        ax.annotate(fmt.format(v), (x, t), xytext=(0, 5), textcoords="offset points",
                    ha="center", fontsize=9, color=TEXT)
    ax.set_xticks(list(xs), [NAMES.get(c, c) for c in cats])
    ax.set_ylim(top=max(tops) * 1.12)


def err(v):
    return [v[0] - v[1], v[2] - v[0]]


def e2(out):
    rows = read(out, "e2_synflood.csv")
    if not rows:
        return
    order = [v for v in ("none", "nft-input", "nft-ingress", "rz-tc", "rz-xdp") if any(r["variant"] == v for r in rows)]
    for val, title, ylab, fname, k, f in (
            ("dropped_pps", "E2. Отброшено пакетов SYN-флуда", "тыс. пакетов/с", "e2_dropped.png", 1000, "{:.0f}"),
            ("cpu_busy_pct", "E2. Загрузка ЦП во время SYN-флуда", "% ЦП (все ядра)", "e2_cpu.png", 1, "{:.1f}")):
        d = group(rows, ("variant",), val)
        vals = [d[(c,)][0] / k for c in order]
        e = list(zip(*[[x / k for x in err(d[(c,)])] for c in order]))
        fig, ax = plt.subplots(figsize=(8, 4.5))
        bars(ax, order, vals, e, f)
        style(ax, title, ylab)
        save(fig, out, fname)


# ---------------------------------------------------------------- E3

def e3(out):
    rows = read(out, "e3_blacklist.csv")
    if not rows:
        return
    for val, title, ylab, fname, k, f in (
            ("pps", "E3. Пакеты UDP при чёрном списке из N адресов", "тыс. пакетов/с", "e3_pps.png", 1000, "{:.0f}"),
            ("load_s", "E3. Время загрузки чёрного списка", "секунды", "e3_load.png", 1, "{:.2f}")):
        d = group([r for r in rows if r["config"] != "none" or val == "pps"], ("config", "entries"), val)
        d = {kk: tuple(x / k for x in v) for kk, v in d.items()}
        d = {(("nft" if kk[0].startswith("nft") else "rz" if kk[0].startswith("rz") else "none"), kk[1]): v
             for kk, v in d.items()}
        fig, ax = plt.subplots(figsize=(8, 4.5))
        if val == "pps":
            baseline(ax, d, "без фильтра")
        lines(ax, d, ("nft", "rz"), label_fmt=f)
        ax.set_xscale("log")
        style(ax, title, ylab, "адресов в списке (логарифмическая шкала)")
        ax.set_ylim(bottom=0)
        ax.set_xlim(right=ax.get_xlim()[1] * 3)
        h, lab = ax.get_legend_handles_labels()
        lab = [{"nftables": "nftables (netdev ingress)", "«Рубеж» (TC)": "«Рубеж» (XDP)"}.get(x, x) for x in lab]
        ax.legend(h, lab, frameon=False, loc="lower left")
        for t in ax.texts:
            t.set_text(t.get_text().replace("«Рубеж» (TC)", "«Рубеж» (XDP)"))
        save(fig, out, fname)


# ---------------------------------------------------------------- E4

def e4(out):
    rows = [r for r in read(out, "e4_apply.csv") if r["test"] == "apply"]
    if not rows:
        return
    sizes = sorted({int(r["rules"]) for r in rows})
    fig, ax = plt.subplots(figsize=(8, 4.5))
    w = 0.38
    for i, c in enumerate(("nft", "rz")):
        by = {int(r["rules"]): r for r in rows if r["config"] == c}
        xs = [j + (i - 0.5) * w for j in range(len(sizes))]
        vals = [num(by[n]["mean_ms"]) for n in sizes]
        sd = [num(by[n]["sd_ms"]) for n in sizes]
        ax.bar(xs, vals, width=w, color=color(c), edgecolor="white", linewidth=2, label=NAMES[c])
        ax.errorbar(xs, vals, yerr=sd, fmt="none", ecolor=TEXT2, elinewidth=1, capsize=3)
        for x, v in zip(xs, vals):
            ax.annotate(f"{v:.1f}", (x, v), xytext=(0, 4), textcoords="offset points", ha="center", fontsize=9)
    ax.set_xticks(range(len(sizes)), [str(n) for n in sizes])
    style(ax, "E4. Время применения набора правил (среднее ± σ, 10 замен)", "мс", "правил в наборе")
    ax.legend(frameon=False, loc="upper left")
    save(fig, out, "e4_apply.png")


# ---------------------------------------------------------------- E5

def e5(out):
    rows = read(out, "e5_latency.csv")
    if not rows:
        return
    import random
    rnd = random.Random(1)
    fig, ax = plt.subplots(figsize=(8, 4))
    for i, (k, c) in enumerate((("rubezh_ms", RZ), ("psutil_ms", NFT))):
        xs = [num(r[k]) for r in rows if num(r[k]) is not None]
        ys = [i + rnd.uniform(-0.15, 0.15) for _ in xs]
        ax.scatter(xs, ys, s=30, color=c, alpha=0.8, edgecolors="white", linewidths=1, zorder=3)
        med = st.median(xs)
        ax.plot([med, med], [i - 0.3, i + 0.3], color=TEXT, linewidth=2, zorder=4)
        ax.annotate(f"медиана {med:.2f} мс", (max(xs), i), xytext=(10, 0), textcoords="offset points",
                    va="center", fontsize=9, color=TEXT)
    ax.set_yticks([0, 1], ["«Рубеж»\n(события eBPF)", "опрос psutil\nраз в 0,5 с"])
    ax.set_ylim(-0.6, 1.6)
    ax.set_xscale("log")
    style(ax, "E5. Задержка от connect() до обнаружения соединения (40 соединений)", "")
    ax.set_xlabel("мс (логарифмическая шкала); черта — медиана", color=TEXT2)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.grid(axis="y", visible=False)
    ax.set_xlim(right=ax.get_xlim()[1] * 6)
    save(fig, out, "e5_latency.png")


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "bench-results"
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    for f in (e1, e2, e3, e4, e5):
        f(out)


if __name__ == "__main__":
    main()

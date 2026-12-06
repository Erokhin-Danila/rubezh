"""Этап 10: эксперименты «Рубеж» против nftables на стенде rubezh-lab (ноутбук). Запуск от root:

  PYTHONPATH=src python3 tests/bench/bench.py all|e1|e2|e3|e4|e5|e6 [--reps 3] [--out bench-results]

Конфигурации: none — без фильтра; nft — таблица inet/netdev bench; rz — «Рубеж» (TC, для E2/E3 и XDP).
Перед замерами служба rubezhd из пакета останавливается, после — запускается снова (П10.3).
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
import shutil
import statistics as stats
import subprocess
import sys
import threading
import time

from rubezh import events, libbpf, loader, maps
from rubezh.manager import Manager
from rubezh.store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE = os.path.join(HERE, "probe.py")
OUT = "bench-results"
REPS = 3
LOG = []


def say(*a):
    msg = " ".join(str(x) for x in a)
    print(msg, flush=True)
    LOG.append(msg)


def sh(cmd: str, check: bool = True, timeout: float | None = None) -> str:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def ns(name: str, cmd: str) -> str:
    return f"ip netns exec {name} {cmd}" if name else cmd


def write_csv(name: str, rows: list[dict]) -> None:
    if not rows:
        return
    path = os.path.join(OUT, name)
    keys = list(rows[0].keys())
    for r in rows:
        keys += [k for k in r if k not in keys]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, keys)
        w.writeheader()
        w.writerows(rows)
    say(f"  → {path} ({len(rows)} строк)")


def mean_sd(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None, None
    return stats.mean(xs), (stats.stdev(xs) if len(xs) > 1 else 0.0)


# ---------------------------------------------------------------- стенд

SERVERS: list[subprocess.Popen] = []
STATE: dict = {}


def lab_up() -> None:
    if not os.path.exists("/sys/class/net/rz-lan"):
        sh("rubezh-lab up")
    STATE["fwd6"] = sh("sysctl -n net.ipv6.conf.all.forwarding").strip()
    STATE["svc"] = subprocess.call("systemctl is-active --quiet rubezhd", shell=True) == 0
    if STATE["svc"]:
        say("служба rubezhd из пакета остановлена на время замеров")
        sh("systemctl stop rubezhd")
    loader.detach_all()
    nft_down()
    # IPv6 для E6
    sh("sysctl -qw net.ipv6.conf.all.forwarding=1")
    for dev, a in (("rz-lan", "fd10::1/64"), ("rz-wan", "fd20::1/64")):
        sh(f"ip addr replace {a} dev {dev} nodad")
    sh("ip -n lan addr replace fd10::2/64 dev eth0 nodad; ip -n lan -6 route replace default via fd10::1")
    sh("ip -n wan addr replace fd20::2/64 dev eth0 nodad; ip -n wan addr replace fd20::3/64 dev eth0 nodad;"
       "ip -n wan addr replace 10.20.0.3/24 dev eth0; ip -n wan -6 route replace default via fd20::1")
    # прогрев IPv6: соседи и маршруты должны разрешиться до замеров (иначе первые пробы упираются в ND)
    for _ in range(20):
        ok = all(subprocess.call(ns(n, f"ping -c1 -W1 {a}").split(), stdout=subprocess.DEVNULL) == 0
                 for n, a in (("wan", "fd20::1"), ("lan", "fd10::1"), ("lan", "fd20::2"), ("", "fd20::3")))
        if ok:
            break
        time.sleep(0.5)
    # серверы: iperf3 в wan и на узле, пробы (TCP 8080/8081, UDP 9000/9001) в wan и на узле
    for where in ("wan", ""):
        SERVERS.append(subprocess.Popen(ns(where, "iperf3 -s -p 5201").split(), stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL))
        p = subprocess.Popen(ns(where, f"python3 {PROBE} serve 8080,8081 9000,9001").split(),
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        p.stdout.readline()
        SERVERS.append(p)
    time.sleep(0.5)


def lab_down() -> None:
    for p in SERVERS:
        p.terminate()
    for p in SERVERS:
        try:
            p.wait(3)
        except subprocess.TimeoutExpired:
            p.kill()
    loader.detach_all()
    nft_down()
    sh("ip addr del fd10::1/64 dev rz-lan; ip addr del fd20::1/64 dev rz-wan", check=False)
    sh("ip -n wan addr del 10.20.0.3/24 dev eth0", check=False)
    sh(f"sysctl -qw net.ipv6.conf.all.forwarding={STATE.get('fwd6', '0')}", check=False)
    if STATE.get("svc"):
        sh("systemctl start rubezhd", check=False)
        ok = subprocess.call("systemctl is-active --quiet rubezhd", shell=True) == 0
        say("служба rubezhd снова запущена" if ok else "ВНИМАНИЕ: служба rubezhd не запустилась")


# ---------------------------------------------------------------- конфигурации

def nft_down() -> None:
    for t in ("inet bench", "netdev bench"):
        sh(f"nft delete table {t}", check=False)


def nft_up(text: str) -> float:
    nft_down()
    loader.detach_all()
    t = time.perf_counter()
    subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)
    return time.perf_counter() - t


MGR: dict = {}


def rz_up(text: str, tc=("rz-lan", "rz-wan"), xdp=()) -> dict:
    nft_down()
    loader.detach_all()
    for i in tc:
        loader.attach_tc(i)
    for i in xdp:
        loader.attach_xdp(i)
    MGR["m"] = Manager(Store(":memory:"))
    t = time.perf_counter()
    r = MGR["m"].apply_text(text, "bench.rbz", "bench")
    r["apply_s"] = time.perf_counter() - t
    return r


def off() -> None:
    nft_down()
    loader.detach_all()


def gen_rules(n: int, seed: int = 0) -> list[str]:
    """N «непопадающих» правил (худший случай линейного просмотра)."""
    out = []
    for i in range(n):
        out.append(f"ip saddr 172.16.{i // 250}.{i % 250 + 1} tcp dport {1000 + (i + seed) % 60000} drop")
    return out


CHAINS_ACCEPT = """
	chain input {{ type filter hook input priority 0; policy accept; }}
	chain output {{ type filter hook output priority 0; policy accept; }}
"""


def rbz_forward(n: int, seed: int = 0, extra: str = "") -> str:
    body = "\n\t\t".join(gen_rules(n, seed) + [extra, "accept"] if extra else gen_rules(n, seed) + ["accept"])
    return (f"table inet rubezh {{\n\tchain forward {{\n\t\ttype filter hook forward priority 0; policy drop;\n"
            f"\t\t{body}\n\t}}\n" + CHAINS_ACCEPT.format() + "}\n")


def nft_forward(n: int, seed: int = 0, extra: str = "") -> str:
    body = "\n\t\t".join(gen_rules(n, seed) + [extra, "accept"] if extra else gen_rules(n, seed) + ["accept"])
    return (f"table inet bench {{\n\tchain forward {{\n\t\ttype filter hook forward priority 0; policy drop;\n"
            f"\t\t{body}\n\t}}\n}}\n")


# ---------------------------------------------------------------- измерители

def iperf(src_ns: str, dst: str, udp: bool = False, secs: int = 5) -> dict:
    cmd = f"iperf3 -c {dst} -p 5201 -t {secs} -J" + (" -u -b 0 -l 64" if udp else "")
    for attempt in range(3):
        try:
            j = json.loads(sh(ns(src_ns, cmd), timeout=secs + 15))
            break
        except (RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired):
            time.sleep(1)
    else:
        return {"gbps": None, "pps": None}
    e = j["end"]
    if udp:
        s = e["sum"]
        return {"pps": (s["packets"] - s["lost_packets"]) / s["seconds"], "lost_pct": s["lost_percent"]}
    return {"gbps": e["sum_received"]["bits_per_second"] / 1e9}


def ping_rtt(src_ns: str, dst: str, count: int = 500) -> dict:
    out = sh(ns(src_ns, f"ping -i 0.002 -c {count} -W 1 {dst}"), check=False)
    t = sorted(float(x) for x in re.findall(r"time=([\d.]+)", out))
    if not t:
        return {"rtt_avg_ms": None, "rtt_p99_ms": None, "loss": count}
    return {"rtt_avg_ms": stats.mean(t), "rtt_p99_ms": t[int(len(t) * 0.99) - 1], "loss": count - len(t)}


def cpu_snapshot():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    return v      # user nice system idle iowait irq softirq steal


def cpu_delta(a, b) -> dict:
    d = [y - x for x, y in zip(a, b)]
    tot = sum(d) or 1
    return {"cpu_busy_pct": 100 * (tot - d[3] - d[4]) / tot, "cpu_softirq_pct": 100 * d[6] / tot}


def ifstat(nsname: str, dev: str, key: str) -> int:
    return int(sh(ns(nsname, f"cat /sys/class/net/{dev}/statistics/{key}")).strip())


def nft_counter(table: str, chain: str) -> int:
    out = sh(f"nft list chain {table} {chain}", check=False)
    return sum(int(x) for x in re.findall(r"counter packets (\d+)", out))


# ---------------------------------------------------------------- E1

def rz_capacity() -> int:
    """Наибольшее N, которое принимает «Рубеж» (предел RZ_PROG_MAX инструкций)."""
    lo, hi = 100, 4000
    while lo < hi:
        mid = (lo + hi + 1) // 2
        try:
            rz_up(rbz_forward(mid))
            lo = mid
        except Exception:
            hi = mid - 1
    off()
    return lo


def e1() -> dict:
    say("== E1: пропускная способность и задержка от числа правил (транзит lan → wan)")
    cap = rz_capacity()
    say(f"  «Рубеж» вмещает до {cap} правил вида «ip saddr … tcp dport … drop» в одной цепочке")
    sizes = sorted({0, 10, 100, 500, cap} if cap >= 500 else {0, 10, 100, cap})
    rows = []
    configs = [("none", 0)] + [(c, n) for n in sizes for c in ("nft", "rz")]
    for c, n in configs:
        for rep in range(REPS):
            insns = None
            if c == "none":
                off()
            elif c == "nft":
                nft_up(nft_forward(n))
            else:
                insns = rz_up(rbz_forward(n))["insns"]
            row = {"config": c, "rules": n, "rep": rep, "insns": insns}
            row.update(iperf("lan", "10.20.0.2"))
            row.update(iperf("lan", "10.20.0.2", udp=True))
            row.update(ping_rtt("lan", "10.20.0.2"))
            rows.append(row)
            say(f"  {c:<4} N={n:<5} #{rep}: {fmt(row['gbps'], '.1f')} Гбит/с, {fmt(row['pps'], ',.0f')} пак/с (UDP 64 Б), "
                f"RTT {fmt(row['rtt_avg_ms'], '.3f')} мс")
    off()
    write_csv("e1_throughput.csv", rows)
    return {"rz_capacity": cap, "rows": len(rows)}


def fmt(v, f):
    return "—" if v is None else format(v, f)


# ---------------------------------------------------------------- E2

SYN = "tcp flags syn limit rate over 200/second burst 400 packets per saddr drop"


def e2(secs: int = 10) -> dict:
    say("== E2: SYN-флуд из wan на 10.20.0.1:80 (лимит 200/с на источник)")
    rows = []
    variants = {
        "none": lambda: off(),
        "nft-input": lambda: nft_up("table inet bench { chain input { type filter hook input priority 0; policy accept;\n"
                                    "  tcp flags syn meter synflood { ip saddr limit rate over 200/second burst 400 packets }"
                                    " counter drop\n }\n}\n"),
        "nft-ingress": lambda: nft_up("table netdev bench { chain ingress { type filter hook ingress device rz-wan priority -500;"
                                      " policy accept;\n  tcp flags syn meter synflood { ip saddr limit rate over 200/second"
                                      " burst 400 packets } counter drop\n }\n}\n"),
        "rz-tc": lambda: rz_up("table inet rubezh {\n chain input { type filter hook input priority 0; policy accept;\n  "
                               + SYN + "\n }\n chain forward { type filter hook forward priority 0; policy accept; }\n}\n"),
        "rz-xdp": lambda: rz_up("table inet rubezh {\n chain early { type filter hook ingress priority -100;\n  " + SYN +
                                "\n }\n chain input { type filter hook input priority 0; policy accept; }\n}\n",
                                tc=("rz-lan", "rz-wan"), xdp=("rz-wan",)),
    }
    for name, setup in variants.items():
        for rep in range(REPS):
            setup()
            drop0 = drops(name)
            tx0 = ifstat("wan", "eth0", "tx_packets")
            c0 = cpu_snapshot()
            fl = subprocess.Popen(ns("wan", f"timeout {secs} hping3 -S -p 80 --flood -q 10.20.0.1").split(),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1)
            legit_ok = 0
            t_end = time.time() + secs - 2
            n_legit = 0
            while time.time() < t_end:              # легитимный клиент из lan к узлу
                n_legit += 1
                legit_ok += subprocess.call(ns("lan", f"python3 {PROBE} tcp 10.10.0.1 8080").split()) == 0
                time.sleep(0.2)
            fl.wait()
            c1 = cpu_snapshot()
            tx = ifstat("wan", "eth0", "tx_packets") - tx0
            d = drops(name) - drop0
            row = {"variant": name, "rep": rep, "offered_pps": tx / secs, "dropped_pps": d / secs,
                   "legit_ok": legit_ok, "legit_total": n_legit}
            row.update(cpu_delta(c0, c1))
            rows.append(row)
            say(f"  {name:<11} #{rep}: подано {row['offered_pps']:,.0f} пак/с, отброшено {row['dropped_pps']:,.0f} пак/с, "
                f"ЦП {row['cpu_busy_pct']:.1f}% (softirq {row['cpu_softirq_pct']:.1f}%), легитимных {legit_ok}/{n_legit}")
    off()
    write_csv("e2_synflood.csv", rows)
    return {"rows": len(rows)}


def drops(variant: str) -> int:
    if variant == "nft-input":
        return nft_counter("inet bench", "input")
    if variant == "nft-ingress":
        return nft_counter("netdev bench", "ingress")
    if variant.startswith("rz"):
        with loader.open_pinned() as m:
            if variant == "rz-xdp":
                return m.counter(maps.CNT_XDP_DROP_SYN).packets
            return m.counter(maps.CNT_VERDICT + 0 * 3 + 1).packets       # input / drop
    return 0


# ---------------------------------------------------------------- E3

def blacklist_addrs(n: int, seed: int = 1) -> list[str]:
    rnd = random.Random(seed)
    s = set()
    while len(s) < n:                           # 100.64.0.0/10 — клиента 10.20.0.2 в списке нет
        v = (100 << 24) | (64 << 16) | rnd.randrange(1 << 22)
        s.add(f"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}")
    return sorted(s)


def e3() -> dict:
    say("== E3: чёрный список N адресов (wan → узел, клиента в списке нет)")
    rows = []
    for n in (10, 1000, 10000, 100000):
        addrs = blacklist_addrs(n)
        el = ", ".join(addrs)
        for c in ("nft-ingress", "rz-xdp"):
            for rep in range(REPS):
                if c == "nft-ingress":
                    load = nft_up("table netdev bench {\n set bl { type ipv4_addr; flags interval; elements = { " + el +
                                  " } }\n chain ingress { type filter hook ingress device rz-wan priority -500; policy accept;\n"
                                  "  ip saddr @bl counter drop\n }\n}\n")
                else:
                    r = rz_up("table inet rubezh {\n set bl { type ipv4_addr; flags interval; elements = { " + el + " } }\n"
                              " chain early { type filter hook ingress priority -100;\n  ip saddr @bl drop\n }\n"
                              " chain input { type filter hook input priority 0; policy accept; }\n}\n",
                              tc=("rz-wan",), xdp=("rz-wan",))
                    load = r["apply_s"]
                row = {"config": c, "entries": n, "rep": rep, "load_s": load}
                row.update(iperf("wan", "10.20.0.1", udp=True))
                row.update(iperf("wan", "10.20.0.1"))
                rows.append(row)
                say(f"  {c:<11} N={n:<6} #{rep}: загрузка {load:.3f} с, {fmt(row['pps'], ',.0f')} пак/с, "
                    f"{fmt(row['gbps'], '.1f')} Гбит/с")
    off()
    for rep in range(REPS):
        row = {"config": "none", "entries": 0, "rep": rep, "load_s": 0}
        row.update(iperf("wan", "10.20.0.1", udp=True))
        row.update(iperf("wan", "10.20.0.1"))
        rows.append(row)
    write_csv("e3_blacklist.csv", rows)
    return {"rows": len(rows)}


# ---------------------------------------------------------------- E4

def e4() -> dict:
    say("== E4: время применения набора правил и связь во время замен")
    rows = []
    sizes = [10, 100, 300]
    for n in sizes:
        for c in ("nft", "rz"):
            times = []
            if c == "rz":
                rz_up(rbz_forward(n, 0))
            for i in range(10):
                if c == "nft":
                    t = time.perf_counter()
                    subprocess.run(["nft", "-f", "-"], input="table inet bench\ndelete table inet bench\n" +
                                   nft_forward(n, i + 1), text=True, check=True)
                    times.append(time.perf_counter() - t)
                else:
                    t = time.perf_counter()
                    MGR["m"].apply_text(rbz_forward(n, i + 1), "bench.rbz", "bench")
                    times.append(time.perf_counter() - t)
            m, sd = mean_sd(times)
            rows.append({"test": "apply", "config": c, "rules": n, "mean_ms": m * 1000, "sd_ms": sd * 1000,
                         "min_ms": min(times) * 1000, "max_ms": max(times) * 1000})
            say(f"  применение {c:<3} N={n:<4}: {m * 1000:.1f} ± {sd * 1000:.1f} мс")
        off()
    # непрерывный трафик во время 20 замен (N = 100): ping 1 мс и новые TCP-соединения
    for c in ("nft", "rz"):
        rule = "ct state established,related accept"
        if c == "nft":
            nft_up(nft_forward(100, 0, rule))
        else:
            rz_up(rbz_forward(100, 0, rule))
        stop = threading.Event()
        tcp = {"ok": 0, "fail": 0}

        def conn_loop():
            while not stop.is_set():
                ok = subprocess.call(ns("lan", f"python3 {PROBE} tcp 10.20.0.2 8080").split()) == 0
                tcp["ok" if ok else "fail"] += 1

        th = threading.Thread(target=conn_loop)
        pg = subprocess.Popen(ns("lan", "ping -i 0.001 -W 1 10.20.0.2").split(), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True)
        th.start()
        time.sleep(1)
        for i in range(20):
            if c == "nft":
                subprocess.run(["nft", "-f", "-"], input="table inet bench\ndelete table inet bench\n" +
                               nft_forward(100, i + 1, rule), text=True, check=True)
            else:
                MGR["m"].apply_text(rbz_forward(100, i + 1, rule), "bench.rbz", "bench")
            time.sleep(0.1)
        time.sleep(1)
        stop.set()
        th.join()
        pg.send_signal(2)
        out = pg.communicate()[0]
        mt = re.search(r"(\d+) packets transmitted, (\d+) received", out)
        sent, recv = (int(mt.group(1)), int(mt.group(2))) if mt else (0, 0)
        rows.append({"test": "live", "config": c, "rules": 100, "ping_sent": sent, "ping_lost": sent - recv,
                     "tcp_ok": tcp["ok"], "tcp_fail": tcp["fail"]})
        say(f"  20 замен под трафиком, {c:<3}: ping потеряно {sent - recv} из {sent}, "
            f"TCP-соединений неудачно {tcp['fail']} из {tcp['ok'] + tcp['fail']}")
    off()
    write_csv("e4_apply.csv", rows)
    return {"rows": len(rows)}


# ---------------------------------------------------------------- E5

def e5(n: int = 40) -> dict:
    """Задержка от connect() до того, как фаервол «узнал» о соединении: события «Рубежа» vs опрос psutil 0,5 с."""
    import psutil
    say("== E5: задержка реакции на новое соединение (узел → wan:8080)")
    rz_up("table inet rubezh {\n chain output { type filter hook output priority 0; policy accept;\n"
          "  tcp dport 8080 ct state new log prefix \"e5\" accept\n }\n"
          " chain input { type filter hook input priority 0; policy accept; }\n}\n", tc=("rz-wan",))
    seen_rz: dict = {}
    seen_ps: dict = {}
    stop = threading.Event()

    def on(raw):
        ev = events.decode(raw)
        if ev.dport == 8080 and ev.sport not in seen_rz:
            seen_rz[ev.sport] = time.time()

    def rb_loop():
        with loader.open_pinned() as m:
            rb = libbpf.RingBuffer(m.need("events"), on)
            while not stop.is_set():
                rb.poll(50)
            rb.close()

    def ps_loop():          # как в курсовой: опрос раз в 0,5 с
        while not stop.is_set():
            now = time.time()
            for c in psutil.net_connections("tcp4"):
                if c.raddr and c.raddr.port == 8080 and c.laddr.port not in seen_ps:
                    seen_ps[c.laddr.port] = now
            stop.wait(0.5)

    ths = [threading.Thread(target=rb_loop), threading.Thread(target=ps_loop)]
    for t in ths:
        t.start()
    time.sleep(0.5)
    import socket
    starts: dict = {}
    for i in range(n):
        s = socket.socket()
        s.bind(("10.20.0.1", 0))
        port = s.getsockname()[1]
        starts[port] = time.time()
        s.connect(("10.20.0.2", 8080))
        time.sleep(random.uniform(0.6, 1.2))      # соединение «живёт» — опрос psutil может его увидеть
        s.close()
    time.sleep(1)
    stop.set()
    for t in ths:
        t.join()
    rows = []
    for port, t0 in starts.items():
        rows.append({"sport": port, "rubezh_ms": (seen_rz[port] - t0) * 1000 if port in seen_rz else None,
                     "psutil_ms": (seen_ps[port] - t0) * 1000 if port in seen_ps else None})
    off()
    write_csv("e5_latency.csv", rows)
    res = {}
    for k in ("rubezh_ms", "psutil_ms"):
        xs = sorted(r[k] for r in rows if r[k] is not None)
        res[k] = {"n": len(xs), "mean": stats.mean(xs), "median": stats.median(xs),
                  "p95": xs[max(0, int(len(xs) * 0.95) - 1)], "max": xs[-1]} if xs else {"n": 0}
        say(f"  {k[:-3]:<7}: замечено {len(xs)}/{n}" + (f", ср. {res[k]['mean']:.2f} мс, медиана {res[k]['median']:.2f} мс, "
                                                        f"p95 {res[k]['p95']:.2f} мс" if xs else ""))
    return res


# ---------------------------------------------------------------- E6

RBZ_E6 = """table inet rubezh {
	chain input {
		type filter hook input priority 0; policy drop;
		ct state established,related accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		tcp dport 8080 accept
		udp dport 9000 accept
		ip daddr 10.20.0.1 icmp type echo-request accept
		ip6 daddr fd20::1 icmpv6 type echo-request accept
	}
	chain output {
		type filter hook output priority 0; policy drop;
		ct state established,related accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		tcp dport 8080 accept
		udp dport 9000 accept
		ip daddr 10.20.0.2 icmp type echo-request accept
		ip6 daddr fd20::2 icmpv6 type echo-request accept
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
		tcp dport 8080 accept
		udp dport 9000 accept
		ip daddr 10.20.0.2 icmp type echo-request accept
		ip6 daddr fd20::2 icmpv6 type echo-request accept
	}
}
"""


def e6_cases() -> list[tuple]:
    """(направление, протокол, семейство, откуда ns, куда адрес, порт, ожидание)."""
    cases = []
    tgt = {  # направление: (ns клиента, v4 цель, v6 цель, v4 «чужой» для ICMP, v6 «чужой»)
        "input": ("wan", "10.20.0.1", "fd20::1", "10.10.0.1", "fd10::1"),
        "output": ("", "10.20.0.2", "fd20::2", "10.20.0.3", "fd20::3"),
        "forward": ("lan", "10.20.0.2", "fd20::2", "10.20.0.3", "fd20::3"),
    }
    for d, (src, a4, a6, o4, o6) in tgt.items():
        for fam, a, o in ((4, a4, o4), (6, a6, o6)):
            cases.append((d, "tcp", fam, src, a, 8080, True))
            cases.append((d, "tcp", fam, src, a, 8081, False))
            cases.append((d, "udp", fam, src, a, 9000, True))
            cases.append((d, "udp", fam, src, a, 9001, False))
            cases.append((d, "icmp", fam, src, a, 0, True))
            cases.append((d, "icmp", fam, src, o, 0, False))
    return cases


def rbz_to_nft(text: str) -> str:
    """Тот же набор для nftables. «Рубеж» стоит только на rz-lan/rz-wan, а цепочки nft видят все интерфейсы —
    исключение для остальных (wlo1 с SSH, lo) делает области действия одинаковыми."""
    other = '{ "rz-lan", "rz-wan" }'
    return (text.replace("table inet rubezh", "table inet bench")
            .replace("hook input priority 0; policy drop;",
                     f"hook input priority 0; policy drop;\n\t\tiifname != {other} accept")
            .replace("hook output priority 0; policy drop;",
                     f"hook output priority 0; policy drop;\n\t\toifname != {other} accept"))


def e6() -> dict:
    say("== E6: корректность — 3 направления × TCP/UDP/ICMP × IPv4/IPv6 × разрешено/запрещено")
    rows = []
    res = {}
    for c in ("rz", "nft"):
        if c == "rz":
            rz_up(RBZ_E6)
        else:
            nft_up(rbz_to_nft(RBZ_E6))
        time.sleep(0.5)
        good = 0
        for d, proto, fam, src, addr, port, want in e6_cases():
            args = f"{proto} {addr}" + (f" {port}" if port else "")
            got = subprocess.call(ns(src, f"python3 {PROBE} {args}").split()) == 0
            good += got == want
            rows.append({"config": c, "dir": d, "proto": proto, "family": f"IPv{fam}", "dst": addr, "port": port,
                         "expected": "pass" if want else "block", "got": "pass" if got else "block",
                         "ok": got == want})
            if got != want:
                say(f"  НЕСОВПАДЕНИЕ {c}: {d} {proto} IPv{fam} → {addr}:{port}: ждали "
                    f"{'pass' if want else 'block'}, получили {'pass' if got else 'block'}")
        res[c] = f"{good}/{len(e6_cases())}"
        say(f"  {c}: совпало {good} из {len(e6_cases())}")
    off()
    write_csv("e6_correctness.csv", rows)
    return res


# ---------------------------------------------------------------- main

def main() -> int:
    global OUT, REPS
    ap = argparse.ArgumentParser()
    ap.add_argument("what", nargs="+", choices=["all", "e1", "e2", "e3", "e4", "e5", "e6"])
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--out", default="bench-results")
    a = ap.parse_args()
    OUT, REPS = a.out, a.reps
    os.makedirs(OUT, exist_ok=True)
    todo = ["e6", "e1", "e2", "e3", "e4", "e5"] if "all" in a.what else a.what
    summary_path = os.path.join(OUT, "summary.json")
    summary = json.load(open(summary_path)) if os.path.exists(summary_path) else {}
    summary["host"] = {"kernel": os.uname().release, "cpu": sh("LC_ALL=C lscpu | sed -n 's/^Model name: *//p'").strip(),
                       "nft": sh("nft --version").strip(), "time": time.strftime("%Y-%m-%d %H:%M")}
    lab_up()
    try:
        for e in todo:
            t = time.time()
            summary[e] = globals()[e]()
            summary[e + "_secs"] = round(time.time() - t)
            json.dump(summary, open(summary_path, "w"), ensure_ascii=False, indent=1)
    finally:
        lab_down()
        with open(os.path.join(OUT, "log.txt"), "a", encoding="utf-8") as f:
            f.write("\n".join(LOG) + "\n")
        sh(f"chown -R {os.environ.get('SUDO_UID', '0')}:{os.environ.get('SUDO_GID', '0')} {OUT}", check=False)
    say(json.dumps({k: v for k, v in summary.items() if not k.endswith("_secs")}, ensure_ascii=False)[:2000])
    return 0


if __name__ == "__main__":
    sys.exit(main())

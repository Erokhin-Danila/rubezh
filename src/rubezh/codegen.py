"""Генератор байт-кода «Рубежа» из IR (раздел 5.3; формат — bpf/vm.h)."""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

from . import ir

PROG_MAX = 4096
GEN_COUNTERS = 2016          # счётчиков правил на поколение (4096 − 64) / 2

OP = dict(NOP=0, LD=1, CMP=2, CMP16=3, AND=4, AND16=5, RANGE=6, LOOKUP=7,
          COUNTER=8, LIMIT=9, LOG=10, VERDICT=11, DATA=12)
CMPOP = {"==": 0, "!=": 1, "<": 2, "<=": 3, ">": 4, ">=": 5}
V = {"continue": 0, "accept": 1, "drop": 2, "reject": 3, "jump": 4, "goto": 5, "return": 6, "ask": 7}
HOOK_SLOTS = 8               # записей chain_index на поколение (bpf/vm.h RZ_HOOKS)
LK_INV, LK_PORT, LK_DOM = 1, 2, 4
LIM_OVER, LIM_PERSRC = 1, 2
LIM_UNIT = {"second": 0, "minute": 4, "hour": 8}

INSN = struct.Struct("<BBBBIQ")
PATCH_NEXT_RULE = 0xFFFFFFFE      # заглушка: «начало следующего правила»


class CompileError(Exception):
    pass


@dataclass
class Program:
    gen: int
    insns: list[bytes] = field(default_factory=list)
    chains: dict[int, tuple[int, int]] = field(default_factory=dict)   # хук → (начало, политика)
    rule_counters: list[dict] = field(default_factory=list)            # [{id, chain, index, text}]
    logs: dict[int, str] = field(default_factory=dict)                  # номер → префикс
    set_ids: dict[str, int] = field(default_factory=dict)
    set_addr: list[tuple[bytes, bytes]] = field(default_factory=list)   # ключ, значение
    set_port: list[tuple[bytes, bytes]] = field(default_factory=list)
    chain_starts: dict[str, int] = field(default_factory=dict)
    data_idx: set[int] = field(default_factory=set)                     # номера строк DATA

    def add_data(self, raw: bytes) -> None:
        assert len(raw) == 16
        self.data_idx.add(len(self.insns))
        self.insns.append(raw)

    def listing(self) -> str:
        names = {v: k for k, v in OP.items()}
        out = []
        data_next = False
        for i, b in enumerate(self.insns):
            if data_next:
                out.append(f"{i:5}  DATA     {b.hex()}")
                data_next = False
                continue
            op, d, s, fl, arg, imm = INSN.unpack(b)
            n = names.get(op, str(op))
            out.append(f"{i:5}  {n:<8} d={d} s={s} f={fl} arg={arg if arg < PATCH_NEXT_RULE else '?'} imm={imm:#x}")
            data_next = n in ("CMP16", "AND16")
        return "\n".join(out)


def _insn(op, dreg=0, sreg=0, flags=0, arg=0, imm=0) -> bytes:
    return INSN.pack(OP[op], dreg, sreg, flags, arg, imm & 0xFFFFFFFFFFFFFFFF)


def addr16(a) -> bytes:
    """Адрес/маска в 16 байт так, как их кладёт LD (IPv4 — первые 4 байта)."""
    return a.packed.ljust(16, b"\0")


def set_key_addr(set_id: int, net) -> bytes:
    return struct.pack("<I", 32 + net.prefixlen) + struct.pack(">I", set_id) + addr16(net.network_address)


def set_key_domain(set_id: int, h: int) -> bytes:
    """Имя в наборе domain: ключ set_addr с хэшем имени вместо адреса (поиск — LOOKUP с LK_DOM)."""
    return struct.pack("<I", 160) + struct.pack(">I", set_id) + struct.pack("<Q", h) + bytes(8)


def set_key_port(set_id: int, port: int) -> bytes:
    return struct.pack("<II", set_id, port)


SET_VAL = struct.pack("<QQ", 0, 0)


def compile_ruleset(rs: ir.Ruleset, gen: int) -> Program:
    p = Program(gen)
    # наборы
    for n, (name, s) in enumerate(sorted(rs.sets.items()), start=1):
        sid = (gen << 15) | n
        p.set_ids[name] = sid
        for el in s.elements:
            if s.type == "domain":
                from .domains import dhash
                p.set_addr.append((set_key_domain(sid, dhash(el)), SET_VAL))
            elif s.is_port:
                lo_hi = el.split("-")
                lo, hi = int(lo_hi[0]), int(lo_hi[-1])
                for port in range(lo, hi + 1):
                    p.set_port.append((set_key_port(sid, port), SET_VAL))
            else:
                net = ipaddress.ip_network(el, strict=False)
                want = 4 if s.type == "ipv4_addr" else 6
                if net.version != want:
                    raise CompileError(f"набор {name}: {el} — не {s.type}")
                p.set_addr.append((set_key_addr(sid, net), SET_VAL))

    jumps: list[tuple[int, str]] = []   # (индекс инструкции, имя цепочки)
    counter_n = 0
    log_n = 0
    limit_n = 0
    # сначала базовые цепочки (вход/транзит/выход), затем обычные
    order = sorted(rs.chains.values(), key=lambda c: (c.hook is None, ir.HOOKS.get(c.hook or "", 0)))
    for ch in order:
        start = len(p.insns)
        p.chain_starts[ch.name] = start
        if ch.hook:
            if ch.hook not in ir.HOOKS:
                raise CompileError(f"цепочка {ch.name}: неизвестный хук {ch.hook}")
            p.chains[ir.HOOKS[ch.hook]] = (start, V[ch.policy])
        for idx, rule in enumerate(ch.rules):
            rstart = len(p.insns)
            cid = gen * GEN_COUNTERS + counter_n
            counter_n += 1
            if counter_n > GEN_COUNTERS:
                raise CompileError("слишком много правил (счётчиков)")
            p.rule_counters.append({"id": cid, "chain": ch.name, "index": idx, "text": rule.text,
                                    "handle": rule.handle})
            counted = False
            verdict = rule.verdict
            for e in rule.exprs:
                if not isinstance(e, ir.MATCHES) and not counted:
                    p.insns.append(_insn("COUNTER", arg=cid))
                    counted = True
                if isinstance(e, ir.Counter):
                    continue          # счётчик правила уже поставлен
                if isinstance(e, ir.Cmp):
                    _emit_cmp(p, e)
                elif isinstance(e, ir.Mask):
                    p.insns.append(_insn("LD", arg=ir.FIELDS[e.field]))
                    p.insns.append(_insn("AND", imm=e.mask))
                    p.insns.append(_insn("CMP", flags=CMPOP[e.op], arg=PATCH_NEXT_RULE, imm=e.value))
                elif isinstance(e, ir.Range):
                    p.insns.append(_insn("LD", arg=ir.FIELDS[e.field]))
                    p.insns.append(_insn("RANGE", flags=1 if e.neg else 0, arg=PATCH_NEXT_RULE,
                                         imm=e.lo | (e.hi << 32)))
                elif isinstance(e, ir.InSet):
                    if e.set not in p.set_ids:
                        raise CompileError(f"нет набора @{e.set}")
                    s = rs.sets[e.set]
                    if (s.type == "domain") != (e.field == "domain"):
                        raise CompileError(f"набор @{e.set} ({s.type}) не подходит к полю {e.field}")
                    if e.field == "domain":
                        p.insns.append(_insn("LOOKUP", flags=LK_DOM | (LK_INV if e.neg else 0),
                                             arg=PATCH_NEXT_RULE, imm=p.set_ids[e.set]))
                        continue
                    if s.is_port == (e.field in ir.ADDR_FIELDS):
                        raise CompileError(f"набор @{e.set} ({s.type}) не подходит к полю {e.field}")
                    fl = (LK_INV if e.neg else 0) | (LK_PORT if s.is_port else 0)
                    p.insns.append(_insn("LD", arg=ir.FIELDS[e.field]))
                    p.insns.append(_insn("LOOKUP", flags=fl, arg=PATCH_NEXT_RULE, imm=p.set_ids[e.set]))
                elif isinstance(e, ir.Limit):
                    # номер корзины — в dreg|sreg<<8, arg — переход при несовпадении
                    lid = (gen << 15) | limit_n
                    limit_n += 1
                    if limit_n >= 1 << 15:
                        raise CompileError("слишком много лимитов")
                    fl = (LIM_OVER if e.over else 0) | (LIM_PERSRC if e.per_saddr else 0) | LIM_UNIT[e.unit]
                    p.insns.append(_insn("LIMIT", dreg=lid & 0xFF, sreg=lid >> 8, flags=fl,
                                         arg=PATCH_NEXT_RULE, imm=e.rate | ((e.burst or e.rate) << 32)))
                elif isinstance(e, ir.Log):
                    lid = (gen << 16) | log_n
                    log_n += 1
                    p.logs[lid] = e.prefix
                    vf = V[verdict.kind] if verdict and verdict.kind in ("accept", "drop", "reject", "ask") else 0
                    p.insns.append(_insn("LOG", flags=vf, arg=lid))
                elif isinstance(e, ir.Verdict):
                    p.insns.append(_insn("VERDICT", flags=V[e.kind]))
                    if e.kind in ("jump", "goto"):
                        jumps.append((len(p.insns) - 1, e.target))
                else:
                    raise CompileError(f"неизвестное выражение {e!r}")
            if not counted:
                p.insns.append(_insn("COUNTER", arg=cid))
            # заглушки «следующее правило» → конец этого правила
            rend = len(p.insns)
            for i in range(rstart, rend):
                if i in p.data_idx:
                    continue
                op, d, s, fl, arg, imm = INSN.unpack(p.insns[i])
                if arg == PATCH_NEXT_RULE:
                    p.insns[i] = INSN.pack(op, d, s, fl, rend, imm)
        # конец цепочки: базовая — политика, обычная — возврат
        p.insns.append(_insn("VERDICT", flags=V[ch.policy] if ch.hook else V["return"]))

    for i, target in jumps:
        if target not in p.chain_starts:
            raise CompileError(f"нет цепочки {target}")
        if rs.chains[target].hook:
            raise CompileError(f"переход в базовую цепочку {target} запрещён")
        op, d, s, fl, _, imm = INSN.unpack(p.insns[i])
        p.insns[i] = INSN.pack(op, d, s, fl, p.chain_starts[target], imm)
    _check_loops(rs)
    if len(p.insns) > PROG_MAX:
        raise CompileError(f"программа {len(p.insns)} инструкций, предел {PROG_MAX}")
    return p


def _emit_cmp(p: Program, e: ir.Cmp) -> None:
    p.insns.append(_insn("LD", arg=ir.FIELDS[e.field]))
    if e.field in ir.ADDR_FIELDS:
        net = e.value if not isinstance(e.value, str) else ipaddress.ip_network(e.value, strict=False)
        if e.op not in ("==", "!="):
            raise CompileError("адреса сравниваются только на == и !=")
        full = net.prefixlen == net.max_prefixlen
        if not full:
            p.insns.append(_insn("AND16"))
            p.add_data(addr16(net.netmask))
        p.insns.append(_insn("CMP16", flags=CMPOP[e.op], arg=PATCH_NEXT_RULE))
        p.add_data(addr16(net.network_address))
    elif e.field == "comm":                      # имя команды: 16 байт, как bpf_get_current_comm
        if e.op not in ("==", "!="):
            raise CompileError("имя программы сравнивается только на == и !=")
        raw = e.value.encode()[:15] if isinstance(e.value, str) else bytes(e.value)[:15]
        p.insns.append(_insn("CMP16", flags=CMPOP[e.op], arg=PATCH_NEXT_RULE))
        p.add_data(raw.ljust(16, b"\0"))
    else:
        p.insns.append(_insn("CMP", flags=CMPOP[e.op], arg=PATCH_NEXT_RULE, imm=int(e.value)))


def _check_loops(rs: ir.Ruleset) -> None:
    """Запрет циклов jump/goto (как в nftables: «loop detected»)."""
    graph = {n: {e.target for r in c.rules for e in r.exprs
                 if isinstance(e, ir.Verdict) and e.target} for n, c in rs.chains.items()}
    state = {}

    def visit(n, path):
        if state.get(n) == 1:
            raise CompileError("цикл переходов: " + " → ".join(path + [n]))
        if state.get(n) == 2:
            return
        state[n] = 1
        for t in graph.get(n, ()):
            visit(t, path + [n])
        state[n] = 2

    for n in graph:
        visit(n, [])

"""Анализ набора правил (раздел 5.2 архитектуры): «затенённые» правила, которые никогда
не сработают, и противоречия (затеняющее правило выносит другой вердикт).

Каждое правило приводится к условиям по полям:
  числовые поля — объединение отрезков [lo, hi] (точно: ==, !=, <, >, диапазоны, наборы);
  флаги (ct state, tcp flags) — множество допустимых значений битовой маски (точно);
  адреса — список предикатов «в сетях X» / «не в сетях X» (консервативно).
Правило A затеняет B (A выше в той же цепочке), если A безусловно завершает обработку
(accept/drop/reject, без limit) и каждое условие A выполняется для всех пакетов B.
Анализ консервативный: ложных предупреждений не даёт, часть затенений может пропустить.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .. import ir

MAX = (1 << 32) - 1
BITS = {"ctstate": 6, "tcpflags": 6}
TERMINAL = ("accept", "drop", "reject")


@dataclass
class Warning_:
    chain: str
    index: int
    line: int
    handle: int
    kind: str          # shadowed / contradiction
    text: str
    by_handle: int | None = None     # handle правила, которое перекрывает (отрицательный — блок решений, этап 20)
    by_text: str = ""

    def __str__(self) -> str:
        return f"строка {self.line}: {self.text}" if self.line else self.text


# ---------- отрезки ----------
def _norm(iv):
    iv = sorted(iv)
    out = []
    for lo, hi in iv:
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _compl(iv):
    out, cur = [], 0
    for lo, hi in _norm(iv):
        if lo > cur:
            out.append((cur, lo - 1))
        cur = hi + 1
    if cur <= MAX:
        out.append((cur, MAX))
    return out


def _inter(a, b):
    out = []
    for lo1, hi1 in a:
        for lo2, hi2 in b:
            lo, hi = max(lo1, lo2), min(hi1, hi2)
            if lo <= hi:
                out.append((lo, hi))
    return _norm(out)


def _subset(a, b) -> bool:
    """a ⊆ b для нормализованных списков отрезков (отсортированы, не пересекаются и не соприкасаются).
    Один проход двумя указателями: каждый отрезок a целиком внутри одного отрезка b.
    (Этап 10: прежняя проверка через пересечение и нормализацию давала 75 % времени применения 300 правил.)"""
    j, nb = 0, len(b)
    for lo, hi in a:
        while j < nb and b[j][1] < lo:
            j += 1
        if j == nb or b[j][0] > lo or b[j][1] < hi:
            return False
    return True


def _cmp_iv(op: str, v: int):
    return {"==": [(v, v)], "!=": _compl([(v, v)]), "<": [(0, v - 1)] if v > 0 else [],
            "<=": [(0, v)], ">": [(v + 1, MAX)] if v < MAX else [], ">=": [(v, MAX)]}[op]


def _set_iv(s: ir.Set):
    out = []
    for el in s.elements:
        lo, _, hi = el.partition("-")
        out.append((int(lo), int(hi or lo)))
    return _norm(out)


# ---------- адреса ----------
def _net_in(a, b) -> bool:
    return a.version == b.version and a.subnet_of(b)


def _addr_implies(q, p) -> bool:
    """Предикат q (у правила B) влечёт p (у правила A)? q, p = (neg, [сети])."""
    qneg, qn = q
    pneg, pn = p
    if not qneg and not pneg:
        return all(any(_net_in(x, y) for y in pn) for x in qn)
    if not qneg and pneg:
        return all(not x.overlaps(y) for x in qn for y in pn if x.version == y.version)
    if qneg and pneg:
        return all(any(_net_in(y, x) for x in qn) for y in pn)
    return False


# ---------- нормализация правила ----------
def conditions(rule: ir.Rule, sets: dict[str, ir.Set]):
    """→ (числовые {поле: отрезки}, адреса {поле: [предикаты]}, есть_limit) или None, если правило
    содержит что-то, не поддающееся анализу."""
    num: dict[str, list] = {}
    addr: dict[str, list] = {}
    limited = False

    def put(fld, iv):
        num[fld] = _inter(num[fld], iv) if fld in num else _norm(iv)

    for e in rule.exprs:
        if isinstance(e, ir.Limit):
            limited = True
        elif isinstance(e, ir.Cmp):
            if e.field in ir.ADDR_FIELDS:
                net = ipaddress.ip_network(e.value, strict=False) if isinstance(e.value, str) else e.value
                addr.setdefault(e.field, []).append((e.op == "!=", [net]))
            else:
                put(e.field, _cmp_iv(e.op, int(e.value)))
        elif isinstance(e, ir.Range):
            iv = [(e.lo, e.hi)]
            put(e.field, _compl(iv) if e.neg else iv)
        elif isinstance(e, ir.InSet):
            s = sets.get(e.set)
            if s is None or e.field == "domain":
                return None                 # имена сайтов (этап 18) не анализируются
            if e.field in ir.ADDR_FIELDS:
                addr.setdefault(e.field, []).append(
                    (e.neg, [ipaddress.ip_network(x, strict=False) for x in s.elements]))
            else:
                iv = _set_iv(s)
                put(e.field, _compl(iv) if e.neg else iv)
        elif isinstance(e, ir.Mask):
            n = BITS.get(e.field, 0)
            if not n:
                return None
            ok = [x for x in range(1 << n)
                  if ((x & e.mask) == e.value) == (e.op == "==")]
            put(e.field, [(x, x) for x in ok])
    return num, addr, limited


def covers(a, b) -> bool:
    """Все пакеты, подходящие под условия b, подходят и под a."""
    anum, aaddr, _ = a
    bnum, baddr, _ = b
    for fld, iv in anum.items():
        if not _subset(bnum.get(fld, [(0, MAX)]), iv):
            return False
    for fld, preds in aaddr.items():
        bp = baddr.get(fld, [])
        for p in preds:
            if not any(_addr_implies(q, p) for q in bp):
                return False
    return True


def analyze(rs: ir.Ruleset) -> list[Warning_]:
    out: list[Warning_] = []
    for ch in rs.chains.values():
        seen: list[tuple[ir.Rule, int, tuple]] = []
        for idx, r in enumerate(ch.rules):
            cond = conditions(r, rs.sets)
            if cond is None:
                continue
            num = cond[0]
            if any(not iv for iv in num.values()):
                out.append(Warning_(ch.name, idx, r.line, r.handle, "shadowed",
                                    f"правило «{r.text}» никогда не сработает: его условия противоречат друг другу"))
                continue
            for a, aidx, acond in seen:
                if covers(acond, cond):
                    av, bv = a.verdict.kind, r.verdict.kind if r.verdict else None
                    where = f"правило «{a.text}»" + (f" (handle {a.handle})" if a.handle else "")
                    if bv in TERMINAL and bv != av:
                        out.append(Warning_(ch.name, idx, r.line, r.handle, "contradiction",
                                            f"противоречие: правило «{r.text}» ({bv}) никогда не сработает — "
                                            f"все его пакеты раньше получает {where} с вердиктом {av}",
                                            a.handle, a.text))
                    else:
                        out.append(Warning_(ch.name, idx, r.line, r.handle, "shadowed",
                                            f"правило «{r.text}» затенено: его пакеты раньше получает {where}",
                                            a.handle, a.text))
                    break
            v = r.verdict
            if v and v.kind in TERMINAL and not cond[2]:
                seen.append((r, idx, cond))
    return out

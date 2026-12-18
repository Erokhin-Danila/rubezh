"""Применение наборов правил: запись в неактивное поколение и атомарное
переключение `rz_config.active_gen` (раздел 5.3 архитектуры).

Начальная версия (этап 4). Откат, «подтвердить за 60 с» и история версий в SQLite — этап 6.
"""
from __future__ import annotations

import json
import os
import struct

from . import codegen, ir
from .maps import CFG_DOMRULES, Maps

META_DIR = "/run/rubezh"
CHAIN = struct.Struct("<II")
NO_CHAIN = CHAIN.pack(0xFFFFFFFF, 0)
CNT_RULES = 64


def _gen_of_set(key: bytes, is_addr: bool) -> int:
    sid = struct.unpack(">I", key[4:8])[0] if is_addr else struct.unpack("<I", key[:4])[0]
    return (sid >> 15) & 1


def _clear_generation(m: Maps, gen: int) -> None:
    """Очистить наборы, лимиты и счётчики правил поколения gen перед записью."""
    for name, is_addr in (("set_addr", True), ("set_port", False)):
        mp = m.need(name)
        for k in list(mp.keys()):
            if _gen_of_set(k, is_addr) == gen:
                mp.delete(k)
    lim = m.need("limits")
    for k in list(lim.keys()):
        if (struct.unpack_from("<I", k)[0] >> 15) & 1 == gen:
            lim.delete(k)
    zero = struct.pack("<QQ", 0, 0)
    for i in range(codegen.GEN_COUNTERS):
        m.counters.update(struct.pack("<I", CNT_RULES + gen * codegen.GEN_COUNTERS + i), zero)


def apply(m: Maps, rs: ir.Ruleset, meta_dir: str | None = META_DIR, source: str = "",
          extra: dict | None = None) -> codegen.Program:
    """Скомпилировать и применить набор правил. Пакеты в момент переключения
    целиком проходят либо по старому, либо по новому поколению."""
    cfg = m.get_config()
    gen = 1 - (cfg.active_gen & 1)
    prog = codegen.compile_ruleset(rs, gen)

    _clear_generation(m, gen)
    sa, sp = m.need("set_addr"), m.need("set_port")
    for k, v in prog.set_addr:
        sa.update(k, v)
    for k, v in prog.set_port:
        sp.update(k, v)
    code = m.need("rz_prog")
    base = gen * codegen.PROG_MAX
    for i, insn in enumerate(prog.insns):
        code.update(struct.pack("<I", base + i), insn)
    ci = m.need("chain_index")
    for hook in ir.HOOKS.values():
        start, policy = prog.chains.get(hook, (0xFFFFFFFF, 0))
        ci.update(struct.pack("<I", gen * codegen.HOOK_SLOTS + hook), CHAIN.pack(start, policy))

    cfg.active_gen = gen                       # ← атомарное переключение
    # этап 18: правила с «domain …» — ядро разбирает имена сайтов и при выключенном фильтре сайтов
    uses_dom = any(getattr(e, "field", None) == "domhas" for c in rs.chains.values() for r in c.rules
                   for e in r.exprs)
    cfg.flags = cfg.flags | CFG_DOMRULES if uses_dom else cfg.flags & ~CFG_DOMRULES
    m.set_config(cfg)

    if meta_dir:
        os.makedirs(meta_dir, mode=0o700, exist_ok=True)
        meta = {"gen": gen, "source": source, "rules": prog.rule_counters,
                "logs": {str(k): v for k, v in prog.logs.items()},
                "chains": {c.name: {"hook": c.hook, "policy": c.policy,
                                    "rules": [r.text for r in c.rules]} for c in rs.chains.values()},
                "insns": len(prog.insns), **(extra or {})}
        tmp = os.path.join(meta_dir, "active.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=1)
        os.replace(tmp, os.path.join(meta_dir, "active.json"))
    return prog


def flush(m: Maps, meta_dir: str | None = META_DIR) -> None:
    """Снять все правила (новое пустое поколение)."""
    apply(m, ir.Ruleset(), meta_dir, source="flush")


def load_meta(meta_dir: str = META_DIR) -> dict | None:
    try:
        with open(os.path.join(meta_dir, "active.json"), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None

"""Удаление правила из текста .rbz по handle (этап 14) — с сохранением остального текста как есть
(переменные define, наборы, комментарии, отступы). Без компилятора: только парсер (работает и в демо).

Удаляется строка правила; затем текст разбирается заново и сверяется: пропало ровно это правило, остальные
на месте. Если правило делит строку с другим или занимает несколько строк — отказ (удалить в тексте вручную).
"""
from __future__ import annotations

from .lang import RbzError, parse


class RuleEditError(ValueError):
    pass


def _code(line: str) -> str:
    q = False
    for i, ch in enumerate(line):
        if ch == '"':
            q = not q
        elif ch == "#" and not q:
            return line[:i]
    return line


def _numbered(text: str, handles: dict | None):
    """Разбор с номерами правил, как у службы: по порядку с 1, затем сохранённые handle версии."""
    t = parse(text, "правила")
    n = 0
    for ch in t.chains.values():
        for r in ch.rules:
            n += 1
            r.handle = n
    if handles:
        for name, ch in t.chains.items():
            for r, h in zip(ch.rules, handles.get(name, [])):
                r.handle = h
    return t


def find_rule(text: str, chain: str, handle: int, handles: dict | None = None):
    t = _numbered(text, handles)
    ch = t.chains.get(chain)
    if ch is None:
        raise RuleEditError(f"нет цепочки {chain}")
    r = next((r for r in ch.rules if r.handle == handle), None)
    if r is None:
        raise RuleEditError(f"в цепочке {chain} нет правила с handle {handle} (правила изменились — обновите раздел)")
    return t, ch, r


def remove_rule(text: str, chain: str, handle: int, handles: dict | None = None) -> tuple[str, str, int, dict]:
    """→ (новый текст, текст удалённого правила, номер удалённой строки, handle оставшихся правил)."""
    t, ch, r = find_rule(text, chain, handle, handles)
    line = r.pos.line
    lines = text.split("\n")
    if not 1 <= line <= len(lines):
        raise RuleEditError("не найдена строка правила")
    same = [x for c in t.chains.values() for x in c.rules if x is not r and x.pos.line == line]
    code = _code(lines[line - 1])
    plain = code.replace('"', "")
    if same or lines[line - 1][:r.pos.col - 1].strip() or plain.count("{") != plain.count("}"):
        raise RuleEditError(f"правило в строке {line} делит её с другими элементами — удалите его в тексте правил")
    new_text = "\n".join(lines[:line - 1] + lines[line:])
    # сверка: исчезло ровно это правило
    try:
        t2 = parse(new_text, "правила")
    except RbzError as e:
        raise RuleEditError(f"после удаления строки {line} текст не разбирается: {e.msg}") from None
    for name, c in t.chains.items():
        want = [x.text for x in c.rules if x is not r]
        got = [x.text for x in t2.chains[name].rules] if name in t2.chains else None
        if got != want:
            raise RuleEditError(f"правило занимает несколько строк — удалите его в тексте правил (строка {line})")
    left = {name: [x.handle for x in c.rules if x is not r] for name, c in t.chains.items()}
    return new_text, r.text, line, left

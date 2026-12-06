"""Этап 14: удаление правила по handle — строка убирается, остальной текст (define, наборы, комментарии) цел."""
import pathlib

import pytest

from rubezh.lang import parse
from rubezh.lang.compiler import compile_text
from rubezh.ruleedit import RuleEditError, find_rule, remove_rule

ROOT = pathlib.Path(__file__).resolve().parents[2]
GATEWAY = (ROOT / "tests/deploy/fw-gateway.rbz").read_text(encoding="utf-8")


def rules(text):
    return {n: [r.text for r in c.rules] for n, c in parse(text).chains.items()}


def test_remove_keeps_rest_of_text():
    before = rules(GATEWAY)
    hs = {n: list(range(1, len(v) + 1)) for n, v in before.items()}       # номера в каждой цепочке с 1
    _, _, r = find_rule(GATEWAY, "forward", 1, hs)
    text, gone, line, left = remove_rule(GATEWAY, "forward", 1, hs)
    assert gone == r.text and "vm_block" in gone
    after = rules(text)
    assert after["forward"] == before["forward"][1:] and after["input"] == before["input"]
    # всё остальное — байт в байт: define, наборы, комментарии
    old_lines = GATEWAY.split("\n")
    assert text.split("\n") == old_lines[:line - 1] + old_lines[line:]
    assert "define" in text and "#" in text
    compile_text(text, "t.rbz", ifindex=lambda _n: 7)
    # handle оставшихся сохраняются (удалённого нет)
    assert 1 not in [h for h in left["forward"]] and len(left["forward"]) == len(before["forward"]) - 1


def test_stored_handles_used():
    t = parse(GATEWAY)
    hs = {n: [100 + i for i in range(len(c.rules))] for n, c in t.chains.items()}
    _, _, r = find_rule(GATEWAY, "input", 102, hs)
    text, gone, _, left = remove_rule(GATEWAY, "input", 102, hs)
    assert gone == r.text and 102 not in left["input"] and left["input"][:2] == [100, 101]
    with pytest.raises(RuleEditError, match="нет правила с handle"):
        remove_rule(GATEWAY, "input", 5, hs)
    with pytest.raises(RuleEditError, match="нет цепочки"):
        remove_rule(GATEWAY, "nochain", 1)


def test_refuses_shared_or_multiline():
    one_line = 'table inet t {\n\tchain input { type filter hook input priority 0; policy drop; tcp dport 22 accept }\n}\n'
    with pytest.raises(RuleEditError, match="делит"):
        remove_rule(one_line, "input", 1)
    two = 'table inet t {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n' \
          '\t\ttcp dport 22 accept; tcp dport 80 accept\n\t}\n}\n'
    with pytest.raises(RuleEditError, match="делит"):
        remove_rule(two, "input", 2)
    ok = 'table inet t {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n' \
         '\t\ttcp dport { 22, 80 } accept   # веб и ssh\n\t\tudp dport 53 accept\n\t}\n}\n'
    text, gone, line, _ = remove_rule(ok, "input", 1)
    assert gone.startswith("tcp dport { 22, 80 }") and line == 4 and rules(text)["input"] == ["udp dport 53 accept"]

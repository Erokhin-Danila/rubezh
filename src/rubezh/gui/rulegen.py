"""Конструктор правил: общий модуль rubezh.rulegen (тот же код у службы для веб-интерфейса)."""
from ..rulegen import (FIELDS, HOOKS, PROTOS, SERVICES, VERDICTS, WHERE, DuplicateRule, RuleSpec,
                       SpecError, build_and_insert, build_rules, domains_of, find_chain, insert_rule, notes_of,
                       parse_addrs, parse_ports, resolve, resolve_all, spec_from_conn, validate)

__all__ = ["FIELDS", "HOOKS", "PROTOS", "SERVICES", "VERDICTS", "WHERE", "DuplicateRule", "RuleSpec", "SpecError",
           "build_and_insert", "build_rules", "domains_of", "find_chain", "insert_rule", "notes_of", "parse_addrs",
           "parse_ports", "resolve", "resolve_all", "spec_from_conn", "validate"]

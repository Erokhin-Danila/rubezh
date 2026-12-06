"""Язык правил .rbz (раздел 5 архитектуры): лексер → парсер → AST → семантика → IR."""
from .errors import RbzError
from .parser import parse

__all__ = ["RbzError", "parse"]

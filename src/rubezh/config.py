"""Настройки службы: /etc/rubezh/rubezhd.toml (этап 9).

Ключи командной строки `rubezhd run` важнее файла. Неизвестный ключ — ошибка (опечатка в настройке
фаервола не должна молча игнорироваться).
"""
from __future__ import annotations

import copy
import tomllib

CONFIG_PATH = "/etc/rubezh/rubezhd.toml"

DEFAULTS: dict = {
    "interfaces": {"tc": [], "xdp": [], "cgroup": False},
    "service": {"db": "/var/lib/rubezh/rubezh.db", "sock": "/run/rubezh.sock",
                "rules": "", "mode": ""},
    "web": {"listen": "", "tls_dir": "/var/lib/rubezh/tls"},
    "export": {"file": "", "syslog": "", "syslog_format": "rfc5424", "format": "json", "facility": 16, "audit": True,
               "events": True, "tls_ca": "", "tls_verify": True, "queue": 10000},
}

TYPES = {bool: "логическое", int: "целое", str: "строка", list: "список"}


class ConfigError(ValueError):
    pass


def merge(base: dict, over: dict, where: str = "") -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        name = f"{where}{k}"
        if k not in base:
            raise ConfigError(f"неизвестный параметр «{name}»")
        if isinstance(base[k], dict):
            if not isinstance(v, dict):
                raise ConfigError(f"«{name}» должен быть разделом [{name}]")
            out[k] = merge(base[k], v, name + ".")
            continue
        want = type(base[k])
        if want is int and isinstance(v, bool) or not isinstance(v, want):
            raise ConfigError(f"«{name}»: ожидается {TYPES[want]}, получено {v!r}")
        if want is list and not all(isinstance(x, str) for x in v):
            raise ConfigError(f"«{name}»: ожидается список строк")
        out[k] = v
    return out


def validate(c: dict) -> dict:
    e = c["export"]
    if e["format"] not in ("json", "cef"):
        raise ConfigError("export.format: json или cef")
    if e["syslog"] and e["syslog"].split("://", 1)[0] not in ("udp", "tcp", "tls"):
        raise ConfigError("export.syslog: udp://узел:порт, tcp://узел:порт или tls://узел:порт")
    if e["syslog_format"] not in ("rfc5424", "bsd"):
        raise ConfigError("export.syslog_format: rfc5424 или bsd")
    if not 0 <= e["facility"] <= 23:
        raise ConfigError("export.facility: 0…23")
    if c["service"]["mode"] not in ("", "interactive", "learning", "strict"):
        raise ConfigError("service.mode: interactive, learning или strict")
    return c


def loads(text: str) -> dict:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as ex:
        raise ConfigError(f"синтаксис TOML: {ex}") from None
    return validate(merge(DEFAULTS, data))


def load(path: str | None) -> dict:
    if not path:
        return copy.deepcopy(DEFAULTS)
    try:
        with open(path, encoding="utf-8") as f:
            return loads(f.read())
    except OSError as ex:
        raise ConfigError(f"{path}: {ex.strerror}") from None
    except ConfigError as ex:
        raise ConfigError(f"{path}: {ex}") from None


def split(s: str) -> list[str]:
    return [x for x in s.split(",") if x]


def from_args(a) -> dict:
    """Настройки из файла (--config) с поправками из ключей командной строки (None — не задан)."""
    c = load(a.config)
    over = [("interfaces", "tc", split(a.tc) if a.tc is not None else None),
            ("interfaces", "xdp", split(a.xdp) if a.xdp is not None else None),
            ("interfaces", "cgroup", True if a.cgroup else None),
            ("service", "db", a.db), ("service", "sock", a.sock),
            ("web", "listen", a.web), ("web", "tls_dir", a.tls_dir)]
    for sec, key, val in over:
        if val is not None:
            c[sec][key] = val
    return c

"""Подписи, форматы чисел и времени — как в веб-интерфейсе (web/app.js). Без Qt-виджетов."""
from __future__ import annotations

import time

from .theme import COLORS

MODES = [
    {"id": "learning", "label": "Обучение", "mark": "○", "color": COLORS["muted"],
     "desc": "Всё разрешено, программа наблюдает и предлагает правила", "short": "всё разрешено, идёт наблюдение"},
    {"id": "interactive", "label": "Интерактивный", "mark": "◆", "color": COLORS["ask"],
     "desc": "Правила «спросить» показывают запрос оператору", "short": "«спросить» → запрос оператору"},
    {"id": "strict", "label": "Строгий", "mark": "■", "color": COLORS["drop"],
     "desc": "«Спросить» означает «запретить», запросов нет", "short": "«спросить» → запретить"},
]
MODE = {m["id"]: m for m in MODES}
ROLE = {"admin": "администратор", "operator": "оператор", "viewer": "наблюдатель"}
HOOK = {"input": "Входящий", "output": "Исходящий", "forward": "Транзитный", "connect": "Исходящий (connect)",
        "xdp": "Ранний отсев"}
KIND = {"input": "Входящее соединение", "app": "Новая программа", "domain": "Сайт"}
# откуда программа узнала имя сайта (поле via: «tls,dns»)
VIA = {"tls": "TLS (SNI)", "dns": "DNS", "http": "HTTP (Host)", "quic": "QUIC (SNI)"}
# Права: viewer — просмотр; operator — запросы, чёрный список, соединения; admin — всё
PERM = {"rules": ("admin",), "mode": ("admin",), "users": ("admin",), "ops": ("admin", "operator")}
VERDICT = {
    "accept": {"mark": "●", "label": "разрешено", "action": "разрешить"},
    "drop": {"mark": "■", "label": "отброшено", "action": "отбросить"},
    "reject": {"mark": "▲", "label": "отклонено", "action": "отклонить"},
    "ask": {"mark": "◆", "label": "спросить", "action": "спросить"},
}
HIST_STATUS = {"active": "активна", "old": "прежняя", "pending": "ждёт подтверждения", "superseded": "заменена",
               "rolled_back": "откатана", "reverted": "откатана", "rejected": "отклонена", "failed": "не применена"}
TCP_STATE = {"new": "новое", "established": "установлено", "related": "связанное", "invalid": "некорректное",
             "syn_sent": "SYN отправлен", "syn_recv": "SYN получен", "fin_wait": "закрывается",
             "close_wait": "закрывается", "last_ack": "закрывается", "time_wait": "ожидание", "close": "закрыто",
             "closing": "закрывается"}
INFO_LABEL = {"src": "Откуда", "dst": "Куда", "sport": "Порт источника", "dport": "Порт назначения",
              "proto": "Протокол", "comm": "Программа", "path": "Путь к файлу", "pid": "PID", "uid": "UID",
              "user": "Пользователь", "ifname": "Интерфейс", "iface": "Интерфейс", "service": "Служба",
              "port": "Порт", "addr": "Адрес", "sha256": "SHA-256", "hash": "SHA-256",
              "parent": "Родительский процесс", "rule": "Сработавшее правило", "family": "Семейство",
              "hook": "Точка перехвата", "domain": "Сайт", "registrable": "Основной домен",
              "reason": "Причина", "client": "Кто обращается", "via": "Имя получено из"}


def via_text(via) -> str:
    """«tls,dns» → «TLS (SNI), DNS»."""
    return ", ".join(VIA.get(x.strip(), x.strip()) for x in str(via or "").split(",") if x.strip())


def vnorm(v) -> str | None:
    v = str(v or "").lower()
    for key, names in (("accept", ("accept", "allow", "allowed", "pass", "permit")),
                       ("drop", ("drop", "deny", "denied", "block", "blocked", "dropped")),
                       ("reject", ("reject", "rejected")), ("ask", ("ask", "prompt", "query"))):
        if v in names:
            return key
    return None


def verdict_text(v, as_action: bool = False) -> str:
    k = vnorm(v)
    if not k:
        return str(v or "—")
    d = VERDICT[k]
    return f"{d['mark']} {d['action'] if as_action else d['label']}"


def can(role: str | None, perm: str) -> bool:
    return role in PERM[perm]


def hook_label(h) -> str:
    return HOOK.get(h) or h or "—"


def _t(ts) -> time.struct_time:
    return time.localtime(ts)


def fmt_time(ts) -> str:
    return time.strftime("%H:%M:%S", _t(ts)) if ts else "—"


def fmt_hm(ts) -> str:
    return time.strftime("%H:%M", _t(ts))


def fmt_dt(ts) -> str:
    return time.strftime("%d.%m %H:%M:%S", _t(ts)) if ts else "—"


def fmt_num(n) -> str:
    try:
        return f"{round(float(n)):,}".replace(",", " ")
    except (TypeError, ValueError):
        return "0"


def fmt_rate(v: float) -> str:
    return f"{v:.1f}".replace(".", ",") if v < 10 else fmt_num(v)


def fmt_bytes(b) -> str:
    b = float(b or 0)
    if b < 1024:
        return f"{round(b)} Б"
    if b < 1048576:
        return f"{b / 1024:.1f} КБ".replace(".", ",")
    if b < 1073741824:
        return f"{b / 1048576:.1f} МБ".replace(".", ",")
    return f"{b / 1073741824:.2f} ГБ".replace(".", ",")


def fmt_dur(s) -> str:
    s = max(0, round(float(s or 0)))
    if s < 60:
        return f"{s} с"
    if s < 3600:
        return f"{s // 60} мин" + (f" {s % 60} с" if s % 60 else "")
    if s < 86400:
        return f"{s // 3600} ч {s % 3600 // 60:02d} мин"
    return f"{s // 86400} дн {s % 86400 // 3600} ч"


def fmt_mmss(s) -> str:
    s = max(0, int(s))
    return f"{s // 60:02d}:{s % 60:02d}"


def ago(ts, now: float | None = None) -> str:
    return fmt_dur((now or time.time()) - ts) + " назад"


def addr(a, p=None) -> str:
    a = a or "—"
    if not p:
        return str(a)
    return f"[{a}]:{p}" if ":" in str(a) else f"{a}:{p}"


def item_name(v) -> str:
    """Имя интерфейса или программы из status (строка либо объект с name/ifname/dev/iface)."""
    if isinstance(v, dict):
        return str(v.get("name") or v.get("ifname") or v.get("dev") or v.get("iface") or v)
    return str(v)

"""Общие виджеты разделов: подписи, карточки, таблица данных, переключатель, плашка сообщения, карточка запроса."""
from __future__ import annotations

import html
import time
from dataclasses import dataclass

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor
from PyQt6.QtWidgets import (QAbstractItemView, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLayout,
                             QProgressBar, QPushButton, QScrollArea, QSizePolicy, QTableWidget, QTableWidgetItem,
                             QVBoxLayout, QWidget)

from . import fmt
from .theme import COLORS, mono_font, verdict_color


def label(text: str = "", role: str | None = None, mono: bool = False, color: str | None = None,
          wrap: bool = False, selectable: bool = False) -> QLabel:
    lb = QLabel(text)
    if role:
        lb.setProperty("role", role)
    if mono:
        lb.setFont(mono_font())
    if color:
        lb.setStyleSheet(f"color: {color};")
    lb.setWordWrap(wrap)
    if selectable:
        lb.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lb


def button(text: str, variant: str | None = None, tip: str = "", on_click=None) -> QPushButton:
    b = QPushButton(text)
    if variant:
        b.setProperty("variant", variant)
    if tip:
        b.setToolTip(tip)
    if on_click:
        b.clicked.connect(lambda _=False: on_click())
    return b


def set_variant(b: QPushButton, variant: str) -> None:
    b.setProperty("variant", variant)
    b.style().unpolish(b)
    b.style().polish(b)


def hbox(*items, spacing: int = 10, margins=(0, 0, 0, 0)) -> QHBoxLayout:
    """Горизонтальная раскладка; None — растяжка, int — отступ."""
    lay = QHBoxLayout()
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    for it in items:
        if it is None:
            lay.addStretch(1)
        elif isinstance(it, int):
            lay.addSpacing(it)
        elif isinstance(it, QLayout):
            lay.addLayout(it)
        else:
            lay.addWidget(it)
    return lay


def card(layout=None, margins=(18, 16, 18, 16), spacing: int = 10) -> QFrame:
    f = QFrame()
    f.setObjectName("card")
    if layout is None:
        layout = QVBoxLayout()
    layout.setContentsMargins(*margins)
    layout.setSpacing(spacing)
    f.setLayout(layout)
    return f


def scrollable(widget: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    widget.setObjectName("scroll-body")
    area.setWidget(widget)
    return area


def clear_layout(lay) -> None:
    while lay.count():
        it = lay.takeAt(0)
        if it.widget():
            w = it.widget()
            w.hide()                      # deleteLater сработает позже; до тех пор виджет не должен торчать
            w.setParent(None)
            w.deleteLater()
        elif it.layout():
            clear_layout(it.layout())


# ---------- переключатель вида (сегментная кнопка) ----------
class Segmented(QWidget):
    changed = pyqtSignal(str)

    def __init__(self, items: list[tuple[str, str]], current: str | None = None):
        super().__init__()
        self.items = dict(items)
        self.buttons: dict[str, QPushButton] = {}
        lay = QHBoxLayout(self)
        lay.setContentsMargins(1, 0, 0, 0)
        lay.setSpacing(0)
        for key, text in items:
            b = QPushButton(text)
            b.setObjectName("seg")
            b.setCheckable(True)
            b.setMinimumWidth(b.fontMetrics().horizontalAdvance(text) + 36)   # текст не обрезается
            b.clicked.connect(lambda _=False, k=key: self.set_value(k, True))
            lay.addWidget(b)
            self.buttons[key] = b
        self.value = current or items[0][0]
        self.buttons[self.value].setChecked(True)

    def set_value(self, key: str, emit: bool = False) -> None:
        self.value = key
        for k, b in self.buttons.items():
            b.setChecked(k == key)
        if emit:
            self.changed.emit(key)

    def set_counts(self, counts: dict[str, int]) -> None:
        for k, b in self.buttons.items():
            b.setText(f"{self.items[k]}  {counts[k]}" if k in counts else self.items[k])


# ---------- карточка режима работы ----------
class ModeCard(QFrame):
    """Переключатель режима: отметка, название и пояснение (с переносом строк)."""

    clicked = pyqtSignal()

    def __init__(self, mode: dict):
        super().__init__()
        self.setObjectName("modecard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 9, 14, 9)
        lay.setSpacing(1)
        lay.addWidget(label(f"{mode['mark']}  {mode['label']}", "h3"))
        lay.addWidget(label(mode["desc"], "small", wrap=True))

    def setChecked(self, on: bool) -> None:
        if bool(self.property("checked")) != on:
            self.setProperty("checked", on)
            self.style().unpolish(self)
            self.style().polish(self)

    def mouseReleaseEvent(self, e) -> None:
        if self.isEnabled() and e.button() == Qt.MouseButton.LeftButton and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()


# ---------- плашка сообщения ----------
class Notice(QFrame):
    """Рамка с цветной отметкой и текстом (как .notice в вебе). kind: ok / warn / err."""

    def __init__(self):
        super().__init__()
        self.setObjectName("notice")
        self.mark = QLabel()
        self.mark.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.text = QLabel()
        self.text.setWordWrap(True)
        self.text.setTextFormat(Qt.TextFormat.RichText)
        self.text.setOpenExternalLinks(False)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.addWidget(self.mark, 0, Qt.AlignmentFlag.AlignTop)
        lay.addWidget(self.text, 1)
        self.hide()

    def show_message(self, kind: str, title: str, lines=()) -> None:
        mark, color = {"ok": ("●", COLORS["ok"]), "warn": ("▲", COLORS["warn"]), "err": ("■", COLORS["drop"])}[kind]
        self.setProperty("kind", kind)
        self.style().unpolish(self)
        self.style().polish(self)
        self.mark.setText(mark)
        self.mark.setStyleSheet(f"color: {color};")
        body = f"<b>{html.escape(title)}</b>" if title else ""
        for ln in lines:
            body += f"<br>{html.escape(ln)}"
        self.text.setText(body)
        self.show()


# ---------- таблица данных ----------
@dataclass
class Cell:
    text: str = ""
    color: str | None = None
    mono: bool = False
    right: bool = False
    tip: str = ""


def verdict_cell(v, as_action: bool = False) -> Cell:
    return Cell(fmt.verdict_text(v, as_action), color=verdict_color(fmt.vnorm(v)) if fmt.vnorm(v) else COLORS["muted"])


class DataTable(QTableWidget):
    """Таблица только для просмотра: ширины колонок, пустое сообщение, сохранение прокрутки и выделенной
    строки (по ключу) при обновлении; если данные не изменились, таблица не перерисовывается."""

    def __init__(self, headers: list[str], widths: list[int | None], empty: str = "Записей нет.",
                 mono: tuple[int, ...] = (), right: tuple[int, ...] = ()):
        super().__init__(0, len(headers))
        self.empty, self.mono_cols, self.right_cols = empty, mono, right
        self.keys: list = []
        self._sig = None
        self.setHorizontalHeaderLabels(headers)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(34)
        self.setShowGrid(False)
        self.setAlternatingRowColors(False)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setFrameShape(QFrame.Shape.NoFrame)
        hh = self.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for i, w in enumerate(widths):
            if w is None:
                hh.setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch)
            else:
                hh.setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
                self.setColumnWidth(i, w)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def selected_key(self):
        rows = self.selectionModel().selectedRows() if self.selectionModel() else []
        if rows and rows[0].row() < len(self.keys):
            return self.keys[rows[0].row()]
        return None

    def set_rows(self, rows: list[list], keys: list | None = None) -> None:
        sig = repr((rows, keys))
        if sig == self._sig:
            return
        self._sig = sig
        old = self.selected_key()
        scroll = self.verticalScrollBar().value()
        self.setUpdatesEnabled(False)
        self.blockSignals(True)
        self.clearSpans()
        self.setRowCount(0)
        self.keys = list(keys) if keys is not None else list(range(len(rows)))
        if not rows:
            self.keys = []
            self.setRowCount(1)
            it = QTableWidgetItem(self.empty)
            it.setFlags(Qt.ItemFlag.NoItemFlags)
            it.setForeground(QBrush(QColor(COLORS["muted"])))
            it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.setItem(0, 0, it)
            self.setSpan(0, 0, 1, self.columnCount())
        else:
            self.setRowCount(len(rows))
            for r, row in enumerate(rows):
                for c, cell in enumerate(row):
                    self.setItem(r, c, self._item(c, cell))
        if old is not None and old in self.keys:
            self.selectRow(self.keys.index(old))
        self.blockSignals(False)
        self.verticalScrollBar().setValue(scroll)
        self.setUpdatesEnabled(True)
        self.itemSelectionChanged.emit()

    def _item(self, col: int, cell) -> QTableWidgetItem:
        if not isinstance(cell, Cell):
            cell = Cell(str(cell), mono=col in self.mono_cols, right=col in self.right_cols)
        it = QTableWidgetItem(cell.text)
        if cell.color:
            it.setForeground(QBrush(QColor(cell.color)))
        if cell.mono:
            it.setFont(mono_font())
        if cell.tip:
            it.setToolTip(cell.tip)
        al = Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if cell.right else Qt.AlignmentFlag.AlignLeft)
        it.setTextAlignment(al)
        return it


# ---------- карточка запроса «разрешить / запретить» ----------
# Кнопка: (подпись, action, duration, стиль, blacklist). Набор зависит от вида запроса (prompt.kind):
# «input» — адрес и порт, «app» — программа, «domain» — сайт. Запрет всегда точечный (порт, программа, сайт);
# весь адрес источника в чёрный список вносится отдельной кнопкой и только для входящих/транзитных.
BL_TIP = "Внести {src} в чёрный список: отбрасываются все его пакеты, на любой порт"
PROMPT_BUTTONS_PAGE = {
    "input": [("Разрешить один раз", "allow", None, "ok", False), ("Разрешить всегда", "allow", 0, "primary", False),
              ("Запретить порт", "deny", None, "drop", False), ("Запретить на час", "deny", 3600, "drop", False),
              ("В чёрный список", "deny", None, "drop-solid", True)],
    "app": [("Разрешить один раз", "allow", None, "ok", False), ("Разрешить всегда", "allow", 0, "primary", False),
            ("Запретить программу", "deny", None, "drop", False), ("Запретить на час", "deny", 3600, "drop-solid", False)],
    "domain": [("Разрешить один раз", "allow", None, "ok", False), ("Разрешить всегда", "allow", 0, "primary", False),
               ("Запретить сайт", "deny", None, "drop", False), ("Запретить на час", "deny", 3600, "drop-solid", False)],
}
PROMPT_BUTTONS_DIALOG = {
    "input": [("Разрешить однократно", "allow", None, "ok", False), ("Разрешить всегда", "allow", 0, "primary", False),
              ("Запретить порт", "deny", None, "drop", False), ("В чёрный список", "deny", None, "drop-solid", True)],
    "app": [("Разрешить однократно", "allow", None, "ok", False), ("Разрешить всегда", "allow", 0, "primary", False),
            ("Запретить программу", "deny", None, "drop-solid", False)],
    "domain": [("Разрешить однократно", "allow", None, "ok", False), ("Разрешить всегда", "allow", 0, "primary", False),
               ("Запретить сайт", "deny", None, "drop-solid", False)],
}


def prompt_buttons(buttons, kind) -> list:
    """Набор кнопок для вида запроса; список (без разбивки по видам) возвращается как есть."""
    if isinstance(buttons, dict):
        return buttons.get(kind) or buttons["input"]
    return buttons


def prompt_rows(p: dict) -> list[tuple[str, str]]:
    """Строки «подпись — значение» запроса: программа, PID, пользователь, направление, адрес, протокол."""
    i = p.get("info") or {}
    rows: list[tuple[str, str]] = []

    def add(name, value):
        if value not in (None, ""):
            rows.append((name, str(value)))

    if p.get("kind") == "domain":                     # сайт (этап 18): имя, основной домен, причина, кто обращается
        add("Сайт", i.get("domain"))
        if i.get("registrable") != i.get("domain"):
            add("Основной домен", i.get("registrable"))
        add("Причина", i.get("reason"))
        add("Кто обращается", i.get("client"))
        add("Адрес", fmt.addr(i["dst"], i.get("dport")) if i.get("dst") else "")
        add("Протокол", i.get("proto"))
        add("Имя получено из", fmt.via_text(i.get("via")))
        return rows
    prog = i.get("comm") or ""
    add("Программа", prog)
    add("Путь", i.get("path"))
    add("PID", i.get("pid"))
    user = i.get("user") or (f"uid {i['uid']}" if i.get("uid") is not None else "")
    add("Пользователь", user)
    if p.get("kind") == "app" or (i.get("dst") and not i.get("src")):
        add("Направление", "исходящее")
        add("Адрес", fmt.addr(i.get("dst"), i.get("dport")))
    else:
        add("Направление", "входящее" + (f" ({fmt.hook_label(i['hook']).lower()})" if i.get("hook") else ""))
        add("Откуда", fmt.addr(i.get("src"), i.get("sport")))
        add("Куда", fmt.addr(i.get("dst"), i.get("dport")) if i.get("dst") else f"порт {i.get('dport')}")
    add("Протокол", i.get("proto"))
    add("Интерфейс", i.get("ifname"))
    add("Правило", i.get("rule"))
    add("SHA-256", i.get("sha256"))
    return rows


class PromptCard(QFrame):
    """Запрос оператору: заголовок, сведения, обратный отсчёт до ttl и кнопки решения."""

    decided = pyqtSignal(int, str, object, bool)      # id запроса, allow/deny, duration, в чёрный список

    def __init__(self, prompt: dict, ttl: float, buttons, now=time.time, enabled: bool = True,
                 tip: str = ""):
        super().__init__()
        self.setObjectName("pcard")
        self.prompt, self.ttl, self.now = prompt, ttl, now
        self.end = prompt["last"] + ttl
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(8)
        kind = fmt.KIND.get(prompt.get("kind"), prompt.get("kind") or "Запрос")
        hits = prompt.get("hits") or 1
        head = f"◆ {kind}" + (f" · повторов: {hits}" if hits > 1 else "")
        lay.addWidget(label(head, "small", color=COLORS["ask"]))
        lay.addWidget(label(prompt.get("title") or "Запрос соединения", "h3", wrap=True))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(3)
        for n, (k, v) in enumerate(prompt_rows(prompt)):
            grid.addWidget(label(k, "small"), n, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(label(v, mono=True, wrap=True, selectable=True), n, 1)
        grid.setColumnStretch(1, 1)
        lay.addLayout(grid)
        self.left = label("", "muted")
        self.bar = QProgressBar()
        self.bar.setRange(0, int(ttl))
        self.bar.setTextVisible(False)
        lay.addWidget(self.left)
        lay.addWidget(self.bar)
        self.buttons: list[QPushButton] = []
        row = QHBoxLayout()
        row.setSpacing(8)
        src = (prompt.get("info") or {}).get("src") or "адрес источника"
        for text, action, duration, variant, bl in prompt_buttons(buttons, prompt.get("kind")):
            b = button(text, variant, BL_TIP.format(src=src) if bl else "")
            b.setEnabled(enabled)
            if tip and not enabled:
                b.setToolTip(tip)
            b.clicked.connect(lambda _=False, a=action, d=duration, k=bl:
                              self.decided.emit(int(self.prompt["id"]), a, d, k))
            row.addWidget(b)
            self.buttons.append(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.tick()

    def remaining(self) -> int:
        return max(0, int(self.end - self.now() + 0.999))

    def tick(self) -> int:
        left = self.remaining()
        self.left.setText(f"Осталось {left} с до срабатывания политики")
        self.bar.setValue(min(left, self.bar.maximum()))
        return left

    def set_busy(self, busy: bool) -> None:
        for b in self.buttons:
            b.setEnabled(not busy)


# ---------- решения оператора (вид, срок) и блок «решения по программам / сайтам» ----------
DEC_KIND = {"input": "адрес и порт", "app": "программа", "domain": "сайт"}


DENY_WHERE = "Чёрный список → Запреты по запросам"          # запрет по порту, программе или сайту — вкладка раздела


def dec_where(d: dict) -> str:
    """Где видно решение: разрешённое — по полю where службы, запрещённое — в «Чёрный список → Запреты по запросам»."""
    return DENY_WHERE if d.get("verdict") == "drop" else (d.get("where") or "—")


def dec_until(d: dict) -> str:
    return fmt.fmt_dt(d["expires"]) if d.get("expires") else "бессрочно"


def dec_object(d: dict) -> Cell:
    """Объект решения: короткое описание, а в подсказке — полный заголовок запроса."""
    return Cell(d.get("object") or d.get("title") or "", mono=True, tip=d.get("title") or "")


def dec_done_text(res: dict, action: str, duration) -> str:
    """Сообщение после решения по ответу службы: «Запрещено; 192.168.0.35/32 — в чёрном списке»."""
    if action == "allow":
        text = "Разрешено всегда" if duration == 0 else "Разрешено один раз"
    else:
        text = "Запрещено на час" if duration == 3600 else "Запрещено"
    if res.get("blacklisted"):
        return f"{text}; {res['blacklisted']} — в чёрном списке"
    where = DENY_WHERE if action == "deny" else res.get("where")
    return text + (f" · видно: {where}" if where else "")


class DecisionsBox(QWidget):
    """Решения оператора одного вида (программы или сайты): таблица и кнопка «Забыть решение»."""

    def __init__(self, title: str, hint: str, obj_title: str, empty: str, on_forget=None):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        lay.addWidget(label(title, "h2"))
        lay.addWidget(label(hint, "small", wrap=True))
        self.table = DataTable([obj_title, "Вердикт", "Кто", "Когда", "До"], [None, 130, 130, 140, 150], empty,
                               mono=(0,))
        self.table.setMinimumHeight(150)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        lay.addWidget(box, 1)
        self.btn = button("Забыть решение", on_click=on_forget)
        lay.addLayout(hbox(label("Выберите строку:", "small"), self.btn, None))

    def set_items(self, items: list[dict]) -> None:
        self.table.set_rows([[dec_object(d), verdict_cell(d.get("verdict")), Cell(d.get("who") or "", mono=True),
                              Cell(fmt.fmt_dt(d.get("created")), color=COLORS["muted"], mono=True), dec_until(d)]
                             for d in items], [d["id"] for d in items])

    def selected_key(self):
        return self.table.selected_key()

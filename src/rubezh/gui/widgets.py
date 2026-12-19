"""Общие виджеты разделов: подписи, карточки, таблица данных, переключатель, плашка сообщения, сведения о запросе."""
from __future__ import annotations

import html
from dataclasses import dataclass

from PyQt6.QtCore import QItemSelection, QItemSelectionModel, Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor
from PyQt6.QtWidgets import (QAbstractItemView, QFrame, QHBoxLayout, QHeaderView, QLabel, QLayout, QPushButton,
                             QScrollArea, QSizePolicy, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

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
            b.setMinimumWidth(b.fontMetrics().horizontalAdvance(b.text()) + 36)   # с числом текст тоже не обрезается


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
    bold: bool = False


def verdict_cell(v, as_action: bool = False) -> Cell:
    return Cell(fmt.verdict_text(v, as_action), color=verdict_color(fmt.vnorm(v)) if fmt.vnorm(v) else COLORS["muted"])


class DataTable(QTableWidget):
    """Таблица только для просмотра: ширины колонок, пустое сообщение, сохранение прокрутки и выделенных
    строк (по ключу) при обновлении; если данные не изменились, таблица не перерисовывается.
    multi=True — выделение нескольких строк (Ctrl, Shift), ключи выделенных даёт selected_keys()."""

    def __init__(self, headers: list[str], widths: list[int | None], empty: str = "Записей нет.",
                 mono: tuple[int, ...] = (), right: tuple[int, ...] = (), multi: bool = False):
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
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection if multi
                              else QAbstractItemView.SelectionMode.SingleSelection)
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

    def set_empty(self, text: str) -> None:
        """Сообщение для пустой таблицы (меняется по состоянию: «Загрузка…», «Очередь пуста.»)."""
        if text != self.empty:
            self.empty = text
            self._sig = None

    def selected_keys(self) -> list:
        """Ключи выделенных строк в порядке строк таблицы."""
        sm = self.selectionModel()
        rows = sorted({i.row() for i in sm.selectedRows()}) if sm else []
        return [self.keys[r] for r in rows if r < len(self.keys)]

    def selected_key(self):
        keys = self.selected_keys()
        return keys[0] if keys else None

    def select_keys(self, keys) -> None:
        """Выделить строки с этими ключами (остальное выделение снимается)."""
        want = set(keys)
        sel = QItemSelection()
        last = self.columnCount() - 1
        for r, k in enumerate(self.keys):
            if k in want:
                sel.select(self.model().index(r, 0), self.model().index(r, last))
        self.selectionModel().select(sel, QItemSelectionModel.SelectionFlag.ClearAndSelect
                                     | QItemSelectionModel.SelectionFlag.Rows)

    def set_rows(self, rows: list[list], keys: list | None = None) -> None:
        sig = repr((rows, keys))
        if sig == self._sig:
            return
        self._sig = sig
        old = self.selected_keys()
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
        if len(old) == 1 and old[0] in self.keys:
            self.selectRow(self.keys.index(old[0]))
        elif old:
            self.select_keys(old)
        self.blockSignals(False)
        self.verticalScrollBar().setValue(scroll)
        self.setUpdatesEnabled(True)
        self.itemSelectionChanged.emit()

    def update_cell(self, row: int, col: int, cell: "Cell") -> None:
        """Заменить текст и цвет одной ячейки на месте: без перестройки таблицы, выделение и прокрутка целы."""
        it = self.item(row, col)
        if it is None or not self.keys:
            return
        it.setText(cell.text)
        it.setForeground(QBrush(QColor(cell.color or COLORS["text"])))
        if cell.tip:
            it.setToolTip(cell.tip)

    def _item(self, col: int, cell) -> QTableWidgetItem:
        if not isinstance(cell, Cell):
            cell = Cell(str(cell), mono=col in self.mono_cols, right=col in self.right_cols)
        it = QTableWidgetItem(cell.text)
        if cell.color:
            it.setForeground(QBrush(QColor(cell.color)))
        if cell.mono:
            it.setFont(mono_font())
        if cell.bold:
            f = it.font()
            f.setBold(True)
            it.setFont(f)
        if cell.tip:
            it.setToolTip(cell.tip)
        al = Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if cell.right else Qt.AlignmentFlag.AlignLeft)
        it.setTextAlignment(al)
        return it


# ---------- сведения о запросе ----------
def prompt_rows(p: dict) -> list[tuple[str, str]]:
    """Строки «подпись — значение» запроса: программа, PID, пользователь, направление, адрес, протокол."""
    i = p.get("info") or {}
    rows: list[tuple[str, str]] = []

    def add(name, value):
        if value not in (None, ""):
            rows.append((name, str(value)))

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


# ---------- решения (этап 20): вид, действие, срок ----------
VERDICT_KIND = {"address": "адрес", "port": "адрес → порт", "app": "программа", "site": "сайт"}
ACTION_MARK = {"allow": ("● разрешено", "ok"), "deny": ("■ запрещено", "drop"), "ask": ("◆ спросить", "ask")}
ALERT_SEC = 30                                   # меньше стольких секунд до автоблокировки — красным


def action_cell(action) -> Cell:
    """Действие решения: ● разрешено / ■ запрещено / ◆ спросить."""
    text, col = ACTION_MARK.get(action, (str(action or "—"), "muted"))
    return Cell(text, color=COLORS[col])


def dec_where(d: dict) -> str:
    """Где видно решение (поле where службы): «Чёрный список → Порты · Правила», «Соединения» и т. д."""
    return d.get("where") or "—"


def dec_until(d: dict) -> str:
    return fmt.fmt_dt(d["expires"]) if d.get("expires") else "бессрочно"


def left_seconds(deadline, now: float) -> int:
    """Сколько секунд осталось до автоблокировки (не меньше нуля, с округлением вверх)."""
    return max(0, int((deadline or 0) - now + 0.999))


def left_cell(deadline, now: float) -> Cell:
    """Столбец «Осталось»: секунды, красным — когда осталось меньше 30 с."""
    n = left_seconds(deadline, now)
    return Cell(f"{n} с", mono=True, right=True, color=COLORS["drop"] if n < ALERT_SEC else None,
                tip="Без решения запрос будет заблокирован автоматически")


def ttl_text(ttl) -> str:
    """Срок автоблокировки: 86400 → «на 24 ч», 604800 → «на 7 дней», 0 → «бессрочно»."""
    ttl = int(ttl or 0)
    if not ttl:
        return "бессрочно"
    if ttl % 86400 == 0 and ttl >= 2 * 86400:
        return f"на {ttl // 86400} дн."
    if ttl % 3600 == 0:
        return f"на {ttl // 3600} ч"
    return "на " + fmt.fmt_dur(ttl)


def auto_note(tm: dict | None, ttl: int = 120) -> str:
    """Пояснение над очередью: что будет с запросом без решения (по настройке службы)."""
    tm = tm or {}
    ttl = tm.get("prompt_ttl") or ttl
    if tm.get("input") == "port":
        inp = "входящее — запрет только порта"
    else:
        inp = f"входящее — адрес источника в чёрный список {ttl_text(tm.get('ttl', 86400))}"
    return (f"Без решения через {ttl} с: {inp}; программа — запрет. Адреса администратора и своей подсети "
            "блокируются только по порту. Настройка — в «Настройках».")


def dec_done_text(res: dict, action: str, duration) -> str:
    """Сообщение после решения по ответу службы: «Запрещено; 192.168.0.35/32 — в чёрном списке»."""
    text = ("Разрешено всегда" if duration == 0 else "Разрешено один раз") if action == "allow" else "Запрещено"
    if res.get("blacklisted"):
        return f"{text}; {res['blacklisted']} — в чёрном списке"
    where = res.get("where")
    return text + (f" · видно: {where}" if where else "")


def decide_many_text(res: dict, action: str, duration, blacklist: bool = False) -> tuple[str, str]:
    """Итог массового решения: («Запрещено: 35, ошибок: 2 — текст первой ошибки», вид уведомления ok/err)."""
    done, errors = res.get("done") or [], res.get("errors") or []
    word = ("Разрешено всегда" if duration == 0 else "Разрешено один раз") if action == "allow" else (
        "Внесено в чёрный список" if blacklist else "Запрещено")
    text = f"{word}: {len(done)}"
    if errors:
        text += f", ошибок: {len(errors)} — {errors[0].get('error') or 'ошибка'}"
    return text, ("err" if errors and not done else "ok")

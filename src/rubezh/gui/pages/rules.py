"""Правила: структура по цепочкам, редактор текста с подсветкой, проверка, применение с подтверждением,
откат и история версий."""
from __future__ import annotations

import html
import re

from PyQt6.QtCore import QRect, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QTextCursor, QTextFormat
from PyQt6.QtWidgets import (QFrame, QHBoxLayout, QLineEdit, QListWidget, QListWidgetItem, QMessageBox,
                             QPlainTextEdit, QSpinBox, QStackedWidget, QTabBar, QTextEdit, QVBoxLayout, QWidget)

from .. import fmt, worker
from ..client import ApiError
from ..highlight import RulesHighlighter
from ..listing import early_text, parse_listing
from ..rulebuilder import RuleBuilderDialog
from ..rulegen import DuplicateRule, RuleSpec, build_rules, chain_name, insert_rule
from ..theme import COLORS, mono_font, verdict_color
from ..widgets import Cell, DataTable, Notice, Segmented, button, card, clear_layout, hbox, label
from .base import Page
from .requests import plural


MANAGED_NOTE = ("Запреты из «Запросов», «Чёрного списка», «Приложений» и «Сайтов» автоматически попадают сюда и в "
                "карты ядра; правится в тех разделах. Блок нельзя редактировать вручную: он подставляется в начало "
                "цепочек при каждой компиляции и не возвращается откатом версии.")
KIND_RU = {"address": "адрес", "port": "адрес → порт", "app": "программа", "site": "сайт"}
SCOPE_RU = {"package": "пакет", "folder": "папка"}
UNBAN_ASK = "Решение будет удалено везде: в чёрном списке, правилах и разделах."
ACTION_LABEL = {"verdict_del": "Снять запрет", "open": "Открыть в чёрном списке"}


def analysis_items(d: dict) -> list[dict]:
    """Пункты анализатора из ответа службы: analysis; у старой службы — warnings как пункты-ошибки."""
    items = d.get("analysis")
    if isinstance(items, list):
        return [i for i in items if isinstance(i, dict)]
    return [{"level": "error", "title": str(w), "text": "", "chain": "", "handle": None, "line": 0, "rule": "",
             "actions": []} for w in d.get("warnings") or []]


def analysis_summary(items: list[dict]) -> str:
    """«Анализатор: 1 ошибка · 2 к сведению» — только непустые части."""
    errs = sum(1 for i in items if i.get("level") == "error")
    info = len(items) - errs
    parts = ([f"{errs} {plural(errs, 'ошибка', 'ошибки', 'ошибок')}"] if errs else []) + \
            ([f"{info} к сведению"] if info else [])
    return "Анализатор: " + " · ".join(parts)


class AnalysisItem(QFrame):
    """Один пункт анализатора: значок, заголовок, пояснение с переносом строк и кнопки действий.
    Нажатие на сам пункт (не на кнопку) — сигнал clicked."""

    clicked = pyqtSignal()

    def __init__(self, it: dict, first: bool, can_act: bool, on_action):
        super().__init__()
        self.setObjectName("an_item")
        err = it.get("level") == "error"
        self.setStyleSheet("QFrame#an_item { border: none; " + ("" if first else f"border-top: 1px solid {COLORS['rowline']}; ")
                           + "}")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(2, 8, 2, 8)
        lay.setSpacing(10)
        mark = label("▲" if err else "ⓘ", color=COLORS["warn"] if err else COLORS["muted"])
        mark.setFixedWidth(18)
        lay.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
        body = QVBoxLayout()
        body.setSpacing(3)
        body.addWidget(label(str(it.get("title") or ""), "h3", wrap=True))
        if it.get("text"):
            body.addWidget(label(str(it["text"]), "muted", wrap=True))
        acts = [a for a in it.get("actions") or [] if isinstance(a, dict)] if can_act else []
        if acts:
            row = QHBoxLayout()
            row.setSpacing(8)
            for a in acts:
                row.addWidget(button(a.get("label") or ACTION_LABEL.get(a.get("action"), "Выполнить"),
                                     on_click=lambda a=a: on_action(a)))
            row.addStretch(1)
            body.addLayout(row)
        lay.addLayout(body, 1)
        if it.get("chain") and it.get("handle") is not None:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setToolTip("Показать правило в таблице")

    def mouseReleaseEvent(self, e) -> None:
        if e.button() == Qt.MouseButton.LeftButton and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(e)


class _Numbers(QWidget):
    def __init__(self, editor: "CodeEditor"):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self.editor.number_width(), 0)

    def paintEvent(self, e) -> None:
        self.editor.paint_numbers(e)


class CodeEditor(QPlainTextEdit):
    """Редактор правил: моноширинный шрифт, номера строк, подсветка строки с ошибкой."""

    def __init__(self):
        super().__init__()
        self.setObjectName("editor")
        self.setFont(mono_font(10))
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setTabStopDistance(self.fontMetrics().horizontalAdvance(" ") * 4)
        self.error_line = 0
        self.numbers = _Numbers(self)
        self.blockCountChanged.connect(self._update_margin)
        self.updateRequest.connect(self._scroll_numbers)
        self.highlighter = RulesHighlighter(self.document())
        self._update_margin()

    def number_width(self) -> int:
        digits = max(3, len(str(self.blockCount())))
        return 18 + self.fontMetrics().horizontalAdvance("9") * digits

    def _update_margin(self, _=0) -> None:
        self.setViewportMargins(self.number_width(), 0, 0, 0)

    def _scroll_numbers(self, rect, dy) -> None:
        if dy:
            self.numbers.scroll(0, dy)
        else:
            self.numbers.update(0, rect.y(), self.numbers.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_margin()

    def resizeEvent(self, e) -> None:
        super().resizeEvent(e)
        cr = self.contentsRect()
        self.numbers.setGeometry(QRect(cr.left(), cr.top(), self.number_width(), cr.height()))

    def paint_numbers(self, event) -> None:
        p = QPainter(self.numbers)
        p.fillRect(event.rect(), QColor(COLORS["panel"]))
        block = self.firstVisibleBlock()
        n = block.blockNumber()
        top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
        while block.isValid() and top <= event.rect().bottom():
            h = round(self.blockBoundingRect(block).height())
            if block.isVisible() and top + h >= event.rect().top():
                bad = n + 1 == self.error_line
                p.setPen(QColor(COLORS["drop"] if bad else COLORS["line3"]))
                p.drawText(0, top, self.numbers.width() - 8, self.fontMetrics().height(),
                           Qt.AlignmentFlag.AlignRight, ("■" if bad else "") + str(n + 1))
            block = block.next()
            top += h
            n += 1

    def mark_error(self, line: int) -> None:
        self.error_line = line
        sels = []
        if line > 0:
            sel = QTextEdit.ExtraSelection()
            sel.format.setBackground(QColor("#3A2014"))
            sel.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            sel.cursor = QTextCursor(self.document().findBlockByNumber(line - 1))
            sels.append(sel)
        self.setExtraSelections(sels)
        self.numbers.update()

    def goto(self, line: int, col: int = 1) -> None:
        block = self.document().findBlockByNumber(max(0, line - 1))
        cur = QTextCursor(block)
        cur.setPosition(block.position() + min(max(0, col - 1), max(0, block.length() - 1)))
        cur.movePosition(QTextCursor.MoveOperation.EndOfBlock, QTextCursor.MoveMode.KeepAnchor)
        self.setTextCursor(cur)
        self.centerCursor()
        self.setFocus()


class RulesPage(Page):
    title = "Правила"

    def __init__(self, win):
        super().__init__(win)
        self.data: dict | None = None
        self.dirty = False
        self.setting_text = False
        self.loaded_ver = None
        self.chains: list[dict] = []
        self.chain = ""
        self.diag_kind: str | None = None                # None — нет итога проверки; check / err — итог проверки
        self.an_open = False                                      # анализатор свёрнут; состояние живёт между обновлениями
        self.an_sig = None
        self.pending_rule: tuple | None = None                    # правило из конструктора, ждущее загрузки текста
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 18, 28, 18)
        lay.setSpacing(10)

        # заголовок раздела: версия, состояние, история, вид
        self.summary = label("", "muted")
        self.hist_btn = button("История версий", "link", on_click=self.toggle_history)
        self.view = Segmented([("struct", "Структура"), ("text", "Текст"), ("managed", "Решения")])
        self.view.changed.connect(lambda v: self.stack.setCurrentIndex(["struct", "text", "managed"].index(v)))
        self.add_btn = button("＋ Добавить правило", "primary", "Конструктор: направление, протокол, адреса, порты, "
                              "действие — без ручной правки текста", on_click=self.open_builder)
        lay.addLayout(hbox(self.summary, None, self.add_btn, self.hist_btn, self.view))

        # конфликт правок
        self.conflict = Notice()
        self.reload_btn = button("Загрузить версию с сервера", on_click=self.reload_server)
        self.conflict_row = QWidget()
        cr = hbox(self.conflict, self.reload_btn)
        self.conflict_row.setLayout(cr)
        self.conflict_row.hide()
        lay.addWidget(self.conflict_row)

        # анализатор правил: строка-кнопка со счётчиком, список пунктов раскрывается по нажатию
        self.an_box = QWidget()
        al = QVBoxLayout(self.an_box)
        al.setContentsMargins(0, 0, 0, 0)
        al.setSpacing(4)
        self.an_btn = button("", on_click=self.toggle_analysis)
        self.an_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        al.addLayout(hbox(self.an_btn, None))
        self.an_card = card(QVBoxLayout(), margins=(14, 4, 14, 4), spacing=0)
        self.an_lay = self.an_card.layout()
        al.addWidget(self.an_card)
        self.an_box.hide()
        lay.addWidget(self.an_box)

        # итог проверки текста и ошибки применения
        self.diag_card = QFrame()
        self.diag_card.setObjectName("card")
        dl = QVBoxLayout(self.diag_card)
        dl.setContentsMargins(14, 10, 14, 10)
        dl.setSpacing(4)
        self.diag_title = label("", "h3")
        dl.addWidget(self.diag_title)
        self.diag = QListWidget()
        self.diag.itemClicked.connect(self.on_diag_click)
        dl.addWidget(self.diag)
        self.diag_card.hide()
        lay.addWidget(self.diag_card)

        # история версий
        self.hist_card = card(QVBoxLayout(), margins=(0, 0, 0, 10), spacing=6)
        self.history = DataTable(["Версия", "Создана", "Автор", "Источник", "Комментарий", "Статус"],
                                 [80, 140, 110, 110, None, 150], "История пуста.", mono=(0,))
        self.history.setMaximumHeight(190)
        self.history.itemSelectionChanged.connect(self.update_buttons)
        self.hist_card.layout().addWidget(self.history)
        self.restore_btn = button("Вернуть выбранную версию", on_click=self.restore)
        self.hist_card.layout().addLayout(hbox(14, self.restore_btn, None))
        self.hist_card.hide()
        lay.addWidget(self.hist_card)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_struct())
        self.stack.addWidget(self._build_text())
        self.stack.addWidget(self._build_managed())
        lay.addWidget(self.stack, 1)
        self.update_buttons()

    # ---------- построение ----------
    def _build_managed(self) -> QWidget:
        """Блок «Решения — управляется Рубежом»: только чтение; правится в «Запросах», «Чёрном списке» и т. д."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        lay.addWidget(label("Решения — управляется Рубежом", "h2"))
        lay.addWidget(label(MANAGED_NOTE, "small", wrap=True))
        self.managed_err = Notice()
        lay.addWidget(self.managed_err)
        self.managed_text = QPlainTextEdit()
        self.managed_text.setObjectName("editor")
        self.managed_text.setFont(mono_font(10))
        self.managed_text.setReadOnly(True)
        self.managed_text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.managed_text.setMinimumHeight(140)
        lay.addWidget(self.managed_text, 1)
        self.managed_table = DataTable(["Вид", "Объект", "Происхождение", "Кто", "Срок"],
                                       [130, None, 220, 110, 160], "Запретов из решений нет.")
        self.managed_table.setMinimumHeight(140)
        self.managed_table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.managed_table)
        lay.addWidget(box, 1)
        self.managed_del = button("Снять", "drop", "Удалить решение везде: в чёрном списке, правилах и разделах",
                                  on_click=self.remove_managed)
        lay.addLayout(hbox(label("Выберите строку:", "small"), self.managed_del, None))
        return w

    def _build_struct(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        self.tabs = QTabBar()
        self.tabs.setExpanding(False)
        self.tabs.setDrawBase(False)
        self.tabs.currentChanged.connect(self.on_tab)
        lay.addWidget(self.tabs)
        self.chain_info = label("", "muted", wrap=True)
        lay.addWidget(self.chain_info)
        self.rules_table = DataTable(["Handle", "Условия", "Вердикт", "Пакетов", "Комментарий"],
                                     [70, None, 170, 90, 240], "В цепочке нет правил, действует политика по умолчанию.",
                                     mono=(0, 1))
        self.rules_table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.rules_table)
        lay.addWidget(box, 1)
        self.early_note = label("", "small", wrap=True)
        self.early_note.hide()
        lay.addWidget(self.early_note)
        self.del_btn = button("Удалить правило", "drop", "Удалить выбранное правило (по handle). Применяется "
                              "с подтверждением: не подтвердите за 60 с — правило вернётся", on_click=self.delete_rule)
        self.show_text_btn = button("Показать в тексте", tip="Открыть вид «Текст» на этой цепочке",
                                    on_click=self.show_chain_text)
        lay.addLayout(hbox(label("Выберите правило в таблице, чтобы удалить его.", "small"), None,
                           self.show_text_btn, self.del_btn))
        return w

    def _build_text(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        self.editor = CodeEditor()
        self.editor.textChanged.connect(self.on_edit)
        lay.addWidget(self.editor, 1)
        self.comment = QLineEdit()
        self.comment.setMaxLength(200)
        self.comment.setPlaceholderText("Что изменилось и зачем")
        self.confirm_sec = QSpinBox()
        self.confirm_sec.setRange(0, 3600)
        self.confirm_sec.setValue(60)
        self.confirm_sec.setSuffix(" с")
        self.confirm_sec.setToolTip("0 — применить без подтверждения (автоматического отката не будет)")
        self.check_btn = button("Проверить", on_click=self.check)
        self.apply_btn = button("Применить", "primary", on_click=self.apply)
        self.confirm_btn = button("Подтвердить", on_click=lambda: self.act(self.client.confirm, "Правила подтверждены"))
        self.rollback_btn = button("Откатить", on_click=self.rollback)
        row = QHBoxLayout()
        row.setSpacing(10)
        c1 = QVBoxLayout()
        c1.setSpacing(3)
        c1.addWidget(label("Комментарий к версии", "small"))
        c1.addWidget(self.comment)
        c2 = QVBoxLayout()
        c2.setSpacing(3)
        c2.addWidget(label("Подтвердить в течение (0 — без подтверждения)", "small"))
        c2.addWidget(self.confirm_sec)
        row.addLayout(c1, 1)
        row.addLayout(c2)
        for b in (self.check_btn, self.apply_btn, self.confirm_btn, self.rollback_btn):
            c = QVBoxLayout()
            c.addWidget(label(" ", "small"))
            c.addWidget(b)
            row.addLayout(c)
        lay.addLayout(row)
        lay.addWidget(label("После применения с подтверждением нужно подтвердить изменения за указанное время. Если "
                            "подтверждения не будет — например, новые правила закрыли вам доступ — фаервол сам "
                            "вернётся к предыдущей версии.", "small", wrap=True))
        return w

    def subtitle(self) -> str:
        return "Таблица inet rubezh: цепочки, порядок и проверка правил"

    # ---------- данные ----------
    def refresh(self) -> None:
        self.load(self.client.rules, self.on_data)

    def on_data(self, d: dict) -> None:
        self.data = d
        text = d.get("text") or ""
        if not self.dirty:
            if self.editor.toPlainText() != text:
                self.set_text(text)
            self.loaded_ver = d.get("version")
        self.render()
        if self.pending_rule is not None:
            (spec, dns), self.pending_rule = self.pending_rule, None
            self.add_rule(spec, dns)

    def on_status(self) -> None:
        if self.data:
            self.render_summary()
            ch = next((c for c in self.chains if c["name"] == self.chain), None)
            if ch and ch.get("hook") == "ingress":          # счётчики XDP приходят со статусом
                self.render_chains()

    def tick(self) -> None:
        if self.data:
            self.render_summary()

    def set_text(self, text: str) -> None:
        self.setting_text = True
        self.editor.setPlainText(text)
        self.editor.mark_error(0)
        self.setting_text = False

    def on_edit(self) -> None:
        if not self.setting_text:
            self.dirty = True
            if self.editor.error_line:
                self.editor.mark_error(0)
            self.render()

    def reload_server(self) -> None:
        self.dirty = False
        self.hide_diag()
        if self.data:
            self.set_text(self.data.get("text") or "")
            self.loaded_ver = self.data.get("version")
        self.render()

    # ---------- отрисовка ----------
    def render(self) -> None:
        d = self.data
        if not d:
            return
        conflict = self.dirty and self.loaded_ver is not None and d.get("version") != self.loaded_ver
        if conflict:
            self.conflict.show_message("warn", f"На сервере появилась новая версия правил v{d.get('version')}. "
                                       "Ваши правки не потеряны и не перезаписаны.")
        self.conflict_row.setVisible(conflict)
        self.render_summary()
        if self.diag_kind is None:                        # результат проверки не затираем
            self.diag_card.hide()
        self.render_analysis()
        self.chains = parse_listing(d.get("listing") or "")
        self.render_chains()
        self.render_managed()
        hist = d.get("history") or []
        self.history.set_rows([[f"v{h['id']}", fmt.fmt_dt(h.get("created")), h.get("author") or "",
                                Cell(h.get("source") or "", color=COLORS["muted"]), h.get("comment") or "",
                                fmt.HIST_STATUS.get(h.get("status"), h.get("status") or "")] for h in hist],
                              [h["id"] for h in hist])
        self.update_buttons()

    # ---------- анализатор правил ----------
    def render_analysis(self) -> None:
        """Строка «Анализатор: 1 ошибка · 1 к сведению ▸» и список пунктов под ней (если раскрыт)."""
        items = analysis_items(self.data or {})
        can_act = self.allowed("ops")
        self.an_box.setVisible(bool(items))
        if not items:
            self.an_sig = None
            return
        has_err = any(i.get("level") == "error" for i in items)
        color = COLORS["warn"] if has_err else COLORS["muted"]
        self.an_btn.setText(f"{analysis_summary(items)} {'▾' if self.an_open else '▸'}")
        self.an_btn.setProperty("tone", "warn" if has_err else "neutral")
        self.an_btn.setStyleSheet(f"QPushButton {{ border: none; background: transparent; color: {color}; "
                                  "text-align: left; padding: 4px 6px; }"
                                  f"QPushButton:hover {{ color: {COLORS['text']}; }}")
        self.an_btn.setToolTip("Свернуть список" if self.an_open else "Показать, какие правила затронуты и почему")
        self.an_card.setVisible(self.an_open)
        sig = repr((items, can_act))
        if sig != self.an_sig:                                  # без перестройки, пока данные те же
            self.an_sig = sig
            clear_layout(self.an_lay)
            for n, it in enumerate(items):
                w = AnalysisItem(it, n == 0, can_act, self.analysis_action)
                w.clicked.connect(lambda it=it: self.goto_analysis_rule(it))
                self.an_lay.addWidget(w)

    def toggle_analysis(self) -> None:
        self.an_open = not self.an_open
        self.render_analysis()

    def analysis_action(self, a: dict) -> None:
        if a.get("action") == "open":
            self.win.show_section(a.get("section") or "blacklist")
        elif a.get("action") == "verdict_del" and a.get("id") is not None and self.allowed("ops"):
            vid = a["id"]
            if QMessageBox.question(self, "Снять запрет", UNBAN_ASK) != QMessageBox.StandardButton.Yes:
                return
            self.act(lambda: self.client.verdict_del(vid), "Запрет снят", lambda _: self.refresh())

    def goto_analysis_rule(self, it: dict) -> None:
        """Нажатие на пункт: вкладка его цепочки и выделение строки с этим handle (если она есть)."""
        chain, handle = it.get("chain") or "", it.get("handle")
        if not chain or handle is None or chain not in [c["name"] for c in self.chains]:
            return
        self.view.set_value("struct", True)
        if chain != self.chain:
            self.tabs.setCurrentIndex([self.tabs.tabData(i) for i in range(self.tabs.count())].index(chain))
        key = (chain, str(handle))
        if key in self.rules_table.keys:
            self.rules_table.select_keys([key])
            self.rules_table.scrollToItem(self.rules_table.item(self.rules_table.keys.index(key), 0))

    def render_summary(self) -> None:
        d, st = self.data or {}, self.win.status or {}
        pend = (st.get("status") or d.get("status")) == "pending"
        dl = st.get("deadline") or d.get("deadline")
        if pend:
            left = max(0, int((dl or 0) - self.client.now() + 0.999))
            state = f'<span style="color:{COLORS["warn"]}">▲ ждёт подтверждения' + (f": {left} с" if dl else "") + "</span>"
        else:
            state = f'<span style="color:{COLORS["ok"]}">● активна</span>'
        v = d.get("version")
        self.summary.setText(f'Версия <span style="color:{COLORS["text"]}">v{v if v is not None else "—"}</span>'
                             f"&nbsp;&nbsp;&nbsp;Состояние {state}")
        self.confirm_btn.setEnabled(pend and self.allowed("rules"))

    def render_chains(self) -> None:
        names = [c["name"] for c in self.chains]
        if names != [self.tabs.tabData(i) for i in range(self.tabs.count())]:
            self.tabs.blockSignals(True)
            while self.tabs.count():
                self.tabs.removeTab(0)
            if self.chain not in names and names:
                self.chain = next((c["name"] for c in self.chains if c["hook"] == "input"),
                                  next((c["name"] for c in self.chains if c["hook"]), names[0]))
            for c in self.chains:
                self.tabs.setTabData(self.tabs.addTab(self.tab_title(c)), c["name"])
            self.tabs.setCurrentIndex(names.index(self.chain) if self.chain in names else 0)
            self.tabs.blockSignals(False)
        for i, c in enumerate(self.chains):
            self.tabs.setTabText(i, self.tab_title(c))
        ch = next((c for c in self.chains if c["name"] == self.chain), None)
        if ch is None:
            self.chain_info.setText("Цепочек в таблице нет.")
            self.rules_table.set_rows([])
            return
        pol = fmt.vnorm(ch["policy"])
        pol_text = fmt.verdict_text(pol, True) if pol else (ch["policy"] or "—")
        early = ch["hook"] == "ingress"
        ex = (self.win.status or {}).get("early") or {}
        if early:
            on = [i["name"] for i in ex.get("ifaces") or [] if i.get("on")]
            info = [("Где работает", "XDP — в драйвере сетевой карты, раньше всех остальных цепочек"),
                    ("Интерфейсы", ", ".join(on) if on else "не включён ни на одном (Настройки → Сетевые интерфейсы)"),
                    ("Что делает", "только отбрасывает; остальное идёт дальше, во входящую и транзитную цепочки")]
        else:
            info = [("Таблица", ch["table"] or "—"), ("Точка перехвата", ch["hook"] or "нет (цепочка-приёмник)")]
            if ch["prio"]:
                info.append(("Приоритет", ch["prio"]))
            if ch["hook"]:
                info.append(("Политика по умолчанию", pol_text))
        self.chain_info.setText("&nbsp;&nbsp;&nbsp;&nbsp;".join(
            f"{html.escape(k)}: <span style='color:{COLORS['text']}'>{html.escape(str(v))}</span>" for k, v in info))
        rows = []
        self.early_note.setVisible(early)
        if early:
            self.early_note.setText(
                "В ранний отсев можно добавить только два вида правил: «Заблокировать адреса источника» и «Ограничить "
                "SYN с одного адреса» (кнопка «＋ Добавить правило» → направление «Ранний отсев (XDP)»). Кроме правил, "
                "XDP всегда отбрасывает адреса из раздела «Чёрный список»" +
                (" и битые пакеты" if ex.get("drop_bad", True) else "") + ". Счётчики — с запуска службы.")
            for i, r in enumerate(ch["rules"]):
                what, kind = early_text(r)
                n = ex.get("drop_syn") if kind == "synlimit" else ex.get("drop_bl") if kind == "block" else None
                tip = ("Отброшено по пределу SYN" if kind == "synlimit" else
                       "Общий счётчик чёрного списка XDP (адреса из правил и из раздела «Чёрный список»)")
                rows.append([r["handle"] if r["handle"] is not None else str(i + 1),
                             Cell(what, tip=" ".join(r["chips"]), mono=False), self.rule_verdict(r),
                             Cell("—" if n is None else fmt.fmt_num(n), right=True, tip=tip if n is not None else ""),
                             Cell(r["comment"], color=COLORS["muted"])])
            self.rules_table.set_rows(rows, [(ch["name"], r["handle"]) for r in ch["rules"]])
            self.update_buttons()
            return
        for i, r in enumerate(ch["rules"]):
            rows.append([r["handle"] if r["handle"] is not None else str(i + 1),
                         "  ·  ".join(r["chips"]) or Cell("любой пакет", color=COLORS["muted"], mono=False),
                         self.rule_verdict(r),
                         Cell("—" if r["pkts"] is None else fmt.fmt_num(r["pkts"]), right=True,
                              color=COLORS["text"] if r["pkts"] == 0 else COLORS["muted"],
                              tip="Правило ещё не срабатывало" if r["pkts"] == 0 else ""),
                         Cell(r["comment"], color=COLORS["muted"])])
        self.rules_table.set_rows(rows, [(ch["name"], r["handle"]) for r in ch["rules"]])
        self.update_buttons()

    def managed(self) -> dict:
        return (self.data or {}).get("managed") or {}

    def render_managed(self) -> None:
        m = self.managed()
        vs = m.get("verdicts") or []
        self.view.set_counts({"managed": len(vs)})
        if m.get("error"):
            self.managed_err.show_message("warn", "Блок решений не компилируется — запреты из решений в правилах "
                                          "не действуют (в картах ядра они остались)", [str(m["error"])])
        else:
            self.managed_err.hide()
        text = m.get("text") or ""
        if self.managed_text.toPlainText() != text:
            self.managed_text.setPlainText(text)
        now = self.client.now()
        self.managed_table.set_rows(
            [[KIND_RU.get(v.get("kind"), v.get("kind") or "—") + (f" ({SCOPE_RU[v['scope']]})" if v.get("scope") in SCOPE_RU
                                                                  else ""),
              Cell(v.get("label") or "", mono=True), v.get("origin_text") or "—", Cell(v.get("who") or "", mono=True),
              f"до {fmt.fmt_dt(v['expires'])}" if v.get("expires") else "бессрочно"] for v in vs],
            [v["id"] for v in vs])
        self.update_buttons()

    def remove_managed(self) -> None:
        vid = self.managed_table.selected_key()
        if vid is None:
            return
        if QMessageBox.question(self, "Снять решение", "Решение будет удалено везде: в чёрном списке, правилах и "
                                "разделах. Следующее подключение снова пойдёт по правилам и режиму работы.") \
                != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.verdict_del(vid), "Решение снято везде", lambda _: self.refresh())

    @staticmethod
    def tab_title(c: dict) -> str:
        if c.get("hook") == "ingress":
            return f"Ранний отсев · XDP   {len(c['rules'])}"
        return (fmt.HOOK[c["name"]] + " · " if c["name"] in fmt.HOOK else "") + f"{c['name']}   {len(c['rules'])}"

    @staticmethod
    def rule_verdict(r: dict) -> Cell:
        k = fmt.vnorm(r["verb"])
        if k:
            c = fmt.verdict_text(k, True) + (f"  {r['rest']}" if r["rest"] else "")
            return Cell(c, color=verdict_color(k))
        if r["verb"] in ("jump", "goto"):
            return Cell(f"→ в цепочку {r['target']}", color=COLORS["muted2"])
        if r["verb"] == "return":
            return Cell("↩ вернуться", color=COLORS["muted2"])
        if r["verb"] == "continue":
            return Cell("→ продолжить", color=COLORS["muted2"])
        return Cell("—", color=COLORS["muted"])

    def on_tab(self, i: int) -> None:
        if i >= 0:
            self.chain = self.tabs.tabData(i)
            self.render_chains()

    def toggle_history(self) -> None:
        self.hist_card.setVisible(not self.hist_card.isVisible())

    def update_buttons(self) -> None:
        ok = self.allowed("rules")
        tip = "" if ok else self.denied_tip()
        for b in (self.apply_btn, self.rollback_btn, self.add_btn):
            b.setEnabled(ok)
            b.setToolTip(tip)
        self.comment.setEnabled(ok)
        self.confirm_sec.setEnabled(ok)
        self.editor.setReadOnly(not ok)
        sel = self.rules_table.selected_key() if hasattr(self, "del_btn") else None
        if hasattr(self, "del_btn"):
            can_del = ok and sel is not None and sel[1] is not None
            self.del_btn.setEnabled(can_del)
            self.del_btn.setToolTip(tip or ("" if sel is None or sel[1] is not None
                                            else "Номер правила неизвестен — удалите строку в виде «Текст»"))
        if hasattr(self, "managed_del"):
            mv = next((v for v in self.managed().get("verdicts") or [] if v["id"] == self.managed_table.selected_key()),
                      None)
            adm_row = bool(mv and mv.get("scope") in ("package", "folder"))
            can_m = self.allowed("ops") and mv is not None and (not adm_row or self.win.role == "admin")
            self.managed_del.setEnabled(can_m)
            self.managed_del.setToolTip("" if self.allowed("ops") else self.denied_tip())
        key, d = self.history.selected_key(), self.data or {}
        is_active = key is not None and d.get("version") == key and d.get("status") == "active"
        self.restore_btn.setEnabled(ok and key is not None and not is_active)
        self.restore_btn.setToolTip(tip)

    # ---------- проверка и ошибки ----------
    def show_diag(self, title: str, items: list[tuple[str, str]], lines: list[int | None] | None = None) -> None:
        """items: (kind, текст); kind: ok / warn / err. Элемент с номером строки переходит к ней по щелчку."""
        self.diag.clear()
        mark = {"ok": ("●", COLORS["ok"]), "warn": ("▲", COLORS["warn"]), "err": ("■", COLORS["drop"])}
        for n, (kind, text) in enumerate(items):
            line = (lines[n] if lines else None) or self.line_of(text)
            it = QListWidgetItem(f"{mark[kind][0]}  {text}" + (f"   (строка {line}, нажмите для перехода)" if line else ""))
            it.setForeground(QColor(mark[kind][1] if kind == "err" else COLORS["text"]))
            it.setData(Qt.ItemDataRole.UserRole, line)
            self.diag.addItem(it)
        self.diag_title.setText(title)
        self.diag.setFixedHeight(min(112, 26 * len(items) + 6))
        self.diag_card.setVisible(True)

    def hide_diag(self) -> None:
        self.diag_kind = None
        self.diag_card.hide()

    @staticmethod
    def line_of(text: str) -> int | None:
        m = re.search(r"строк[аиеу]?\s+(\d+)", text)
        return int(m.group(1)) if m else None

    def on_diag_click(self, it: QListWidgetItem) -> None:
        line = it.data(Qt.ItemDataRole.UserRole)
        if line:
            self.view.set_value("text", True)
            self.editor.goto(int(line))

    def on_rule_error(self, e: Exception) -> None:
        if isinstance(e, ApiError) and e.status == 400:
            line, col = int(e.data.get("line") or 0), int(e.data.get("col") or 1)
            self.view.set_value("text", True)
            if line:
                self.editor.mark_error(line)
                self.editor.goto(line, col)
            self.diag_kind = "err"
            self.show_diag("Ошибка в правилах" + (f": строка {line}, столбец {col}" if line else ""),
                           [("err", e.message)], [line or None])
        else:
            self.win.on_error(e, show=True)

    def check(self) -> None:
        text, c = self.editor.toPlainText(), self.client

        def ok(r):
            self.win.set_online(True)
            self.editor.mark_error(0)
            self.diag_kind = "check"
            warns = r.get("warnings") or []
            n = r.get("rules")
            self.show_diag(f"Проверка пройдена: синтаксис корректен, разобрано правил — {fmt.fmt_num(len(n) if isinstance(n, list) else n)}, "
                           f"предупреждений — {len(warns)}", [("warn", w) for w in warns] or [("ok", "Замечаний нет")])

        worker.call(lambda: c.check(text), ok, self.on_rule_error)

    def apply(self) -> None:
        text, comment, sec, c = self.editor.toPlainText(), self.comment.text().strip(), self.confirm_sec.value(), self.client
        if sec == 0 and QMessageBox.question(self, "Применить правила", "Применить правила без подтверждения? "
                                             "Автоматического отката не будет.") != QMessageBox.StandardButton.Yes:
            return

        def ok(_):
            self.win.set_online(True)
            self.dirty = False
            self.editor.mark_error(0)
            self.hide_diag()
            self.win.notify(f"Правила применены. Подтвердите их в течение {sec} с." if sec
                            else "Правила применены без подтверждения.", "ok")
            self.win.refresh_all()

        worker.call(lambda: c.apply(text, sec, comment), ok, self.on_rule_error)

    def rollback(self) -> None:
        if QMessageBox.question(self, "Откатить правила", "Вернуться к предыдущей версии правил?") \
                != QMessageBox.StandardButton.Yes:
            return
        self.act(self.client.rollback, "Выполнен откат правил", self.after_rollback)

    def restore(self) -> None:
        v = self.history.selected_key()
        if v is None or QMessageBox.question(self, "Вернуть версию", f"Вернуть правила версии v{v}?") \
                != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.rollback(v), f"Версия v{v} возвращена", self.after_rollback)

    def after_rollback(self, _=None) -> None:
        self.dirty = False
        self.hide_diag()

    # ---------- удаление правила (этап 14) ----------
    def delete_rule(self) -> None:
        sel = self.rules_table.selected_key()
        if not self.allowed("rules") or sel is None or sel[1] is None:
            return
        chain, handle = sel[0], int(sel[1])
        ch = next((c for c in self.chains if c["name"] == chain), None)
        r = next((x for x in (ch or {}).get("rules", []) if str(x["handle"]) == str(handle)), None)
        what = "  ".join((r or {}).get("chips") or []) + (f"  → {r['verb']}" if r and r.get("verb") else "")
        warn = ("\n\nВ редакторе есть неприменённые правки: после удаления загрузится версия с сервера."
                if self.dirty else "")
        msg = (f"Удалить правило handle {handle} из цепочки {chain}?\n\n{what}\n\n"
               "Изменение применится с подтверждением: если не подтвердить за 60 с "
               f"(например, удаление закрыло вам доступ), правило вернётся.{warn}")
        if QMessageBox.question(self, "Удалить правило", msg) != QMessageBox.StandardButton.Yes:
            return
        ver = (self.data or {}).get("version")

        def done(res):
            self.dirty = False
            self.win.notify(f"Правило {handle} удалено из {chain}. Подтвердите изменение в течение 60 с.", "ok")
        self.act(lambda: self.client.delete_rule(chain, handle, ver), "", done)

    # ---------- конструктор правил (этап 12) ----------
    def current_hook(self) -> str:
        ch = next((c for c in self.chains if c["name"] == self.chain), None)
        return ch["hook"] if ch and ch.get("hook") in ("input", "forward", "output", "ingress") else "input"

    def show_chain_text(self) -> None:
        """Вид «Текст» на заголовке выбранной цепочки (например, раннего отсева)."""
        if not self.chain:
            return
        for n, ln in enumerate(self.editor.toPlainText().split("\n"), 1):
            if re.match(rf"^\s*chain\s+{re.escape(self.chain)}\s*\{{", ln):
                self.view.set_value("text", True)
                self.editor.goto(n)
                self.mark_added(n, 1)
                return
        self.win.notify(f"Цепочка {self.chain} не найдена в тексте редактора", "warn")

    def open_builder(self, spec: RuleSpec | None = None) -> None:
        if not self.allowed("rules"):
            return
        text = self.editor.toPlainText() if self.data is not None else None
        dlg = RuleBuilderDialog(self, spec or RuleSpec(hook=self.current_hook()), text)
        if dlg.exec() == RuleBuilderDialog.DialogCode.Accepted:
            self.add_rule(dlg.spec, dlg.dns)

    def add_rule(self, spec: RuleSpec, dns: dict | None = None) -> int:
        """Вставить правило в текст редактора (в нужную цепочку и место), показать и проверить.
        Возврат: номер первой вставленной строки (0 — текст ещё не загружен, вставка позже)."""
        if self.data is None:
            self.pending_rule = (spec, dns)
            self.refresh()
            return 0
        lines = build_rules(spec, dns or {})
        try:
            text, ln = insert_rule(self.editor.toPlainText(), spec.hook, lines, spec.where)
        except DuplicateRule as e:
            self.view.set_value("text", True)
            self.editor.goto(e.line)
            self.mark_added(e.line, 1)
            self.win.notify(f"Не добавлено: {e}", "warn")
            return 0
        self.editor.setPlainText(text)                   # on_edit → правки не применены (dirty)
        self.view.set_value("text", True)
        self.editor.goto(ln)
        self.mark_added(ln, len(lines))
        if not self.comment.text().strip():
            self.comment.setText(f"правило: {lines[0][:120]}")
        self.win.notify(f"Правило добавлено в цепочку {chain_name(spec.hook)} (строка {ln}). Проверьте и нажмите «Применить».",
                        "ok")
        self.check()
        return ln

    def mark_added(self, line: int, count: int) -> None:
        sels = []
        for n in range(line, line + count):
            sel = QTextEdit.ExtraSelection()
            sel.format.setBackground(QColor("#16324F"))
            sel.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            sel.cursor = QTextCursor(self.editor.document().findBlockByNumber(n - 1))
            sels.append(sel)
        self.editor.setExtraSelections(sels)

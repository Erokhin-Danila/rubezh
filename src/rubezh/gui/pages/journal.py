"""Журнал событий: вердикты фаервола с фильтрами; новые записи подгружаются по `after`."""
from __future__ import annotations

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import QComboBox, QGridLayout, QLineEdit, QVBoxLayout

from .. import fmt
from ..widgets import DataTable, card, label
from .base import Page
from .overview import event_row

MAX_ROWS = 2000
FIRST_LOAD = 200
KINDS = [("log", "журнал вердиктов"), ("ask", "запросы оператору"), ("domain", "сайты: блокировки и учёт"),
         ("domask", "сайты: запросы оператору")]
HOOKS = [("", "все"), ("input", "входящий"), ("output", "исходящий"), ("forward", "транзитный"),
         ("connect", "исходящий (connect)"), ("xdp", "ранний отсев")]
VERDICTS = [("", "все"), ("accept", "● разрешено"), ("drop", "■ отброшено"), ("reject", "▲ отклонено"),
            ("ask", "◆ спросить")]


def combo(items) -> QComboBox:
    c = QComboBox()
    for key, text in items:
        c.addItem(text, key)
    return c


class JournalPage(Page):
    title = "Журнал событий"

    def __init__(self, win):
        super().__init__(win)
        self.events: list[dict] = []
        self.last_id = 0
        self.gen = 0
        self.kind, self.hook, self.verdict = combo(KINDS), combo(HOOKS), combo(VERDICTS)
        self.search = QLineEdit()
        self.search.setPlaceholderText("адрес, порт, программа")
        self.search.setClearButtonEnabled(True)
        self.debounce = QTimer(self)
        self.debounce.setSingleShot(True)
        self.debounce.setInterval(300)
        self.debounce.timeout.connect(self.reset)
        for c in (self.kind, self.hook, self.verdict):
            c.currentIndexChanged.connect(lambda _: self.reset())
        self.search.textChanged.connect(lambda _: self.debounce.start())

        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(12)
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(3)
        for n, (title, w) in enumerate((("Тип записей", self.kind), ("Направление", self.hook),
                                        ("Вердикт", self.verdict), ("Поиск", self.search))):
            grid.addWidget(label(title, "small"), 0, n)
            grid.addWidget(w, 1, n)
        grid.setColumnStretch(3, 2)
        lay.addWidget(card(grid, margins=(16, 12, 16, 14)))
        self.count = label("", "small")
        lay.addWidget(self.count)
        self.table = DataTable(["Время", "Направление", "Вердикт", "Откуда → куда", "Программа", "Правило"],
                               [104, 130, 120, None, 140, 170], "Событий не найдено. Измените фильтры.")
        self.table.itemSelectionChanged.connect(self.show_detail)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        lay.addWidget(box, 1)
        self.detail = label("Выберите событие, чтобы увидеть подробности.", "small", mono=True, wrap=True,
                            selectable=True)
        lay.addWidget(self.detail)

    def subtitle(self) -> str:
        return "Вердикты фаервола и действия операторов"

    def reset(self) -> None:
        """Фильтры изменились: загрузить журнал заново."""
        self.gen += 1
        self.events, self.last_id = [], 0
        self.loading = False
        self.render()
        self.refresh()

    def refresh(self) -> None:
        gen, after, c = self.gen, self.last_id, self.client
        kind, hook, verdict = self.kind.currentData(), self.hook.currentData(), self.verdict.currentData()
        q = self.search.text().strip()
        self.load(lambda: c.journal(kind, verdict, q, hook, FIRST_LOAD if not after else MAX_ROWS, after),
                  lambda r: self.on_data(r, gen))

    def on_data(self, r: dict, gen: int) -> None:
        if gen != self.gen:
            return
        new = r.get("events") or []
        if new:
            self.events = (new + self.events)[:MAX_ROWS]
            self.last_id = max(self.last_id, max(e["id"] for e in new))
        self.render()

    def render(self) -> None:
        n = len(self.events)
        self.count.setText(f"Показано событий: {n}" + (f" (последние {MAX_ROWS})" if n >= MAX_ROWS else ""))
        self.table.set_rows([event_row(e) for e in self.events], [e["id"] for e in self.events])

    def show_detail(self) -> None:
        key = self.table.selected_key()
        e = next((e for e in self.events if e["id"] == key), None)
        if e is None:
            self.detail.setText("Выберите событие, чтобы увидеть подробности.")
            return
        parts = [("Идентификатор", e["id"]), ("Дата и время", fmt.fmt_dt(e.get("ts"))), ("Тип записи", e.get("kind")),
                 ("Интерфейс", e.get("ifname")), ("Протокол", e.get("proto")), ("Семейство", e.get("family")),
                 ("PID", e.get("pid")), ("UID", e.get("uid")), ("Путь к файлу", e.get("path")),
                 ("Сайт", e.get("domain"))]
        self.detail.setText("   ".join(f"{k}: {v}" for k, v in parts if v not in (None, "")))

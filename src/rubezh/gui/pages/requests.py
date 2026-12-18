"""Запросы: соединения, ожидающие решения оператора, и принятые решения."""
from __future__ import annotations

from PyQt6.QtWidgets import QMessageBox, QVBoxLayout, QWidget

from .. import fmt
from ..theme import COLORS
from ..widgets import (DEC_KIND, PROMPT_BUTTONS_PAGE, Cell, DataTable, Notice, PromptCard, Segmented, button, card,
                       clear_layout, dec_done_text, dec_object, dec_until, dec_where, hbox, label, scrollable,
                       verdict_cell)
from .base import Page


class RequestsPage(Page):
    title = "Запросы"

    def __init__(self, win):
        super().__init__(win)
        self.prompts: list[dict] | None = None
        self.decisions: list[dict] = []
        self.ttl = 120
        self.sig = None
        self.cards: list[PromptCard] = []
        body = QWidget()
        col = QVBoxLayout(body)
        col.setContentsMargins(28, 20, 28, 20)
        col.setSpacing(14)
        self.strict = Notice()
        col.addWidget(self.strict)
        col.addWidget(label("Первый пакет соединения задержан. Клиент сам повторит попытку через 1, 3 и 7 секунд — "
                            "за это время нужно принять решение. Если не ответить, сработает политика цепочки.",
                            "lead", wrap=True))
        self.head = label("", "h2")
        col.addWidget(self.head)
        self.cards_lay = QVBoxLayout()
        self.cards_lay.setSpacing(12)
        col.addLayout(self.cards_lay)
        self.filter = Segmented([("all", "Все"), ("accept", "Разрешено"), ("drop", "Запрещено")])
        self.filter.changed.connect(lambda _: self.render())
        col.addLayout(hbox(label("Принятые решения", "h2"), None, self.filter))
        self.table = DataTable(["Время", "Кто", "Вид", "Объект", "Вердикт", "Действует до", "Где видно"],
                               [130, 110, 110, None, 120, 140, 190], "Принятых решений нет.")
        self.table.setMinimumHeight(220)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        col.addWidget(box)
        self.btn_forget = button("Забыть решение", on_click=self.forget)
        col.addLayout(hbox(label("Выберите строку:", "small"), self.btn_forget, None))
        col.addStretch(1)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(scrollable(body))
        self.render()

    def subtitle(self) -> str:
        return "Соединения, ожидающие решения оператора"

    def refresh(self) -> None:
        c = self.client
        self.load(lambda: (c.prompts(), c.decisions()), self.on_data)

    def on_data(self, res) -> None:
        p, d = res
        self.prompts = sorted(p.get("prompts") or [], key=lambda x: x["last"])
        self.ttl = float(p.get("ttl") or 120)
        self.decisions = d.get("decisions") or []
        self.render()

    def on_status(self) -> None:
        self.render()

    def tick(self) -> None:
        for c in self.cards:
            c.tick()

    def render(self) -> None:
        strict = (self.win.status or {}).get("mode") == "strict"
        if strict:
            self.strict.show_message("err", "Строгий режим: правила с действием «спросить» работают как «запретить». "
                                     "Новые запросы не создаются.")
        else:
            self.strict.hide()
        lst = self.prompts
        self.head.setText(f"Ожидают решения · {len(lst or [])}")
        sig = (None if lst is None else tuple((p["id"], p["last"], p.get("hits")) for p in lst), self.allowed("ops"))
        if sig != self.sig:
            self.sig = sig
            clear_layout(self.cards_lay)
            self.cards = []
            if lst is None:
                self.cards_lay.addWidget(label("Загрузка…", "muted"))
            elif not lst:
                self.cards_lay.addWidget(label("Запросы не создаются." if strict else "Очередь пуста.", "muted"))
            for p in lst or []:
                c = PromptCard(p, self.ttl, PROMPT_BUTTONS_PAGE, self.client.now, self.allowed("ops"),
                               self.denied_tip())
                c.decided.connect(lambda pid, a, d, bl, card_=c: self.decide(pid, a, d, card_, bl))
                self.cards_lay.addWidget(c)
                self.cards.append(c)
        allv = self.decisions
        self.filter.set_counts({k: sum(k == "all" or d.get("verdict") == k for d in allv)
                                for k in ("all", "accept", "drop")})
        shown = [d for d in allv if self.filter.value == "all" or d.get("verdict") == self.filter.value]
        rows = [[Cell(fmt.fmt_dt(d.get("created")), color=COLORS["muted"], mono=True), Cell(d.get("who") or "", mono=True),
                 DEC_KIND.get(d.get("kind"), d.get("kind") or "—"), dec_object(d), verdict_cell(d.get("verdict")),
                 dec_until(d), Cell(dec_where(d), color=COLORS["muted"])] for d in shown]
        self.table.set_rows(rows, [d["id"] for d in shown])
        self.update_buttons()

    def decide(self, pid: int, action: str, duration, card_: PromptCard, blacklist: bool = False) -> None:
        card_.set_busy(True)

        def done(res):
            self.sig = None                       # перестроить список запросов
            self.win.notify(dec_done_text(res or {}, action, duration), "ok")

        self.act(lambda: self.client.decide(pid, action, duration, blacklist), "", done,
                 lambda: card_.set_busy(False))

    def update_buttons(self) -> None:
        self.btn_forget.setEnabled(self.allowed("ops") and self.table.selected_key() is not None)
        self.btn_forget.setToolTip("" if self.allowed("ops") else self.denied_tip())

    def forget(self) -> None:
        did = self.table.selected_key()
        if did is None:
            return
        if QMessageBox.question(self, "Забыть решение", "Забыть это решение? Следующее соединение снова "
                                "вызовет запрос.") != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.forget(did), "Решение забыто", lambda _: self.refresh())

"""Приложения: программы этого компьютера, которые выходили в сеть, и решения по ним."""
from __future__ import annotations

from PyQt6.QtWidgets import QMessageBox, QVBoxLayout

from .. import fmt
from ..theme import COLORS
from ..widgets import Cell, DataTable, Segmented, button, card, hbox, label
from .base import Page

DECISION = {"accept": ("● разрешено", COLORS["ok"]), "drop": ("■ запрещено", COLORS["drop"]),
            "ask": ("◆ спросить", COLORS["ask"])}


class AppsPage(Page):
    title = "Приложения"

    def __init__(self, win):
        super().__init__(win)
        self.apps: list[dict] | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(12)
        lay.addWidget(label("Решения по программам привязаны к контрольной сумме файла (SHA-256). Если файл "
                            "подменят или обновят, фаервол снова спросит оператора. Решения принимаются через "
                            "раздел «Запросы»; здесь их можно только забыть.", "lead", wrap=True))
        self.filter = Segmented([("all", "Все"), ("accept", "Разрешённые"), ("drop", "Запрещённые"),
                                 ("none", "Без решения")])
        self.filter.changed.connect(lambda _: self.render())
        lay.addLayout(hbox(self.filter, None))
        self.table = DataTable(["Программа", "Путь", "Пользователи", "Последний выход", "Соединений", "Разрешено",
                                "Заблокировано", "Решение"],
                               [130, None, 120, 130, 90, 90, 110, 120], "Подходящих программ нет.")
        self.table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        lay.addWidget(box, 1)
        self.btn_forget = button("Забыть решение", on_click=self.forget)
        lay.addLayout(hbox(label("Выберите строку:", "small"), self.btn_forget, None))
        self.update_buttons()

    def subtitle(self) -> str:
        return "Программы этого компьютера, которые выходили в сеть"

    def refresh(self) -> None:
        self.load(self.client.apps, self.on_data)

    def on_data(self, r: dict) -> None:
        self.apps = r.get("apps") or []
        self.render()

    def render(self) -> None:
        allp, f = self.apps or [], self.filter.value
        self.filter.set_counts({"all": len(allp), "accept": sum(a.get("decision") == "accept" for a in allp),
                                "drop": sum(a.get("decision") == "drop" for a in allp),
                                "none": sum(not a.get("decision") for a in allp)})
        rows = [a for a in allp if f == "all" or (not a.get("decision") if f == "none" else a.get("decision") == f)]
        out = []
        for a in rows:
            name = a.get("comm") or str(a.get("path") or "?").rsplit("/", 1)[-1]
            text, color = DECISION[a.get("decision") or "ask"]
            out.append([Cell(name, mono=True), Cell(a.get("path") or "", mono=True, tip=a.get("path") or ""),
                        Cell(", ".join(a.get("users") or []) or "—", mono=True),
                        fmt.fmt_dt(a["last"]) if a.get("last") else "—", Cell(fmt.fmt_num(a.get("conns")), right=True),
                        Cell(f"● {fmt.fmt_num(a.get('allowed'))}", color=COLORS["ok"]),
                        Cell(f"■ {fmt.fmt_num(a.get('blocked'))}", color=COLORS["drop"]),
                        Cell(text if a.get("decision") else "нет решения", color=color if a.get("decision")
                             else COLORS["muted"])])
        self.table.set_rows(out, [(a.get("path"), a.get("decision_id")) for a in rows])
        self.update_buttons()

    def update_buttons(self) -> None:
        key = self.table.selected_key()
        ok = self.allowed("ops") and key is not None and key[1] is not None
        self.btn_forget.setEnabled(ok)
        self.btn_forget.setToolTip("" if self.allowed("ops") else self.denied_tip())

    def forget(self) -> None:
        key = self.table.selected_key()
        if key is None or key[1] is None:
            return
        did = key[1]
        if QMessageBox.question(self, "Забыть решение", "Забыть это решение? Следующее соединение снова "
                                "вызовет запрос.") != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.forget(did), "Решение забыто", lambda _: self.refresh())

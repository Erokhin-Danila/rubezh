"""Соединения: таблица отслеживания соединений ядра, разрыв выбранного (в том числе с блокировкой адреса)."""
from __future__ import annotations

from PyQt6.QtWidgets import QLineEdit, QVBoxLayout

from .. import fmt
from ..theme import COLORS
from ..widgets import Cell, DataTable, Segmented, button, card, hbox, label
from .base import Page


class ConnectionsPage(Page):
    title = "Соединения"

    def __init__(self, win):
        super().__init__(win)
        self.conns: list[dict] | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(12)
        self.filter = Segmented([("all", "Все"), ("input", "Входящие"), ("output", "Исходящие"),
                                 ("forward", "Транзитные")])
        self.filter.changed.connect(lambda _: self.render())
        self.search = QLineEdit()
        self.search.setPlaceholderText("Адрес, порт или программа")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(260)
        self.search.textChanged.connect(lambda _: self.render())
        self.count = label("", "small")
        lay.addLayout(hbox(self.filter, self.search, None, self.count))
        self.table = DataTable(["Программа", "Направление", "Источник", "Назначение", "Протокол", "Состояние",
                                "Пакеты / байты", "Возраст / простой"],
                               [175, 100, 170, 170, 65, 110, 115, None], "Ничего не найдено. Измените фильтр или запрос.")
        self.table.itemSelectionChanged.connect(self.update_buttons)
        tbl = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        tbl.layout().addWidget(self.table)
        lay.addWidget(tbl, 1)
        self.btn_kill = button("Разорвать", on_click=lambda: self.kill(False))
        self.btn_block = button("Разорвать и заблокировать", "drop", "Разорвать и внести удалённый адрес "
                                "в чёрный список", on_click=lambda: self.kill(True))
        lay.addLayout(hbox(label("Выберите строку:", "small"), self.btn_kill, self.btn_block, None))
        self.update_buttons()

    def subtitle(self) -> str:
        return "Таблица отслеживания соединений ядра"

    def refresh(self) -> None:
        self.load(self.client.connections, self.on_data)

    def on_data(self, r: dict) -> None:
        self.conns = r.get("conns") or []
        self.render()

    def render(self) -> None:
        allc = self.conns or []
        self.filter.set_counts({k: len(allc) if k == "all" else sum(c["hook"] == k for c in allc)
                                for k in ("all", "input", "output", "forward")})
        q, hook = self.search.text().strip().lower(), self.filter.value
        rows = [c for c in allc if (hook == "all" or c["hook"] == hook)
                and (not q or q in " ".join(str(c.get(k) or "") for k in ("prog", "pid", "src", "dst", "proto")).lower())]
        self.count.setText(f"{len(rows)} из {len(allc)} · conntrack")
        out = []
        for c in rows:
            state = str(c.get("tcp") or c.get("state") or "")
            low = state.lower()
            color = COLORS["ok"] if "estab" in low else COLORS["ask"] if "new" in low else COLORS["muted"]
            prog = (c.get("prog") or "—") + (f"  PID {c['pid']}" if c.get("pid") else "")
            out.append([Cell(prog, mono=True), fmt.hook_label(c["hook"]), Cell(c["src"], mono=True),
                        Cell(c["dst"], mono=True), Cell(c["proto"], mono=True),
                        Cell(fmt.TCP_STATE.get(low, state or "—"), color=color),
                        Cell(f"{fmt.fmt_num(c.get('pkts'))} / {fmt.fmt_bytes(c.get('bytes'))}", right=True),
                        Cell(f"{fmt.fmt_dur(c.get('age'))} / {fmt.fmt_dur(c.get('idle'))}", color=COLORS["muted"])])
        self.table.set_rows(out, [(c["proto"], c["src"], c["dst"]) for c in rows])
        self.update_buttons()

    def update_buttons(self) -> None:
        ok = self.allowed("ops")
        has = self.table.selected_key() is not None
        for b in (self.btn_kill, self.btn_block):
            b.setEnabled(ok and has)
        self.btn_kill.setToolTip("" if ok else self.denied_tip())

    def kill(self, block: bool) -> None:
        key = self.table.selected_key()
        if key is None:
            return
        proto, src, dst = key
        self.act(lambda: self.client.kill(proto, src, dst, block),
                 "Соединение разорвано, адрес заблокирован" if block else "Соединение разорвано",
                 lambda _: self.refresh())

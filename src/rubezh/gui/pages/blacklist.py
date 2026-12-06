"""Чёрный список: набор @blacklist (отсев на уровне XDP и цепочки input)."""
from __future__ import annotations

import ipaddress

from PyQt6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QVBoxLayout

from .. import fmt
from ..theme import COLORS, mono_font
from ..widgets import Cell, DataTable, button, card, hbox, label
from .base import Page

TTLS = [("1 час", 3600), ("24 часа", 86400), ("7 дней", 604800), ("бессрочно", 0)]


class BlacklistPage(Page):
    title = "Чёрный список"

    def __init__(self, win):
        super().__init__(win)
        self.items: list[dict] | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(12)

        form = QVBoxLayout()
        form.addWidget(label("Добавить в чёрный список", "h2"))
        self.net = QLineEdit()
        self.net.setFont(mono_font())
        self.net.setPlaceholderText("192.0.2.0/24 или 2001:db8::/32")
        self.ttl = QComboBox()
        for text, sec in TTLS:
            self.ttl.addItem(text, sec)
        self.ttl.setCurrentIndex(1)
        self.reason = QLineEdit()
        self.reason.setMaxLength(200)
        self.reason.setPlaceholderText("Например: перебор паролей SSH")
        self.add_btn = button("■ Заблокировать", "drop-solid", on_click=self.add)
        row = QHBoxLayout()
        row.setSpacing(10)
        for title, w, stretch in (("Адрес или подсеть (IPv4 или IPv6)", self.net, 3), ("Срок", self.ttl, 1),
                                  ("Причина", self.reason, 3)):
            col = QVBoxLayout()
            col.setSpacing(3)
            col.addWidget(label(title, "small"))
            col.addWidget(w)
            row.addLayout(col, stretch)
        col = QVBoxLayout()
        col.addWidget(label(" ", "small"))
        col.addWidget(self.add_btn)
        row.addLayout(col)
        form.addLayout(row)
        self.msg = label("", "small")
        form.addWidget(self.msg)
        self.net.returnPressed.connect(self.add)
        lay.addWidget(card(form, spacing=8))

        self.search = QLineEdit()
        self.search.setPlaceholderText("Адрес или подсеть")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(260)
        self.search.textChanged.connect(lambda _: self.render())
        self.total = label("", "small")
        lay.addLayout(hbox(self.search, None, self.total))
        self.table = DataTable(["Адрес / подсеть", "Действует до", "Отброшено пакетов"], [260, None, 180],
                               "Записей нет.", mono=(0,), right=(2,))
        self.table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        lay.addWidget(box, 1)
        self.del_btn = button("Снять блокировку", on_click=self.remove)
        lay.addLayout(hbox(label("Выберите строку:", "small"), self.del_btn, None))
        self.update_buttons()

    def subtitle(self) -> str:
        return "Набор @blacklist — отсев на уровне XDP и цепочки input"

    def refresh(self) -> None:
        self.load(self.client.blacklist, self.on_data)

    def on_data(self, r: dict) -> None:
        self.items = r.get("items") or []
        self.render()

    def on_status(self) -> None:
        self.update_buttons()

    def render(self) -> None:
        allv, q = self.items or [], self.search.text().strip().lower()
        rows = [i for i in allv if not q or q in str(i["net"]).lower()]
        self.total.setText(f"Набор @blacklist · {len(allv)} записей")
        now = self.client.now()
        out = []
        for i in rows:
            until = (f"{fmt.fmt_dt(i['expires'])}  (ещё {fmt.fmt_dur(i['expires'] - now)})"
                     if i.get("expires") else "бессрочно")
            out.append([Cell(i["net"], mono=True), until, Cell(fmt.fmt_num(i.get("hits")), color=COLORS["drop"],
                                                              right=True)])
        self.table.set_rows(out, [i["net"] for i in rows])
        self.update_buttons()

    def update_buttons(self) -> None:
        ok = self.allowed("ops")
        for w in (self.net, self.ttl, self.reason, self.add_btn):
            w.setEnabled(ok)
            w.setToolTip("" if ok else self.denied_tip())
        self.del_btn.setEnabled(ok and self.table.selected_key() is not None)

    def show_msg(self, text: str, bad: bool) -> None:
        self.msg.setText(text)
        self.msg.setStyleSheet(f"color: {COLORS['drop'] if bad else COLORS['ok']};")

    def add(self) -> None:
        net = self.net.text().strip()
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError:
            self.show_msg("■ Укажите адрес IPv4/IPv6 или подсеть, например 192.0.2.0/24.", True)
            self.net.setFocus()
            return
        ttl, reason = self.ttl.currentData(), self.reason.text().strip()

        def done(_):
            self.net.clear()
            self.reason.clear()
            self.show_msg(f"● {net} добавлен в чёрный список.", False)
            self.refresh()

        self.act(lambda: self.client.blacklist_add(net, ttl, reason), f"{net} заблокирован", done)

    def remove(self) -> None:
        net = self.table.selected_key()
        if net is None:
            return
        self.act(lambda: self.client.blacklist_del(net), f"Блокировка {net} снята", lambda _: self.refresh())

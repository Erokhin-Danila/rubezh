"""Чёрный список: набор @blacklist (отсев на уровне XDP и цепочки input) и запреты оператора по запросам.

Вкладки: «Адреса» — чёрный список ядра (с источником, причиной и автором); «Запреты по запросам» — решения оператора
«запретить» по порту, программе и сайту (точечные, не весь адрес) с возможностью отмены."""
from __future__ import annotations

import ipaddress

from PyQt6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QStackedWidget, QVBoxLayout, QWidget

from .. import fmt
from ..theme import COLORS, mono_font
from ..widgets import DEC_KIND, Cell, DataTable, Segmented, button, card, dec_object, dec_until, hbox, label
from .base import Page

TTLS = [("1 час", 3600), ("24 часа", 86400), ("7 дней", 604800), ("бессрочно", 0)]
NO_META = "правила / командная строка"             # записи без строки в таблице службы (ранний отсев, rubezhd blacklist)


class BlacklistPage(Page):
    title = "Чёрный список"

    def __init__(self, win):
        super().__init__(win)
        self.items: list[dict] | None = None
        self.denied: list[dict] = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(12)

        self.view = Segmented([("addr", "Адреса"), ("denied", "Запреты по запросам")])
        self.view.changed.connect(lambda k: self.stack.setCurrentIndex(["addr", "denied"].index(k)))
        lay.addWidget(self.view)
        self.stack = QStackedWidget()
        lay.addWidget(self.stack, 1)

        # ---------- адреса ----------
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(12)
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
        for title, wd, stretch in (("Адрес или подсеть (IPv4 или IPv6)", self.net, 3), ("Срок", self.ttl, 1),
                                   ("Причина", self.reason, 3)):
            col = QVBoxLayout()
            col.setSpacing(3)
            col.addWidget(label(title, "small"))
            col.addWidget(wd)
            row.addLayout(col, stretch)
        col = QVBoxLayout()
        col.addWidget(label(" ", "small"))
        col.addWidget(self.add_btn)
        row.addLayout(col)
        form.addLayout(row)
        self.msg = label("", "small")
        form.addWidget(self.msg)
        self.net.returnPressed.connect(self.add)
        v.addWidget(card(form, spacing=8))

        self.search = QLineEdit()
        self.search.setPlaceholderText("Адрес или подсеть")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(260)
        self.search.textChanged.connect(lambda _: self.render())
        self.total = label("", "small")
        v.addLayout(hbox(self.search, None, self.total))
        v.addWidget(label("Адрес отсекается целиком, на любой порт (XDP/tc).", "small", wrap=True))
        self.table = DataTable(["Адрес / подсеть", "Откуда", "Причина", "Кто", "Добавлен", "Действует до",
                                "Отброшено пакетов"], [170, 150, None, 110, 125, 210, 140],
                               "Записей нет.", mono=(0,), right=(6,))
        self.table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        v.addWidget(box, 1)
        self.del_btn = button("Снять блокировку", on_click=self.remove)
        v.addLayout(hbox(label("Выберите строку:", "small"), self.del_btn, None))
        self.stack.addWidget(w)

        # ---------- запреты по запросам ----------
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(12)
        v.addWidget(label("Точечные запреты оператора: порт, программа, сайт.", "small", wrap=True))
        self.denied_table = DataTable(["Вид", "Объект", "Кто", "Когда", "Действует до"], [120, None, 120, 140, 160],
                                      "Запретов по запросам нет.")
        self.denied_table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.denied_table)
        v.addWidget(box, 1)
        self.b_cancel = button("Отменить запрет", on_click=self.cancel_denied)
        v.addLayout(hbox(label("Выберите строку:", "small"), self.b_cancel, None))
        self.stack.addWidget(w)
        self.update_buttons()

    def subtitle(self) -> str:
        return "Набор @blacklist — отсев на уровне XDP и цепочки input; запреты оператора по запросам"

    def refresh(self) -> None:
        self.load(self.client.blacklist, self.on_data)

    def on_data(self, r: dict) -> None:
        self.items = r.get("items") or []
        self.denied = r.get("denied") or []
        self.render()

    def on_status(self) -> None:
        self.update_buttons()

    def render(self) -> None:
        allv, q = self.items or [], self.search.text().strip().lower()
        rows = [i for i in allv if not q or q in str(i["net"]).lower()]
        self.total.setText(f"Набор @blacklist · {len(allv)} записей")
        self.view.set_counts({"addr": len(allv), "denied": len(self.denied)})
        now = self.client.now()
        out = []
        for i in rows:
            until = (f"{fmt.fmt_dt(i['expires'])}  (ещё {fmt.fmt_dur(i['expires'] - now)})"
                     if i.get("expires") else "бессрочно")
            src = i.get("source") or ""
            out.append([Cell(i["net"], mono=True),
                        Cell(src or NO_META, color=None if src else COLORS["muted"]),
                        i.get("reason") or "",
                        Cell(i.get("who") or "—", mono=True, color=None if i.get("who") else COLORS["muted"]),
                        Cell(fmt.fmt_dt(i.get("created")), color=COLORS["muted"], mono=True), until,
                        Cell(fmt.fmt_num(i.get("hits")), color=COLORS["drop"], right=True)])
        self.table.set_rows(out, [i["net"] for i in rows])
        self.denied_table.set_rows(
            [[DEC_KIND.get(d.get("kind"), d.get("kind") or "—"), dec_object(d), Cell(d.get("who") or "", mono=True),
              Cell(fmt.fmt_dt(d.get("created")), color=COLORS["muted"], mono=True), dec_until(d)]
             for d in self.denied], [d["id"] for d in self.denied])
        self.update_buttons()

    def update_buttons(self) -> None:
        ok = self.allowed("ops")
        for w in (self.net, self.ttl, self.reason, self.add_btn):
            w.setEnabled(ok)
            w.setToolTip("" if ok else self.denied_tip())
        self.del_btn.setEnabled(ok and self.table.selected_key() is not None)
        self.b_cancel.setEnabled(ok and self.denied_table.selected_key() is not None)
        self.b_cancel.setToolTip("" if ok else self.denied_tip())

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

    def cancel_denied(self) -> None:
        did = self.denied_table.selected_key()
        d = next((d for d in self.denied if d["id"] == did), None)
        if d is None:
            return
        self.forget_decision(did, "Отменить запрет", f"Отменить запрет: {d.get('object') or d.get('title')}? "
                             "Следующее соединение снова вызовет запрос.", "Запрет отменён", lambda _: self.refresh())

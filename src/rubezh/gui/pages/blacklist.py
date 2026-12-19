"""Чёрный список: всё, что запрещено — адреса, порты, программы, сайты.

Вкладки: «Адреса» — набор @blacklist ядра (весь трафик адреса или подсети, с источником, причиной и автором);
«Порты» — запреты «адрес устройства → порт» (остальные порты устройству доступны); «Приложения» и «Сайты» —
запреты программ и сайтов. Все вкладки — представления единых решений: «Снять» удаляет решение везде (в таблице
решений, карте ядра, правилах и разделах «Запросы», «Приложения», «Сайты»)."""
from __future__ import annotations

import ipaddress

from PyQt6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QStackedWidget, QVBoxLayout,
                             QWidget)

from .. import fmt
from ..theme import COLORS, mono_font
from ..widgets import Cell, DataTable, Segmented, button, card, dec_until, hbox, label
from .base import Page

TTLS = [("1 час", 3600), ("24 часа", 86400), ("7 дней", 604800), ("бессрочно", 0)]
NO_META = "правила / командная строка"             # записи без строки в таблице службы (ранний отсев, rubezhd blacklist)
TABS = [("addr", "Адреса"), ("ports", "Порты"), ("apps", "Приложения"), ("sites", "Сайты")]
SCOPE_RU = {"path": "программа", "package": "пакет", "folder": "папка", "file": "файл (один раз)"}
ADMIN_TIP = "Решения по пакету и папке снимает администратор"
UNDO_ASK = "Запрет будет снят везде: в чёрном списке, правилах и разделах. Следующее подключение снова пойдёт по правилам и режиму работы."
EXPLAIN = {
    "addr": "Весь трафик с адреса или подсети отбрасывается на любой порт (XDP/tc).",
    "ports": "Устройству запрещено подключаться к указанному порту; остальные порты ему доступны. "
             "Чтобы закрыть всё — внесите адрес во вкладку «Адреса».",
    "apps": "Программе запрещён выход в сеть. Запрет виден также в «Приложениях» и в правилах.",
    "sites": "Соединения с сайтом и его поддоменами сбрасываются. Запрет виден также в «Сайтах» и в правилах.",
}


def until_text(expires, now: float) -> str:
    return f"{fmt.fmt_dt(expires)}  (ещё {fmt.fmt_dur(expires - now)})" if expires else "бессрочно"


def note(text: str) -> QLabel:
    return label(text, "small", wrap=True)


class BlacklistPage(Page):
    title = "Чёрный список"

    def __init__(self, win):
        super().__init__(win)
        self.items: list[dict] | None = None
        self.ports: list[dict] = []
        self.apps: list[dict] = []
        self.sites: list[dict] = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(12)

        self.view = Segmented(TABS)
        self.view.changed.connect(lambda k: self.stack.setCurrentIndex([t[0] for t in TABS].index(k)))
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
        v.addWidget(note(EXPLAIN["addr"]))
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

        # ---------- порты, приложения, сайты ----------
        self.ports_table = DataTable(["Адрес устройства", "Порт", "Узел", "Кто", "Когда", "Действует до", "Основание"],
                                     [170, 110, 220, 110, 125, 210, None], "Запретов по портам нет.",
                                     mono=(0, 1, 2))
        self.b_port = self.add_tab("ports", self.ports_table, "Снять запрет", self.remove_port)
        self.apps_table = DataTable(["Программа", "Область", "Пользователь", "Источник", "Кто", "Когда",
                                     "Действует до"], [None, 110, 130, 210, 110, 125, 210],
                                    "Запретов для программ нет.")
        self.b_app = self.add_tab("apps", self.apps_table, "Снять запрет", self.remove_app)
        self.sites_table = DataTable(["Сайт", "Источник", "Кто", "Когда", "Действует до"],
                                     [None, 210, 110, 125, 210], "Запретов для сайтов нет.", mono=(0,))
        self.b_site = self.add_tab("sites", self.sites_table, "Снять запрет", self.remove_site)
        self.update_buttons()

    def add_tab(self, key: str, table: DataTable, text: str, on_click):
        """Вкладка чёрного списка: пояснение, таблица и кнопка снятия; возвращает кнопку."""
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(12)
        v.addWidget(note(EXPLAIN[key]))
        table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(table)
        v.addWidget(box, 1)
        btn = button(text, on_click=on_click)
        v.addLayout(hbox(label("Выберите строку:", "small"), btn, None))
        self.stack.addWidget(w)
        return btn

    def subtitle(self) -> str:
        return "Всё, что запрещено: адреса, порты, программы, сайты"

    def refresh(self) -> None:
        self.load(self.client.blacklist, self.on_data)

    def on_data(self, r: dict) -> None:
        self.items = r.get("items") or []
        self.ports = r.get("ports") or []
        self.apps = r.get("apps") or []
        self.sites = r.get("sites") or []
        self.render()

    def on_status(self) -> None:
        self.update_buttons()

    def render(self) -> None:
        allv, q = self.items or [], self.search.text().strip().lower()
        rows = [i for i in allv if not q or q in str(i["net"]).lower()]
        self.total.setText(f"Набор @blacklist · {len(allv)} записей")
        self.view.set_counts({"addr": len(allv), "ports": len(self.ports), "apps": len(self.apps),
                              "sites": len(self.sites)})
        now = self.client.now()
        out = []
        for i in rows:
            src = i.get("source") or ""
            out.append([Cell(i["net"], mono=True),
                        Cell(src or NO_META, color=None if src else COLORS["muted"]),
                        i.get("reason") or "",
                        Cell(i.get("who") or "—", mono=True, color=None if i.get("who") else COLORS["muted"]),
                        Cell(fmt.fmt_dt(i.get("created")), color=COLORS["muted"], mono=True),
                        until_text(i.get("expires"), now),
                        Cell(fmt.fmt_num(i.get("hits")), color=COLORS["drop"], right=True)])
        self.table.set_rows(out, [i["net"] for i in rows])
        self.ports_table.set_rows([self.port_row(d, now) for d in self.ports], [d["id"] for d in self.ports])
        self.apps_table.set_rows([self.app_row(d, now) for d in self.apps], [d["id"] for d in self.apps])
        self.sites_table.set_rows([self.site_row(d, now) for d in self.sites], [d["id"] for d in self.sites])
        self.update_buttons()

    @staticmethod
    def when(d: dict) -> list:
        """Общие столбцы «Кто», «Когда», «Действует до»."""
        return [Cell(d.get("who") or "—", mono=True), Cell(fmt.fmt_dt(d.get("created")), color=COLORS["muted"], mono=True),
                dec_until(d)]

    def port_row(self, d: dict, now: float) -> list:
        target = d.get("target") or "—"
        return [Cell(d.get("device") or "—", mono=True), Cell(f"{d.get('port')}/{d.get('proto') or 'tcp'}", mono=True),
                Cell(f"транзит → {target}" if d.get("hook") == "forward" else target, mono=True), *self.when(d),
                Cell(d.get("origin_text") or "—", color=COLORS["muted"])]

    def app_row(self, d: dict, now: float) -> list:
        user = d.get("user")
        path = d.get("path") or d.get("name") or ""
        return [Cell(d.get("name") or d.get("label") or path or "—", bold=True, tip=path),
                SCOPE_RU.get(d.get("scope"), d.get("scope") or "—"),
                Cell(user or "—", mono=True, color=None if user else COLORS["muted"]),
                d.get("origin_text") or "—", *self.when(d)]

    def site_row(self, d: dict, now: float) -> list:
        return [Cell(d.get("label") or d.get("object") or "—", mono=True, tip=d.get("object") or ""),
                d.get("origin_text") or "—", *self.when(d)]

    def update_buttons(self) -> None:
        ok = self.allowed("ops")
        for w in (self.net, self.ttl, self.reason, self.add_btn):
            w.setEnabled(ok)
            w.setToolTip("" if ok else self.denied_tip())
        self.del_btn.setEnabled(ok and self.table.selected_key() is not None)
        self.b_port.setEnabled(ok and self.ports_table.selected_key() is not None)
        self.b_port.setToolTip("" if ok else self.denied_tip())
        for btn, table, items in ((self.b_app, self.apps_table, self.apps), (self.b_site, self.sites_table, self.sites)):
            key = table.selected_key()
            d = next((d for d in items if key is not None and d["id"] == key), None)
            admin_row = bool(d and d.get("scope") in ("package", "folder"))
            can = ok and d is not None and (not admin_row or self.win.role == "admin")
            btn.setEnabled(can)
            btn.setToolTip(self.denied_tip() if not ok else ADMIN_TIP if admin_row and not can else "")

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

    def confirm(self, title: str, text: str) -> bool:
        return QMessageBox.question(self, title, text) == QMessageBox.StandardButton.Yes

    def remove(self) -> None:
        """Адрес с решением снимается по id (DELETE /api/verdicts/{id}); без решения (правила, командная строка) —
        по адресу (DELETE /api/blacklist?net=)."""
        net = self.table.selected_key()
        item = next((i for i in self.items or [] if i["net"] == net), None)
        if item is None or not self.confirm("Снять блокировку", f"Снять блокировку с {net}? Трафик с этого адреса "
                                            "снова будет обрабатываться правилами."):
            return
        vid = item.get("id")
        call = (lambda: self.client.verdict_del(vid)) if vid is not None else (lambda: self.client.blacklist_del(net))
        self.act(call, f"Блокировка {net} снята", lambda _: self.refresh())

    def remove_verdict(self, items: list[dict], vid, what: str) -> None:
        d = next((d for d in items if d["id"] == vid), None)
        if d is None or not self.confirm("Снять запрет", f"Снять запрет: {what(d)}?\n\n{UNDO_ASK}"):
            return
        self.act(lambda: self.client.verdict_del(vid), "Запрет снят везде", lambda _: self.refresh())

    def remove_port(self) -> None:
        self.remove_verdict(self.ports, self.ports_table.selected_key(),
                            lambda d: f"{d.get('device')} → порт {d.get('port')}/{d.get('proto') or 'tcp'}")

    def remove_app(self) -> None:
        self.remove_verdict(self.apps, self.apps_table.selected_key(),
                            lambda d: d.get("name") or d.get("label") or d.get("path") or "")

    def remove_site(self) -> None:
        self.remove_verdict(self.sites, self.sites_table.selected_key(),
                            lambda d: d.get("label") or d.get("object") or "")

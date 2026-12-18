"""Запросы: очередь соединений с вердиктом «спросить» и принятые решения.

Очередь — база оператора: запрос хранится, пока оператор или администратор не примет решение; повторные
попытки того же источника увеличивают счётчик, а не создают новый запрос. Окон поверх экрана нет: очередь
разбирается здесь — можно выделить сразу несколько запросов (например, сотню адресов при рассылке) и принять
одно решение для всех."""
from __future__ import annotations

import os

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QGridLayout, QLineEdit, QMessageBox, QVBoxLayout, QWidget

from .. import fmt
from ..theme import COLORS
from ..widgets import (DEC_KIND, Cell, DataTable, Notice, Segmented, button, card, clear_layout, decide_many_text,
                       dec_object, dec_until, dec_where, hbox, label, prompt_rows, scrollable, verdict_cell)
from .base import Page

KIND_SHORT = {"input": "Соединение", "app": "Программа", "domain": "Сайт"}
KINDS = [("all", "Все"), ("input", "Соединения"), ("app", "Программы"), ("domain", "Сайты")]
BL_TIP = "Внести адрес источника в чёрный список: отбрасываются все его пакеты, на любой порт"
BL_MIXED_TIP = "В чёрный список вносятся только адреса входящих соединений: снимите выделение с программ и сайтов"
LEAD = ("Сюда попадают соединения по правилам «спросить» (только в режиме «Интерактивный»). Запрос хранится, пока "
        "оператор или администратор не примет решение; повторные попытки того же источника не создают новый запрос, "
        "а увеличивают счётчик попыток. Пока решения нет, соединения не пропускаются.")


def plural(n: int, one: str, few: str, many: str) -> str:
    n = abs(n)
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def prompt_from(p: dict) -> Cell:
    """Откуда: адрес источника (входящее, сайт) или программа и пользователь (исходящее)."""
    i = p.get("info") or {}
    if p.get("kind") == "app":
        name = i.get("comm") or os.path.basename(str(i.get("path") or "")) or "?"
        user = i.get("user") or (f"uid {i['uid']}" if i.get("uid") is not None else "")
        return Cell(name + (f" ({user})" if user else ""), mono=True, tip=str(i.get("path") or ""))
    if p.get("kind") == "domain":
        who = i.get("client") or i.get("src") or "—"
        return Cell(str(who), mono=True, tip=str(i.get("client") or ""))
    return Cell(str(i.get("src") or "—"), mono=True)


def prompt_to(p: dict) -> Cell:
    """Куда: адрес:порт/протокол или имя сайта."""
    i = p.get("info") or {}
    proto = f"/{i['proto']}" if i.get("proto") else ""
    if p.get("kind") == "domain":
        tip = fmt.addr(i["dst"], i.get("dport")) + proto if i.get("dst") else ""
        return Cell(str(i.get("domain") or "—"), mono=True, tip=tip)
    if i.get("dst"):
        return Cell(fmt.addr(i["dst"], i.get("dport")) + proto, mono=True)
    return Cell(f"порт {i.get('dport')}{proto}", mono=True)


def prompt_text(p: dict) -> str:
    """Всё, что ищется в поле поиска: адреса, программа, пользователь, сайт, заголовок."""
    i = p.get("info") or {}
    parts = [p.get("title")] + [i.get(k) for k in ("src", "dst", "dport", "comm", "path", "user", "domain",
                                                   "registrable", "client")]
    return " ".join(str(x) for x in parts if x not in (None, "")).lower()


class RequestsPage(Page):
    title = "Запросы"

    def __init__(self, win):
        super().__init__(win)
        self.prompts: list[dict] | None = None
        self.decisions: list[dict] = []
        self.busy = False
        self.detail_sig = None
        body = QWidget()
        col = QVBoxLayout(body)
        col.setContentsMargins(28, 20, 28, 20)
        col.setSpacing(14)
        self.strict = Notice()
        col.addWidget(self.strict)
        col.addWidget(label(LEAD, "lead", wrap=True))
        self.head = label("", "h2")
        col.addWidget(self.head)

        # ---------- очередь ----------
        self.kind = Segmented(KINDS)
        self.kind.changed.connect(lambda _: self.render())
        self.search = QLineEdit()
        self.search.setPlaceholderText("Адрес, программа, сайт")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(260)
        self.search.textChanged.connect(lambda _: self.render())
        self.btn_all = button("Выделить все показанные", on_click=self.select_all)
        col.addLayout(hbox(self.kind, self.search, self.btn_all, None))
        self.queue = DataTable(["Вид", "Откуда", "Куда", "Попыток", "Первая попытка", "Последняя"],
                               [110, 260, None, 90, 130, 130], "Загрузка…", right=(3,), multi=True)
        self.queue.setMinimumHeight(300)
        self.queue.itemSelectionChanged.connect(self.on_selection)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.queue)
        col.addWidget(box)
        self.sel_label = label("", "small")
        self.b_once = button("Разрешить один раз", "ok", on_click=lambda: self.decide("allow", None))
        self.b_always = button("Разрешить всегда", "primary", on_click=lambda: self.decide("allow", 0))
        self.b_deny = button("Запретить", "drop", on_click=lambda: self.decide("deny", None))
        self.b_bl = button("В чёрный список", "drop-solid", on_click=lambda: self.decide("deny", None, True))
        col.addLayout(hbox(self.sel_label, None, self.b_once, self.b_always, self.b_deny, self.b_bl))
        self.detail_box = card(QVBoxLayout(), spacing=6)
        self.detail_lay = QVBoxLayout()
        self.detail_lay.setSpacing(6)
        self.detail_box.layout().addLayout(self.detail_lay)
        self.detail_box.hide()
        col.addWidget(self.detail_box)

        # ---------- принятые решения ----------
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
        return "Очередь соединений, ожидающих решения оператора"

    def refresh(self) -> None:
        c = self.client
        self.load(lambda: (c.prompts(), c.decisions()), self.on_data)

    def on_data(self, res) -> None:
        p, d = res
        self.prompts = sorted(p.get("prompts") or [], key=lambda x: (-x["last"], -x["id"]))
        self.decisions = d.get("decisions") or []
        self.render()

    def on_status(self) -> None:
        self.render()

    # ---------- очередь ----------
    def shown(self) -> list[dict]:
        q = self.search.text().strip().lower()
        k = self.kind.value
        return [p for p in self.prompts or [] if (k == "all" or p.get("kind") == k) and (not q or q in prompt_text(p))]

    def render(self) -> None:
        strict = (self.win.status or {}).get("mode") == "strict"
        if strict:
            self.strict.show_message("err", "Строгий режим: правила с действием «спросить» работают как «запретить». "
                                     "Новые запросы не создаются.")
        else:
            self.strict.hide()
        lst = self.prompts
        self.head.setText(f"Ожидают решения · {len(lst or [])}")
        self.kind.set_counts({k: sum(k == "all" or p.get("kind") == k for p in lst or []) for k, _ in KINDS})
        shown = self.shown()
        if lst is None:
            self.queue.set_empty("Загрузка…")
        elif not lst:
            self.queue.set_empty("Запросы не создаются." if strict else "Очередь пуста.")
        else:
            self.queue.set_empty("Нет запросов по фильтру.")
        now = self.client.now()
        rows = [[KIND_SHORT.get(p.get("kind"), p.get("kind") or "—"), prompt_from(p), prompt_to(p),
                 Cell(fmt.fmt_num(p.get("hits") or 1), mono=True, right=True),
                 Cell(fmt.fmt_dt(p.get("created")), color=COLORS["muted"], mono=True),
                 Cell(fmt.fmt_dt(p.get("last")), color=COLORS["muted"], mono=True,
                      tip=fmt.ago(p["last"], now) if p.get("last") else "")] for p in shown]
        self.queue.set_rows(rows, [p["id"] for p in shown])
        self.update_buttons()

        allv = self.decisions
        self.filter.set_counts({k: sum(k == "all" or d.get("verdict") == k for d in allv)
                                for k in ("all", "accept", "drop")})
        dshown = [d for d in allv if self.filter.value == "all" or d.get("verdict") == self.filter.value]
        drows = [[Cell(fmt.fmt_dt(d.get("created")), color=COLORS["muted"], mono=True), Cell(d.get("who") or "", mono=True),
                  DEC_KIND.get(d.get("kind"), d.get("kind") or "—"), dec_object(d), verdict_cell(d.get("verdict")),
                  dec_until(d), Cell(dec_where(d), color=COLORS["muted"])] for d in dshown]
        self.table.set_rows(drows, [d["id"] for d in dshown])
        self.update_buttons()

    def select_all(self) -> None:
        self.queue.selectAll()

    def selected_prompts(self) -> list[dict]:
        ids = set(self.queue.selected_keys())
        return [p for p in self.prompts or [] if p["id"] in ids]

    def on_selection(self) -> None:
        self.update_buttons()

    def update_detail(self, sel: list[dict]) -> None:
        """Подробности выделенной строки: все сведения о запросе."""
        if len(sel) != 1:
            self.detail_sig = None
            self.detail_box.hide()
            return
        p = sel[0]
        sig = (p["id"], p.get("last"), p.get("hits"))
        if sig == self.detail_sig and not self.detail_box.isHidden():
            return
        self.detail_sig = sig
        clear_layout(self.detail_lay)
        kind = fmt.KIND.get(p.get("kind"), p.get("kind") or "Запрос")
        self.detail_lay.addWidget(label(f"◆ {kind} · запрос №{p['id']}", "small", color=COLORS["ask"]))
        self.detail_lay.addWidget(label(p.get("title") or "Запрос соединения", "h3", wrap=True))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(3)
        rows = [("Попыток", fmt.fmt_num(p.get("hits") or 1)), ("Первая попытка", fmt.fmt_dt(p.get("created"))),
                ("Последняя попытка", fmt.fmt_dt(p.get("last")))] + prompt_rows(p)
        for n, (k, v) in enumerate(rows):
            grid.addWidget(label(k, "small"), n, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(label(v, mono=True, wrap=True, selectable=True), n, 1)
        grid.setColumnStretch(1, 1)
        self.detail_lay.addLayout(grid)
        self.detail_box.show()

    def update_buttons(self) -> None:
        sel = self.selected_prompts()
        ok, n = self.allowed("ops"), len(sel)
        self.sel_label.setText(f"Выделено: {n}" if n else "Выделите запросы в таблице (Ctrl, Shift — несколько)")
        on = ok and n > 0 and not self.busy
        tip = "" if ok else self.denied_tip()
        for b in (self.b_once, self.b_always, self.b_deny):
            b.setEnabled(on)
            b.setToolTip(tip)
        only_input = n > 0 and all(p.get("kind") == "input" for p in sel)
        self.b_bl.setEnabled(on and only_input)
        self.b_bl.setToolTip(tip or (BL_MIXED_TIP if n and not only_input else BL_TIP))
        self.btn_all.setEnabled(bool(self.queue.keys))
        self.update_detail(sel)
        self.btn_forget.setEnabled(ok and self.table.selected_key() is not None)
        self.btn_forget.setToolTip("" if ok else self.denied_tip())

    def decide(self, action: str, duration, blacklist: bool = False) -> None:
        ids = self.queue.selected_keys()
        if not ids or self.busy:
            return
        if len(ids) > 1:
            verb = ("Запретить и внести в чёрный список" if blacklist else "Запретить") if action == "deny" else (
                "Разрешить всегда" if duration == 0 else "Разрешить один раз")
            n = len(ids)
            if QMessageBox.question(self, "Решение по запросам", f"{verb} {n} {plural(n, 'запрос', 'запроса', 'запросов')}?"
                                    ) != QMessageBox.StandardButton.Yes:
                return
        self.busy = True
        self.update_buttons()

        def done(res):
            self.busy = False
            text, kind = decide_many_text(res or {}, action, duration, blacklist)
            self.win.notify(text, kind)
            self.update_buttons()

        def failed():
            self.busy = False
            self.update_buttons()

        self.act(lambda: self.client.decide_many(ids, action, duration, blacklist), "", done, failed)

    # ---------- принятые решения ----------
    def forget(self) -> None:
        did = self.table.selected_key()
        if did is None:
            return
        if QMessageBox.question(self, "Забыть решение", "Забыть это решение? Следующее соединение снова "
                                "вызовет запрос.") != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.forget(did), "Решение забыто", lambda _: self.refresh())

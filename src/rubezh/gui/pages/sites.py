"""Сайты (этап 18): фильтр по доменным именам — DNS, TLS SNI, HTTP Host.

Вкладки: «Посещения» — какие имена сайтов видела служба, к какой категории они относятся и что с ними делает фильтр;
«Исключения» — решения администратора по имени (с поддоменами); «Списки» — источники списков опасных сайтов
и «Защищаемые имена» организации. Незнакомые подозрительные сайты обрабатываются по общему режиму работы
(обучение / интерактивный / строгий). Содержимое и адрес страницы не расшифровываются — виден только домен."""
from __future__ import annotations

import html
import os

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QLineEdit,
                             QMessageBox, QStackedWidget, QVBoxLayout, QWidget)

from .. import fmt, worker
from ..theme import COLORS
from ..widgets import Cell, DataTable, DecisionsBox, Segmented, button, card, hbox, label, scrollable, set_variant
from .base import Page

MAX_IMPORT = 20 * 1024 * 1024                    # предел размера своего списка (как на сервере)

# как режим работы обходится с подозрительными сайтами (опасные из списков блокируются всегда)
MODE_SITES = {
    "learning": "Режим «Обучение»: опасные сайты блокируются, подозрительные пропускаются и записываются в журнал",
    "interactive": "Режим «Интерактивный»: опасные сайты блокируются, о подозрительных спрашивается оператор",
    "strict": "Режим «Строгий»: опасные и подозрительные сайты блокируются",
}
# категория имени: (значок и подпись, цвет); обычные сайты — без выделения
CAT = {
    "listed": ("■ опасный", "danger"),
    "suspicious": ("▲ подозрительный", "drop"),
    "doh": ("● сервер DoH", "muted"),
    "exception": ("◆ исключение", "ok"),
    "normal": ("обычный", None),
}
# что делает фильтр: подпись и цвет
VERDICT_SITE = {
    "allow": ("● разрешён", "ok"),
    "block": ("■ блокируется", "drop"),
    "ask": ("◆ спросить оператора", "ask"),
    "allow+log": ("▲ обучение: пропуск + журнал", "warn"),
}
ACTION_RU = {"allow": "разрешить", "deny": "запретить", "ask": "по режиму работы"}
ACTION_DONE = {"allow": "разрешён", "deny": "запрещён", "ask": "по режиму работы"}
ACTION_COLOR = {"allow": "ok", "deny": "drop", "ask": "ask"}
FMT_RU = {"domains": "домены", "hosts": "hosts", "urls": "адреса (URL)"}
FMT_LONG = {"domains": "домены — по одному в строке", "hosts": "hosts — «0.0.0.0 имя»",
            "urls": "адреса (URL) — берётся имя сайта"}
ECH_TIP = "браузер шифрует имя: виден только внешний SNI"
HELP = ("Фильтр видит только имя сайта (DNS-запрос, TLS SNI, HTTP Host): содержимое и адрес страницы не "
        "расшифровываются. Работает для этого компьютера и для клиентов сети за ним.")


def cat_info(cat: str | None) -> tuple[str, str | None]:
    return CAT.get(cat or "", CAT["normal"])


def cat_cell(d: dict) -> Cell:
    text, col = cat_info(d.get("cat"))
    return Cell(text, color=COLORS[col] if col else None, tip=d.get("cat_text") or "")


def verdict_label(d: dict) -> tuple[str, str]:
    """Итог для сайта из /api/domains: (текст, цвет). Исключение и решение оператора указываются явно."""
    text, col = VERDICT_SITE.get(d.get("verdict"), ("—", "muted"))
    ex, dec = d.get("exception"), d.get("decision")
    if ex:
        return f"исключение: {ACTION_DONE.get(ex.get('action'), ex.get('action'))}", col
    if dec and d.get("cat") not in ("listed", "doh") and d.get("verdict") in ("allow", "block"):
        return f"решение оператора: {'разрешён' if dec == 'accept' else 'запрещён'}", col
    return text, col


def client_short(c: str) -> str:
    """Клиент в таблице: путь программы — только имя файла (полный путь в подсказке)."""
    return os.path.basename(c) if c.startswith("/") else c


def clients_cell(d: dict) -> Cell:
    cl = d.get("clients") or []
    names = [client_short(str(c.get("client") or "?")) for c in cl]
    text = ", ".join(names[:2]) + (f" и ещё {len(names) - 2}" if len(names) > 2 else "")
    tip = "\n".join(f"{c.get('client')} — обращений: {fmt.fmt_num(c.get('n'))}, последнее {fmt.fmt_dt(c.get('last'))}"
                    for c in cl)
    return Cell(text or "—", tip=tip)



def ref_text(r: dict, refs=None) -> str:
    """Подпись об эталоне известных сайтов (вкладка «Списки»)."""
    n = r.get("count", refs) or 0
    lid = f", список {r['list_id']}" if r.get("list_id") else ""
    date = " от " + ".".join(reversed(str(r["date"]).split("-"))) if r.get("date") else ""
    return (f"Эталон известных сайтов: рейтинг Tranco{lid}{date} — {fmt.fmt_num(n)} самых популярных доменов. "
            "Используется только для поиска похожих имён: сам по себе сайт не разрешает и не запрещает.")

class SourceDialog(QDialog):
    """Новый источник списка опасных сайтов: название, адрес и формат."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Добавить список")
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        form = QFormLayout()
        self.name, self.url, self.fmt = QLineEdit(), QLineEdit(), QComboBox()
        self.name.setPlaceholderText("Например: Мой список")
        self.url.setPlaceholderText("https://example.com/domains.txt")
        for k in ("domains", "hosts", "urls"):
            self.fmt.addItem(FMT_LONG[k], k)
        form.addRow("Название", self.name)
        form.addRow("Адрес (http/https)", self.url)
        form.addRow("Формат", self.fmt)
        lay.addLayout(form)
        lay.addWidget(label("Список скачивается службой «Рубеж» при обновлении. Лицензию и надёжность источника "
                            "проверьте сами.", "small", wrap=True))
        self.bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self.bb.accepted.connect(self.accept)
        self.bb.rejected.connect(self.reject)
        lay.addWidget(self.bb)
        for w in (self.name, self.url):
            w.textChanged.connect(lambda _: self.check())
        self.check()

    def check(self) -> None:
        self.bb.button(QDialogButtonBox.StandardButton.Ok).setEnabled(
            bool(self.name.text().strip() and self.url.text().strip()))

    def value(self) -> tuple[str, str, str]:
        return self.name.text().strip(), self.url.text().strip(), self.fmt.currentData()


class SitesPage(Page):
    title = "Сайты"

    def __init__(self, win):
        super().__init__(win)
        self.data: dict | None = None
        self.decs: list[dict] = []                   # решения оператора по сайтам (kind=domain)
        self.check_result: dict | None = None
        body = QWidget()
        col = QVBoxLayout(body)
        col.setContentsMargins(28, 20, 28, 20)
        col.setSpacing(12)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(scrollable(body))

        # карточка фильтра: переключатель, режим, списки, счётчики, флажки, проверка имени
        top = QVBoxLayout()
        self.f_state = label("", "h2")
        self.f_btn = button("Включить фильтр сайтов", on_click=self.toggle_filter)
        top.addLayout(hbox(self.f_state, None, self.f_btn))
        self.f_hint = label("", "small", wrap=True)
        top.addWidget(self.f_hint)
        self.lists_lbl = label("", wrap=True)
        self.upd_btn = button("Обновить списки", on_click=self.update_lists)
        top.addLayout(hbox(self.lists_lbl, None, self.upd_btn))
        self.counters = label("", "small", wrap=True)
        top.addWidget(self.counters)
        self.noquic = QCheckBox("Запрещать QUIC (HTTP/3)")
        self.noquic.clicked.connect(lambda on: self.set_option("noquic", on))
        self.noquic_note = label("браузер перейдёт на обычный HTTPS, где имя сайта видно", "small")
        self.nodoh = QCheckBox("Запрещать DNS-over-HTTPS")
        self.nodoh.clicked.connect(lambda on: self.set_option("nodoh", on))
        self.nodoh_note = label("", "small")
        for chk, note in ((self.noquic, self.noquic_note), (self.nodoh, self.nodoh_note)):
            box = QVBoxLayout()
            box.setSpacing(0)
            note.setContentsMargins(26, 0, 0, 0)
            box.addWidget(chk)
            box.addWidget(note)
            top.addLayout(box)
        self.org_hint = label("▲ Добавьте домены своей организации в «Защищаемые имена» (вкладка «Списки»): их подделки "
                              "будут считаться подозрительными", wrap=True)
        self.org_hint.setStyleSheet(f"color: {COLORS['warn']}; font-weight: 600;")
        top.addWidget(self.org_hint)
        self.check_in = QLineEdit()
        self.check_in.setPlaceholderText("Проверить имя: например, example.com")
        self.check_in.setClearButtonEnabled(True)
        self.check_in.returnPressed.connect(self.do_check)
        self.check_btn = button("Проверить", on_click=self.do_check)
        top.addLayout(hbox(label("Проверить имя", "small"), self.check_in, self.check_btn, spacing=10))
        self.check_res = label("", wrap=True)
        self.check_res.setTextFormat(Qt.TextFormat.RichText)
        self.check_res.hide()
        top.addWidget(self.check_res)
        top.addWidget(label(HELP, "small", wrap=True))
        col.addWidget(card(top, spacing=8))

        self.view = Segmented([("visits", "Посещения"), ("ex", "Исключения"), ("lists", "Списки")])
        self.view.changed.connect(lambda k: (self.stack.setCurrentIndex(["visits", "ex", "lists"].index(k)),
                                             self.render()))
        self.filter = Segmented([("all", "Все"), ("bad", "Опасные и подозрительные"), ("denied", "С отказами")])
        self.filter.changed.connect(lambda _: self.render())
        self.search = QLineEdit()
        self.search.setPlaceholderText("Имя сайта или причина")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(240)
        self.search.textChanged.connect(lambda _: self.render())
        col.addLayout(hbox(self.view, None, self.filter, self.search))
        self.stack = QStackedWidget()
        col.addWidget(self.stack)

        # посещения
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        self.table = DataTable(["Сайт", "Категория", "Причина", "Кто", "Всего / отказов", "Последнее", "Итог"],
                               [180, 150, None, 125, 115, 105, 175], "Сайтов пока не было. Имена появятся, когда "
                               "программы начнут открывать сайты.")
        self.table.setMinimumHeight(320)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        v.addWidget(box)
        self.b_allow = button("Разрешить", "ok", on_click=lambda: self.one("allow"))
        self.b_deny = button("Запретить", "drop", on_click=lambda: self.one("deny"))
        self.b_ask = button("По режиму работы", on_click=lambda: self.one("ask"))
        self.b_forget = button("Забыть решение по запросу", on_click=self.forget)
        v.addLayout(hbox(label("Выбранный сайт:", "small"), self.b_allow, self.b_deny, self.b_ask, None,
                         self.b_forget))
        self.stack.addWidget(w)

        # исключения
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.addWidget(label("Исключение действует на имя и все его поддомены (gogle.com — и www.gogle.com). Оно важнее "
                          "списков и режима работы. «По режиму работы» снимает доверие: сайт обрабатывается как "
                          "незнакомый.", "small", wrap=True))
        self.ex = DataTable(["Имя", "Действие", "Кто", "Когда"], [None, 160, 140, 140], "Исключений нет.", mono=(0,))
        self.ex.setMinimumHeight(260)
        self.ex.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.ex)
        v.addWidget(box)
        self.ex_name = QLineEdit()
        self.ex_name.setPlaceholderText("Имя сайта, например example.com")
        self.ex_act = QComboBox()
        for k in ("allow", "deny", "ask"):
            self.ex_act.addItem(ACTION_RU[k], k)
        self.ex_add = button("Добавить", "primary", on_click=self.ex_do_add)
        self.ex_name.returnPressed.connect(self.ex_do_add)
        self.b_exdel = button("Удалить исключение", "drop", on_click=self.ex_del)
        v.addLayout(hbox(self.ex_name, self.ex_act, self.ex_add, None, self.b_exdel))
        self.dec = DecisionsBox("Решения оператора по сайтам", "Ответы на запросы; исключения выше — политика "
                                "администратора.", "Сайт", "Решений оператора по сайтам нет.", self.dec_forget)
        self.dec.table.itemSelectionChanged.connect(self.update_buttons)
        v.addWidget(self.dec)
        self.stack.addWidget(w)

        # списки и защищаемые имена
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(10)
        v.addWidget(label("Источники списков опасных сайтов. Щелчок по колонке «Вкл.» включает или выключает список; "
                          "встроенные списки удалить нельзя — только выключить.", "small", wrap=True))
        self.src = DataTable(["Вкл.", "Список", "Формат", "Имён", "Обновлён", "Состояние", "Лицензия"],
                             [50, None, 110, 90, 125, 210, 100], "Источников нет.", right=(3,))
        self.src.setMinimumHeight(190)
        self.src.cellClicked.connect(self.src_click)
        self.src.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.src)
        v.addWidget(box)
        self.b_srcadd = button("Добавить список…", on_click=self.src_add)
        self.b_srcdel = button("Удалить", "drop", on_click=self.src_del)
        self.b_import = button("Загрузить свой список…", on_click=self.src_import,
                               tip="Текстовый файл до 20 МБ: одна строка — одно имя сайта")
        v.addLayout(hbox(label("Выберите строку:", "small"), self.b_srcdel, None, self.b_srcadd, self.b_import))
        self.ref_lbl = label("", "small", wrap=True)
        v.addWidget(self.ref_lbl)
        v.addSpacing(6)
        v.addWidget(label("Защищаемые имена", "h2"))
        v.addWidget(label("Домены вашей организации. Они сами считаются обычными, а похожие на них имена (опечатки, "
                          "подмена букв, другая зона) — подозрительными.", "small", wrap=True))
        self.prot = DataTable(["Имя", "Кто", "Когда"], [None, 140, 140], "Защищаемых имён нет.", mono=(0,))
        self.prot.setMinimumHeight(140)
        self.prot.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.prot)
        v.addWidget(box)
        self.prot_in = QLineEdit()
        self.prot_in.setPlaceholderText("Домен организации, например zavod-rubezh.ru")
        self.prot_in.returnPressed.connect(self.prot_do_add)
        self.prot_add = button("Добавить", "primary", on_click=self.prot_do_add)
        self.b_protdel = button("Удалить", "drop", on_click=self.prot_del)
        v.addLayout(hbox(self.prot_in, self.prot_add, None, self.b_protdel))
        self.stack.addWidget(w)
        col.addStretch(1)
        self.render()

    def subtitle(self) -> str:
        return "Фильтр сайтов по доменным именам: DNS, TLS SNI, HTTP Host"

    def refresh(self) -> None:
        c = self.client
        self.load(lambda: (c.sites(), c.decisions(kind="domain")), self.on_data)

    def on_data(self, res) -> None:
        r, d = res
        self.data = r
        self.decs = d.get("decisions") or []
        self.render()

    # ---------- данные ----------
    def visits(self) -> list[dict]:
        return (self.data or {}).get("domains") or []

    def sources(self) -> list[dict]:
        return ((self.data or {}).get("lists") or {}).get("sources") or []

    def selected(self) -> dict | None:
        key = self.table.selected_key()
        return next((d for d in self.visits() if d.get("name") == key), None) if key else None

    # ---------- отрисовка ----------
    def render(self) -> None:
        d = self.data or {}
        admin, loaded = self.allowed("mode"), self.data is not None
        on = bool(d.get("enabled"))
        lists = d.get("lists") or {}
        self.f_state.setText("● Фильтр сайтов включён" if on else "○ Фильтр сайтов выключен")
        self.f_state.setStyleSheet(f"color: {COLORS['ok'] if on else COLORS['muted']};")
        self.f_btn.setText("Выключить фильтр сайтов" if on else "Включить фильтр сайтов")
        set_variant(self.f_btn, "drop" if on else "primary")
        self.f_btn.setEnabled(admin and loaded)
        self.f_btn.setToolTip("" if admin else self.denied_tip())
        mode = d.get("mode") or (self.win.status or {}).get("mode") or "interactive"
        if on:
            self.f_hint.setText(MODE_SITES.get(mode, MODE_SITES["interactive"]) + ". Режим меняется в «Обзоре» "
                                "и «Настройках».")
        else:
            self.f_hint.setText("Выключен — сайты не проверяются и не блокируются, правила по доменным именам не "
                                "действуют.")
        # списки опасных сайтов
        updating = bool(lists.get("updating"))
        if lists.get("updated"):
            ltxt = f"Списки опасных сайтов: {fmt.fmt_num(lists.get('total'))} имён, обновлены {fmt.fmt_dt(lists['updated'])}"
        else:
            ltxt = "Списки опасных сайтов: ещё не загружены"
        self.lists_lbl.setText(ltxt + (" · обновляется…" if updating else ""))
        self.upd_btn.setText("Обновляется…" if updating else "Обновить списки")
        self.upd_btn.setEnabled(admin and loaded and not updating)
        self.upd_btn.setToolTip("" if admin else self.denied_tip())
        c = d.get("counters") or {}
        self.counters.setText(f"Распознано имён: {fmt.fmt_num(c.get('seen'))} · заблокировано: "
                              f"{fmt.fmt_num(c.get('blocked'))} · ожидают решения: {fmt.fmt_num(c.get('waiting'))} · "
                              f"отклонено QUIC: {fmt.fmt_num(c.get('quic'))} · заблокировано за сутки: "
                              f"{fmt.fmt_num(d.get('blocked24h'))}")
        for chk, key in ((self.noquic, "noquic"), (self.nodoh, "nodoh")):
            chk.blockSignals(True)
            chk.setChecked(bool(d.get(key)))
            chk.blockSignals(False)
            chk.setEnabled(admin and loaded)
            chk.setToolTip("" if admin else self.denied_tip())
        self.nodoh_note.setText("браузер вернётся к обычному DNS; известных серверов DoH: "
                                f"{fmt.fmt_num(d.get('doh_hosts'))}")
        self.org_hint.setVisible(loaded and on and not d.get("protect"))
        # вкладки
        self.filter.setVisible(self.view.value == "visits")
        self.search.setVisible(self.view.value == "visits")
        self.render_visits()
        self.render_ex()
        self.dec.set_items(self.decs)
        self.render_lists()
        self.update_buttons()

    def render_visits(self) -> None:
        allv, f = self.visits(), self.filter.value
        pick = {"all": lambda x: True, "bad": lambda x: x.get("cat") in ("listed", "suspicious"),
                "denied": lambda x: (x.get("denied") or 0) > 0}
        self.filter.set_counts({k: sum(map(fn, allv)) for k, fn in pick.items()})
        q = self.search.text().strip().lower()
        rows = [x for x in allv if pick[f](x) and (not q or q in f"{x.get('name')} {x.get('reason') or ''}".lower())]
        out = []
        for x in rows:
            name = Cell(str(x.get("name")) + ("  [ECH]" if x.get("ech") else ""), mono=True,
                        tip=self.name_tip(x))
            vt, vc = verdict_label(x)
            denied = x.get("denied") or 0
            out.append([name, cat_cell(x), Cell(x.get("reason") or "—", tip=x.get("reason") or ""), clients_cell(x),
                        Cell(f"{fmt.fmt_num(x.get('n'))} / {fmt.fmt_num(denied)}", right=True,
                             color=COLORS["drop"] if denied else None),
                        Cell(fmt.fmt_dt(x.get("last")), color=COLORS["muted"]),
                        Cell(vt, color=COLORS.get(vc), tip=self.verdict_tip(x))])
        self.table.set_rows(out, [x.get("name") for x in rows])

    @staticmethod
    def name_tip(x: dict) -> str:
        tip = str(x.get("name"))
        if x.get("registrable") and x["registrable"] != x.get("name"):
            tip += f"\nосновной домен: {x['registrable']}"
        if x.get("via"):
            tip += f"\nимя получено из: {fmt.via_text(x['via'])}"
        if x.get("first"):
            tip += f"\nвпервые: {fmt.fmt_dt(x['first'])}"
        if x.get("ech"):
            tip += f"\nECH: {ECH_TIP}"
        return tip

    @staticmethod
    def verdict_tip(x: dict) -> str:
        ex = x.get("exception")
        if ex:
            return f"исключение «{ex.get('name')}»: {ACTION_RU.get(ex.get('action'), ex.get('action'))}"
        return VERDICT_SITE.get(x.get("verdict"), ("", ""))[0].lstrip("●■◆▲ ")

    def render_ex(self) -> None:
        ex = (self.data or {}).get("exceptions") or []
        self.ex.set_rows([[Cell(e["name"], mono=True),
                           Cell(ACTION_RU.get(e["action"], e["action"]),
                                color=COLORS[ACTION_COLOR.get(e["action"], "ask")]),
                           e.get("who") or "", fmt.fmt_dt(e.get("created"))] for e in ex], [e["id"] for e in ex])

    def render_lists(self) -> None:
        d = self.data or {}
        updating = bool((d.get("lists") or {}).get("updating"))
        out = []
        for s in self.sources():
            on = bool(s.get("enabled"))
            st = str(s.get("status") or "")
            if updating and on:
                state = Cell("обновляется…", color=COLORS["ask"])
            elif st == "ok":
                state = Cell("● загружен", color=COLORS["ok"])
            elif st.startswith("ошибка"):
                state = Cell("■ " + st, color=COLORS["drop"], tip=st)
            else:
                state = Cell("—", color=COLORS["muted"])
            name = str(s.get("name")) + ("  · встроенный" if s.get("builtin") else "")
            out.append([Cell("☑" if on else "☐", color=COLORS["ok"] if on else COLORS["muted"]),
                        Cell(name, tip=f"{s.get('url') or ''}\nформат: {FMT_LONG.get(s.get('fmt'), s.get('fmt'))}"),
                        FMT_RU.get(s.get("fmt"), s.get("fmt")), Cell(fmt.fmt_num(s.get("count")), right=True),
                        fmt.fmt_dt(s.get("updated")) if s.get("updated") else "—", state, s.get("license") or "—"])
        self.src.set_rows(out, [s["id"] for s in self.sources()])
        r = d.get("ref_list") or {}
        self.ref_lbl.setText(ref_text(r, d.get("refs")))
        self.ref_lbl.setToolTip(str(r.get("url") or ""))
        pr = d.get("protect") or []
        self.prot.set_rows([[Cell(p["name"], mono=True), p.get("who") or "", fmt.fmt_dt(p.get("created"))] for p in pr],
                           [p["id"] for p in pr])

    def update_buttons(self) -> None:
        admin, tip = self.allowed("mode"), self.denied_tip()
        x = self.selected()
        reg = (x.get("registrable") or x.get("name")) if x else ""
        for b, what in ((self.b_allow, "разрешить"), (self.b_deny, "запретить"), (self.b_ask, "по режиму работы")):
            b.setEnabled(admin and x is not None)
            b.setToolTip(tip if not admin else
                         (f"Исключение для {reg} и всех его поддоменов: {what}" if x else "Выберите сайт в таблице"))
        self.b_forget.setEnabled(self.allowed("ops") and bool(x and x.get("decision_id")))
        self.b_forget.setToolTip("" if self.allowed("ops") else tip)
        self.b_exdel.setEnabled(admin and self.ex.selected_key() is not None)
        self.dec.btn.setEnabled(self.allowed("ops") and self.dec.selected_key() is not None)
        self.dec.btn.setToolTip("" if self.allowed("ops") else tip)
        self.ex_add.setEnabled(admin)
        self.ex_name.setEnabled(admin)
        self.ex_act.setEnabled(admin)
        s = next((s for s in self.sources() if s["id"] == self.src.selected_key()), None)
        self.b_srcdel.setEnabled(admin and s is not None and not s.get("builtin"))
        self.b_srcdel.setToolTip("Встроенные списки удалить нельзя — только выключить" if s and s.get("builtin") else "")
        for b in (self.b_srcadd, self.b_import, self.prot_add):
            b.setEnabled(admin)
        self.prot_in.setEnabled(admin)
        self.b_protdel.setEnabled(admin and self.prot.selected_key() is not None)
        if not admin:
            for b in (self.b_srcadd, self.b_import, self.prot_add, self.ex_add):
                b.setToolTip(tip)

    # ---------- действия ----------
    def toggle_filter(self) -> None:
        on = not (self.data or {}).get("enabled")
        self.act(lambda: self.client.set_sites(on), "Фильтр сайтов " + ("включён" if on else "выключен"))

    def set_option(self, key: str, on: bool) -> None:
        names = {"noquic": "Запрет QUIC", "nodoh": "Запрет DNS-over-HTTPS"}
        self.act(lambda: self.client.site_options(**{key: on}), f"{names[key]}: " + ("включён" if on else "выключен"),
                 failed=self.render)

    def update_lists(self) -> None:
        self.act(self.client.site_update, "Обновление списков запущено")

    def do_check(self) -> None:
        name = self.check_in.text().strip()
        if not name:
            return
        self.check_btn.setEnabled(False)

        def ok(r):
            self.check_btn.setEnabled(True)
            self.show_check(r)

        def err(e):
            self.check_btn.setEnabled(True)
            self.check_res.hide()
            self.win.on_error(e, show=True)

        worker.call(lambda: self.client.site_check(name), ok, err)

    def show_check(self, r: dict) -> None:
        self.check_result = r
        text, col = cat_info(r.get("cat"))
        color = COLORS[col] if col else COLORS["text"]
        cat = html.escape(text if col else (r.get("cat_text") or text))
        out = f'<b>{html.escape(str(r.get("name") or ""))}</b> — <span style="color:{color}; font-weight:600">{cat}</span>'
        if r.get("reason"):
            out += f" · {html.escape(str(r['reason']))}"
        if r.get("registrable") and r["registrable"] != r.get("name"):
            out += f"<br>Основной домен: {html.escape(str(r['registrable']))}"
        out += f"<br>Что сделает фильтр: {html.escape(str(r.get('verdict_text') or '—'))}"
        self.check_res.setText(out)
        self.check_res.show()

    def one(self, action: str) -> None:
        x = self.selected()
        if not x:
            return
        reg = x.get("registrable") or x["name"]
        self.act(lambda: self.client.site_trust(reg, action), f"{reg} и поддомены: {ACTION_DONE[action]}")

    def forget(self) -> None:
        x = self.selected()
        if not x or not x.get("decision_id"):
            return
        did = x["decision_id"]
        if QMessageBox.question(self, "Забыть решение", "Забыть решение по запросу? Дальше действуют списки, "
                                "исключения и режим работы.") != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.forget(did), "Решение забыто")

    def dec_forget(self) -> None:
        self.forget_decision(self.dec.selected_key(), "Забыть решение", "Забыть решение оператора по сайту? "
                             "Дальше действуют списки, исключения и режим работы.", "Решение забыто")

    def ex_do_add(self) -> None:
        name, action = self.ex_name.text().strip(), self.ex_act.currentData()
        if not name or not self.allowed("mode"):
            return
        self.act(lambda: self.client.site_trust(name, action), f"{name} и поддомены: {ACTION_DONE[action]}",
                 lambda _: self.ex_name.clear())

    def ex_del(self) -> None:
        eid = self.ex.selected_key()
        if eid is None:
            return
        self.act(lambda: self.client.site_trust_del(eid), "Исключение удалено")

    def src_click(self, row: int, col: int) -> None:
        if col != 0 or not self.allowed("mode") or row >= len(self.src.keys):
            return
        s = next((s for s in self.sources() if s["id"] == self.src.keys[row]), None)
        if s is None:
            return
        on = not s.get("enabled")
        sid, name = s["id"], s.get("name")
        self.act(lambda: self.client.site_source_toggle(sid, on), f"Список «{name}» " + ("включён" if on else "выключен"))

    def src_add(self) -> None:
        dlg = SourceDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        name, url, fm = dlg.value()
        self.act(lambda: self.client.site_source_add(name, url, fm), f"Список «{name}» добавлен — нажмите "
                 "«Обновить списки», чтобы загрузить его")

    def src_del(self) -> None:
        s = next((s for s in self.sources() if s["id"] == self.src.selected_key()), None)
        if s is None or s.get("builtin"):
            return
        sid, name = s["id"], s.get("name")
        if QMessageBox.question(self, "Удалить список", f"Удалить список «{name}»?") != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.site_source_del(sid), f"Список «{name}» удалён")

    def src_import(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Загрузить свой список", "",
                                              "Списки имён (*.txt *.list *.hosts);;Все файлы (*)")
        if not path:
            return
        try:
            size = os.path.getsize(path)
        except OSError as e:
            self.win.notify(f"Не удалось открыть файл: {e.strerror or e}", "err")
            return
        if size > MAX_IMPORT:
            self.win.notify("Файл больше 20 МБ — такой список загрузить нельзя", "err")
            return
        name = os.path.basename(path)

        def job():
            with open(path, encoding="utf-8", errors="replace") as f:
                return self.client.site_import(name, f.read())

        self.act(job, f"Список «{name}» загружен")

    def prot_do_add(self) -> None:
        name = self.prot_in.text().strip()
        if not name or not self.allowed("mode"):
            return
        self.act(lambda: self.client.site_protect(name), f"Защищаемое имя {name} добавлено",
                 lambda _: self.prot_in.clear())

    def prot_del(self) -> None:
        pid = self.prot.selected_key()
        if pid is None:
            return
        self.act(lambda: self.client.site_protect_del(pid), "Защищаемое имя удалено")

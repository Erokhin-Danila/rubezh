"""Соединения: таблица отслеживания соединений ядра, разрыв выбранного (в том числе с блокировкой адреса),
правило по выбранному соединению (этап 12)."""
from __future__ import annotations

from PyQt6.QtWidgets import QButtonGroup, QDialog, QLineEdit, QRadioButton, QVBoxLayout

from .. import fmt
from ..rulebuilder import RuleBuilderDialog
from ..rulegen import spec_from_conn
from ..theme import COLORS
from ..widgets import Cell, DataTable, Segmented, button, card, hbox, label
from .base import Page


def host_of(hp: str) -> str:
    """«1.2.3.4:443» / «[2001:db8::1]:22» / «1.2.3.4» → адрес."""
    if hp.startswith("["):
        return hp[1:].split("]", 1)[0]
    return hp.rsplit(":", 1)[0] if hp.count(":") == 1 else hp


def default_victim(c: dict) -> str:
    """Удалённая сторона: у входящего — источник, у исходящего и транзитного — назначение."""
    return host_of(c["src"] if c.get("hook") == "input" else c["dst"])


def basis_cell(c: dict) -> Cell:
    """Основание пропуска: соединение пропущено по разрешению оператора на запрос (поле decision)."""
    d = c.get("decision")
    if not d:
        return Cell("")
    until = fmt.fmt_dt(d["expires"]) if d.get("expires") else "бессрочно"
    return Cell("◆ решение оператора", color=COLORS["ask"],
                tip=f"Разрешено по запросу: {d.get('object') or ''}; кто: {d.get('who') or '—'}; до: {until}")


class KillDialog(QDialog):
    """Подтверждение разрыва; при блокировке — выбор адреса для чёрного списка."""

    def __init__(self, parent, c: dict, block: bool):
        super().__init__(parent)
        self.setWindowTitle("Рубеж — разрыв соединения")
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(10)
        lay.addWidget(label("Разорвать и заблокировать" if block else "Разорвать соединение", "h2"))
        lay.addWidget(label(f"{fmt.hook_label(c.get('hook'))} · {c.get('proto')}   {c.get('src')} → {c.get('dst')}"
                            + (f"  ({c['site']})" if c.get("site") else ""), mono=True, wrap=True))
        if block:
            lay.addWidget(label("Соединение будет разорвано, а выбранный адрес — внесён в чёрный список: ни это, ни новые "
                                "соединения с ним проходить не будут (во всех направлениях), пока адрес не снят в разделе "
                                "«Чёрный список».", "muted", wrap=True))
            self.group = QButtonGroup(self)
            dv = default_victim(c)
            for addr, role in ((host_of(c["dst"]), "назначение"), (host_of(c["src"]), "источник")):
                rb = QRadioButton(f"{addr}   — {role}" + ("   (удалённая сторона)" if addr == dv else ""))
                rb.setProperty("addr", addr)
                rb.setChecked(addr == dv)
                self.group.addButton(rb)
                lay.addWidget(rb)
        else:
            self.group = None
            lay.addWidget(label("Текущее соединение оборвётся сразу (TCP получит сброс). Новое соединение с этим адресом "
                                "пройдёт по правилам как обычно — чтобы не пускать его, используйте «Разорвать и "
                                "заблокировать» или «Правило…».", "muted", wrap=True))
        self.ok = button("Разорвать и заблокировать" if block else "Разорвать", "drop" if block else "primary",
                         on_click=self.accept)
        lay.addLayout(hbox(None, button("Отмена", on_click=self.reject), self.ok))

    def addr(self) -> str | None:
        if not self.group:
            return None
        b = self.group.checkedButton()
        return b.property("addr") if b else None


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
        self.search.setPlaceholderText("Адрес, порт, сайт или программа")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(260)
        self.search.textChanged.connect(lambda _: self.render())
        self.count = label("", "small")
        lay.addLayout(hbox(self.filter, self.search, None, self.count))
        self.table = DataTable(["Программа", "Направление", "Источник", "Назначение", "Сайт", "Протокол", "Состояние",
                                "Пакеты / байты", "Возраст / простой", "Основание"],
                               [150, 95, 160, 160, 150, 65, 100, 110, None, 160],
                               "Ничего не найдено. Измените фильтр или запрос.")
        self.table.itemSelectionChanged.connect(self.update_buttons)
        tbl = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        tbl.layout().addWidget(self.table)
        lay.addWidget(tbl, 1)
        self.btn_kill = button("Разорвать", tip="Оборвать это соединение один раз; новые соединения пройдут по правилам",
                               on_click=lambda: self.kill(False))
        self.btn_block = button("Разорвать и заблокировать", "drop", "Оборвать и внести адрес в чёрный список: новые "
                                "соединения с ним не пройдут", on_click=lambda: self.kill(True))
        self.btn_rule = button("Правило…", tip="Создать правило по этому соединению (конструктор правил)",
                               on_click=self.make_rule)
        lay.addLayout(hbox(label("Выберите строку:", "small"), self.btn_kill, self.btn_block, self.btn_rule, None))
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
                and (not q or q in " ".join(str(c.get(k) or "") for k in ("prog", "pid", "src", "dst", "proto", "site")).lower())]
        self.count.setText(f"{len(rows)} из {len(allc)} · conntrack")
        out = []
        for c in rows:
            state = str(c.get("tcp") or c.get("state") or "")
            low = state.lower()
            color = COLORS["ok"] if "estab" in low else COLORS["ask"] if "new" in low else COLORS["muted"]
            prog = (c.get("prog") or "—") + (f"  PID {c['pid']}" if c.get("pid") else "")
            out.append([Cell(prog, mono=True), fmt.hook_label(c["hook"]), Cell(c["src"], mono=True),
                        Cell(c["dst"], mono=True), Cell(c.get("site") or "—", mono=True,
                                                       color=None if c.get("site") else COLORS["muted"],
                                                       tip="Имя сайта по адресу назначения" if c.get("site") else ""),
                        Cell(c["proto"], mono=True),
                        Cell(fmt.TCP_STATE.get(low, state or "—"), color=color),
                        Cell(f"{fmt.fmt_num(c.get('pkts'))} / {fmt.fmt_bytes(c.get('bytes'))}", right=True),
                        Cell(f"{fmt.fmt_dur(c.get('age'))} / {fmt.fmt_dur(c.get('idle'))}", color=COLORS["muted"]),
                        basis_cell(c)])
        self.table.set_rows(out, [(c["proto"], c["src"], c["dst"]) for c in rows])
        self.by_key = {(c["proto"], c["src"], c["dst"]): c for c in rows}
        self.update_buttons()

    def update_buttons(self) -> None:
        ok = self.allowed("ops")
        has = self.table.selected_key() is not None
        for b in (self.btn_kill, self.btn_block):
            b.setEnabled(ok and has)
        if not ok:
            self.btn_kill.setToolTip(self.denied_tip())
        self.btn_rule.setEnabled(self.allowed("rules") and has)

    def selected(self) -> dict | None:
        key = self.table.selected_key()
        return getattr(self, "by_key", {}).get(key) if key is not None else None

    def kill(self, block: bool, confirm: bool = True, addr: str | None = None) -> None:
        """Разорвать выбранное соединение. confirm — окно подтверждения (с выбором адреса блокировки)."""
        c = self.selected()
        if c is None:
            return
        if confirm:
            dlg = KillDialog(self, c, block)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            addr = dlg.addr()
        proto, src, dst = c["proto"], c["src"], c["dst"]
        victim = addr or (default_victim(c) if block else None)
        self.act(lambda: self.client.kill(proto, src, dst, block, victim),
                 f"Соединение разорвано, {victim} в чёрном списке" if block
                 else "Соединение разорвано; новые соединения пройдут по правилам",
                 lambda _: self.refresh())

    def make_rule(self) -> None:
        c = self.selected()
        if c is None:
            return
        dlg = RuleBuilderDialog(self, spec_from_conn(c))
        if dlg.exec() == RuleBuilderDialog.DialogCode.Accepted:
            self.win.show_section("rules")
            self.win.pages["rules"].add_rule(dlg.spec, dlg.dns)

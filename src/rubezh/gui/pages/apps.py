"""Приложения (этап 17): программы этого компьютера, которые выходят в сеть, их происхождение и доверие.

Вкладки: «Программы» — учёт и решения по одной программе или группе; «Обучение → правила» — список
с отметками, из которого создаются правила app path; «Исключения» — решения администратора важнее происхождения.
Незнакомые программы обрабатываются по общему режиму работы (обучение / интерактивный / строгий)."""
from __future__ import annotations

import os

from PyQt6.QtWidgets import (QButtonGroup, QComboBox, QDialog, QDialogButtonBox, QMessageBox, QRadioButton,
                             QStackedWidget, QVBoxLayout, QWidget)

from .. import fmt
from ..theme import COLORS
from ..widgets import Cell, DataTable, DecisionsBox, Segmented, button, card, hbox, label, set_variant
from .base import Page
from .settings import confirm_cgroup

# как режим работы обходится с незнакомыми программами (не из пакета, без правила и без решения)
MODE_APPS = {
    "learning": ("Обучение", "незнакомые программы пропускаются и записываются — потом их можно разрешить или "
                             "запретить на вкладке «Обучение → правила»"),
    "interactive": ("Интерактивный", "о незнакомой программе спрашивается оператор (раздел «Запросы»)"),
    "strict": ("Строгий", "незнакомые программы запрещены без вопросов"),
}
ORIGIN_COLOR = {"verified": "ok", "snap": "ok", "modified": "drop", "foreign": "ask"}
TRUST = {"allow": ("● разрешена", "ok"), "deny": ("■ запрещена", "drop")}
ACTION_RU = {"allow": "разрешить", "deny": "запретить", "ask": "по режиму работы"}
SCOPE_RU = {"path": "программа", "package": "пакет", "folder": "папка"}


def origin_cell(a: dict) -> Cell:
    text = a.get("origin_text") or "—"
    tip = text
    if a.get("pkg"):
        text += f" · {a['pkg']}"
        tip += f"\nпакет {a['pkg']}" + (f", версия {a['ver']}" if a.get("ver") else "")
    return Cell(("⚠ " if a.get("origin") == "modified" else "") + text,
                color=COLORS.get(ORIGIN_COLOR.get(a.get("origin"), "muted"), COLORS["muted"]), tip=tip)


def path_cell(a: dict) -> Cell:
    p = str(a.get("path") or "?")
    tip = p + (f"\nкоманда: {a['comm']}" if a.get("comm") else "")
    if a.get("first"):
        tip += f"\nвпервые: {fmt.fmt_dt(a['first'])}"
    return Cell(p, mono=True, tip=tip)


def trust_cell(a: dict) -> Cell:
    if a.get("decision"):
        ok = a["decision"] == "accept"
        return Cell(("● разрешена" if ok else "■ запрещена") + " · решение по запросу",
                    color=COLORS["ok" if ok else "drop"])
    t = a.get("trust")
    if t in TRUST:
        text, col = TRUST[t]
        return Cell(text, color=COLORS[col], tip=a.get("trust_why") or "")
    return Cell("◆ по режиму работы", color=COLORS["ask"], tip=a.get("trust_why") or "")


def dests_text(a: dict, n: int = 2) -> str:
    out = []
    for d in (a.get("dests") or [])[:n]:
        host = f"[{d['dst']}]" if ":" in d["dst"] else d["dst"]
        out.append(f"{host}:{d['dport']}/{d['proto']}")
    return ", ".join(out) or "—"


class GroupDialog(QDialog):
    """Решение для группы программ: папка, пакет или пользователь."""

    def __init__(self, parent, app: dict):
        super().__init__(parent)
        self.setWindowTitle("Решение для группы программ")
        lay = QVBoxLayout(self)
        lay.addWidget(label(f"Программа: {app['path']}", mono=True, wrap=True))
        lay.addWidget(label("Применить решение ко всем программам:", "small"))
        self.group = QButtonGroup(self)
        self.choices: list[tuple[str, str]] = []
        folder = os.path.dirname(app["path"]) + "/"
        opts = [("folder", folder, f"из папки {folder}")]
        if app.get("pkg") and app.get("origin") == "verified":
            opts.append(("package", app["pkg"], f"из пакета {app['pkg']}"))
        for u in app.get("users") or []:
            opts.append(("user", u, f"пользователя {u} (правило app user)"))
        for i, (scope, value, text) in enumerate(opts):
            rb = QRadioButton(text)
            rb.setChecked(i == 0)
            self.group.addButton(rb, i)
            lay.addWidget(rb)
            self.choices.append((scope, value))
        self.action = QComboBox()
        for k in ("allow", "deny", "ask"):
            self.action.addItem(ACTION_RU[k], k)
        lay.addLayout(hbox(label("Действие:", "small"), self.action, None))
        self.note = label("", "small", wrap=True)
        lay.addWidget(self.note)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.group.idToggled.connect(lambda *_: self.update_note())
        self.update_note()

    def value(self) -> tuple[str, str, str]:
        scope, value = self.choices[self.group.checkedId()]
        return scope, value, self.action.currentData()

    def update_note(self) -> None:
        scope = self.choices[self.group.checkedId()][0]
        self.note.setText("Для пользователя создаётся правило в цепочке output (подтвердить за 60 с); "
                          "«по режиму работы» для пользователя недоступно." if scope == "user" else
                          "Исключение важнее происхождения и действует сразу (решения в ядре обновляются).")


class AppsPage(Page):
    title = "Приложения"

    def __init__(self, win):
        super().__init__(win)
        self.data: dict | None = None
        self.decs: list[dict] = []                   # решения оператора по программам (kind=app)
        self.learn_on: dict[str, bool] = {}
        self.learn_act: dict[str, str] = {}
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(12)

        # фильтр программ; что делать с незнакомыми — решает общий режим работы
        top = QVBoxLayout()
        self.cg_state = label("", "h2")
        self.cg_btn = button("Включить фильтр программ", on_click=self.toggle_cgroup)
        top.addLayout(hbox(self.cg_state, None, self.cg_btn))
        self.cg_hint = label("", "small", wrap=True)
        top.addWidget(self.cg_hint)
        lay.addWidget(card(top, spacing=8))
        self.alarm = label("", wrap=True)
        self.alarm.setStyleSheet(f"color: {COLORS['drop']}; font-weight: 600;")
        lay.addWidget(self.alarm)

        self.view = Segmented([("apps", "Программы"), ("learn", "Обучение → правила"), ("ex", "Исключения")])
        self.view.changed.connect(lambda k: (self.stack.setCurrentIndex(["apps", "learn", "ex"].index(k)),
                                             self.render()))
        self.filter = Segmented([("all", "Все"), ("pkg", "Из пакетов"), ("foreign", "Не из пакета"),
                                 ("modified", "Изменённые")])
        self.filter.changed.connect(lambda _: self.render())
        lay.addLayout(hbox(self.view, None, self.filter))
        self.stack = QStackedWidget()
        lay.addWidget(self.stack, 1)

        # программы
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        self.table = DataTable(["Программа", "Происхождение", "Пользователи", "Последний выход", "Подключений",
                                "Куда чаще всего", "Доверие"],
                               [None, 210, 100, 120, 100, 180, 165], "Программы ещё не выходили в сеть.")
        self.table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        v.addWidget(box, 1)
        self.b_allow = button("Разрешить", "ok", on_click=lambda: self.one("allow"))
        self.b_deny = button("Запретить", "drop", on_click=lambda: self.one("deny"))
        self.b_ask = button("По режиму работы", on_click=lambda: self.one("ask"))
        self.b_group = button("Для группы…", on_click=self.group)
        self.b_forget = button("Забыть решение по запросу", on_click=self.forget)
        v.addLayout(hbox(label("Выбранная программа:", "small"), self.b_allow, self.b_deny, self.b_ask,
                         self.b_group, None, self.b_forget))
        self.stack.addWidget(w)

        # обучение → правила
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.addWidget(label("Программы, для которых ещё нет правила «app path». Отметьте нужные, щелчком по колонке "
                          "«Действие» выберите разрешить или запретить и нажмите «Создать правила» — строки "
                          "добавятся в цепочку output, применение нужно подтвердить за 60 с.", "small", wrap=True))
        self.learn = DataTable(["", "Программа", "Происхождение", "Подключений", "Куда чаще всего", "Действие"],
                               [36, None, 230, 100, 200, 130], "Все программы уже покрыты правилами.")
        self.learn.cellClicked.connect(self.learn_click)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.learn)
        v.addWidget(box, 1)
        self.b_all = button("Отметить все", on_click=lambda: self.mark(True))
        self.b_none = button("Снять отметки", on_click=lambda: self.mark(False))
        self.b_rules = button("Создать правила", "primary", on_click=self.create_rules)
        self.learn_count = label("", "small")
        v.addLayout(hbox(self.b_all, self.b_none, None, self.learn_count, self.b_rules))
        self.stack.addWidget(w)

        # исключения
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.addWidget(label("Исключения важнее происхождения: программа → пакет → папка. «По режиму работы» снимает "
                          "доверие к пакету — программа считается незнакомой. Решения по запросам оператора важнее "
                          "всего.", "small", wrap=True))
        self.ex = DataTable(["Область", "Значение", "Действие", "Кто", "Когда"], [110, None, 130, 120, 140],
                            "Исключений нет.", mono=(1,))
        self.ex.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.ex)
        v.addWidget(box, 1)
        self.b_exdel = button("Удалить исключение", "drop", on_click=self.ex_del)
        v.addLayout(hbox(label("Выберите строку:", "small"), self.b_exdel, None))
        self.dec = DecisionsBox("Решения оператора по программам", "Ответы на запросы; исключения выше — политика "
                                "администратора.", "Программа", "Решений оператора по программам нет.",
                                self.dec_forget)
        self.dec.table.itemSelectionChanged.connect(self.update_buttons)
        v.addWidget(self.dec, 1)
        self.stack.addWidget(w)
        self.render()

    def subtitle(self) -> str:
        return "Программы этого компьютера, которые выходят в сеть, их происхождение и доверие"

    def refresh(self) -> None:
        c = self.client
        self.load(lambda: (c.apps(), c.decisions(kind="app")), self.on_data)

    def on_data(self, res) -> None:
        r, d = res
        self.data = r
        self.decs = d.get("decisions") or []
        self.render()

    # ---------- отрисовка ----------
    def apps(self) -> list[dict]:
        return (self.data or {}).get("apps") or []

    def render(self) -> None:
        d = self.data or {}
        admin = self.allowed("mode")
        cg = bool(d.get("cgroup"))
        self.cg_state.setText("● Фильтр программ включён" if cg else "○ Фильтр программ выключен")
        self.cg_state.setStyleSheet(f"color: {COLORS['ok'] if cg else COLORS['muted']};")
        self.cg_btn.setText("Выключить фильтр программ" if cg else "Включить фильтр программ")
        set_variant(self.cg_btn, "drop" if cg else "primary")
        self.cg_btn.setEnabled(admin and self.data is not None)
        self.cg_btn.setToolTip("" if admin else self.denied_tip())
        mode = d.get("mode") or (self.win.status or {}).get("mode") or "interactive"
        name, what = MODE_APPS.get(mode, MODE_APPS["interactive"])
        if cg:
            hint = ("Программы из пакетов (сверены с контрольными суммами dpkg) — разрешены, изменённые после "
                    f"установки — запрещены. Режим работы «{name}»: {what}. Режим меняется в «Обзоре» и «Настройках».")
        else:
            hint = ("Выключен — программы выходят в сеть без проверки, правила «app …» не действуют. Учёт ведётся "
                    "опросом сокетов раз в 5 с (короткие соединения могут не попасть).")
        self.cg_hint.setText(hint)
        mod = d.get("modified") or 0
        self.alarm.setText(f"⚠ Изменённых программ из пакетов: {mod}. Их подключения запрещены, записи — в журнале "
                           "аудита. Проверьте систему (переустановите пакет: apt install --reinstall …)." if mod else "")
        self.alarm.setVisible(bool(mod))
        self.filter.setVisible(self.view.value == "apps")
        self.render_apps()
        self.render_learn()
        self.render_ex()
        self.dec.set_items(self.decs)
        self.update_buttons()

    def render_apps(self) -> None:
        allp, f = self.apps(), self.filter.value
        pick = {"all": lambda a: True, "pkg": lambda a: a.get("origin") in ("verified", "snap"),
                "foreign": lambda a: a.get("origin") == "foreign", "modified": lambda a: a.get("origin") == "modified"}
        self.filter.set_counts({k: sum(map(fn, allp)) for k, fn in pick.items()})
        rows = [a for a in allp if pick[f](a)]
        out = []
        for a in rows:
            out.append([path_cell(a), origin_cell(a), Cell(", ".join(a.get("users") or []) or "—", mono=True),
                        fmt.fmt_dt(a["last"]) if a.get("last") else "—",
                        Cell(fmt.fmt_num(a.get("conns")) + (f" (■ {fmt.fmt_num(a['denied'])})" if a.get("denied") else ""),
                             right=True),
                        Cell(dests_text(a), mono=True, tip=dests_text(a, 5)), trust_cell(a)])
        self.table.set_rows(out, [a.get("path") for a in rows])

    def learn_rows(self) -> list[dict]:
        return [a for a in self.apps() if str(a.get("path") or "").startswith("/") and not a.get("rule")
                and a.get("origin") != "missing"]

    def render_learn(self) -> None:
        rows = self.learn_rows()
        out = []
        for a in rows:
            p = a["path"]
            self.learn_on.setdefault(p, True)
            self.learn_act.setdefault(p, "drop" if a.get("origin") == "modified" else "accept")
            on, act = self.learn_on[p], self.learn_act[p]
            out.append([Cell("☑" if on else "☐", color=COLORS["ok"] if on else COLORS["muted"]),
                        path_cell(a), origin_cell(a), Cell(fmt.fmt_num(a.get("conns")), right=True),
                        Cell(dests_text(a), mono=True),
                        Cell("● разрешить" if act == "accept" else "■ запретить",
                             color=COLORS["ok" if act == "accept" else "drop"])])
        self.learn.set_rows(out, [a["path"] for a in rows])
        n = sum(self.learn_on.get(a["path"], False) for a in rows)
        self.learn_count.setText(f"Отмечено: {n} из {len(rows)}")
        self.b_rules.setEnabled(self.allowed("mode") and n > 0)
        self.b_rules.setToolTip("" if self.allowed("mode") else self.denied_tip())

    def render_ex(self) -> None:
        ex = (self.data or {}).get("exceptions") or []
        self.ex.set_rows([[SCOPE_RU.get(e["scope"], e["scope"]), Cell(e["value"], mono=True),
                           Cell(ACTION_RU.get(e["action"], e["action"]),
                                color=COLORS[{"allow": "ok", "deny": "drop"}.get(e["action"], "ask")]),
                           e.get("who") or "", fmt.fmt_dt(e.get("created"))] for e in ex], [e["id"] for e in ex])

    def selected(self) -> dict | None:
        key = self.table.selected_key()
        return next((a for a in self.apps() if a.get("path") == key), None) if key else None

    def update_buttons(self) -> None:
        a = self.selected()
        admin = self.allowed("mode")
        real = bool(a and str(a.get("path") or "").startswith("/"))
        for b in (self.b_allow, self.b_deny, self.b_ask, self.b_group):
            b.setEnabled(admin and real)
            b.setToolTip("" if admin else self.denied_tip())
        self.b_forget.setEnabled(self.allowed("ops") and bool(a and a.get("decision_id")))
        self.b_exdel.setEnabled(admin and self.ex.selected_key() is not None)
        self.dec.btn.setEnabled(self.allowed("ops") and self.dec.selected_key() is not None)
        self.dec.btn.setToolTip("" if self.allowed("ops") else self.denied_tip())

    # ---------- действия ----------
    def toggle_cgroup(self) -> None:
        on = not (self.data or {}).get("cgroup")
        if confirm_cgroup(self, on):
            self.act(lambda: self.client.set_cgroup(on), "Фильтр программ " + ("включён" if on else "выключен"))

    def one(self, action: str) -> None:
        a = self.selected()
        if not a:
            return
        p = a["path"]
        self.act(lambda: self.client.app_trust("path", p, action), f"{os.path.basename(p)}: {ACTION_RU[action]}")

    def group(self) -> None:
        a = self.selected()
        if not a:
            return
        dlg = GroupDialog(self, a)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        scope, value, action = dlg.value()
        if scope == "user":
            if action == "ask":
                QMessageBox.information(self, "Решение для группы", "Для пользователя доступно только "
                                        "«разрешить» или «запретить».")
                return
            v = "accept" if action == "allow" else "drop"
            self.act(lambda: self.client.app_rules([{"user": value, "action": v}]),
                     f"Правило для пользователя {value} добавлено — подтвердите за 60 с")
            return
        self.act(lambda: self.client.app_trust(scope, value, action),
                 f"{SCOPE_RU[scope].capitalize()} {value}: {ACTION_RU[action]}")

    def forget(self) -> None:
        a = self.selected()
        if not a or not a.get("decision_id"):
            return
        did = a["decision_id"]
        if QMessageBox.question(self, "Забыть решение", "Забыть решение по запросу? Дальше действуют "
                                "происхождение, исключения и режим работы.") != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.forget(did), "Решение забыто")

    def dec_forget(self) -> None:
        self.forget_decision(self.dec.selected_key(), "Забыть решение", "Забыть решение оператора по программе? "
                             "Дальше действуют происхождение, исключения и режим работы.", "Решение забыто")

    def learn_click(self, row: int, col: int) -> None:
        if row >= len(self.learn.keys):
            return
        p = self.learn.keys[row]
        if col == 5:
            self.learn_act[p] = "drop" if self.learn_act.get(p) == "accept" else "accept"
        else:
            self.learn_on[p] = not self.learn_on.get(p, True)
        self.render_learn()

    def mark(self, on: bool) -> None:
        for a in self.learn_rows():
            self.learn_on[a["path"]] = on
        self.render_learn()

    def create_rules(self) -> None:
        items = [{"path": a["path"], "action": self.learn_act.get(a["path"], "accept")}
                 for a in self.learn_rows() if self.learn_on.get(a["path"], True)]
        if not items:
            return
        acc = sum(i["action"] == "accept" for i in items)
        if QMessageBox.question(self, "Создать правила", f"Создать правила для {len(items)} программ "
                                f"(разрешить — {acc}, запретить — {len(items) - acc})?\n\nСтроки «app path …» "
                                "добавятся в цепочку output; новую версию нужно подтвердить за 60 с, иначе она "
                                "откатится.") != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.app_rules(items), f"Создано правил: {len(items)} — подтвердите за 60 с")

    def ex_del(self) -> None:
        eid = self.ex.selected_key()
        if eid is None:
            return
        self.act(lambda: self.client.app_trust_del(eid), "Исключение удалено")

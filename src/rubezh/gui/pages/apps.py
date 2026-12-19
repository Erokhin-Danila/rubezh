"""Приложения (этап 20): программы этого компьютера, которые выходят в сеть, — одна таблица с названиями.

У каждой программы есть состояние: разрешена, запрещена, спросить, по режиму работы или ждёт решения. Кнопки для
выделенных строк записывают единое решение (POST /api/verdicts/many): «Запретить» заносит программу в чёрный список
и в правила, удаление решения снимает её везде. Путь к файлу виден в подсказке и в подробностях."""
from __future__ import annotations

import os

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QDialog, QGridLayout, QLineEdit, QMessageBox, QVBoxLayout

from .. import fmt, worker
from ..client import ApiError
from ..theme import COLORS
from ..widgets import Cell, DataTable, Segmented, button, card, clear_layout, hbox, label, set_variant
from .base import Page
from .settings import confirm_cgroup

# как режим работы обходится с незнакомыми программами (не из пакета, без решения)
MODE_APPS = {
    "learning": ("Обучение", "незнакомые программы пропускаются и записываются — потом им можно задать решение "
                             "в этой таблице"),
    "interactive": ("Интерактивный", "о незнакомой программе спрашивается оператор (раздел «Запросы», 120 с)"),
    "strict": ("Строгий", "незнакомые программы запрещены без вопросов"),
}
ORIGIN_COLOR = {"verified": "ok", "snap": "ok", "modified": "drop", "foreign": "ask"}
STATES = {"allow": ("● разрешена", "ok"), "deny": ("■ запрещена", "drop"), "ask": ("◆ спросить", "ask"),
          "mode": ("○ по режиму работы", "muted"), "pending": ("⏱ ждёт решения", "warn")}
FILTERS = [("all", "Все"), ("allow", "Разрешены"), ("deny", "Запрещены"), ("ask", "Спросить"),
           ("mode", "По режиму"), ("pending", "Ждут решения")]
ACTION_DONE = {"allow": "разрешены", "deny": "запрещены", "ask": "спросить", "mode": "по режиму работы"}
SCOPE_RU = {"path": "программа", "package": "пакет", "folder": "папка", "file": "файл (один раз)"}
ASK_TIP = "«Спросить» назначает только администратор"
NEED_CONFIRM = "нужно подтверждение:"          # так служба помечает в /api/verdicts/many запрет важной программы


def confirm_critical(parent, lines: list[str]) -> bool:
    """Диалог «Запретить важные программы?»: список «название — причина»; True — «Всё равно запретить»."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Warning)
    box.setWindowTitle("Запретить важные программы?")
    box.setText("Запрет может нарушить работу компьютера или самого межсетевого экрана:")
    box.setInformativeText("\n\n".join(f"• {ln}" for ln in lines))
    yes = box.addButton("Всё равно запретить", QMessageBox.ButtonRole.DestructiveRole)
    cancel = box.addButton("Отмена", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.exec()
    return box.clickedButton() is yes


def critical_line(name: str, why: str) -> str:
    """«название — причина»; причина службы уже начинается с названия программы — тогда без повтора."""
    return why if not name or why.lower().startswith(name.lower()) else f"{name} — {why}"


def state_cell(a: dict) -> Cell:
    """Состояние: значок и текст; решение по происхождению (нет записи) помечено «(из пакета)» / «(изменена)»."""
    text, col = STATES.get(a.get("state"), ("—", "muted"))
    if a.get("state_auto"):
        text += " (изменена)" if a.get("origin") == "modified" else " (из пакета)"
    v = a.get("verdict")
    tip = ""
    if v:
        tip = f"{v.get('who') or ''}, {fmt.fmt_dt(v.get('created'))}: " + SCOPE_RU.get(v.get("scope"), "") + f" {v.get('object')}"
    return Cell(text, color=COLORS[col], tip=tip)


def origin_cell(a: dict) -> Cell:
    text = a.get("origin_text") or "—"
    tip = text
    if a.get("pkg"):
        tip += f"\nпакет {a['pkg']}" + (f", версия {a['ver']}" if a.get("ver") else "")
    return Cell(("⚠ " if a.get("origin") == "modified" else "") + text,
                color=COLORS.get(ORIGIN_COLOR.get(a.get("origin"), "muted"), COLORS["muted"]), tip=tip)


def name_cell(a: dict) -> Cell:
    """Название — жирным; описание и путь — в подсказке."""
    tip = (a.get("desc") or "") + f"\n{a.get('path') or '?'}"
    if a.get("comm"):
        tip += f"\nкоманда: {a['comm']}"
    if a.get("first"):
        tip += f"\nвпервые: {fmt.fmt_dt(a['first'])}"
    name = a.get("name") or os.path.basename(str(a.get("path") or "")) or "?"
    if a.get("critical"):                     # важная программа: запрет спросит подтверждение
        return Cell("⚠ " + name, bold=True, tip=f"{tip.strip()}\n\n⚠ {a['critical']}")
    return Cell(name, bold=True, tip=tip.strip())


def dest_text(d: dict) -> str:
    if d.get("site"):
        return str(d["site"])
    host = f"[{d['dst']}]" if ":" in str(d["dst"]) else d["dst"]
    return f"{host}:{d['dport']}/{d['proto']}"


def dests_text(a: dict, n: int = 2) -> str:
    return ", ".join(dest_text(d) for d in (a.get("dests") or [])[:n]) or "—"


def app_text(a: dict) -> str:
    """Что ищется в поле поиска: название, описание, путь, пакет."""
    return " ".join(str(a.get(k) or "") for k in ("name", "desc", "path", "pkg", "comm")).lower()


class AddAppDialog(QDialog):
    """«Добавить программу…»: поиск по установленным программам и решение заранее — разрешить, запретить, спросить."""

    def __init__(self, parent, client, admin: bool):
        super().__init__(parent)
        self.client, self.items, self.choice = client, [], None
        self.setWindowTitle("Добавить программу")
        self.setMinimumSize(720, 460)
        lay = QVBoxLayout(self)
        lay.addWidget(label("Найдите установленную программу и задайте решение заранее — до её первого выхода "
                            "в сеть.", "small", wrap=True))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Название, путь или пакет")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _: self.load())
        lay.addWidget(self.search)
        self.table = DataTable(["Название", "Путь", "Пакет"], [200, None, 180], "Ничего не найдено.", mono=(1,))
        self.table.itemSelectionChanged.connect(self.update_buttons)
        lay.addWidget(self.table, 1)
        self.b_allow = button("Разрешить", "ok", on_click=lambda: self.pick("allow"))
        self.b_deny = button("Запретить", "drop", on_click=lambda: self.pick("deny"))
        self.b_ask = button("Спросить", on_click=lambda: self.pick("ask"))
        self.b_ask.setToolTip("" if admin else ASK_TIP)
        self.admin = admin
        self.b_cancel = button("Отмена", on_click=self.reject)
        lay.addLayout(hbox(None, self.b_allow, self.b_deny, self.b_ask, self.b_cancel))
        self.update_buttons()
        self.load()

    def load(self) -> None:
        q, c = self.search.text().strip(), self.client

        def ok(res):
            try:
                self.set_items(res.get("items") or [])
            except RuntimeError:                       # окно уже закрыто
                pass

        worker.call(lambda: c.apps_installed(q), ok)

    def set_items(self, items: list[dict]) -> None:
        self.items = items
        self.table.set_rows([[Cell(i.get("name") or "", bold=True, tip=i.get("desc") or ""),
                              Cell(i.get("path") or "", mono=True, tip=i.get("path") or ""), i.get("pkg") or "—"]
                             for i in items], [i["path"] for i in items])

    def selected(self) -> dict | None:
        key = self.table.selected_key()
        return next((i for i in self.items if i["path"] == key), None) if key else None

    def update_buttons(self) -> None:
        on = self.selected() is not None
        self.b_allow.setEnabled(on)
        self.b_deny.setEnabled(on)
        self.b_ask.setEnabled(on and self.admin)

    def pick(self, action: str) -> None:
        it = self.selected()
        if it is None:
            return
        self.choice = (action, it)
        self.accept()


class AppsPage(Page):
    title = "Приложения"

    def __init__(self, win):
        super().__init__(win)
        self.data: dict | None = None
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

        self.filter = Segmented(FILTERS)
        self.filter.changed.connect(lambda _: self.render())
        self.search = QLineEdit()
        self.search.setPlaceholderText("Название, путь или пакет")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(260)
        self.search.textChanged.connect(lambda _: self.render())
        self.b_add = button("Добавить программу…", on_click=self.add_app)
        lay.addLayout(hbox(self.search, self.b_add))                 # поиск — во всю ширину, фильтр — строкой ниже
        lay.addLayout(hbox(self.filter, None))

        self.table = DataTable(["Название", "Пакет", "Происхождение", "Состояние", "Последняя активность", "Куда"],
                               [190, 150, 190, 200, 140, None], "Программы ещё не выходили в сеть.", multi=True)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        box = card(QVBoxLayout(), margins=(0, 0, 0, 0), spacing=0)
        box.layout().addWidget(self.table)
        lay.addWidget(box, 1)
        self.sel_label = label("", "small")
        self.b_allow = button("Разрешить", "ok", on_click=lambda: self.apply("allow"))
        self.b_deny = button("Запретить", "drop", on_click=lambda: self.apply("deny"))
        self.b_ask = button("Спросить", on_click=lambda: self.apply("ask"))
        self.b_mode = button("По режиму работы", on_click=lambda: self.apply("mode"))
        lay.addLayout(hbox(self.sel_label, None, self.b_allow, self.b_deny, self.b_ask, self.b_mode))

        # подробности одной выбранной программы
        self.detail_box = card(QVBoxLayout(), spacing=6)
        self.detail_lay = QVBoxLayout()
        self.detail_lay.setSpacing(6)
        self.detail_box.layout().addLayout(self.detail_lay)
        self.detail_box.hide()
        self.detail_sig = None
        lay.addWidget(self.detail_box)
        self.render()

    def subtitle(self) -> str:
        return "Программы этого компьютера, которые выходят в сеть, и решения по ним"

    def refresh(self) -> None:
        self.load(self.client.apps, self.on_data)

    def on_data(self, res) -> None:
        self.data = res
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
            hint = ("Выключен — программы выходят в сеть без проверки, решения по программам не действуют. Учёт ведётся "
                    "опросом сокетов раз в 5 с (короткие соединения могут не попасть).")
        self.cg_hint.setText(hint)
        mod = d.get("modified") or 0
        self.alarm.setText(f"⚠ Изменённых программ из пакетов: {mod}. Их подключения запрещены, записи — в журнале "
                           "аудита. Проверьте систему (переустановите пакет: apt install --reinstall …)." if mod else "")
        self.alarm.setVisible(bool(mod))
        self.render_apps()
        self.update_buttons()

    def shown(self) -> list[dict]:
        q, f = self.search.text().strip().lower(), self.filter.value
        return [a for a in self.apps() if (f == "all" or a.get("state") == f) and (not q or q in app_text(a))]

    def render_apps(self) -> None:
        allp = self.apps()
        self.filter.set_counts({k: sum(k == "all" or a.get("state") == k for a in allp) for k, _ in FILTERS})
        rows = self.shown()
        out = [[name_cell(a), a.get("pkg") or "—", origin_cell(a), state_cell(a),
                Cell(fmt.fmt_dt(a["last"]) if a.get("last") else "—",
                     tip=fmt.ago(a["last"], self.client.now()) if a.get("last") else ""),
                Cell(dests_text(a), tip="\n".join(dest_text(d) for d in (a.get("dests") or [])[:8]))] for a in rows]
        self.table.set_empty("Нет программ по фильтру." if allp else "Программы ещё не выходили в сеть.")
        self.table.set_rows(out, [a.get("path") for a in rows])

    def selected_apps(self) -> list[dict]:
        keys = set(self.table.selected_keys())
        return [a for a in self.apps() if a.get("path") in keys]

    def update_buttons(self) -> None:
        sel = self.selected_apps()
        ok, admin = self.allowed("ops"), self.allowed("mode")
        n = len(sel)
        self.sel_label.setText(f"Выделено: {n}" if n else "Выделите программы в таблице (Ctrl, Shift — несколько)")
        tip = "" if ok else self.denied_tip()
        for b in (self.b_allow, self.b_deny, self.b_mode):
            b.setEnabled(ok and n > 0)
            b.setToolTip(tip)
        self.b_ask.setEnabled(admin and n > 0)
        self.b_ask.setToolTip("" if admin else ASK_TIP)
        self.b_add.setEnabled(ok)
        self.b_add.setToolTip(tip)
        self.update_detail(sel)

    def update_detail(self, sel: list[dict]) -> None:
        """Подробности при одной выбранной строке: путь, пакет, пользователи, куда подключалась, решение."""
        if len(sel) != 1:
            self.detail_sig = None
            self.detail_box.hide()
            return
        a = sel[0]
        sig = repr((a.get("path"), a.get("state"), a.get("verdict"), a.get("last"), a.get("prompt")))
        if sig == self.detail_sig and not self.detail_box.isHidden():
            return
        self.detail_sig = sig
        clear_layout(self.detail_lay)
        text, col = STATES.get(a.get("state"), ("—", "muted"))
        self.detail_lay.addWidget(label(a.get("name") or "?", "h3"))
        self.detail_lay.addWidget(label(text, "small", color=COLORS[col]))
        v = a.get("verdict")
        rows = [("Путь", a.get("path") or "—"),
                ("Пакет", (a.get("pkg") or "—") + (f", версия {a['ver']}" if a.get("ver") else "")),
                ("Происхождение", a.get("origin_text") or "—"),
                ("Пользователи", ", ".join(a.get("users") or []) or "—"),
                ("Куда подключалась", "\n".join(dest_text(d) + (f"  ({d['dst']}:{d['dport']})" if d.get("site") else "")
                                                for d in a.get("dests") or []) or "—")]
        if v:
            until = fmt.fmt_dt(v["expires"]) if v.get("expires") else "бессрочно"
            rows.append(("Решение", f"{v.get('who') or '—'}, {fmt.fmt_dt(v.get('created'))}; "
                                    f"{SCOPE_RU.get(v.get('scope'), v.get('scope'))} {v.get('object')}; "
                                    f"срок: {until}"))
        elif a.get("state_auto"):
            rows.append(("Решение", "по происхождению: " + ("файл изменён после установки — запрещена"
                                                           if a.get("origin") == "modified" else "из пакета — разрешена")))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(3)
        for n, (k, val) in enumerate(rows):
            grid.addWidget(label(k, "small"), n, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(label(val, mono=True, wrap=True, selectable=True), n, 1)
        grid.setColumnStretch(1, 1)
        self.detail_lay.addLayout(grid)
        if a.get("prompt"):
            self.detail_lay.addLayout(hbox(label(f"Ждёт решения: запрос №{a['prompt'].get('id')}", "small"),
                                           button("Открыть в «Запросах»", "primary",
                                                 on_click=lambda: self.win.show_section("requests")), None))
        self.detail_box.show()

    # ---------- действия ----------
    def toggle_cgroup(self) -> None:
        on = not (self.data or {}).get("cgroup")
        if confirm_cgroup(self, on):
            self.act(lambda: self.client.set_cgroup(on), "Фильтр программ " + ("включён" if on else "выключен"))

    def apply(self, action: str) -> None:
        """Решение для выделенных программ: POST /api/verdicts/many с областью «path»."""
        sel = [a for a in self.selected_apps() if str(a.get("path") or "").startswith("/")]
        if not sel:
            return
        items = [{"kind": "app", "scope": "path", "object": a["path"]} for a in sel]
        confirm = False
        if action == "deny":
            crit = [critical_line(a.get("name") or "", a["critical"]) for a in sel if a.get("critical")]
            if crit:                                      # интерпретатор или системный компонент — сначала спросить
                if not confirm_critical(self, crit):
                    return
                confirm = True
        self.send(action, items, confirm)

    def name_of(self, path: str) -> str:
        a = next((x for x in self.apps() if x.get("path") == path), None)
        return (a or {}).get("name") or os.path.basename(path)

    def send(self, action: str, items: list[dict], confirm: bool = False) -> None:
        def retry(lines: list[str], again: list[dict]) -> None:
            if confirm_critical(self, lines):
                self.send(action, again, True)

        def done(res):
            errs = (res or {}).get("errors") or []
            n = len((res or {}).get("done") or [])
            # служба не стала запрещать важные программы без подтверждения — спросим и повторим только их
            need = [e for e in errs if not confirm and str(e.get("error") or "").startswith(NEED_CONFIRM)]
            errs = [e for e in errs if e not in need]
            if errs:
                self.win.notify(f"Программ: {n}, ошибок: {len(errs)} — {errs[0].get('error') or 'ошибка'}",
                                "err" if not n else "ok")
            elif n or not need:
                self.win.notify(f"Программы — {ACTION_DONE[action]}: {n}", "ok")
            if need:
                objs = {e.get("object") for e in need}
                retry([critical_line(self.name_of(str(e.get("object"))), str(e["error"])[len(NEED_CONFIRM):].strip())
                       for e in need], [i for i in items if i["object"] in objs])

        def handle(e: Exception) -> bool:
            if isinstance(e, ApiError) and e.status == 409 and e.data.get("confirm") and not confirm:
                name = self.name_of(items[0]["object"]) if len(items) == 1 else ""
                retry([critical_line(name, str(e.data["confirm"]))], items)
                return True
            return False

        self.act(lambda: self.client.verdict_many(action, items, confirm=confirm), "", done, handle=handle)

    def add_app(self) -> None:
        dlg = AddAppDialog(self, self.client, self.allowed("mode"))
        if dlg.exec() != QDialog.DialogCode.Accepted or dlg.choice is None:
            return
        action, it = dlg.choice
        self.send(action, [{"kind": "app", "scope": "path", "object": it["path"]}])

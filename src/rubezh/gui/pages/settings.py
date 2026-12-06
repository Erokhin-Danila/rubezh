"""Настройки: режим работы, узел, экспорт в SIEM, интерфейсы, пользователи и журнал аудита."""
from __future__ import annotations

import os
import shutil

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (QCheckBox, QComboBox, QGridLayout, QHBoxLayout, QLineEdit, QMessageBox, QPushButton,
                             QVBoxLayout, QWidget)

from .. import fmt
from ..theme import COLORS
from ..widgets import Cell, DataTable, ModeCard, button, card, clear_layout, hbox, label, scrollable, set_variant
from .base import Page


class InfoGrid(QWidget):
    """Список «подпись — значение»; перерисовывается, только если данные изменились."""

    def __init__(self):
        super().__init__()
        self.grid = QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setHorizontalSpacing(16)
        self.grid.setVerticalSpacing(4)
        self.grid.setColumnStretch(1, 1)
        self.sig = None

    def set_rows(self, rows: list[tuple]) -> None:
        """rows: (подпись, значение[, цвет]); значение — моноширинное."""
        if rows == self.sig:
            return
        self.sig = rows
        clear_layout(self.grid)
        for n, row in enumerate(rows):
            k, v = row[0], row[1]
            self.grid.addWidget(label(k, "small"), n, 0, Qt.AlignmentFlag.AlignTop)
            self.grid.addWidget(label(str(v), mono=True, wrap=True, selectable=True,
                                      color=row[2] if len(row) > 2 else None), n, 1)


AUTOSTART_SRC = "/usr/share/rubezh/gui/rubezh-tray.desktop"
AUTOSTART_FILE = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
                              "autostart", "rubezh-tray.desktop")
AUTOSTART_TEXT = ("[Desktop Entry]\nType=Application\nName=Рубеж (значок и запросы)\nExec=rubezh-gui --tray\n"
                  "Icon=rubezh\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n")


def autostart_enabled(path: str = AUTOSTART_FILE) -> bool:
    return os.path.exists(path)


def set_autostart_file(on: bool, path: str = AUTOSTART_FILE, src: str = AUTOSTART_SRC) -> None:
    """Включить/выключить автозапуск значка: копия ярлыка из пакета (или встроенный текст) в ~/.config/autostart."""
    if on:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            shutil.copyfile(src, path)
        except OSError:
            with open(path, "w", encoding="utf-8") as f:
                f.write(AUTOSTART_TEXT)
    elif os.path.exists(path):
        os.unlink(path)


class SettingsPage(Page):
    title = "Настройки"

    def set_autostart(self, on: bool) -> None:
        try:
            set_autostart_file(on)
            self.win.notify("Значок будет запускаться при входе в систему" if on else "Автозапуск значка выключен", "ok")
        except OSError as e:
            QMessageBox.warning(self, "Рубеж", f"Не удалось изменить автозапуск: {e}")
            self.autostart.blockSignals(True)
            self.autostart.setChecked(autostart_enabled())
            self.autostart.blockSignals(False)

    def __init__(self, win):
        super().__init__(win)
        self.users: list[dict] | None = None
        self.audit: list[dict] = []
        body = QWidget()
        col = QVBoxLayout(body)
        col.setContentsMargins(28, 20, 28, 24)
        col.setSpacing(16)

        # режим и узел
        top = QHBoxLayout()
        top.setSpacing(16)
        mode_lay = QVBoxLayout()
        mode_lay.addWidget(label("Режим работы", "h2"))
        self.mode_buttons: dict[str, ModeCard] = {}
        for m in fmt.MODES:
            b = ModeCard(m)
            b.clicked.connect(lambda _=False, mid=m["id"]: self.win.set_mode(mid))
            mode_lay.addWidget(b)
            self.mode_buttons[m["id"]] = b
        self.mode_note = label("Менять режим может только администратор.", "small")
        mode_lay.addWidget(self.mode_note)
        top.addWidget(card(mode_lay, spacing=8), 1)
        node_lay = QVBoxLayout()
        node_lay.addWidget(label("Узел", "h2"))
        self.node = InfoGrid()
        node_lay.addWidget(self.node)
        node_lay.addStretch(1)
        top.addWidget(card(node_lay), 1)
        col.addLayout(top)

        # экспорт в SIEM
        exp = QVBoxLayout()
        exp.addWidget(label("Экспорт в SIEM", "h2"))
        exp.addWidget(label(
            "SIEM — внешняя система, которая собирает события безопасности со многих компьютеров (у нас — Wazuh). "
            "Если экспорт включён, каждое событие журнала (правила с «log», запросы) и каждое действие из аудита "
            "дополнительно записываются в файл для агента SIEM и отправляются по syslog. "
            "Если SIEM у вас не используется — оставьте выключенным: файл растёт на сотни записей в минуту.",
            "small", wrap=True))
        # заметная кнопка-переключатель (флажок на тёмной теме легко не заметить)
        self.export_sw = QPushButton()
        self.export_sw.setObjectName("toggle")
        self.export_sw.setCheckable(True)
        self.export_sw.toggled.connect(self.set_export)
        self.export_state = label("", "h2")
        exp.addLayout(hbox(self.export_state, None, self.export_sw))
        self.paint_export()
        self.export = InfoGrid()
        self.export_off = label("Приёмники не настроены — включать нечего.", "muted")
        exp.addWidget(self.export)
        exp.addWidget(self.export_off)
        exp.addWidget(label("Куда отправлять, задаёт администратор в /etc/rubezh/rubezhd.toml, раздел [export]: "
                            "файл JSON для агента Wazuh, syslog RFC 5424 (UDP / TCP / TLS), формат JSON или CEF.",
                            "small", wrap=True))
        col.addWidget(card(exp, spacing=8))

        # приложение: значок в трее при входе в систему (только для текущего пользователя ОС)
        app = QVBoxLayout()
        app.addWidget(label("Приложение", "h2"))
        self.autostart = QCheckBox("Запускать значок «Рубежа» в трее при входе в систему "
                                   "(всплывающие запросы «Разрешить / Запретить»)")
        self.autostart.setChecked(autostart_enabled())
        self.autostart.toggled.connect(self.set_autostart)
        app.addWidget(self.autostart)
        app.addWidget(label(f"Ярлык: {AUTOSTART_FILE}. Действует только для вашей учётной записи Ubuntu.",
                            "small", wrap=True))
        col.addWidget(card(app, spacing=8))

        # интерфейсы
        ifs = QVBoxLayout()
        ifs.addWidget(label("Сетевые интерфейсы", "h2"))
        ifs.addWidget(label("Где работают программы eBPF: фильтрация (tc) и ранний отсев в драйвере (XDP). "
                            "Только просмотр.", "small", wrap=True))
        self.ifs = DataTable(["Интерфейс", "Фильтрация (tc)", "Ранний отсев (XDP)"], [200, 200, None],
                             "Программы eBPF не подключены к интерфейсам.", mono=(0,))
        self.ifs.setMinimumHeight(150)
        ifs.addWidget(self.ifs)
        self.cgroup = label("", "small", wrap=True)
        ifs.addWidget(self.cgroup)
        col.addWidget(card(ifs, spacing=8))

        # пользователи
        usr = QVBoxLayout()
        usr.addWidget(label("Пользователи и роли", "h2"))
        self.users_box = QWidget()
        ub = QVBoxLayout(self.users_box)
        ub.setContentsMargins(0, 0, 0, 0)
        self.u_login, self.u_pass, self.u_role = QLineEdit(), QLineEdit(), QComboBox()
        self.u_pass.setEchoMode(QLineEdit.EchoMode.Password)
        for key in ("viewer", "operator", "admin"):
            self.u_role.addItem(fmt.ROLE[key], key)
        form = QHBoxLayout()
        form.setSpacing(10)
        for title, w in (("Имя пользователя", self.u_login), ("Пароль (не короче 8 символов)", self.u_pass),
                         ("Роль", self.u_role)):
            c = QVBoxLayout()
            c.setSpacing(3)
            c.addWidget(label(title, "small"))
            c.addWidget(w)
            form.addLayout(c, 1)
        c = QVBoxLayout()
        c.addWidget(label(" ", "small"))
        c.addWidget(button("+ Добавить", on_click=self.user_add))
        form.addLayout(c)
        ub.addLayout(form)
        self.users_table = DataTable(["Пользователь", "Роль", "Создан", "Состояние"], [220, 170, 160, None],
                                     "Пользователей нет.", mono=(0,))
        self.users_table.setMinimumHeight(170)
        self.users_table.itemSelectionChanged.connect(self.update_buttons)
        ub.addWidget(self.users_table)
        self.del_btn = button("Удалить", on_click=self.user_del)
        ub.addLayout(hbox(label("Выберите строку:", "small"), self.del_btn, None))
        usr.addWidget(self.users_box)
        self.users_note = label("Управление пользователями доступно только администратору.", "muted")
        usr.addWidget(self.users_note)
        usr.addWidget(label("Администратор — всё; оператор — решает запросы, ведёт чёрный список и разрывает "
                            "соединения; наблюдатель — только просмотр.", "small", wrap=True))
        col.addWidget(card(usr, spacing=8))

        # аудит
        aud = QVBoxLayout()
        aud.addWidget(label("Журнал аудита", "h2"))
        self.audit_table = DataTable(["Время", "Кто", "Действие", "Подробности"], [140, 130, 230, None],
                                     "Записей аудита нет.", mono=(1,))
        self.audit_table.setMinimumHeight(230)
        aud.addWidget(self.audit_table)
        col.addWidget(card(aud, spacing=8))

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(scrollable(body))
        self.render_status()
        self.render_lists()

    def subtitle(self) -> str:
        return "Режим работы, интерфейсы, узел и пользователи"

    def refresh(self) -> None:
        c, admin = self.client, self.allowed("users")
        self.load(lambda: (c.audit(100), c.users() if admin else None), self.on_data)

    def on_data(self, res) -> None:
        audit, users = res
        self.audit = audit.get("audit") or []
        self.users = users.get("users") or [] if users else None
        self.render_lists()

    def on_status(self) -> None:
        self.render_status()

    # ---------- отрисовка ----------
    def render_status(self) -> None:
        st = self.win.status or {}
        can_mode = self.allowed("mode")
        for mid, b in self.mode_buttons.items():
            b.setChecked(st.get("mode") == mid)
            b.setEnabled(can_mode)
            b.setToolTip("" if can_mode else self.denied_tip())
        self.mode_note.setVisible(not can_mode)
        self.node.set_rows([("Имя узла", st.get("host") or "—"), ("Адреса", "\n".join(st.get("addrs") or []) or "—"),
                            ("Версия правил", f"v{st.get('version')}"),
                            ("Ждущих запросов", fmt.fmt_num(st.get("prompts")))])
        ex = st.get("export")
        self.export.setVisible(bool(ex))
        self.export_off.setVisible(not ex)
        can = bool(ex) and self.allowed("mode")
        self.export_sw.blockSignals(True)
        self.export_sw.setChecked(bool(ex and ex.get("enabled", True)))
        self.export_sw.blockSignals(False)
        self.paint_export()
        self.export_sw.setEnabled(can)
        self.export_sw.setToolTip("" if can else ("Приёмники не настроены" if not ex else self.denied_tip()))
        if ex:
            bad = COLORS["drop"]
            self.export.set_rows([("Приёмники", "\n".join(ex.get("sinks") or [])), ("Отправлено", fmt.fmt_num(ex.get("sent"))),
                                  ("В очереди", fmt.fmt_num(ex.get("queued"))),
                                  ("Отброшено", fmt.fmt_num(ex.get("dropped")), bad if ex.get("dropped") else None),
                                  ("Ошибки", fmt.fmt_num(ex.get("errors")) + (f"  {ex.get('last_error')}"
                                                                              if ex.get("errors") else ""),
                                   bad if ex.get("errors") else None)])
        names = lambda a: [fmt.item_name(x) for x in (a or [])]                     # noqa: E731
        xdp, tc, cg = names(st.get("xdp")), names(st.get("tc")), names(st.get("cgroup"))
        on = lambda b: Cell("● включено", color=COLORS["ok"]) if b else Cell("○ выключено", color=COLORS["muted"])  # noqa: E731
        self.ifs.set_rows([[n, on(n in tc), on(n in xdp)] for n in dict.fromkeys(xdp + tc)])
        self.cgroup.setText("Программы cgroup (фильтр исходящих соединений по программам): "
                            + (", ".join(cg) if cg else "не подключены"))
        self.update_buttons()

    def render_lists(self) -> None:
        admin = self.allowed("users")
        self.users_box.setVisible(admin)
        self.users_note.setVisible(not admin)
        now = self.client.now()
        rows = []
        for u in self.users or []:
            locked = u.get("locked_until") and u["locked_until"] > now
            me = u["login"] == self.win.me["login"]
            rows.append([Cell(u["login"] + ("  (это вы)" if me else ""), mono=True), fmt.ROLE.get(u["role"], u["role"]),
                         fmt.fmt_dt(u.get("created")),
                         Cell(f"■ заблокирован до {fmt.fmt_dt(u['locked_until'])}", color=COLORS["drop"]) if locked
                         else Cell("активен", color=COLORS["muted"])])
        self.users_table.set_rows(rows, [u["login"] for u in self.users or []])
        self.audit_table.set_rows(
            [[Cell(fmt.fmt_dt(a.get("ts")), color=COLORS["muted"], mono=True), a.get("who") or "", a.get("action") or "",
              Cell(str(a.get("details") or ""), mono=True)]
             for a in sorted(self.audit, key=lambda a: -(a.get("id") or 0))])
        self.update_buttons()

    def update_buttons(self) -> None:
        key = self.users_table.selected_key()
        self.del_btn.setEnabled(key is not None and key != self.win.me["login"])
        self.del_btn.setToolTip("Нельзя удалить собственную учётную запись" if key == self.win.me["login"] else "")

    # ---------- экспорт в SIEM (этап 14) ----------
    def paint_export(self) -> None:
        """Надпись и вид кнопки по текущему положению переключателя."""
        on = self.export_sw.isChecked()
        self.export_sw.setText("Выключить экспорт в SIEM" if on else "Включить экспорт в SIEM")
        set_variant(self.export_sw, "drop" if on else "primary")
        self.export_state.setText("● Экспорт включён" if on else "○ Экспорт выключен")
        self.export_state.setStyleSheet(f"color: {COLORS['ok'] if on else COLORS['muted']};")

    def set_export(self, on: bool) -> None:
        self.paint_export()

        def back():
            self.export_sw.blockSignals(True)
            self.export_sw.setChecked(not on)
            self.export_sw.blockSignals(False)
            self.paint_export()
        self.act(lambda: self.client.set_export(on), "Экспорт в SIEM включён" if on else "Экспорт в SIEM выключен",
                 failed=back)

    # ---------- пользователи ----------
    def user_add(self) -> None:
        login, password, role = self.u_login.text().strip(), self.u_pass.text(), self.u_role.currentData()
        if not login or not password:
            self.win.notify("Укажите имя пользователя и пароль", "err")
            return

        def done(_):
            self.u_login.clear()
            self.u_pass.clear()
            self.refresh()

        self.act(lambda: self.client.useradd(login, password, role), f"Пользователь «{login}» создан", done)

    def user_del(self) -> None:
        login = self.users_table.selected_key()
        if login is None or login == self.win.me["login"]:
            return
        if QMessageBox.question(self, "Удалить пользователя", f"Удалить пользователя «{login}»?") \
                != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.userdel(login), "Пользователь удалён", lambda _: self.refresh())

"""Настройки: режим работы, узел, экспорт в SIEM, интерфейсы, пользователи и журнал аудита."""
from __future__ import annotations

import ipaddress
import os
import shutil

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (QCheckBox, QComboBox, QGridLayout, QHBoxLayout, QLineEdit, QMessageBox, QPushButton,
                             QVBoxLayout, QWidget)

from .. import fmt
from ..client import ApiError
from ..theme import COLORS
from ..widgets import Cell, DataTable, ModeCard, button, card, clear_layout, hbox, label, scrollable, set_variant
from .base import Page


def confirm_cgroup(parent, on: bool) -> bool:
    """Выключение фильтра программ — с подтверждением (общий диалог для «Настроек» и «Приложений»)."""
    if on:
        return True
    return QMessageBox.question(
        parent, "Выключить фильтр программ",
        "Выключить фильтр программ (cgroup)?\n\nПравила «app …» и доверие к пакетам перестанут действовать: "
        "любая программа сможет подключаться к сети, если её не остановят остальные правила output. "
        "Учёт программ продолжится опросом сокетов.") == QMessageBox.StandardButton.Yes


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


MODE_RU = {"driver": "в драйвере", "generic": "общий", "offload": "в карте"}
TM_INPUT = [("blacklist", "адрес источника — в чёрный список"), ("port", "только порт")]
TM_TTL = [("24 часа", 86400), ("7 дней", 604800), ("бессрочно", 0)]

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
        self.timeout: dict | None = None
        self.xdp_rows: dict[str, dict] = {}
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
                                   "(в подсказке — число запросов, ожидающих решения)")
        self.autostart.setChecked(autostart_enabled())
        self.autostart.toggled.connect(self.set_autostart)
        app.addWidget(self.autostart)
        app.addWidget(label(f"Ярлык: {AUTOSTART_FILE}. Действует только для вашей учётной записи Ubuntu.",
                            "small", wrap=True))
        col.addWidget(card(app, spacing=8))

        # нет решения за 120 с: автоблокировка запросов (этап 20)
        tm = QVBoxLayout()
        self.tm_title = label("Нет решения за 120 с", "h2")
        tm.addWidget(self.tm_title)
        tm.addWidget(label("Запрос ждёт решения оператора 120 с. Если решения нет, служба блокирует сама — "
                           "иначе соединение зависло бы навсегда. Запрос и результат видны в «Запросах».",
                           "small", wrap=True))
        self.tm_input, self.tm_ttl = QComboBox(), QComboBox()
        for key, text in TM_INPUT:
            self.tm_input.addItem(text, key)
        for text, sec in TM_TTL:
            self.tm_ttl.addItem(text, sec)
        self.tm_input.activated.connect(lambda _: self.tm_save(input=self.tm_input.currentData()))
        self.tm_ttl.activated.connect(lambda _: self.tm_save(ttl=self.tm_ttl.currentData()))
        form = QHBoxLayout()
        form.setSpacing(10)
        for title, w in (("Действие для входящих соединений", self.tm_input), ("Срок автоблокировки", self.tm_ttl)):
            c = QVBoxLayout()
            c.setSpacing(3)
            c.addWidget(label(title, "small"))
            c.addWidget(w)
            form.addLayout(c, 1)
        tm.addLayout(form)
        tm.addWidget(label("Программа без решения запрещается (по пути к файлу).", "small"))
        tm.addWidget(label("Никогда не блокировать автоматически", "h3"))
        tm.addWidget(label("Злоумышленник может прислать пакет с подделанным адресом — например, адресом "
                           "администратора, — и без ответа заблокировался бы сам администратор. Для адресов из этого "
                           "списка по истечении 120 с запрещается только порт, а в журнал аудита пишется "
                           "предупреждение.", "small", wrap=True))
        self.tm_protect = DataTable(["Свои адреса и подсети"], [None], "Своих адресов нет.", mono=(0,))
        self.tm_protect.setMinimumHeight(110)
        self.tm_protect.setMaximumHeight(150)
        self.tm_protect.itemSelectionChanged.connect(self.update_tm_buttons)
        tm.addWidget(self.tm_protect)
        self.tm_net = QLineEdit()
        self.tm_net.setPlaceholderText("192.0.2.10 или 192.0.2.0/24")
        self.tm_net.returnPressed.connect(self.tm_add)
        self.tm_add_btn = button("Добавить", "primary", on_click=self.tm_add)
        self.tm_del_btn = button("Удалить", on_click=self.tm_del)
        tm.addLayout(hbox(self.tm_net, self.tm_add_btn, self.tm_del_btn))
        self.tm_auto = QCheckBox("Автоматически: адреса входа администраторов и своя подсеть (LAN)")
        self.tm_auto.clicked.connect(lambda on: self.tm_save(protect_auto=bool(on)))
        tm.addWidget(self.tm_auto)
        self.tm_auto_list = label("", "small", mono=True, wrap=True)
        self.tm_auto_list.setContentsMargins(26, 0, 0, 0)
        tm.addWidget(self.tm_auto_list)
        self.tm_note = label("Менять эти настройки может только администратор.", "small")
        tm.addWidget(self.tm_note)
        col.addWidget(card(tm, spacing=8))

        # интерфейсы
        ifs = QVBoxLayout()
        ifs.addWidget(label("Сетевые интерфейсы", "h2"))
        ifs.addWidget(label(
            "Где работают программы eBPF. Фильтрация (tc) — правила, таблица соединений, журнал. "
            "Ранний отсев (XDP) — первый рубеж: ещё до обработки пакета ядром отбрасывает адреса из чёрного "
            "списка, битые пакеты и SYN-флуд. Режим «в драйвере» — быстрый (серверные и виртуальные карты), "
            "«общий» — Wi-Fi и простые карты: защищает так же, но без выигрыша в скорости. "
            "Обычно ранний отсев включают на интерфейсе, который смотрит в интернет.", "small", wrap=True))
        self.ifs = DataTable(["Интерфейс", "Фильтрация (tc)", "Ранний отсев (XDP)"], [200, 200, None],
                             "Программы eBPF не подключены к интерфейсам.", mono=(0,))
        self.ifs.setMinimumHeight(150)
        self.ifs.itemSelectionChanged.connect(self.update_xdp_btn)
        ifs.addWidget(self.ifs)
        self.xdp_btn = button("Включить ранний отсев", on_click=self.toggle_xdp)
        self.xdp_hint = label("Выберите интерфейс:", "small")
        ifs.addLayout(hbox(self.xdp_hint, self.xdp_btn, None))
        self.early = label("", "small", wrap=True)
        ifs.addWidget(self.early)
        col.addWidget(card(ifs, spacing=8))

        # фильтр программ (cgroup, этап 17)
        cgl = QVBoxLayout()
        cgl.addWidget(label("Фильтр программ (cgroup)", "h2"))
        cgl.addWidget(label(
            "Перехватывает каждую попытку программы этого компьютера подключиться к сети (connect / sendmsg) — "
            "ещё до того, как создан первый пакет. Нужен для правил «app …», доверия к пакетам и точного учёта "
            "в разделе «Приложения». Выключен — правила по программам не действуют, а учёт ведётся опросом "
            "сокетов раз в 5 с. Выбор сохраняется и действует после перезапуска службы.", "small", wrap=True))
        self.cgroup = label("", "h2")
        self.cg_btn = button("Включить фильтр программ", on_click=self.toggle_cgroup)
        cgl.addLayout(hbox(self.cgroup, None, self.cg_btn))
        col.addWidget(card(cgl, spacing=8))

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

        def fetch():
            try:
                tm = c.timeout_get()
            except ApiError:
                tm = None
            return c.audit(100), c.users() if admin else None, tm

        self.load(fetch, self.on_data)

    def on_data(self, res) -> None:
        audit, users, tm = res
        self.audit = audit.get("audit") or []
        self.users = users.get("users") or [] if users else None
        if tm is not None:
            self.timeout = tm
        self.render_lists()
        self.render_timeout()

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
        early = st.get("early")
        if early:       # служба этапа 15: список интерфейсов с режимом XDP
            self.xdp_rows = {i["name"]: i for i in early.get("ifaces") or []}
            names = list(self.xdp_rows)
            for n in dict.fromkeys(xdp + tc):
                if n not in self.xdp_rows:
                    names.append(n)
                    self.xdp_rows[n] = {"name": n, "on": n in xdp, "mode": None}

            def xcell(i):
                if not i["on"]:
                    return on(False)
                m = MODE_RU.get(i.get("mode") or "")
                return Cell("● включено" + (f" · {m}" if m else ""), color=COLORS["ok"])
            self.ifs.set_rows([[n, on(n in tc), xcell(self.xdp_rows[n])] for n in names], names)
            rate, burst = early.get("syn_rate") or 0, early.get("syn_burst") or 0
            self.early.setText(
                "Ранний отсев отбрасывает: адреса из чёрного списка — всегда; битые пакеты — "
                + ("да" if early.get("drop_bad", True) else "нет") + "; SYN-флуд — "
                + (f"больше {rate} SYN/с с одного адреса (запас {burst})" if rate else
                   "предел не задан (задаётся в правилах, цепочка с hook ingress)") + ".")
        else:
            self.xdp_rows = {}
            names = list(dict.fromkeys(xdp + tc))
            self.ifs.set_rows([[n, on(n in tc), on(n in xdp)] for n in names], names)
            self.early.setText("")
        self.update_xdp_btn()
        self.cg_on = bool(cg)
        self.cgroup.setText("● Фильтр программ включён" if cg else "○ Фильтр программ выключен")
        self.cgroup.setStyleSheet(f"color: {COLORS['ok'] if cg else COLORS['muted']};")
        self.cg_btn.setText("Выключить фильтр программ" if cg else "Включить фильтр программ")
        set_variant(self.cg_btn, "drop" if cg else "primary")
        admin = self.allowed("mode")
        self.cg_btn.setEnabled(admin)
        self.cg_btn.setToolTip("" if admin else self.denied_tip())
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

    # ---------- нет решения за 120 с (этап 20) ----------
    def render_timeout(self) -> None:
        tm, admin = self.timeout or {}, self.allowed("mode")
        sec = int(tm.get("prompt_ttl") or 120)
        self.tm_title.setText(f"Нет решения за {sec} с")
        for combo, key in ((self.tm_input, tm.get("input")), (self.tm_ttl, tm.get("ttl"))):
            if key is None:
                continue
            i = combo.findData(key)
            if i < 0 and combo is self.tm_ttl:                         # срок, которого нет в списке (из командной строки)
                combo.addItem(fmt.fmt_dur(key), key)
                i = combo.findData(key)
            combo.blockSignals(True)
            combo.setCurrentIndex(max(0, i))
            combo.blockSignals(False)
        protect = tm.get("protect") or []
        self.tm_protect.set_rows([[Cell(n, mono=True)] for n in protect], list(protect))
        self.tm_auto.blockSignals(True)
        self.tm_auto.setChecked(bool(tm.get("protect_auto")))
        self.tm_auto.blockSignals(False)
        auto = tm.get("auto") or []
        self.tm_auto_list.setText("\n".join(f"{a['net']} — {a['why']}" for a in auto) if auto else
                                  "автоматических адресов пока нет")
        self.tm_auto_list.setVisible(bool(tm.get("protect_auto")) or bool(auto))
        self.tm_note.setVisible(not admin)
        self.update_tm_buttons()

    def update_tm_buttons(self) -> None:
        admin = self.allowed("mode")
        tip = "" if admin else self.denied_tip()
        for w in (self.tm_input, self.tm_ttl, self.tm_net, self.tm_add_btn, self.tm_auto):
            w.setEnabled(admin and self.timeout is not None)
            w.setToolTip(tip)
        self.tm_del_btn.setEnabled(admin and self.tm_protect.selected_key() is not None)
        self.tm_del_btn.setToolTip(tip)

    def tm_save(self, **fields) -> None:
        def back(_=None):
            self.render_timeout()
        self.act(lambda: self.client.timeout_set(**fields), "Настройка сохранена",
                 lambda res: (self.timeout.update(res) if self.timeout is not None and res else None), failed=back)

    def tm_add(self) -> None:
        text = self.tm_net.text().strip()
        try:
            net = str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            self.win.notify("Укажите адрес IPv4/IPv6 или подсеть, например 192.0.2.0/24", "err")
            return
        protect = list((self.timeout or {}).get("protect") or [])
        if net not in protect:
            protect.append(net)
        self.tm_net.clear()
        self.tm_save(protect=protect)

    def tm_del(self) -> None:
        key = self.tm_protect.selected_key()
        if key is None:
            return
        self.tm_save(protect=[n for n in (self.timeout or {}).get("protect") or [] if n != key])

    def update_buttons(self) -> None:
        key = self.users_table.selected_key()
        self.del_btn.setEnabled(key is not None and key != self.win.me["login"])
        self.del_btn.setToolTip("Нельзя удалить собственную учётную запись" if key == self.win.me["login"] else "")

    # ---------- ранний отсев XDP (этап 15) ----------
    def update_xdp_btn(self) -> None:
        key = self.ifs.selected_key()
        row = self.xdp_rows.get(key) if key else None
        on = bool(row and row["on"])
        self.xdp_btn.setText("Выключить ранний отсев" if on else "Включить ранний отсев")
        set_variant(self.xdp_btn, "drop" if on else "primary")
        admin = self.allowed("mode")
        self.xdp_btn.setEnabled(bool(row) and admin)
        self.xdp_btn.setToolTip("" if admin else self.denied_tip())
        self.xdp_hint.setText(f"Интерфейс {key}:" if row else "Выберите интерфейс:")

    def toggle_xdp(self) -> None:
        key = self.ifs.selected_key()
        row = self.xdp_rows.get(key) if key else None
        if not row:
            return
        on = not row["on"]
        if not on and QMessageBox.question(
                self, "Выключить ранний отсев",
                f"Выключить ранний отсев (XDP) на {key}?\n\nЗащита от SYN-флуда и битых пакетов на этом интерфейсе "
                "будет снята. Чёрный список продолжит действовать в основном фильтре (tc).") \
                != QMessageBox.StandardButton.Yes:
            return
        self.act(lambda: self.client.set_xdp(key, on),
                 f"Ранний отсев на {key} " + ("включён" if on else "выключен"))

    # ---------- фильтр программ (этап 17) ----------
    def toggle_cgroup(self) -> None:
        on = not getattr(self, "cg_on", False)
        if not confirm_cgroup(self, on):
            return
        self.act(lambda: self.client.set_cgroup(on), "Фильтр программ " + ("включён" if on else "выключен"))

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

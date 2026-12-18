"""Главное окно: слева меню из 9 разделов, сверху заголовок и пользователь, внизу строка состояния
(режим, версия правил, связь со службой). Открытый раздел обновляется раз в 3 с (Т3, Т5)."""
from __future__ import annotations

import sys
import time
import traceback

from PyQt6.QtCore import QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QMainWindow, QPushButton, QStackedWidget, QVBoxLayout,
                             QWidget)

from . import fmt, worker
from .client import ApiError
from .pages import apps, blacklist, connections, journal, overview, requests, rules, settings, sites
from .theme import COLORS, app_icon, draw_shield
from .widgets import button, label

REFRESH_MS = 3000
SECTIONS = [("overview", "Обзор", overview.OverviewPage), ("rules", "Правила", rules.RulesPage),
            ("connections", "Соединения", connections.ConnectionsPage), ("apps", "Приложения", apps.AppsPage),
            ("sites", "Сайты", sites.SitesPage), ("requests", "Запросы", requests.RequestsPage), ("blacklist", "Чёрный список", blacklist.BlacklistPage),
            ("journal", "Журнал", journal.JournalPage), ("settings", "Настройки", settings.SettingsPage)]


class Toast(QFrame):
    def __init__(self, parent: QWidget, text: str, kind: str):
        super().__init__(parent)
        self.setObjectName("toast")
        mark, color = {"err": ("■", COLORS["drop"]), "ok": ("●", COLORS["ok"])}.get(kind, ("◆", COLORS["ask"]))
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.addWidget(label(mark, color=color))
        msg = label(text, wrap=True)
        msg.setMaximumWidth(380)
        lay.addWidget(msg, 1)
        self.adjustSize()


class NavButton(QPushButton):
    """Пункт меню с необязательной плашкой-счётчиком справа."""

    def __init__(self, text: str):
        super().__init__()
        self.setObjectName("nav")
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 0, 10, 0)
        self.caption = QLabel(text)
        self.caption.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.badge = QLabel()
        self.badge.setObjectName("badge")
        self.badge.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.badge.hide()
        lay.addWidget(self.caption, 1)
        lay.addWidget(self.badge)
        self.toggled.connect(self._bold)

    def _bold(self, on: bool) -> None:
        f = self.caption.font()
        f.setWeight(QFont.Weight.DemiBold if on else QFont.Weight.Normal)
        self.caption.setFont(f)

    def set_badge(self, n: int) -> None:
        self.badge.setVisible(n > 0)
        self.badge.setText(str(n))


class MainWindow(QMainWindow):
    logout_requested = pyqtSignal()

    def __init__(self, client, me: dict, demo: bool = False):
        super().__init__()
        self.client, self.me, self.demo = client, me, demo
        self.role = me.get("role", "viewer")
        self.status: dict | None = None
        self.online = True
        self.hide_on_close = False
        self.toasts: list[tuple[QFrame, float]] = []
        self.recent: dict[str, float] = {}
        self._status_loading = False
        self._expired = False
        self.setWindowTitle("Рубеж")
        self.setWindowIcon(app_icon())
        self.resize(1280, 800)
        self.setMinimumSize(980, 620)

        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._build_sidebar())
        main = QVBoxLayout()
        main.setSpacing(0)
        main.addWidget(self._build_header())
        main.addWidget(self._build_pending_bar())
        self.stack = QStackedWidget()
        main.addWidget(self.stack, 1)
        outer.addLayout(main, 1)
        self._build_statusbar()

        self.pages = {}
        for key, title, cls in SECTIONS:
            page = cls(self)
            self.pages[key] = page
            self.stack.addWidget(page)
        self.current = "overview"
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_all)
        self.clock = QTimer(self)
        self.clock.timeout.connect(self._tick)
        self.show_section("overview")
        self.timer.start(REFRESH_MS)
        self.clock.start(1000)
        self.refresh_status()

    # ---------- каркас ----------
    def _build_sidebar(self) -> QFrame:
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(236)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(14, 20, 14, 16)
        lay.setSpacing(2)
        brand = QHBoxLayout()
        brand.setContentsMargins(8, 0, 8, 0)
        icon = QLabel()
        icon.setPixmap(draw_shield(32))
        brand.addWidget(icon)
        names = QVBoxLayout()
        names.setSpacing(0)
        names.addWidget(label("Рубеж", "big"))
        names.addWidget(label("межсетевой экран", "small"))
        brand.addLayout(names, 1)
        lay.addLayout(brand)
        lay.addSpacing(18)
        self.nav: dict[str, NavButton] = {}
        for key, title, _ in SECTIONS:
            b = NavButton(title)
            b.clicked.connect(lambda _=False, k=key: self.show_section(k))
            lay.addWidget(b)
            self.nav[key] = b
        lay.addStretch(1)
        sep = QFrame()
        sep.setObjectName("sep")
        lay.addWidget(sep)
        lay.addSpacing(12)
        self.side_mode = label("", "h3")
        self.side_mode_desc = label("", "small", wrap=True)
        self.side_host = label("", mono=True)
        self.side_addr = label("", "small", mono=True)
        for w in (self.side_mode, self.side_mode_desc, self.side_host, self.side_addr):
            w.setContentsMargins(8, 0, 8, 0)
            lay.addWidget(w)
        return side

    def _build_header(self) -> QFrame:
        head = QFrame()
        head.setObjectName("header")
        lay = QHBoxLayout(head)
        lay.setContentsMargins(28, 14, 28, 14)
        titles = QVBoxLayout()
        titles.setSpacing(0)
        self.title = label("", "h1")
        self.subtitle = label("", "muted")
        titles.addWidget(self.title)
        titles.addWidget(self.subtitle)
        lay.addLayout(titles, 1)
        if self.demo:
            tag = QLabel("ДЕМО")
            tag.setObjectName("demo-tag")
            tag.setToolTip("Демо-режим: данные встроенные, служба не нужна")
            lay.addWidget(tag)
            lay.addSpacing(10)
        avatar = QLabel(self.me["login"][:2].upper())
        avatar.setObjectName("avatar")
        avatar.setFixedSize(32, 32)
        avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(avatar)
        who = QVBoxLayout()
        who.setSpacing(0)
        who.addWidget(label(self.me["login"], mono=True))
        who.addWidget(label(fmt.ROLE.get(self.role, self.role), "small"))
        lay.addLayout(who)
        lay.addSpacing(8)
        lay.addWidget(button("Выйти", on_click=self.logout))
        return head

    def _build_pending_bar(self) -> QFrame:
        self.pending = QFrame()
        self.pending.setObjectName("pending")
        lay = QHBoxLayout(self.pending)
        lay.setContentsMargins(28, 8, 28, 8)
        lay.addWidget(label("!", "h2", color=COLORS["warn"]))
        self.pending_text = label("", wrap=True)
        lay.addWidget(self.pending_text, 1)
        self.btn_confirm = button("Подтвердить", "primary", on_click=self._confirm)
        self.btn_rollback = button("Откатить", on_click=self._rollback)
        lay.addWidget(self.btn_confirm)
        lay.addWidget(self.btn_rollback)
        self.pending.hide()
        return self.pending

    def _build_statusbar(self) -> None:
        sb = self.statusBar()
        sb.setSizeGripEnabled(False)
        self.sb_mode = QLabel("Режим: —")
        self.sb_version = QLabel("Правила: —")
        self.sb_link = QLabel()
        for w in (self.sb_mode, self.sb_version):
            sb.addWidget(w)
        sb.addPermanentWidget(self.sb_link)
        self._show_link()

    def _show_link(self) -> None:
        if self.online:
            self.sb_link.setText(f'<span style="color:{COLORS["ok"]}">●</span> связь со службой есть')
        else:
            self.sb_link.setText(f'<span style="color:{COLORS["drop"]}">■</span> нет связи со службой — '
                                 "переподключение…")

    # ---------- права ----------
    def can(self, perm: str) -> bool:
        return fmt.can(self.role, perm)

    # ---------- разделы ----------
    def show_section(self, key: str) -> None:
        self.current = key
        page = self.pages[key]
        self.stack.setCurrentWidget(page)
        for k, b in self.nav.items():
            b.setChecked(k == key)
        self.title.setText(page.title)
        self.subtitle.setText(page.subtitle())
        if self.status:
            page.on_status()                  # состояние службы пришло, пока раздел был закрыт
        page.refresh()

    def page(self):
        return self.pages[self.current]

    # ---------- данные ----------
    def refresh_status(self) -> None:
        if self._status_loading:
            return
        self._status_loading = True

        def ok(st):
            self._status_loading = False
            self.set_online(True)
            self.status = st
            self.update_chrome()

        def err(e):
            self._status_loading = False
            self.on_error(e)

        worker.call(self.client.status, ok, err)

    def refresh_all(self) -> None:
        self.refresh_status()
        self.page().refresh()

    def _tick(self) -> None:
        self._update_pending()
        tick = getattr(self.page(), "tick", None)
        if tick:
            tick()

    def set_online(self, ok: bool) -> None:
        if ok == self.online:
            return
        self.online = ok
        self._show_link()
        if ok:
            self.refresh_all()

    def on_error(self, e: Exception, show: bool = False) -> None:
        """Ошибка загрузки или действия. Обрыв связи — в строку состояния; 401 — повторный вход."""
        if isinstance(e, ApiError):
            if e.status == 401:
                self._session_expired()
            elif e.status == 0:
                self.set_online(False)
                if show:
                    self.notify(e.message, "err")
            else:
                self.set_online(True)
                self.notify(e.message, "err")
        else:                               # ошибка в самой программе: не прятать
            traceback.print_exception(type(e), e, e.__traceback__, file=sys.stderr)
            self.notify(f"Внутренняя ошибка: {e}", "err")

    def _session_expired(self) -> None:
        if self._expired:
            return
        self._expired = True
        self.notify("Сеанс завершён. Войдите снова.", "err")
        QTimer.singleShot(300, self.logout_requested.emit)

    def logout(self) -> None:
        worker.call(self.client.logout)
        self.logout_requested.emit()

    # ---------- оболочка по состоянию службы ----------
    def update_chrome(self) -> None:
        st = self.status or {}
        m = fmt.MODE.get(st.get("mode"))
        if m:
            self.sb_mode.setText(f"Режим: {m['label']}")
            self.side_mode.setText(f'<span style="color:{m["color"]}">{m["mark"]}</span> {m["label"]}')
            self.side_mode_desc.setText(m["short"])
        self.sb_version.setText(f"Правила: v{st.get('version')}" + (" (ждут подтверждения)"
                                                                    if st.get("status") == "pending" else ""))
        self.side_host.setText(st.get("host") or "—")
        self.side_addr.setText((st.get("addrs") or [""])[0])
        n = int(st.get("prompts") or 0)
        self.nav["requests"].set_badge(n if st.get("mode") != "strict" else 0)
        self._update_pending()
        self.subtitle.setText(self.page().subtitle())
        self.page().on_status()

    def _update_pending(self) -> None:
        st = self.status or {}
        if st.get("status") == "pending" and st.get("deadline"):
            left = max(0, int(st["deadline"] - self.client.now() + 0.999))
            self.pending_text.setText(
                f"<b>Правила ждут подтверждения: осталось {left} с.</b> Версия v{st.get('version')} применена "
                "временно. Если не подтвердить, фаервол сам вернёт прежнюю версию.")
            for b in (self.btn_confirm, self.btn_rollback):
                b.setEnabled(self.can("rules"))
                b.setToolTip("" if self.can("rules") else self.page().denied_tip())
            self.pending.show()
        else:
            self.pending.hide()

    def _confirm(self) -> None:
        self.page().act(self.client.confirm, "Правила подтверждены")

    def _rollback(self) -> None:
        self.page().act(self.client.rollback, "Выполнен откат правил")

    def set_mode(self, mode: str) -> None:
        if not self.status or self.status.get("mode") == mode:
            return
        self.page().act(lambda: self.client.set_mode(mode), f"Режим работы: «{fmt.MODE[mode]['label']}»")

    # ---------- сообщения ----------
    def notify(self, text: str, kind: str = "info") -> None:
        now = time.time()
        if self.recent.get(kind + text, 0) > now - 6:
            return
        self.recent[kind + text] = now
        t = Toast(self.centralWidget(), text, kind)
        self.toasts.append((t, now))
        t.show()
        self._layout_toasts()
        QTimer.singleShot(9000 if kind == "err" else 5000, lambda: self._drop_toast(t))

    def _drop_toast(self, t: QFrame) -> None:
        self.toasts = [(w, ts) for w, ts in self.toasts if w is not t]
        t.deleteLater()
        self._layout_toasts()

    def _layout_toasts(self) -> None:
        root = self.centralWidget()
        y = root.height() - 16
        for t, _ in reversed(self.toasts[-5:]):
            t.adjustSize()
            y -= t.height()
            t.move(root.width() - t.width() - 20, y)
            t.raise_()
            y -= 8

    def resizeEvent(self, e) -> None:
        super().resizeEvent(e)
        self._layout_toasts()

    def closeEvent(self, e) -> None:
        if self.hide_on_close:
            e.ignore()
            self.hide()
            return
        self.timer.stop()
        self.clock.stop()
        worker.wait_idle()
        e.accept()

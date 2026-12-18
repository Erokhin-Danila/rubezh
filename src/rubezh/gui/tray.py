"""Значок в трее: режим работы и число запросов, ожидающих решения.

Пока приложение запущено, раз в 2 с опрашивается /api/prompts; число запросов показывается в подсказке значка
(«Рубеж — ожидают решения: N»). Всплывающих окон и уведомлений на каждый запрос нет: запросы копятся в разделе
«Запросы» главного окна, где оператор разбирает их спокойно и сразу для нескольких адресов.
"""
from __future__ import annotations

from PyQt6.QtCore import QObject, QTimer, pyqtSignal
from PyQt6.QtGui import QActionGroup
from PyQt6.QtWidgets import QMenu, QSystemTrayIcon

from . import fmt, worker
from .client import ApiError
from .theme import app_icon

POLL_MS = 2000


class TrayService(QObject):
    open_requested = pyqtSignal()
    quit_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.client = None
        self.role = "viewer"
        self.mode = None
        self.pending = 0
        self.polling = False
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.tray: QSystemTrayIcon | None = None
        self.menu = QMenu()
        self.act_open = self.menu.addAction("Открыть")
        self.act_open.triggered.connect(self.open_requested)
        self.mode_menu = self.menu.addMenu("Режим: —")
        group = QActionGroup(self)
        self.mode_actions = {}
        for m in fmt.MODES:
            a = self.mode_menu.addAction(f"{m['mark']} {m['label']}")
            a.setCheckable(True)
            a.triggered.connect(lambda _=False, mid=m["id"]: self.set_mode(mid))
            group.addAction(a)
            self.mode_actions[m["id"]] = a
        self.menu.addSeparator()
        self.act_quit = self.menu.addAction("Выход")
        self.act_quit.triggered.connect(self.quit_requested)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(app_icon(), self)
            self.tray.setToolTip("Рубеж")
            self.tray.setContextMenu(self.menu)
            self.tray.activated.connect(self._activated)
            self.tray.show()
        self._update_menu()

    @property
    def available(self) -> bool:
        return self.tray is not None

    def notify(self, title: str, text: str) -> None:
        if self.tray:
            self.tray.showMessage(title, text, app_icon(), 8000)

    def _activated(self, reason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self.open_requested.emit()

    # ---------- сеанс ----------
    def attach(self, client, role: str) -> None:
        self.client, self.role = client, role
        self._update_menu()
        self.timer.start(POLL_MS)
        self.poll()

    def detach(self) -> None:
        self.timer.stop()
        self.client, self.mode, self.pending = None, None, 0
        if self.tray:
            self.tray.setToolTip("Рубеж")
        self._update_menu()

    def stop(self) -> None:
        self.detach()
        if self.tray:
            self.tray.hide()

    def _update_menu(self) -> None:
        m = fmt.MODE.get(self.mode)
        self.mode_menu.setTitle(f"Режим: {m['label']}" if m else "Режим: —")
        self.mode_menu.setEnabled(self.client is not None and fmt.can(self.role, "mode"))
        for mid, a in self.mode_actions.items():
            a.setChecked(mid == self.mode)
        self.act_open.setText("Открыть" if self.client else "Открыть (войти)")

    # ---------- опрос ----------
    def poll(self) -> None:
        if self.polling or self.client is None:
            return
        self.polling = True
        c = self.client

        def ok(res):
            self.polling = False
            if self.client is c:
                self.on_data(*res)

        def err(e):
            self.polling = False
            if isinstance(e, ApiError) and e.status == 401:
                self.timer.stop()                      # сеанс кончился; главное окно предложит войти снова

        worker.call(lambda: (c.prompts(), c.status()), ok, err)

    def on_data(self, prompts: dict, status: dict) -> None:
        self.mode = status.get("mode")
        self.pending = len(prompts.get("prompts") or [])
        if self.tray:
            self.tray.setToolTip("Рубеж" + (f" — ожидают решения: {self.pending}" if self.pending else ""))
        self._update_menu()

    # ---------- режим работы из меню ----------
    def set_mode(self, mode: str) -> None:
        c = self.client
        if c is None:
            return

        def ok(_):
            self.mode = mode
            self._update_menu()

        worker.call(lambda: c.set_mode(mode), ok, lambda e: self._update_menu())

"""Значок в трее и всплывающие запросы «Разрешить / Запретить» (Т4).

Пока приложение запущено, раз в 2 с опрашивается /api/prompts; на каждый новый запрос поверх всех
окон показывается немодальное окно с обратным отсчётом до ttl. Без системного трея (isSystemTrayAvailable()
ложно) значка нет, но окна запросов показываются всё равно.
"""
from __future__ import annotations

import time

from PyQt6.QtCore import QObject, QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QActionGroup, QGuiApplication
from PyQt6.QtWidgets import QDialog, QMenu, QSystemTrayIcon, QVBoxLayout

from . import fmt, worker
from .client import ApiError
from .theme import app_icon
from .widgets import PROMPT_BUTTONS_DIALOG, PromptCard, label

POLL_MS = 2000


class PromptDialog(QDialog):
    """Немодальное окно запроса: программа, PID, пользователь, направление, адрес, протокол, отсчёт до ttl."""

    decided = pyqtSignal(int, str, object, bool)      # id запроса, allow/deny, duration, в чёрный список

    def __init__(self, prompt: dict, ttl: float, now=time.time):
        super().__init__(None, Qt.WindowType.Dialog | Qt.WindowType.WindowStaysOnTopHint
                         | Qt.WindowType.WindowCloseButtonHint)
        self.prompt_id = int(prompt["id"])
        self.setWindowTitle("Рубеж — запрос соединения")
        self.setWindowIcon(app_icon())
        self.setModal(False)
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(8)
        self.card = PromptCard(prompt, ttl, PROMPT_BUTTONS_DIALOG, now)
        self.card.decided.connect(self.decided)
        lay.addWidget(self.card)
        self.error = label("", "error", wrap=True)
        self.error.hide()
        lay.addWidget(self.error)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(1000)

    def _tick(self) -> None:
        if self.card.tick() <= 0:                      # время вышло: сработала политика цепочки
            self.close()

    def show_error(self, text: str) -> None:
        self.card.set_busy(False)
        self.error.setText(text)
        self.error.show()


class TrayService(QObject):
    open_requested = pyqtSignal()
    quit_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.client = None
        self.role = "viewer"
        self.mode = None
        self.seen: set[int] = set()
        self.dialogs: dict[int, PromptDialog] = {}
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
        self.seen.clear()
        self._update_menu()
        self.timer.start(POLL_MS)
        self.poll()

    def detach(self) -> None:
        self.timer.stop()
        self.client, self.mode = None, None
        for d in list(self.dialogs.values()):
            d.close()
        self.dialogs.clear()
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
        ttl = float(prompts.get("ttl") or 120)
        pending = {int(p["id"]): p for p in prompts.get("prompts") or []}
        n = len(pending)
        if self.tray:
            self.tray.setToolTip("Рубеж" + (f" — ожидают решения: {n}" if n else ""))
        self._update_menu()
        for pid, d in list(self.dialogs.items()):      # решено в другом месте или истекло
            if pid not in pending:
                d.close()
        if not fmt.can(self.role, "ops") or self.mode == "strict":
            return
        for pid, p in pending.items():
            if pid not in self.seen:
                self.seen.add(pid)
                self.show_prompt(p, ttl)

    def show_prompt(self, p: dict, ttl: float) -> None:
        d = PromptDialog(p, ttl, self.client.now)
        d.decided.connect(lambda pid, action, duration, bl, dlg=d: self.decide(pid, action, duration, dlg, bl))
        d.finished.connect(lambda _=0, pid=d.prompt_id, dlg=d: self._closed(pid, dlg))
        self.dialogs[d.prompt_id] = d
        d.adjustSize()
        screen = QGuiApplication.primaryScreen()
        if screen:
            g, n = screen.availableGeometry(), len(self.dialogs) - 1
            d.move(g.right() - d.width() - 24 - 28 * n, g.top() + 48 + 28 * n)
        d.show()
        d.raise_()
        d.activateWindow()

    def _closed(self, pid: int, dlg: PromptDialog) -> None:
        if self.dialogs.get(pid) is dlg:
            del self.dialogs[pid]
        dlg.timer.stop()
        dlg.deleteLater()

    def decide(self, pid: int, action: str, duration, dlg: PromptDialog, blacklist: bool = False) -> None:
        c = self.client
        dlg.card.set_busy(True)

        def err(e):
            if isinstance(e, ApiError) and e.status == 400:
                dlg.close()                            # уже решён или истёк
            else:
                dlg.show_error(e.message if isinstance(e, ApiError) else str(e))

        worker.call(lambda: c.decide(pid, action, duration, blacklist), lambda _: dlg.close(), err)

    # ---------- режим работы из меню ----------
    def set_mode(self, mode: str) -> None:
        c = self.client
        if c is None:
            return

        def ok(_):
            self.mode = mode
            self._update_menu()

        worker.call(lambda: c.set_mode(mode), ok, lambda e: self._update_menu())

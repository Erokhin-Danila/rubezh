"""Окно входа: адрес службы, логин, пароль. Понятные сообщения для неверного пароля, блокировки (429),
обрыва связи и неизвестного или сменившегося сертификата (Т6)."""
from __future__ import annotations

import time

from PyQt6.QtCore import QTimer, Qt, pyqtSignal
from PyQt6.QtWidgets import QFormLayout, QLineEdit, QMessageBox, QVBoxLayout, QWidget

from . import worker
from .client import (DEFAULT_URL, ApiClient, ApiError, CertMismatch, CertUnknown, format_fingerprint, load_settings,
                     save_settings)
from .fmt import fmt_mmss
from .theme import app_icon, draw_shield
from .widgets import button, card, label


class LoginWindow(QWidget):
    logged_in = pyqtSignal(object, dict)               # клиент, {"login", "role"}

    def __init__(self, url: str | None = None, user: str | None = None, settings_path: str | None = None):
        super().__init__()
        self.settings_path = settings_path
        saved = load_settings(settings_path)
        self.setObjectName("root")
        self.setWindowTitle("Рубеж — вход")
        self.setWindowIcon(app_icon())
        self.setFixedWidth(500)
        self.busy = False
        self.lock_end = 0.0
        self.lock_timer = QTimer(self)
        self.lock_timer.timeout.connect(self._lock_tick)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(28, 28, 28, 28)
        icon = label()
        icon.setPixmap(draw_shield(56))
        icon.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        outer.addWidget(icon)
        title = label("Рубеж", "big")
        title.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        outer.addWidget(title)
        sub = label("Вход в панель управления межсетевым экраном", "muted")
        sub.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        outer.addWidget(sub)
        outer.addSpacing(8)

        form = QFormLayout()
        form.setVerticalSpacing(10)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        self.url = QLineEdit(url or saved.get("url") or DEFAULT_URL)
        self.user = QLineEdit(user or saved.get("user") or "")
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow(label("Адрес службы", "small"), self.url)
        form.addRow(label("Логин", "small"), self.user)
        form.addRow(label("Пароль", "small"), self.password)
        box = card(form, margins=(20, 18, 20, 18))
        outer.addWidget(box)
        self.error = label("", "error", wrap=True)
        self.error.hide()
        outer.addWidget(self.error)
        self.btn = button("Войти", "primary", on_click=self.submit)
        self.btn.setProperty("variant", "primary")
        outer.addWidget(self.btn)
        for e in (self.url, self.user, self.password):
            e.returnPressed.connect(self.submit)
        (self.password if self.user.text() else self.user).setFocus()

    # ---------- сообщения ----------
    def show_error(self, text: str) -> None:
        self.error.setText("■ " + text)
        self.error.show()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.btn.setEnabled(not busy and time.time() >= self.lock_end)
        self.btn.setText("Вход…" if busy else "Войти")

    # ---------- вход ----------
    def submit(self) -> None:
        if self.busy or time.time() < self.lock_end:
            return
        login, password = self.user.text().strip(), self.password.text()
        if not login or not password:
            self.show_error("Введите имя пользователя и пароль")
            return
        try:
            client = ApiClient(self.url.text().strip() or DEFAULT_URL, pin_store=self.settings_path)
        except ValueError as e:
            self.show_error(str(e))
            return
        self.error.hide()
        self._attempt(client, login, password)

    def _attempt(self, client: ApiClient, login: str, password: str) -> None:
        self._set_busy(True)

        def ok(me):
            self._set_busy(False)
            data = load_settings(self.settings_path)
            data.update(url=self.url.text().strip() or DEFAULT_URL, user=login)
            try:
                save_settings(data, self.settings_path)
            except OSError:
                pass
            self.password.clear()
            self.logged_in.emit(client, {"login": me.get("login", login), "role": me.get("role", "viewer")})

        def err(e):
            self._set_busy(False)
            self.on_error(e, client, login, password)

        worker.call(lambda: client.login(login, password), ok, err)

    def on_error(self, e: Exception, client: ApiClient, login: str, password: str) -> None:
        if isinstance(e, CertUnknown):
            fp = format_fingerprint(e.fingerprint)
            r = QMessageBox.question(
                self, "Новый сертификат службы",
                f"Служба {client.key} ещё не известна этому компьютеру.\n\nОтпечаток сертификата (SHA-256):\n{fp}\n\n"
                "Сверьте его с отпечатком на сервере. Доверять этому сертификату и запомнить его?")
            if r == QMessageBox.StandardButton.Yes:
                client.trust(e.fingerprint)
                self._attempt(client, login, password)
            else:
                self.show_error("Сертификат службы не подтверждён — подключение отменено")
        elif isinstance(e, CertMismatch):
            old = format_fingerprint(e.expected) if e.expected else "—"
            new = format_fingerprint(e.fingerprint) if e.fingerprint else "—"
            QMessageBox.critical(self, "Сертификат службы изменился",
                                 f"Сертификат службы {client.key} не совпадает с запомненным.\n\n"
                                 f"Было: {old}\nСтало: {new}\n\nВозможна подмена службы. Подключение отклонено. "
                                 "Если сертификат сменили намеренно, удалите запись об адресе в ~/.config/rubezh/gui.json.")
            self.show_error("Сертификат службы изменился — подключение отклонено")
        elif isinstance(e, ApiError) and e.status == 429:
            self.start_lock(e.retry_after or 900)
        elif isinstance(e, ApiError) and e.status == 401:
            self.show_error(e.message or "Неверное имя пользователя или пароль")
            self.password.clear()
            self.password.setFocus()
        elif isinstance(e, ApiError):
            self.show_error(e.message)
        else:
            self.show_error(f"Внутренняя ошибка: {e}")

    # ---------- блокировка после неудачных попыток ----------
    def start_lock(self, seconds: int) -> None:
        self.lock_end = time.time() + seconds
        self.btn.setEnabled(False)
        self.lock_timer.start(1000)
        self._lock_tick()

    def _lock_tick(self) -> None:
        left = int(self.lock_end - time.time() + 0.999)
        if left <= 0:
            self.lock_timer.stop()
            self.error.hide()
            self.btn.setEnabled(not self.busy)
            return
        self.show_error(f"Слишком много неудачных попыток. Повторите через {fmt_mmss(left)}.")

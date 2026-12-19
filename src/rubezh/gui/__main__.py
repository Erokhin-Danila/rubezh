"""Запуск: python3 -m rubezh.gui [--url URL] [--user LOGIN] [--demo] [--tray] [--screenshot DIR]."""
from __future__ import annotations

import argparse
import os
import sys
import time

from PyQt6.QtCore import QObject
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import QApplication

from . import worker
from .client import DEFAULT_URL
from .demo import DemoClient
from .login import LoginWindow
from .main import SECTIONS, MainWindow
from .theme import apply_theme, app_icon
from .tray import TrayService


class Controller(QObject):
    """Связывает окно входа, главное окно и значок в трее."""

    def __init__(self, args: argparse.Namespace):
        super().__init__()
        self.args = args
        self.win: MainWindow | None = None
        self.login: LoginWindow | None = None
        self.tray = TrayService(self)
        self.tray.open_requested.connect(self.open)
        self.tray.quit_requested.connect(self.quit)
        # со значком в трее закрытие окна не завершает программу: запросы продолжают приходить
        QApplication.setQuitOnLastWindowClosed(not self.tray.available)

    def start(self) -> None:
        hidden = self.args.tray and self.tray.available
        if self.args.demo:
            client = DemoClient(login=self.args.user or "dorlov")
            self.enter(client, client.login(self.args.user or "dorlov", ""), show=not hidden)
        elif env_login(self.args):
            client, me = env_login(self.args)
            self.enter(client, me, show=not hidden)
        elif not hidden:
            self.show_login()
        else:                                 # --tray без входа: только значок; «Открыть» в его меню — окно входа
            self.tray.tray.setToolTip("Рубеж — нажмите на значок, чтобы войти")   # этап 20: без всплывающих уведомлений

    def show_login(self) -> None:
        if self.login is None:
            self.login = LoginWindow(self.args.url, self.args.user)
            self.login.logged_in.connect(self.enter)
        self.login.show()
        self.login.raise_()
        self.login.activateWindow()

    def enter(self, client, me: dict, show: bool = True) -> None:
        if self.login:
            self.login.hide()
        self.win = MainWindow(client, me, demo=self.args.demo)
        self.win.hide_on_close = self.tray.available
        self.win.logout_requested.connect(self.on_logout)
        self.tray.attach(client, me["role"])
        if show:
            self.win.show()

    def open(self) -> None:
        if self.win:
            self.win.show()
            self.win.setWindowState(self.win.windowState() & ~Qt_Minimized)
            self.win.raise_()
            self.win.activateWindow()
        else:
            self.show_login()

    def on_logout(self) -> None:
        win, self.win = self.win, None
        self.tray.detach()
        if self.args.demo:
            self.quit()
            return
        self.show_login()                     # сначала окно входа: закрытие последнего окна завершило бы программу
        if win:
            win.hide_on_close = False
            win.close()
            win.deleteLater()

    def quit(self) -> None:
        self.tray.stop()
        if self.win:
            self.win.hide_on_close = False
            self.win.client.logout and worker.call(self.win.client.logout)
            self.win.close()
        worker.wait_idle(1500)
        QApplication.quit()


def Qt_Minimized_value():
    from PyQt6.QtCore import Qt
    return Qt.WindowState.WindowMinimized


Qt_Minimized = Qt_Minimized_value()


def wait(app: QApplication, ms: int, until=None) -> None:
    """Обработать события до истечения срока или пока until() не станет истинным."""
    end = time.time() + ms / 1000
    while time.time() < end and not (until and until()):
        app.processEvents()
        time.sleep(0.01)


_env_cache: dict = {}


def env_login(args) -> tuple | None:
    """Только для автоматических проверок на стенде (tests/deploy/11-gui.sh): вход без окна, если заданы
    --user и переменная RZ_GUI_PASSWORD. Пароль не сохраняется. → (клиент, {"login", "role"}) или None."""
    pw = os.environ.get("RZ_GUI_PASSWORD")
    if not (pw and args.user) or args.demo:
        return None
    if "r" not in _env_cache:
        from .client import ApiClient
        client = ApiClient(args.url or DEFAULT_URL)
        client.login(args.user, pw)
        me = client.me()
        _env_cache["r"] = (client, {"login": me.get("login", args.user), "role": me.get("role", "viewer")})
    return _env_cache["r"]


def make_screenshots(app: QApplication, out_dir: str, live: tuple | None = None) -> list[str]:
    """Служебный режим: каждый из 9 разделов → DIR/<раздел>.png, окно 1280×800. По умолчанию — демо-данные,
    с live=(клиент, me) — живые данные службы."""
    os.makedirs(out_dir, exist_ok=True)
    if live:
        client, me = live
        win = MainWindow(client, me, demo=False)
    else:
        client = DemoClient()
        win = MainWindow(client, client.login("dorlov", ""), demo=True)
    win.resize(1280, 800)
    win.show()
    files = []
    wait(app, 5000, lambda: win.status is not None)
    for key, _, _ in SECTIONS:
        win.show_section(key)
        wait(app, 5000, lambda: not win.page().loading)
        wait(app, 300)
        path = os.path.join(out_dir, f"{key}.png")
        if win.grab().save(path):
            files.append(path)
    win.close()
    worker.wait_idle()
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rubezh-gui", description="Настольное приложение «Рубеж»: управление "
                                 "межсетевым экраном через HTTPS API службы (без root)")
    ap.add_argument("--url", default=None, help=f"адрес службы (по умолчанию {DEFAULT_URL})")
    ap.add_argument("--user", help="логин для окна входа")
    ap.add_argument("--demo", action="store_true", help="демо-режим: встроенные данные, служба не нужна")
    ap.add_argument("--tray", action="store_true", help="стартовать свёрнутым в трей")
    ap.add_argument("--screenshot", metavar="DIR", help="служебное: снимки всех разделов и выход (демо-данные; с --user и "
                    "RZ_GUI_PASSWORD — живые данные службы)")
    args = ap.parse_args(argv)

    app = QApplication.instance() or QApplication([sys.argv[0]])
    app.setApplicationName("Рубеж")
    app.setApplicationDisplayName("Рубеж")
    QGuiApplication.setDesktopFileName("rubezh")
    app.setWindowIcon(app_icon())
    apply_theme(app)

    if args.screenshot:
        files = make_screenshots(app, args.screenshot, env_login(args))
        print("\n".join(files))
        return 0 if len(files) == len(SECTIONS) else 1
    ctl = Controller(args)
    ctl.start()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

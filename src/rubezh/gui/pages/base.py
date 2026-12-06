"""Основа раздела: загрузка данных в рабочем потоке, действия с сообщением об итоге, проверка прав."""
from __future__ import annotations

from PyQt6.QtWidgets import QWidget

from .. import worker
from ..fmt import ROLE, can


class Page(QWidget):
    title = ""

    def __init__(self, win):
        super().__init__()
        self.setObjectName("page")
        self.win = win
        self.loading = False

    # ---------- переопределяется в разделах ----------
    def subtitle(self) -> str:
        return ""

    def refresh(self) -> None:
        """Запустить загрузку данных раздела (вызывается при открытии и раз в 3 с)."""

    def on_status(self) -> None:
        """Состояние службы (win.status) обновилось."""

    # ---------- помощники ----------
    @property
    def client(self):
        return self.win.client

    def allowed(self, perm: str) -> bool:
        return can(self.win.role, perm)

    def denied_tip(self) -> str:
        return f"Недоступно для роли «{ROLE.get(self.win.role, self.win.role or '—')}»"

    def load(self, fn, on_ok) -> None:
        """Прочитать данные: fn() — в потоке, on_ok(результат) — в главном. Не больше одной загрузки сразу."""
        if self.loading:
            return
        self.loading = True

        def ok(res):
            self.loading = False
            self.win.set_online(True)
            on_ok(res)

        def err(e):
            self.loading = False
            self.win.on_error(e)

        worker.call(fn, ok, err)

    def act(self, fn, done: str = "", then=None, failed=None) -> None:
        """Действие оператора: fn() — в потоке; затем сообщение done, then(результат) и обновление окна.
        При ошибке — failed() и сообщение об ошибке."""
        def ok(res):
            self.win.set_online(True)
            if done:
                self.win.notify(done, "ok")
            if then:
                then(res)
            self.win.refresh_all()

        def err(e):
            if failed:
                failed()
            self.win.on_error(e, show=True)

        worker.call(fn, ok, err)

"""Вызовы клиента — в рабочих потоках (Т5): окно не ждёт сеть. Результат или ошибка
доставляются в главный поток сигналом (очередь событий Qt)."""
from __future__ import annotations

from PyQt6.QtCore import QObject, QRunnable, Qt, QThreadPool, pyqtSignal

_jobs: set = set()                    # пока задача не доставлена, держим её (иначе сборщик мусора)


class _Job(QObject):
    done = pyqtSignal(object, object)           # результат, исключение


class _Runner(QRunnable):
    def __init__(self, job: _Job, fn):
        super().__init__()
        self.job, self.fn = job, fn

    def run(self) -> None:
        try:
            res, err = self.fn(), None
        except Exception as e:                  # noqa: BLE001 — любая ошибка уходит в окно, а не в консоль
            res, err = None, e
        self.job.done.emit(res, err)


def call(fn, on_ok=None, on_err=None) -> None:
    """Выполнить fn() в потоке пула; в главном потоке вызвать on_ok(результат) или on_err(исключение).
    Вызывать из главного потока."""
    job = _Job()
    _jobs.add(job)

    def finish(res, err):
        _jobs.discard(job)
        job.deleteLater()
        if err is None:
            if on_ok:
                on_ok(res)
        elif on_err:
            on_err(err)

    job.done.connect(finish, Qt.ConnectionType.QueuedConnection)
    pool = QThreadPool.globalInstance()
    if pool.maxThreadCount() < 4:
        pool.setMaxThreadCount(4)
    pool.start(_Runner(job, fn))


def wait_idle(msec: int = 3000) -> None:
    """Дождаться рабочих потоков (закрытие окна, тесты)."""
    QThreadPool.globalInstance().waitForDone(msec)

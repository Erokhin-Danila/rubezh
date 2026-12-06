"""Этап 11 (П11.3, П11.4): настоящие окна rubezh-gui (offscreen) против службы на стенде rubezh-lab.

Запускается из tests/netns/11-gui.sh от имени обычного пользователя:
  QT_QPA_PLATFORM=offscreen RZ_GUI_PASSWORD=… python3 tests/netns/gui_live.py ЛОГИН КАТАЛОГ_СНИМКОВ
Действия выполняются кнопками и методами разделов (как при щелчках мышью), результат проверяется по API.
Код возврата: 0 — все проверки пройдены.
"""
import os
import subprocess
import sys
import threading
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from rubezh.gui import worker  # noqa: E402
from rubezh.gui.client import ApiClient  # noqa: E402
from rubezh.gui.main import MainWindow  # noqa: E402
from rubezh.gui.theme import apply_theme  # noqa: E402
from rubezh.gui.tray import TrayService  # noqa: E402

LOGIN, OUT = sys.argv[1], sys.argv[2]
FAIL = []
app = QApplication([sys.argv[0]])
apply_theme(app)
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)   # «Да» в подтверждениях


def ok(cond, text):
    print(("  ✔ " if cond else "  ✘ ") + text, flush=True)
    if not cond:
        FAIL.append(text)


def wait(sec, until=None):
    end = time.time() + sec
    while time.time() < end:
        app.processEvents()
        if until and until():
            return True
        time.sleep(0.02)
    return bool(until and until())


def wan(port, timeout=2):
    """HTTP из пространства имён wan к узлу (через sudo — сценарий даёт право только на эту команду)."""
    r = subprocess.run(["sudo", "-n", "ip", "netns", "exec", "wan", "curl", "-s", "-m", str(timeout), "-o", "/dev/null",
                        "-w", "%{http_code}", f"http://10.20.0.1:{port}/"], capture_output=True, text=True)
    return r.stdout.strip()


api = ApiClient()                          # 127.0.0.1 → доверие ровно /run/rubezh-web.pem
api.login(LOGIN, os.environ["RZ_GUI_PASSWORD"])
gui = ApiClient()
gui.login(LOGIN, os.environ["RZ_GUI_PASSWORD"])
me = gui.me()
ok(me["role"] == "admin", f"вход по HTTPS с проверкой сертификата /run/rubezh-web.pem, роль {me['role']}")
win = MainWindow(gui, {"login": me["login"], "role": me["role"]})
win.resize(1280, 800)
win.show()
ok(wait(10, lambda: win.status is not None), "окно получило состояние службы")

print("== П11.3: действия из приложения → служба и аудит")
win.show_section("settings")
wait(3, lambda: not win.page().loading)
QTest.mouseClick(win.page().mode_buttons["learning"], Qt.MouseButton.LeftButton)
ok(wait(10, lambda: (win.status or {}).get("mode") == "learning"), "режим «Обучение» кнопкой в «Настройках»")
QTest.mouseClick(win.page().mode_buttons["interactive"], Qt.MouseButton.LeftButton)
ok(wait(10, lambda: (win.status or {}).get("mode") == "interactive"), "режим «Интерактивный» обратно")

win.show_section("rules")
rp = win.page()
wait(5, lambda: not rp.loading and rp.editor.toPlainText().strip())
v0 = api.rules()["version"]
text = rp.editor.toPlainText().replace("tcp dport 2222 ct state new ask", "tcp dport 2222 ct state new ask\n\t\ttcp dport 2223 drop", 1)
rp.view.set_value("text", True)
rp.editor.setPlainText(text)
rp.comment.setText("из приложения rubezh-gui")
rp.confirm_sec.setValue(60)
rp.apply_btn.click()
ok(wait(10, lambda: api.rules()["status"] == "pending"), "«Применить» с подтверждением 60 с → версия ждёт подтверждения")
win._confirm()
ok(wait(10, lambda: api.rules()["status"] == "active" and api.rules()["version"] == v0 + 1),
   f"«Подтвердить» → версия v{v0 + 1} действует")
h = api.rules()["history"][0]
ok(h["author"] == LOGIN and h["comment"] == "из приложения rubezh-gui", "в истории версий автор и комментарий из приложения")

win.show_section("blacklist")
bp = win.page()
bp.net.setText("198.51.100.7")
bp.reason.setText("проверка этапа 11")
bp.add_btn.click()
ok(wait(10, lambda: any(i["net"].startswith("198.51.100.7") for i in api.blacklist()["items"])),
   "«Заблокировать» → адрес в чёрном списке ядра")
wait(4, lambda: bool(bp.items))
bp.act(lambda: gui.blacklist_del("198.51.100.7/32"), "снято")
ok(wait(10, lambda: not any(i["net"].startswith("198.51.100.7") for i in api.blacklist()["items"])),
   "удаление из чёрного списка")
ops = [a["action"] for a in api.audit(30)["audit"] if a["who"] == LOGIN]
for need in ("режим работы", "применение", "подтверждение", "чёрный список"):
    ok(any(need in o for o in ops), f"аудит: «{need}» от {LOGIN}")

print("== П11.4: правило ask — всплывающее окно, «Запретить»")
tray = TrayService()
tray.attach(gui, me["role"])
res = {}
th = threading.Thread(target=lambda: res.setdefault("first", wan(2222, 6)))
th.start()
ok(wait(15, lambda: bool(tray.dialogs)), "появилось окно «Рубеж — запрос соединения»")
if tray.dialogs:
    dlg = next(iter(tray.dialogs.values()))
    dlg.grab().save(os.path.join(OUT, "prompt.png"))
    texts = [b.text() for b in dlg.card.buttons]
    print("    кнопки:", " | ".join(texts))
    deny = next(b for b in dlg.card.buttons if "Запретить" in b.text())
    deny.click()
    ok(wait(10, lambda: not tray.dialogs), "«Запретить» нажата — окно закрылось")
th.join()
ok(res.get("first") == "000", "задержанное соединение wan → 2222 не прошло")
ok(wan(2222, 2) == "000", "повторное соединение запрещено решением")
dec = api.decisions()["decisions"]
ok(any(d.get("verdict") == "drop" and d.get("who") == LOGIN for d in dec),
   "решение «запретить» запомнено службой (раздел «Запросы»)")
win.show_section("requests")
wait(4, lambda: not win.page().loading)
wait(1)
win.grab().save(os.path.join(OUT, "requests-live.png"))
for d in dec:                                  # уборка: решение стенда забываем
    gui.forget(d["id"])

tray.stop()
win.hide_on_close = False
win.close()
worker.wait_idle(2000)
print("ИТОГ:", "все проверки пройдены" if not FAIL else f"ошибок: {len(FAIL)}")
sys.exit(1 if FAIL else 0)

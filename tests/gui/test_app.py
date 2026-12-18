"""Тесты окна настольного приложения (этап 11): QT_QPA_PLATFORM=offscreen, DemoClient вместо службы,
без root. Все 9 разделов открываются и показывают данные; очередь запросов; смена режима; обрыв связи."""
import os

os.environ["QT_QPA_PLATFORM"] = "offscreen"

import argparse
import sys

import pytest

pytest.importorskip("PyQt6")

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QImage
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QPlainTextEdit

from rubezh.gui import worker
from rubezh.gui.__main__ import Controller, main
from rubezh.gui.client import ApiClient, ApiError
from rubezh.gui.demo import DemoClient
from rubezh.gui.highlight import RulesHighlighter
from rubezh.gui.listing import parse_listing
from rubezh.gui.login import LoginWindow
from rubezh.gui.main import SECTIONS, MainWindow
from rubezh.gui.theme import COLORS, apply_theme
from rubezh.gui.tray import TrayService


@pytest.fixture(scope="session")
def app():
    a = QApplication.instance() or QApplication([])
    apply_theme(a)
    return a


@pytest.fixture(autouse=True)
def no_exceptions(app, monkeypatch):
    """Исключение в слоте PyQt6 обычно роняет процесс; здесь оно собирается и проваливает тест."""
    errors = []
    monkeypatch.setattr(sys, "excepthook", lambda t, v, tb: errors.append(v))
    yield
    worker.wait_idle()
    QTest.qWait(30)
    assert not errors, errors


def wait_until(cond, timeout=6000):
    waited = 0
    while not cond() and waited < timeout:
        QTest.qWait(20)
        waited += 20
    assert cond(), "не дождались условия"


def open_window(role="admin", client=None):
    client = client or DemoClient(role=role)
    win = MainWindow(client, client.login("dorlov", ""), demo=True)
    win.resize(1280, 800)
    win.show()
    wait_until(lambda: win.status is not None)
    return win


def close(win):
    win.close()
    worker.wait_idle()


def open_section(win, key):
    win.show_section(key)
    wait_until(lambda: not win.page().loading)
    QTest.qWait(50)
    return win.page()


def test_all_sections_load_demo_data(app):
    win = open_window()
    tables = {"overview": "events", "rules": "rules_table", "connections": "table", "apps": "table", "sites": "table",
              "requests": "table", "blacklist": "table", "journal": "table", "settings": "users_table"}
    assert [k for k, _, _ in SECTIONS] == list(tables)
    for key, attr in tables.items():
        page = open_section(win, key)
        assert win.title.text() == page.title and page.subtitle()
        assert getattr(page, attr).keys, f"раздел {key}: таблица пуста"
    rules = win.pages["rules"]
    assert rules.history.keys and len(rules.chains) == 5 and "table inet rubezh" in rules.editor.toPlainText()
    assert len(win.pages["requests"].queue.keys) == 15
    assert win.pages["settings"].audit_table.keys and win.pages["settings"].ifs.keys
    assert win.pages["overview"].chart.series
    assert win.nav["requests"].badge.text() == "15"
    close(win)


def test_status_bar_and_mode_change(app):
    win = open_window()
    assert win.sb_mode.text() == "Режим: Интерактивный" and win.sb_version.text().startswith("Правила: v42")
    assert "связь со службой есть" in win.sb_link.text()
    win.set_mode("strict")
    wait_until(lambda: win.sb_mode.text() == "Режим: Строгий")
    assert win.client.mode == "strict"
    open_section(win, "requests")
    assert win.pages["requests"].strict.isVisibleTo(win.pages["requests"]) and not win.pages["requests"].queue.keys
    close(win)


def test_connection_loss_and_recovery(app):
    class Flaky:
        def __init__(self, real):
            self.real, self.down = real, False

        def __getattr__(self, name):
            attr = getattr(self.real, name)
            if not callable(attr) or name == "now":
                return attr

            def call(*a, **k):
                if self.down:
                    raise ApiError(0, "Нет связи со службой")
                return attr(*a, **k)
            return call

    flaky = Flaky(DemoClient())
    win = open_window(client=flaky)
    flaky.down = True
    win.refresh_all()
    wait_until(lambda: "нет связи со службой" in win.sb_link.text())
    assert not win.online
    flaky.down = False
    win.refresh_all()
    wait_until(lambda: "связь со службой есть" in win.sb_link.text())
    assert win.online
    close(win)


def test_session_expired_requests_login(app):
    win = open_window()
    asked = []
    win.logout_requested.connect(lambda: asked.append(1))
    win.on_error(ApiError(401, "нужен вход"))
    wait_until(lambda: asked)
    close(win)


def test_viewer_cannot_change_anything(app):
    win = open_window("viewer")
    bl = open_section(win, "blacklist")
    assert not bl.add_btn.isEnabled() and not bl.del_btn.isEnabled()
    bl.view.set_value("ports", True)                    # запреты по портам видны, снять нельзя
    assert bl.ports_table.keys
    bl.ports_table.selectRow(0)
    assert not bl.b_port.isEnabled()
    bl.view.set_value("apps", True)
    bl.apps_table.selectRow(0)
    assert not bl.b_app.isEnabled()
    ap = open_section(win, "apps")
    ap.view.set_value("ex", True)
    ap.dec.table.selectRow(0)
    assert ap.dec.table.keys and not ap.dec.btn.isEnabled()
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 10)
    sp.view.set_value("ex", True)
    sp.dec.table.selectRow(0)
    assert sp.dec.table.keys and not sp.dec.btn.isEnabled()
    cn = open_section(win, "connections")
    cn.table.selectRow(0)
    assert not cn.btn_kill.isEnabled() and not cn.btn_block.isEnabled()
    rq = open_section(win, "requests")
    assert rq.queue.keys and not rq.b_deny.isEnabled()
    rq.queue.select_keys([1])
    assert not any(b.isEnabled() for b in (rq.b_once, rq.b_always, rq.b_deny, rq.b_bl))
    assert "Недоступно" in rq.b_once.toolTip()
    rq.btn_all.click()
    assert len(rq.queue.selected_keys()) == 15 and not rq.b_deny.isEnabled()
    st = open_section(win, "settings")
    assert not st.mode_buttons["strict"].isEnabled() and not st.users_box.isVisibleTo(st)
    rl = open_section(win, "rules")
    assert not rl.apply_btn.isEnabled() and not rl.rollback_btn.isEnabled()
    close(win)


def test_blacklist_add_and_remove(app, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a) or QMessageBox.StandardButton.Yes)
    win = open_window()
    bl = open_section(win, "blacklist")
    n = len(bl.table.keys)
    bl.net.setText("не адрес")
    bl.add()
    assert "Укажите адрес" in bl.msg.text() and len(bl.table.keys) == n
    bl.net.setText("192.0.2.200")
    bl.add()
    wait_until(lambda: "192.0.2.200/32" in bl.table.keys)
    bl.table.selectRow(bl.table.keys.index("192.0.2.200/32"))
    assert bl.del_btn.isEnabled()
    bl.remove()
    wait_until(lambda: "192.0.2.200/32" not in bl.table.keys)
    assert asked and asked[-1][1] == "Снять блокировку"
    close(win)


def test_kill_connection_and_block(app):
    win = open_window()
    cn = open_section(win, "connections")
    key = ("tcp", "203.0.113.15:61800", "192.168.56.102:443")
    cn.table.selectRow(cn.table.keys.index(key))
    cn.kill(True, confirm=False)
    wait_until(lambda: key not in cn.table.keys)
    bl = open_section(win, "blacklist")
    assert "203.0.113.15" in bl.table.keys
    close(win)


def test_kill_forward_blocks_destination(app):
    """Этап 12: у транзитного соединения блокируется адрес назначения, окно предлагает выбор."""
    from rubezh.gui.pages.connections import KillDialog, default_victim
    win = open_window()
    cn = open_section(win, "connections")
    key = ("tcp", "10.10.0.15:53344", "142.250.74.46:443")
    c = cn.by_key[key]
    assert default_victim(c) == "142.250.74.46"
    dlg = KillDialog(cn, c, True)
    assert dlg.addr() == "142.250.74.46"
    dlg.group.buttons()[1].setChecked(True)
    assert dlg.addr() == "10.10.0.15"
    assert KillDialog(cn, c, False).addr() is None
    cn.table.selectRow(cn.table.keys.index(key))
    cn.kill(True, confirm=False)
    wait_until(lambda: key not in cn.table.keys)
    bl = open_section(win, "blacklist")
    assert "142.250.74.46" in bl.table.keys and "10.10.0.15" not in bl.table.keys
    close(win)


def test_rule_builder_dialog_and_insert(app):
    """Этап 12: конструктор — ошибки полей, предпросмотр, вставка в цепочку forward и проверка."""
    from rubezh.gui.rulebuilder import RuleBuilderDialog
    from rubezh.gui.rulegen import RuleSpec
    win = open_window()
    rp = open_section(win, "rules")
    wait_until(lambda: rp.data is not None)
    assert rp.add_btn.isEnabled()
    dlg = RuleBuilderDialog(rp, RuleSpec(hook="forward"))
    # этап 13: по умолчанию всё «любой», порты выключены, пока протокол не TCP/UDP
    assert dlg.proto.currentData() == "any" and dlg.saddr.placeholderText() == "любой"
    assert not dlg.dport.isEnabled() and "TCP и UDP" in dlg.dport.placeholderText()
    _set = dlg.proto.findData("tcp")
    dlg.proto.setCurrentIndex(_set)
    assert dlg.dport.isEnabled() and dlg.oif.isEnabled()
    dlg.dport.setText("70000")
    assert not dlg.ok_btn.isEnabled() and dlg.err["dport"].isVisibleTo(dlg)
    dlg.dport.setText("80, 443")
    dlg.daddr.setText("185.15.59.224")
    dlg.log.setChecked(True)
    dlg.log_prefix.setText("блок-вики")
    assert dlg.ok_btn.isEnabled()
    assert dlg.lines == ['ip daddr 185.15.59.224 tcp dport { 80, 443 } log prefix "блок-вики" drop']
    dlg.on_ok()
    assert dlg.result() == RuleBuilderDialog.DialogCode.Accepted
    ln = rp.add_rule(dlg.spec)
    assert ln > 0 and rp.dirty and rp.view.value == "text"
    lines = rp.editor.toPlainText().split("\n")
    assert lines[ln - 1].strip() == dlg.lines[0]
    assert any("hook forward" in x for x in lines[:ln - 1])
    wait_until(lambda: rp.diag_kind in ("check", "err"))
    # то же правило ещё раз: не дублируется, курсор — на уже имеющуюся строку
    before = rp.editor.toPlainText()
    assert rp.add_rule(dlg.spec) == 0 and rp.editor.toPlainText() == before
    dlg2 = RuleBuilderDialog(rp, dlg.spec, rp.editor.toPlainText())
    assert not dlg2.ok_btn.isEnabled() and "уже есть" in dlg2.err["proto"].text()
    close(win)


def test_rule_builder_domain_service(app):
    """Этап 13: домен определяется в фоне, имя службы → номер порта, oif выключен во входящей цепочке."""
    from rubezh.gui.rulebuilder import RuleBuilderDialog
    from rubezh.gui.rulegen import RuleSpec
    calls = []

    def fake(names):
        calls.append(list(names))
        return {n: ["203.0.113.7", "203.0.113.8"] for n in names}
    dlg = RuleBuilderDialog(None, RuleSpec(hook="input", proto="tcp"), resolver=fake)
    assert not dlg.oif.isEnabled() and "остаются на этом узле" in dlg.oif.toolTip()
    dlg.saddr.setText("example.org, 10.0.0.10-10.0.0.13")
    dlg.dport.setText("ssh")
    dlg.resolve_domains()
    wait_until(lambda: dlg.lines)
    assert calls and calls[0] == ["example.org"]
    assert dlg.lines == ["ip saddr { 10.0.0.10/31, 10.0.0.12/31, 203.0.113.7, 203.0.113.8 } tcp dport 22 drop"]
    note = dlg.notes.text()
    assert "ssh → 22" in note and "example.org → 203.0.113.7" in note
    dlg.close()


def test_delete_rule_and_export_switch(app, monkeypatch):
    """Этап 14: «Удалить правило» по выбранной строке (с подтверждением) и выключатель экспорта в SIEM."""
    from PyQt6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    win = open_window()
    rp = open_section(win, "rules")
    wait_until(lambda: rp.data is not None and rp.rules_table.rowCount() > 0)
    assert not rp.del_btn.isEnabled()                                  # ничего не выбрано
    rp.rules_table.selectRow(1)
    chain, handle = rp.rules_table.selected_key()
    assert rp.del_btn.isEnabled() and str(handle).isdigit()
    before = win.client.text
    rp.del_btn.click()
    wait_until(lambda: win.client.text != before)
    assert win.client.status_ == "pending" and len(win.client.text) < len(before)
    wait_until(lambda: (win.status or {}).get("status") == "pending")
    st = open_section(win, "settings")
    wait_until(lambda: st.export.isVisible() or st.export_off.isVisible())
    assert not st.export_sw.isChecked() and st.export_sw.isEnabled()    # по умолчанию выключен
    st.export_sw.setChecked(True)
    wait_until(lambda: win.client.export_on)
    wait_until(lambda: ((win.status or {}).get("export") or {}).get("enabled"))
    assert st.export_sw.isChecked()
    close(win)
    viewer = open_window(role="viewer")
    st = open_section(viewer, "settings")
    assert not st.export_sw.isEnabled()
    rp = open_section(viewer, "rules")
    wait_until(lambda: rp.rules_table.rowCount() > 0)
    rp.rules_table.selectRow(0)
    assert not rp.del_btn.isEnabled()
    close(viewer)


def test_rule_builder_viewer_hidden(app):
    win = open_window(role="viewer")
    rp = open_section(win, "rules")
    assert not rp.add_btn.isEnabled()
    cn = open_section(win, "connections")
    assert not cn.btn_rule.isEnabled()
    close(win)


def test_decide_request_and_forget(app, monkeypatch):
    """Очередь — таблица; одно решение по одной строке подтверждения не требует и переносит запрос в «Принятые решения»."""
    from PyQt6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a) or QMessageBox.StandardButton.Yes)
    win = open_window()
    rq = open_section(win, "requests")
    before = len(rq.table.keys)
    assert len(rq.queue.keys) == 15 and rq.head.text() == "Ожидают решения · 15"
    assert not any(b.isEnabled() for b in (rq.b_once, rq.b_always, rq.b_deny, rq.b_bl))      # ничего не выделено
    rq.queue.select_keys([2])
    assert rq.b_always.isEnabled() and rq.b_deny.isEnabled() and not rq.b_bl.isEnabled()      # программа — не в чёрный список
    rq.b_always.click()                                 # «Разрешить всегда»
    wait_until(lambda: len(rq.queue.keys) == 14)
    wait_until(lambda: len(rq.table.keys) == before + 1)
    assert not asked and win.nav["requests"].badge.text() in ("14", "15")
    rq.table.selectRow(0)
    assert rq.btn_forget.isEnabled()
    close(win)


# ---------- этап 19: решения по запросам, чёрный список, отражение в разделах ----------
def test_requests_queue_table_filter_and_detail(app):
    """Очередь: столбцы, порядок (последние попытки первыми), вид, поиск, подробности, «Выделить все показанные»."""
    win = open_window()
    c = win.client
    rq = open_section(win, "requests")
    heads = [rq.queue.horizontalHeaderItem(i).text() for i in range(rq.queue.columnCount())]
    assert heads == ["Вид", "Откуда", "Куда", "Попыток", "Первая попытка", "Последняя"]
    prompts = c.prompts()["prompts"]
    assert [p["last"] for p in prompts] == sorted((p["last"] for p in prompts), reverse=True)
    assert rq.queue.keys == [p["id"] for p in prompts] and "ttl" not in c.prompts()
    row = {k: i for i, k in enumerate(rq.queue.keys)}
    cell = lambda pid, col: rq.queue.item(row[pid], col).text()                    # noqa: E731
    assert (cell(1, 0), cell(1, 1), cell(1, 2), cell(1, 3)) == ("Соединение", "203.0.113.47", "192.168.56.102:22/tcp", "9")
    assert (cell(2, 0), cell(2, 1), cell(2, 2)) == ("Программа", "curl (danila)", "93.184.216.34:443/tcp")
    assert (cell(14, 0), cell(14, 1), cell(14, 2)) == ("Сайт", "/usr/bin/firefox", "www.gogle.com")
    assert [rq.kind.buttons[k].text() for k in ("all", "input", "app", "domain")] == [
        "Все  15", "Соединения  11", "Программы  2", "Сайты  2"]
    rq.kind.set_value("input", True)
    assert len(rq.queue.keys) == 11
    rq.search.setText("203.0.113")
    assert sorted(rq.queue.keys) == [1, 6, 7, 12]
    rq.btn_all.click()                                  # выделяются только показанные
    assert sorted(rq.queue.selected_keys()) == [1, 6, 7, 12] and rq.sel_label.text() == "Выделено: 4"
    rq.search.setText("")
    rq.kind.set_value("all", True)
    rq.queue.clearSelection()
    rq.queue.select_keys([1])
    assert not rq.detail_box.isHidden()
    texts = [w.text() for w in rq.detail_box.findChildren(type(rq.head))]
    assert "9" in texts and "203.0.113.47:51822" in texts and "192.168.56.102:22" in texts
    rq.queue.select_keys([1, 3])
    assert rq.detail_box.isHidden()
    rq.search.setText("danila")                          # поиск по пользователю программы
    assert sorted(rq.queue.keys) == [2, 13]
    rq.search.setText("gogle")
    assert rq.queue.keys == [14]
    close(win)


def test_requests_mass_decision(app, monkeypatch):
    """Массовое решение: подтверждение при нескольких запросах, итог «Запрещено: N, ошибок: M», чёрный список только
    для входящих, выделение не теряется при обновлении."""
    from PyQt6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a) or QMessageBox.StandardButton.Yes)
    win = open_window()
    c = win.client
    shown = []
    monkeypatch.setattr(win, "notify", lambda text, kind="info": shown.append((text, kind)))
    rq = open_section(win, "requests")
    # выделение сохраняется, когда данные запроса обновились
    rq.queue.select_keys([4, 5])
    c.prompts_[3]["hits"] = 99
    rq.refresh()
    wait_until(lambda: any(rq.queue.item(r, 3).text() == "99" for r in range(rq.queue.rowCount())))
    assert sorted(rq.queue.selected_keys()) == [4, 5]
    # один запрос исчез (решён в другом месте): ошибка не мешает остальным
    c.prompts_[:] = [p for p in c.prompts_ if p["id"] != 5]
    rq.b_deny.click()
    wait_until(lambda: shown)
    assert asked[-1][2] == "Запретить 2 запроса?"
    assert shown[-1] == ("Запрещено: 1, ошибок: 1 — запрос 5 уже решён", "ok")
    assert all(p["id"] not in (4, 5) for p in c.prompts()["prompts"])
    # смешанное выделение: в чёрный список нельзя, подсказка объясняет
    rq.queue.select_keys([1, 2])
    assert rq.b_deny.isEnabled() and not rq.b_bl.isEnabled() and "только адреса входящих" in rq.b_bl.toolTip()
    # все входящие сразу — в чёрный список
    rq.kind.set_value("input", True)
    rq.btn_all.click()
    n = len(rq.queue.keys)
    assert n == 9 and rq.b_bl.isEnabled() and "Внести адрес" in rq.b_bl.toolTip()
    rq.b_bl.click()
    assert asked[-1][2] == f"Запретить и внести в чёрный список {n} запросов?"
    wait_until(lambda: not rq.queue.keys)
    nets = {i["net"] for i in c.blacklist()["items"]}
    assert {"203.0.113.47/32", "198.18.0.5/32", "203.0.113.230/32", "10.10.0.31/32"} <= nets
    assert shown[-1][0] == f"Внесено в чёрный список: {n}" and len(c.prompts()["prompts"]) == 4
    # один запрос — без подтверждения; «разрешить один раз»
    rq.kind.set_value("all", True)
    asked.clear()
    rq.queue.select_keys([15])
    rq.b_once.click()
    wait_until(lambda: len(c.prompts()["prompts"]) == 3)
    assert not asked and shown[-1][0] == "Разрешено один раз: 1"
    close(win)


def test_decision_messages():
    from rubezh.gui.widgets import dec_done_text, decide_many_text
    assert dec_done_text({"blacklisted": "192.168.0.35/32"}, "deny", None) == \
        "Запрещено; 192.168.0.35/32 — в чёрном списке"
    assert dec_done_text({"where": "Соединения"}, "allow", 0) == "Разрешено всегда · видно: Соединения"
    assert dec_done_text({"where": "Соединения"}, "allow", None) == "Разрешено один раз · видно: Соединения"
    assert dec_done_text({"where": "Чёрный список → Сайты"}, "deny", None) == \
        "Запрещено · видно: Чёрный список → Сайты"
    assert decide_many_text({"done": [1] * 35, "errors": []}, "deny", None) == ("Запрещено: 35", "ok")
    assert decide_many_text({"done": [1] * 35, "errors": [{"id": 4, "error": "уже решён"}] * 2}, "deny", None) == \
        ("Запрещено: 35, ошибок: 2 — уже решён", "ok")
    assert decide_many_text({"done": [], "errors": [{"id": 4, "error": "x"}]}, "allow", 0) == \
        ("Разрешено всегда: 0, ошибок: 1 — x", "err")
    assert decide_many_text({"done": [1]}, "deny", None, True)[0] == "Внесено в чёрный список: 1"


def test_deny_to_blacklist_from_queue(app):
    """«В чёрный список»: решение «запретить» с blacklist=true — адрес в чёрном списке, запрет порта виден на вкладке «Порты»."""
    win = open_window()
    c = win.client
    rq = open_section(win, "requests")
    rq.queue.select_keys([3])
    assert rq.b_bl.isEnabled()
    rq.b_bl.click()
    wait_until(lambda: any(i["net"] == "10.10.0.31/32" for i in c.blacklist()["items"]))
    item = next(i for i in c.blacklist()["items"] if i["net"] == "10.10.0.31/32")
    assert item["source"] == "запрос №3" and item["who"] == "dorlov"
    wait_until(lambda: 3 not in rq.queue.keys)
    bl = open_section(win, "blacklist")
    assert "10.10.0.31/32" in bl.table.keys
    bl.view.set_value("ports", True)
    assert bl.stack.currentIndex() == 1
    rows = {k: i for i, k in enumerate(bl.ports_table.keys)}
    assert bl.ports_table.item(rows[next(d["id"] for d in c.blacklist()["ports"] if d["device"] == "10.10.0.31")], 1).text() == "5432/tcp"
    close(win)


def test_requests_decisions_table_and_filter(app):
    win = open_window()
    rq = open_section(win, "requests")
    heads = [rq.table.horizontalHeaderItem(i).text() for i in range(rq.table.columnCount())]
    assert heads == ["Время", "Кто", "Вид", "Объект", "Вердикт", "Действует до", "Где видно"]
    n_all = len(rq.table.keys)
    row = rq.table.keys.index(11)
    cell = lambda r, c: rq.table.item(r, c).text()                      # noqa: E731
    assert (cell(row, 2), cell(row, 3), cell(row, 5), cell(row, 6)) == (
        "адрес и порт", "198.51.100.140 → порт 443/tcp", "бессрочно", "Соединения")
    assert rq.table.item(row, 3).toolTip() == "Пустить клиента к nginx?"
    rq.filter.set_value("drop", True)
    assert 0 < len(rq.table.keys) < n_all
    where = {"адрес и порт": "Чёрный список → Порты", "программа": "Чёрный список → Приложения",
             "сайт": "Чёрный список → Сайты"}
    assert all(cell(r, 4) == "■ отброшено" and cell(r, 6) == where[cell(r, 2)] for r in range(rq.table.rowCount()))
    assert {cell(r, 2) for r in range(rq.table.rowCount())} == {"адрес и порт", "программа", "сайт"}
    rq.filter.set_value("accept", True)
    assert all(cell(r, 4) == "● разрешено" for r in range(rq.table.rowCount()))
    assert "Разрешено" in rq.filter.buttons["accept"].text()
    close(win)


def test_blacklist_tabs_ports_apps_sites(app, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a) or QMessageBox.StandardButton.Yes)
    win = open_window()
    c = win.client
    bl = open_section(win, "blacklist")
    assert bl.subtitle() == "Всё, что запрещено: адреса, порты, программы, сайты"
    assert [bl.view.buttons[k].text() for k in ("addr", "ports", "apps", "sites")] == [
        "Адреса  8", "Порты  2", "Приложения  2", "Сайты  2"]
    heads = [bl.table.horizontalHeaderItem(i).text() for i in range(bl.table.columnCount())]
    assert heads[:5] == ["Адрес / подсеть", "Откуда", "Причина", "Кто", "Добавлен"]
    rows = {k: i for i, k in enumerate(bl.table.keys)}
    src = lambda net: bl.table.item(rows[net], 1).text()                  # noqa: E731
    assert src("203.0.113.47") == "запрос №12" and src("192.0.2.88") == "разрыв соединения"
    assert src("203.0.113.9") == "вручную" and src("198.51.100.71") == "правила / командная строка"
    assert bl.table.item(rows["203.0.113.47"], 2).text() == "перебор паролей SSH"
    assert bl.table.item(rows["203.0.113.47"], 3).text() == "dorlov"
    assert bl.table.item(rows["198.51.100.71"], 3).text() == "—"
    assert bl.stack.currentIndex() == 0 and not bl.del_btn.isEnabled()
    # адреса: снятие с подтверждением
    bl.table.selectRow(rows["192.0.2.0/26"] if "192.0.2.0/26" in rows else 0)
    bl.del_btn.click()
    assert asked and asked[-1][1] == "Снять блокировку"
    wait_until(lambda: len(c.blacklist()["items"]) == 7)
    # порты: адрес устройства, порт, узел
    bl.view.set_value("ports", True)
    assert bl.stack.currentIndex() == 1
    heads = [bl.ports_table.horizontalHeaderItem(i).text() for i in range(bl.ports_table.columnCount())]
    assert heads == ["Адрес устройства", "Порт", "Узел", "Кто", "Когда", "Действует до", "Основание"]
    t = bl.ports_table
    cell = lambda r, col: t.item(r, col).text()                            # noqa: E731
    assert t.keys == [12, 16] and not bl.b_port.isEnabled()
    assert (cell(0, 0), cell(0, 1), cell(0, 2), cell(0, 3), cell(0, 6)) == (
        "203.0.113.47", "22/tcp", "192.168.56.102", "dorlov", "запрос №12")
    assert (cell(1, 0), cell(1, 1), cell(1, 2)) == ("10.10.0.77", "5432/tcp", "транзит → 10.10.0.20")
    t.selectRow(0)
    assert bl.b_port.isEnabled()
    bl.b_port.click()
    wait_until(lambda: t.keys == [16])
    assert asked[-1][1] == "Снять запрет" and "203.0.113.47 → порт 22/tcp" in asked[-1][2]
    # приложения: решение оператора и исключение администратора
    bl.view.set_value("apps", True)
    assert bl.stack.currentIndex() == 2
    a = bl.apps_table
    heads = [a.horizontalHeaderItem(i).text() for i in range(a.columnCount())]
    assert heads == ["Программа", "Область", "Пользователь", "Источник", "Кто", "Когда", "Действует до"]
    assert a.keys == [("operator", 33), ("admin", 2)]
    assert (a.item(0, 0).text(), a.item(0, 1).text(), a.item(0, 3).text()) == (
        "/usr/bin/nc.openbsd", "программа", "решение оператора")
    assert (a.item(1, 0).text(), a.item(1, 1).text(), a.item(1, 3).text()) == (
        "/tmp/", "папка", "исключение администратора")
    a.selectRow(1)
    assert bl.b_app.isEnabled()                                            # администратор снимает исключение
    bl.b_app.click()
    wait_until(lambda: [e["id"] for e in c.app_ex] == [1])
    wait_until(lambda: a.keys == [("operator", 33)])
    # сайты
    bl.view.set_value("sites", True)
    assert bl.stack.currentIndex() == 3
    st = bl.sites_table
    heads = [st.horizontalHeaderItem(i).text() for i in range(st.columnCount())]
    assert heads == ["Сайт", "Источник", "Кто", "Когда", "Действует до"]
    assert st.keys == [("operator", 51), ("admin", 2)]
    assert (st.item(0, 0).text(), st.item(0, 1).text()) == ("sberbank-online.xyz", "решение оператора")
    assert (st.item(1, 0).text(), st.item(1, 1).text(), st.item(1, 2).text()) == (
        "casino-bonus.top", "исключение администратора", "dorlov")
    st.selectRow(0)
    bl.b_site.click()
    wait_until(lambda: not c.site_dec)
    wait_until(lambda: st.keys == [("admin", 2)])
    # выбранная вкладка не сбрасывается при обновлении
    bl.refresh()
    wait_until(lambda: not bl.loading)
    assert bl.view.value == "sites" and bl.stack.currentIndex() == 3
    close(win)


def test_blacklist_operator_cannot_remove_admin_exception(app, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    win = open_window("operator")
    bl = open_section(win, "blacklist")
    bl.view.set_value("apps", True)
    bl.apps_table.selectRow(1)                                             # исключение администратора
    assert not bl.b_app.isEnabled() and bl.b_app.toolTip() == "Исключение администратора снимает администратор"
    bl.apps_table.selectRow(0)                                             # решение оператора
    assert bl.b_app.isEnabled()
    bl.view.set_value("sites", True)
    bl.sites_table.selectRow(1)
    assert not bl.b_site.isEnabled()
    bl.sites_table.selectRow(0)
    assert bl.b_site.isEnabled()
    close(win)


def test_apps_and_sites_operator_decisions(app, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    win = open_window()
    c = win.client
    ap = open_section(win, "apps")
    wait_until(lambda: len(ap.table.keys) == 10)
    ap.view.set_value("ex", True)
    wait_until(lambda: len(ap.dec.table.keys) == 3)
    assert ap.dec.table.keys == [31, 32, 33]
    assert ap.dec.table.item(2, 0).text() == "/usr/bin/nc.openbsd" and ap.dec.table.item(2, 1).text() == "■ отброшено"
    assert ap.dec.table.item(0, 1).text() == "● разрешено" and ap.dec.table.item(0, 4).text() == "бессрочно"
    assert not ap.dec.btn.isEnabled()
    ap.dec.table.selectRow(2)
    assert ap.dec.btn.isEnabled()
    ap.dec.btn.click()
    wait_until(lambda: 33 in c.forgotten)
    wait_until(lambda: len(ap.dec.table.keys) == 2)
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 10)
    sp.view.set_value("ex", True)
    wait_until(lambda: sp.dec.table.keys == [51])
    assert sp.dec.table.item(0, 0).text() == "sberbank-online.xyz" and sp.dec.table.item(0, 1).text() == "■ отброшено"
    sp.dec.table.selectRow(0)
    sp.dec.btn.click()
    wait_until(lambda: not c.site_dec)
    wait_until(lambda: not sp.dec.table.keys)
    close(win)


def test_connections_basis_column(app):
    win = open_window()
    cn = open_section(win, "connections")
    heads = [cn.table.horizontalHeaderItem(i).text() for i in range(cn.table.columnCount())]
    col = heads.index("Основание")
    assert col == len(heads) - 1
    rows = {k: i for i, k in enumerate(cn.table.keys)}
    it = cn.table.item(rows[("tcp", "198.51.100.140:52011", "192.168.56.102:443")], col)
    assert it.text() == "◆ решение оператора"
    assert it.toolTip() == "Разрешено по запросу: 198.51.100.140 → порт 443/tcp; кто: dorlov; до: бессрочно"
    it = cn.table.item(rows[("tcp", "192.168.56.1:50214", "192.168.56.102:22")], col)
    tip = it.toolTip()
    assert it.text() == "◆ решение оператора" and "кто: kmarina; до: " in tip and "бессрочно" not in tip
    assert cn.table.item(rows[("tcp", "203.0.113.15:61800", "192.168.56.102:443")], col).text() == ""
    close(win)


def test_demo_decisions_blacklist_and_roles():
    c = DemoClient()
    dec = c.decisions()["decisions"]
    assert {d["kind"] for d in dec} == {"input", "app", "domain"} and all(d["object"] and d["where"] for d in dec)
    assert [d["id"] for d in c.decisions(kind="app")["decisions"]] == [31, 32, 33]
    assert all(d["verdict"] == "drop" for d in c.decisions(verdict="drop")["decisions"])
    bl = c.blacklist()
    assert {i["source"] for i in bl["items"] if i.get("source")} == {"запрос №12", "разрыв соединения", "вручную"}
    assert any(not i.get("source") for i in bl["items"]) and bl["denied"] and all(d["verdict"] == "drop"
                                                                                for d in bl["denied"])
    assert [(d["device"], d["port"], d["target"], d["hook"]) for d in bl["ports"]] == [
        ("203.0.113.47", 22, "192.168.56.102", "input"), ("10.10.0.77", 5432, "10.10.0.20", "forward")]
    assert [(a["src"], a["object"]) for a in bl["apps"]] == [("operator", "/usr/bin/nc.openbsd"), ("admin", "/tmp/")]
    assert [(a["src"], a["object"]) for a in bl["sites"]] == [("operator", "sberbank-online.xyz"),
                                                              ("admin", "casino-bonus.top")]
    assert all(d["where"].startswith("Чёрный список → ") for d in bl["denied"])
    with pytest.raises(ApiError) as e:
        c.decide(2, "deny", None, True)                           # программа — в чёрный список нельзя
    assert e.value.status == 400
    with pytest.raises(ApiError):
        c.decide(3, "allow", None, True)                          # разрешение — тоже
    r = c.decide(1, "deny", None, True)
    assert r["blacklisted"] == "203.0.113.47/32" and r["where"] == "Чёрный список → Адреса" and r["kind"] == "input"
    assert [i["net"] for i in c.blacklist()["items"]].count("203.0.113.47/32") == 1
    assert c.blacklist()["items"][0]["source"] == "запрос №1"
    many = c.decide_many([4, 5, 4, 999], "deny", None, True)                  # повтор и несуществующий номер
    assert [d["prompt"] for d in many["done"]] == [4, 5] and [e["id"] for e in many["errors"]] == [999]
    assert many["errors"][0]["error"] == "запрос 999 уже решён"
    assert {"198.51.100.14/32", "198.51.100.77/32"} <= {i["net"] for i in c.blacklist()["items"]}
    assert c.decide_many([2, 13], "deny", None, True)["errors"][0]["id"] == 2        # программы — не в чёрный список
    keep = c.prompts()
    assert "ttl" not in keep and keep["keep"] == 7 * 86400 and len(keep["prompts"]) == 12
    r = c.decide(3, "allow", 0)
    assert r["where"] == "Соединения" and r["blacklisted"] is None
    conns = {(x["src"], x["dst"]): x["decision"] for x in c.connections()["conns"]}
    assert conns[("198.51.100.140:52011", "192.168.56.102:443")]["object"] == "198.51.100.140 → порт 443/tcp"
    assert conns[("203.0.113.15:61800", "192.168.56.102:443")] is None
    viewer = DemoClient(role="viewer")
    with pytest.raises(ApiError) as e:
        viewer.decide(1, "deny", None, True)
    assert e.value.status == 403
    with pytest.raises(ApiError) as e:
        viewer.decide_many([1], "deny")
    assert e.value.status == 403


def test_rules_check_apply_rollback(app):
    win = open_window()
    rl = open_section(win, "rules")
    good = rl.editor.toPlainText()
    rl.editor.setPlainText(good + "\n}")                # лишняя «}»: ошибка с номером строки
    rl.check()
    wait_until(lambda: rl.diag_kind == "err")
    assert rl.editor.error_line > 0 and rl.diag.count() == 1 and "строка" in rl.diag_title.text()
    rl.editor.setPlainText(good)
    rl.check()
    wait_until(lambda: rl.diag_kind == "check")
    assert "Проверка пройдена" in rl.diag_title.text()
    rl.comment.setText("тест")
    rl.confirm_sec.setValue(30)
    rl.apply()
    wait_until(lambda: win.status["status"] == "pending")
    assert win.pending.isVisibleTo(win) and rl.confirm_btn.isEnabled()
    assert win.client.history[0]["comment"] == "тест"
    win.client.confirm()
    win.refresh_all()
    wait_until(lambda: win.status["status"] == "active" and win.status["version"] == 43)
    assert not win.pending.isVisibleTo(win)
    close(win)


def test_journal_filters_and_incremental(app):
    win = open_window()
    jr = open_section(win, "journal")
    n = len(jr.events)
    assert n and jr.last_id
    jr.verdict.setCurrentIndex(2)                       # «отброшено»
    wait_until(lambda: jr.events and all(e["verdict"] == "drop" for e in jr.events))
    jr.verdict.setCurrentIndex(0)
    wait_until(lambda: len(jr.events) >= n)
    last = jr.last_id
    win.client.events[0]["ts"] -= 10                    # демо добавляет новое событие раз в 4 с
    win.client.last_event -= 10
    jr.refresh()
    wait_until(lambda: jr.last_id > last)
    close(win)


def test_prompt_rows():
    """Сведения о запросе для панели подробностей: программа, PID, пользователь, направление, адрес, протокол."""
    p = DemoClient().prompts()["prompts"]
    p = next(x for x in p if x["id"] == 2)
    from rubezh.gui.widgets import prompt_rows
    rows = dict(prompt_rows(p))
    assert rows["PID"] == "5127" and rows["Пользователь"] == "danila" and rows["Адрес"] == "93.184.216.34:443"
    assert rows["Направление"] == "исходящее" and rows["Протокол"] == "tcp" and rows["Программа"] == "curl"


def test_tray_service_has_no_popups(app, monkeypatch):
    """Трей только считает запросы и меняет режим: окон запросов и уведомлений на каждый запрос нет."""
    import rubezh.gui.tray as tray_mod
    assert not hasattr(tray_mod, "PromptDialog")
    shown = []
    monkeypatch.setattr(TrayService, "notify", lambda self, title, text: shown.append(title))
    client = DemoClient()
    svc = TrayService()
    assert not svc.available                            # offscreen: системного трея нет
    svc.attach(client, "admin")
    wait_until(lambda: svc.pending == 15)
    QTest.qWait(100)
    assert not hasattr(svc, "dialogs") and not shown
    assert not [w for w in app.topLevelWidgets() if w.isVisible()]
    assert len(client.prompts()["prompts"]) == 15       # запросы ждут решения в очереди
    svc.mode_actions["strict"].trigger()
    wait_until(lambda: svc.mode == "strict" and svc.mode_menu.title() == "Режим: Строгий")
    svc.stop()
    assert svc.pending == 0


def test_tray_service_viewer_counts_prompts(app):
    svc = TrayService()
    svc.attach(DemoClient(role="viewer"), "viewer")
    wait_until(lambda: svc.mode == "interactive" and svc.pending == 15)
    assert not svc.mode_menu.isEnabled()
    svc.stop()


def test_login_window_messages(app, tmp_path):
    w = LoginWindow("https://127.0.0.1:8443", "admin", settings_path=str(tmp_path / "gui.json"))
    c = ApiClient("http://127.0.0.1:1")
    w.on_error(ApiError(401, "неверный логин или пароль"), c, "admin", "x")
    assert "неверный логин" in w.error.text()
    w.on_error(ApiError(429, "заблокирован", {"retry_after": 5}), c, "admin", "x")
    assert "Повторите через 00:05" in w.error.text() and not w.btn.isEnabled()
    w.lock_timer.stop()
    w.on_error(ApiError(0, "Нет связи со службой"), c, "admin", "x")
    assert "Нет связи" in w.error.text()
    w.user.setText("")
    w.lock_end = 0
    w.submit()
    assert "Введите имя" in w.error.text()
    w.close()


def test_highlighter_colors(app):
    edit = QPlainTextEdit()
    hl = RulesHighlighter(edit.document())
    edit.setPlainText('tcp dport 22 accept comment "ssh" # заметка\nchain input { policy drop; }')
    hl.rehighlight()

    def colors(block):
        return {(f.start, f.length): f.format.foreground().color().name().upper() for f in block.layout().formats()}

    first = colors(edit.document().firstBlock())
    assert first[(10, 2)] == "#D7B27A"                                       # число
    assert first[(13, 6)] == COLORS["ok"].upper()                              # accept
    assert first[(28, 5)] == "#8FD19E"                                         # строка в кавычках
    assert first[(34, 9)] == "#6B7A8C"                                         # комментарий
    second = colors(edit.document().firstBlock().next())
    assert second[(21, 4)] == COLORS["drop"].upper()                           # drop
    assert second[(0, 5)] == COLORS["text"].upper()                            # chain


def test_listing_parser():
    ch = parse_listing(DemoClient().rules()["listing"])
    assert [c["name"] for c in ch] == ["early", "input", "output", "forward", "lan_out"]
    assert ch[0]["hook"] == "ingress" and len(ch[0]["rules"]) == 1                # ранний отсев (этап 16)
    assert ch[1]["hook"] == "input" and ch[1]["policy"] == "drop" and len(ch[1]["rules"]) == 11
    r = ch[3]["rules"][4]
    assert r["verb"] == "jump" and r["target"] == "lan_out" and r["pkts"] == 1022 and r["handle"]
    assert ch[4]["hook"] is None


def test_demo_client_has_same_interface():
    names = [n for n in dir(ApiClient) if not n.startswith("_") and callable(getattr(ApiClient, n))]
    skip = {"request", "get", "post", "delete", "trust", "pinned_fingerprint"}
    missing = [n for n in names if n not in skip and not hasattr(DemoClient, n)]
    assert not missing, missing


def test_screenshots(app, tmp_path):
    assert main(["--screenshot", str(tmp_path)]) == 0
    files = sorted(p.name for p in tmp_path.glob("*.png"))
    assert files == sorted(f"{k}.png" for k, _, _ in SECTIONS)
    img = QImage(str(tmp_path / "overview.png"))
    assert (img.width(), img.height()) == (1280, 800)


def test_controller_login_logout_cycle(app, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    args = argparse.Namespace(demo=False, tray=False, url=None, user="admin", screenshot=None)
    ctl = Controller(args)
    ctl.start()
    assert ctl.login.isVisible() and ctl.win is None
    ctl.login.logged_in.emit(DemoClient(), {"login": "admin", "role": "admin"})     # успешный вход
    assert ctl.win.isVisible() and not ctl.login.isVisible()
    wait_until(lambda: ctl.win.status is not None and ctl.tray.pending == 15)      # трей считает запросы, окон нет
    win = ctl.win
    win.logout()                                                                    # «Выйти»
    wait_until(lambda: ctl.win is None and ctl.login.isVisible())
    assert ctl.tray.pending == 0 and not win.isVisible()
    ctl.login.close()
    ctl.tray.stop()


def test_autostart_file(tmp_path):
    """«Настройки» → значок при входе: ярлык в ~/.config/autostart появляется и удаляется."""
    from rubezh.gui.pages import settings
    path = tmp_path / "autostart" / "rubezh-tray.desktop"
    settings.set_autostart_file(True, str(path), str(tmp_path / "нет-в-пакете.desktop"))
    assert "Exec=rubezh-gui --tray" in path.read_text(encoding="utf-8")
    assert settings.autostart_enabled(str(path))
    settings.set_autostart_file(False, str(path))
    assert not path.exists()


def test_xdp_switch(app, monkeypatch):
    """Этап 15: ранний отсев XDP в «Настройках» — выбор интерфейса, кнопка, подтверждение при выключении."""
    from PyQt6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a) or QMessageBox.StandardButton.Yes)
    win = open_window()
    st = open_section(win, "settings")
    wait_until(lambda: st.ifs.rowCount() == 3)
    assert not st.xdp_btn.isEnabled()                                   # интерфейс не выбран
    assert "200 SYN/с" in st.early.text()
    st.ifs.selectRow(1)                                                 # enp0s8 — XDP выключен
    assert st.ifs.selected_key() == "enp0s8" and st.xdp_btn.text() == "Включить ранний отсев"
    st.xdp_btn.click()
    wait_until(lambda: "enp0s8" in win.client.xdp_on)
    assert not asked                                                    # включение — без вопроса
    st.ifs.selectRow(0)                                                 # enp0s3 — включён, режим в драйвере
    wait_until(lambda: st.xdp_btn.text() == "Выключить ранний отсев")
    st.xdp_btn.click()
    wait_until(lambda: "enp0s3" not in win.client.xdp_on)
    assert len(asked) == 1
    close(win)
    viewer = open_window(role="viewer")
    st = open_section(viewer, "settings")
    wait_until(lambda: st.ifs.rowCount() == 3)
    st.ifs.selectRow(0)
    assert not st.xdp_btn.isEnabled()
    close(viewer)


def test_early_chain_and_builder(app):
    """Этап 16: вкладка «Ранний отсев · XDP», понятные условия, «Показать в тексте», конструктор в режиме XDP."""
    from rubezh.gui.rulebuilder import RuleBuilderDialog
    from rubezh.gui.rulegen import RuleSpec
    win = open_window()
    rp = open_section(win, "rules")
    wait_until(lambda: rp.data is not None and rp.tabs.count() > 0)
    titles = [rp.tabs.tabText(i) for i in range(rp.tabs.count())]
    assert any(t.startswith("Ранний отсев · XDP") for t in titles) and not any(t.startswith("early") for t in titles)
    rp.tabs.setCurrentIndex(next(i for i, t in enumerate(titles) if t.startswith("Ранний отсев")))
    wait_until(lambda: rp.rules_table.rowCount() == 1)
    assert rp.rules_table.item(0, 1).text().startswith("SYN: больше 200/с с одного адреса")
    assert rp.early_note.isVisibleTo(rp) and rp.current_hook() == "ingress"
    rp.show_text_btn.click()
    line = rp.editor.textCursor().blockNumber() + 1
    assert rp.editor.toPlainText().splitlines()[line - 1].strip().startswith("chain early")
    dlg = RuleBuilderDialog(rp, RuleSpec(hook="ingress"), rp.editor.toPlainText())
    assert dlg.saddr.isVisibleTo(dlg) and not dlg.proto.isVisibleTo(dlg) and not dlg.verdict.isVisibleTo(dlg)
    dlg.saddr.setText("203.0.113.9")
    wait_until(lambda: dlg.lines == ["ip saddr 203.0.113.9 drop"])
    dlg.early_kind.setCurrentIndex(dlg.early_kind.findData("synlimit"))
    assert not dlg.saddr.isVisibleTo(dlg) and dlg.syn_rate.isVisibleTo(dlg)
    dlg.syn_rate.setText("50")
    dlg.syn_burst.setText("100")
    wait_until(lambda: dlg.lines == ["tcp flags syn limit rate over 50/second burst 100 packets per saddr drop"])
    assert "chain early" in dlg.preview.text()
    dlg.close()
    close(win)


def test_apps_trust_page(app, monkeypatch):
    """Этап 17: «Приложения» — фильтр программ, режим работы для незнакомых, происхождение, решения по программе и группе,
    «Обучение → правила», исключения; переключатель cgroup и в «Настройках»."""
    from PyQt6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a) or QMessageBox.StandardButton.Yes)
    win = open_window()
    c = win.client
    ap = open_section(win, "apps")
    wait_until(lambda: len(ap.table.keys) == 10)
    assert "Фильтр программ включён" in ap.cg_state.text() and "«Интерактивный»" in ap.cg_hint.text()
    assert not hasattr(ap, "profile")
    assert not ap.alarm.isHidden() and "Изменённых программ из пакетов: 1" in ap.alarm.text()
    rows = {k: i for i, k in enumerate(ap.table.keys)}
    assert ap.table.item(rows["/opt/monitor/bin/agent"], 6).text() == "● разрешена"      # исключение для папки
    assert ap.table.item(rows["/usr/sbin/sshd"], 1).text().startswith("⚠ из пакета, но изменена")
    assert ap.table.item(rows["/home/danila/.cache/x/miner"], 6).text() == "◆ по режиму работы"
    assert ap.table.item(rows["/usr/bin/curl"], 6).text() == "● разрешена"              # из пакета
    assert ap.table.item(rows["/usr/bin/curl"], 5).text() == "93.184.216.34:443/tcp, 1.1.1.1:443/tcp"
    assert "8.5.0-2ubuntu10.6" in ap.table.item(rows["/usr/bin/curl"], 1).toolTip()
    ap.filter.set_value("foreign", True)
    wait_until(lambda: len(ap.table.keys) == 2)
    ap.filter.set_value("all", True)
    ap.table.selectRow(rows["/home/danila/.cache/x/miner"])
    assert ap.b_deny.isEnabled() and not ap.b_forget.isEnabled()
    ap.b_deny.click()
    wait_until(lambda: any(e["value"] == "/home/danila/.cache/x/miner" for e in c.app_ex))
    wait_until(lambda: ap.table.item(rows["/home/danila/.cache/x/miner"], 6).text() == "■ запрещена")
    # режим работы «Строгий» — подсказка о незнакомых программах меняется
    c.set_mode("strict")
    ap.refresh()
    wait_until(lambda: "«Строгий»" in ap.cg_hint.text())
    c.set_mode("interactive")
    # обучение → правила
    ap.view.set_value("learn", True)
    assert ap.stack.currentIndex() == 1 and len(ap.learn.keys) == 9      # у curl правило уже есть
    i = ap.learn.keys.index("/usr/sbin/sshd")
    assert ap.learn.item(i, 5).text() == "■ запретить"                  # изменённую предлагаем запретить
    ap.mark(False)
    assert not ap.b_rules.isEnabled()
    ap.learn_click(ap.learn.keys.index("/usr/bin/python3.12"), 0)
    ap.learn_click(i, 0)
    assert ap.learn_count.text() == "Отмечено: 2 из 9" and ap.b_rules.isEnabled()
    ap.b_rules.click()
    wait_until(lambda: c.status_ == "pending")
    assert 'app path "/usr/bin/python3.12" accept' in c.text and 'app path "/usr/sbin/sshd" drop' in c.text
    wait_until(lambda: len(ap.learn.keys) == 7)                          # покрытые правилами ушли из списка
    # исключения
    ap.view.set_value("ex", True)
    wait_until(lambda: len(ap.ex.keys) == 3)
    ap.ex.selectRow(0)
    ap.b_exdel.click()
    wait_until(lambda: len(c.app_ex) == 2)
    # выключение фильтра программ — с подтверждением; в «Настройках» — та же кнопка
    n = len(asked)
    ap.cg_btn.click()
    wait_until(lambda: not c.cgroup_on)
    assert len(asked) == n + 1 and asked[-1][1] == "Выключить фильтр программ"
    st = open_section(win, "settings")
    wait_until(lambda: st.cg_btn.text() == "Включить фильтр программ")
    st.cg_btn.click()
    wait_until(lambda: c.cgroup_on)
    assert len(asked) == n + 1                                          # включение — без вопроса
    close(win)
    viewer = open_window(role="viewer")
    ap = open_section(viewer, "apps")
    wait_until(lambda: len(ap.table.keys) == 10)
    ap.table.selectRow(0)
    assert not ap.b_allow.isEnabled() and not ap.cg_btn.isEnabled()
    close(viewer)


# ---------- этап 18: «Сайты» ----------
def test_sites_page_visits_and_actions(app, monkeypatch):
    """«Сайты»: карточка фильтра, таблица посещений с категориями и итогом, фильтры, исключение по основному домену,
    «Забыть решение по запросу», проверка имени."""
    from PyQt6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    win = open_window()
    c = win.client
    assert [k for k, _, _ in SECTIONS].index("sites") == [k for k, _, _ in SECTIONS].index("apps") + 1
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 10)
    assert "Фильтр сайтов включён" in sp.f_state.text() and "«Интерактивный»" in sp.f_hint.text()
    assert "108\xa0756 имён, обновлены" in sp.lists_lbl.text() and sp.upd_btn.isEnabled()
    assert "Распознано имён: 2\xa0814" in sp.counters.text() and "заблокировано за сутки: 36" in sp.counters.text()
    assert sp.noquic.isChecked() and not sp.nodoh.isChecked() and "известных серверов DoH: 37" in sp.nodoh_note.text()
    assert sp.org_hint.isHidden()                                       # защищаемое имя в демо есть
    rows = {k: i for i, k in enumerate(sp.table.keys)}
    item = lambda name, col: sp.table.item(rows[name], col)             # noqa: E731
    assert item("login.evil-bank.xyz", 1).text() == "■ опасный" and item("login.evil-bank.xyz", 6).text() == "■ блокируется"
    assert item("login.evil-bank.xyz", 4).text() == "7 / 7"
    assert item("www.gogle.com", 1).text() == "▲ подозрительный" and item("www.gogle.com", 6).text() == "◆ спросить оператора"
    assert "google.com" in item("www.gogle.com", 2).text()
    assert item("sberbank-online.xyz", 6).text() == "решение оператора: запрещён"
    assert item("vk.com", 1).text() == "◆ исключение" and item("vk.com", 6).text() == "исключение: разрешён"
    assert item("dns.google", 1).text() == "● сервер DoH"
    assert item("yandex.ru", 1).text() == "обычный" and item("yandex.ru", 6).text() == "● разрешён"
    assert item("www.cloudflare.com", 0).text().endswith("[ECH]") and "шифрует" in item("www.cloudflare.com", 0).toolTip()
    assert item("portal.zavod-rubezh.ru", 3).text() == "10.10.0.2, 10.10.0.15 и ещё 1"
    assert item("yandex.ru", 3).text() == "firefox, этот компьютер (DNS)"
    # фильтры и поиск
    sp.filter.set_value("bad", True)
    wait_until(lambda: sorted(sp.table.keys) == ["login.evil-bank.xyz", "sberbank-online.xyz", "www.gogle.com"])
    sp.filter.set_value("denied", True)
    wait_until(lambda: sorted(sp.table.keys) == ["dns.google", "login.evil-bank.xyz", "sberbank-online.xyz"])
    sp.filter.set_value("all", True)
    sp.search.setText("evil")
    wait_until(lambda: sp.table.keys == ["login.evil-bank.xyz"])
    sp.search.setText("")
    wait_until(lambda: len(sp.table.keys) == 10)
    # исключение создаётся для основного домена
    rows = {k: i for i, k in enumerate(sp.table.keys)}
    sp.table.selectRow(rows["www.gogle.com"])
    assert sp.b_deny.isEnabled() and not sp.b_forget.isEnabled()
    assert "gogle.com и всех его поддоменов" in sp.b_deny.toolTip()
    sp.b_deny.click()
    wait_until(lambda: any(e["name"] == "gogle.com" and e["action"] == "deny" for e in c.site_ex))
    wait_until(lambda: sp.table.item(rows["www.gogle.com"], 6).text() == "исключение: запрещён")
    # решение по запросу можно забыть
    sp.table.selectRow(rows["sberbank-online.xyz"])
    assert sp.b_forget.isEnabled()
    sp.b_forget.click()
    wait_until(lambda: "sberbank-online.xyz" not in c.site_dec)
    wait_until(lambda: sp.table.item(rows["sberbank-online.xyz"], 6).text() == "◆ спросить оператора")
    # проверка имени
    sp.check_in.setText("gogle.com")
    sp.check_btn.click()
    wait_until(lambda: sp.check_result is not None and sp.check_result["name"] == "gogle.com")
    # выше создано исключение «запретить gogle.com» — проверка показывает исключение и причину сходства
    assert not sp.check_res.isHidden() and "исключение" in sp.check_res.text() and "google.com" in sp.check_res.text()
    sp.check_in.setText("evil-bank.xyz")
    sp.check_btn.click()
    wait_until(lambda: sp.check_result is not None and sp.check_result["name"] == "evil-bank.xyz")
    assert "опасный" in sp.check_res.text()
    sp.check_in.setText("не имя")
    sp.check_btn.click()
    wait_until(lambda: any("недопустимое имя" in k for k in win.recent))
    wait_until(lambda: sp.check_btn.isEnabled())
    close(win)


def test_sites_filter_switch_options_and_update(app):
    win = open_window()
    c = win.client
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 10)
    assert sp.f_btn.text() == "Выключить фильтр сайтов"
    sp.f_btn.click()
    wait_until(lambda: not c.sites_on)
    wait_until(lambda: "Фильтр сайтов выключен" in sp.f_state.text() and "Выключен" in sp.f_hint.text())
    assert sp.f_btn.text() == "Включить фильтр сайтов"
    sp.f_btn.click()
    wait_until(lambda: c.sites_on)
    sp.nodoh.click()                                                    # «Запрещать DNS-over-HTTPS»
    wait_until(lambda: c.nodoh)
    sp.noquic.click()
    wait_until(lambda: not c.noquic)
    c.set_mode("strict")
    sp.refresh()
    wait_until(lambda: "«Строгий»" in sp.f_hint.text())
    c.set_mode("interactive")
    sp.upd_btn.click()                                                  # обновление списков идёт в фоне
    wait_until(lambda: c.site_updating and "обновляется…" in sp.lists_lbl.text())
    assert not sp.upd_btn.isEnabled()
    c.site_updating = 1e-6                                              # «закончилось»
    sp.refresh()
    wait_until(lambda: "обновляется…" not in sp.lists_lbl.text() and sp.upd_btn.isEnabled())
    # без защищаемых имён — заметная подсказка
    c.site_prot.clear()
    sp.refresh()
    wait_until(lambda: not sp.org_hint.isHidden())
    assert "Защищаемые имена" in sp.org_hint.text()
    close(win)


def test_sites_exceptions_lists_and_protect(app, monkeypatch, tmp_path):
    from PyQt6.QtWidgets import QDialog, QFileDialog, QMessageBox
    from rubezh.gui.pages import sites as sites_page
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    win = open_window()
    c = win.client
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 10)
    # исключения
    sp.view.set_value("ex", True)
    assert sp.stack.currentIndex() == 1 and not sp.filter.isVisibleTo(sp)
    wait_until(lambda: sp.ex.keys == [1, 2])
    assert sp.ex.item(0, 0).text() == "vk.com" and sp.ex.item(0, 1).text() == "разрешить"
    sp.ex_name.setText("example.org")
    sp.ex_act.setCurrentIndex(sp.ex_act.findData("deny"))
    sp.ex_add.click()
    wait_until(lambda: any(e["name"] == "example.org" and e["action"] == "deny" for e in c.site_ex))
    wait_until(lambda: len(sp.ex.keys) == 3)
    assert not sp.ex_name.text()
    sp.ex.selectRow(0)
    sp.b_exdel.click()
    wait_until(lambda: len(c.site_ex) == 2)
    # списки
    sp.view.set_value("lists", True)
    wait_until(lambda: len(sp.src.keys) == 4)
    assert sp.src.item(0, 0).text() == "☑" and sp.src.item(3, 0).text() == "☐"
    assert sp.src.item(1, 3).text() == "94\xa0312" and sp.src.item(0, 5).text() == "● загружен"
    assert "Tranco, список N4J7W от 17.12.2026" in sp.ref_lbl.text() and "10\xa0000" in sp.ref_lbl.text()
    assert sp.src.item(0, 2).text() == "адреса (URL)"
    sp.src.selectRow(0)
    assert not sp.b_srcdel.isEnabled()                                  # встроенный список — только выключить
    sp.src_click(3, 0)                                                  # «Вкл.» у Phishing Army
    wait_until(lambda: c.site_src[3]["enabled"] == 1)
    wait_until(lambda: sp.src.item(3, 0).text() == "☑")                  # страница получила новое состояние
    sp.src_click(3, 0)
    wait_until(lambda: c.site_src[3]["enabled"] == 0)

    class FakeDialog:
        def __init__(self, parent):
            pass

        def exec(self):
            return QDialog.DialogCode.Accepted

        def value(self):
            return "Мой список", "https://example.com/list.txt", "hosts"

    monkeypatch.setattr(sites_page, "SourceDialog", FakeDialog)
    sp.b_srcadd.click()
    wait_until(lambda: len(c.site_src) == 5)
    wait_until(lambda: len(sp.src.keys) == 5)
    sp.src.selectRow(4)
    assert sp.b_srcdel.isEnabled()
    sp.b_srcdel.click()
    wait_until(lambda: len(c.site_src) == 4)
    # свой список из файла
    f = tmp_path / "my.txt"
    f.write_text("# мой список\nbad-site.example\nother.example\n", encoding="utf-8")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a, **k: (str(f), ""))
    sp.b_import.click()
    wait_until(lambda: any(s["name"] == "my.txt" and s["count"] == 2 for s in c.site_src))
    # защищаемые имена
    sp.prot_in.setText("example.com")
    sp.prot_add.click()
    wait_until(lambda: len(c.site_prot) == 2)
    wait_until(lambda: len(sp.prot.keys) == 2)
    sp.prot.selectRow(1)
    sp.b_protdel.click()
    wait_until(lambda: [p["name"] for p in c.site_prot] == ["zavod-rubezh.ru"])
    close(win)


def test_sites_viewer_and_operator_rights(app):
    viewer = open_window("viewer")
    sp = open_section(viewer, "sites")
    wait_until(lambda: len(sp.table.keys) == 10)
    sp.table.selectRow(sp.table.keys.index("sberbank-online.xyz"))
    assert not sp.f_btn.isEnabled() and not sp.upd_btn.isEnabled()
    assert not sp.noquic.isEnabled() and not sp.nodoh.isEnabled()
    assert not sp.b_allow.isEnabled() and not sp.b_deny.isEnabled() and not sp.b_ask.isEnabled()
    assert not sp.b_forget.isEnabled()
    assert not sp.ex_add.isEnabled() and not sp.b_srcadd.isEnabled() and not sp.b_import.isEnabled()
    assert not sp.prot_add.isEnabled()
    sp.check_in.setText("evil-bank.xyz")                               # проверка имени доступна всем ролям
    assert sp.check_btn.isEnabled()
    sp.check_btn.click()
    wait_until(lambda: sp.check_result is not None and sp.check_result["cat"] == "listed")
    assert "опасный" in sp.check_res.text()
    close(viewer)
    oper = open_window("operator")
    sp = open_section(oper, "sites")
    wait_until(lambda: len(sp.table.keys) == 10)
    sp.table.selectRow(sp.table.keys.index("sberbank-online.xyz"))
    assert sp.b_forget.isEnabled() and not sp.b_allow.isEnabled() and not sp.f_btn.isEnabled()
    close(oper)


def test_sites_in_overview_connections_and_journal(app):
    win = open_window()
    ov = open_section(win, "overview")
    wait_until(lambda: not ov.sites_card.isHidden())
    assert ov.sites_value.text() == "41" and "ожидают решения: 1" in ov.sites_text.text()
    texts = [ov.events.item(r, 3).text() for r in range(ov.events.rowCount())]
    assert any(t.endswith("→ login.evil-bank.xyz (203.0.113.77:443)") for t in texts)
    win.client.sites_on = False
    ov.refresh()
    wait_until(lambda: "выключен" in ov.sites_text.text())
    assert ov.sites_value.isHidden()
    cn = open_section(win, "connections")
    assert cn.table.horizontalHeaderItem(4).text() == "Сайт"
    assert "www.gogle.com" in {cn.table.item(r, 4).text() for r in range(cn.table.rowCount())}
    cn.search.setText("gogle")
    wait_until(lambda: len(cn.table.keys) == 1)
    jr = open_section(win, "journal")
    jr.kind.setCurrentIndex(jr.kind.findData("domain"))
    wait_until(lambda: jr.events and all(e["kind"] == "domain" for e in jr.events))
    texts = [jr.table.item(r, 3).text() for r in range(jr.table.rowCount())]
    assert any("→ login.evil-bank.xyz (203.0.113.77:443)" in t for t in texts)
    jr.table.selectRow(0)
    assert "Сайт: " in jr.detail.text()
    close(win)


def test_domain_prompt_rows():
    """Запрос вида «сайт»: подпись вида, сведения о сайте (не «входящее соединение»)."""
    import time as _t
    from rubezh.gui import fmt
    from rubezh.gui.widgets import prompt_rows
    p = {"id": 7, "created": _t.time(), "last": _t.time(), "hits": 2, "kind": "domain",
         "title": "/usr/bin/firefox открывает www.gogle.com — похож на google.com (пропущена буква)",
         "info": {"domain": "www.gogle.com", "registrable": "gogle.com", "reason": "похож на google.com (пропущена буква)",
                  "client": "/usr/bin/firefox", "src": "192.168.56.102", "dst": "93.184.216.34", "dport": 443,
                  "proto": "tcp", "hook": "connect", "via": "tls,dns"}}
    rows = dict(prompt_rows(p))
    assert fmt.KIND["domain"] == "Сайт"
    assert rows["Сайт"] == "www.gogle.com" and rows["Основной домен"] == "gogle.com"
    assert rows["Кто обращается"] == "/usr/bin/firefox" and rows["Адрес"] == "93.184.216.34:443"
    assert rows["Имя получено из"] == "TLS (SNI), DNS" and "Направление" not in rows and "Откуда" not in rows


def test_demo_sites_client_rules():
    admin, viewer = DemoClient(), DemoClient(role="viewer")
    assert len(admin.sites()["domains"]) == 10
    assert admin.site_check("evil-bank.xyz")["cat"] == "listed" and admin.site_check("example.com")["cat"] == "normal"
    assert admin.site_check("gogle.com")["verdict"] == "ask" and admin.site_check("gogle.com")["registrable"] == "gogle.com"
    for bad in ("", "не имя", "a..b", "x"):
        with pytest.raises(ApiError) as e:
            admin.site_check(bad)
        assert e.value.status == 400
    with pytest.raises(ApiError) as e:
        admin.site_source_del(1)                                        # встроенный список — только выключить
    assert e.value.status == 400
    with pytest.raises(ApiError):
        admin.site_trust("example.com", "разрешить")
    with pytest.raises(ApiError):
        admin.site_import("пусто", "# только комментарий\n")
    for call in (lambda: viewer.set_sites(False), lambda: viewer.site_trust("a.com", "allow"),
                 lambda: viewer.site_protect("a.com"), lambda: viewer.site_update()):
        with pytest.raises(ApiError) as e:
            call()
        assert e.value.status == 403
    viewer.site_check("example.com")                                    # просмотр и проверка — всем
    assert viewer.sites()["enabled"]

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


def demo(role="admin"):
    """Демо-клиент, у запросов которого срок ожидания сдвинут на час: в ходе теста они не истекают."""
    c = DemoClient(role=role)
    for p in c.prompts_:
        p["deadline"] += 3600
    return c


def open_window(role="admin", client=None):
    client = client or demo(role)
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
    assert len(win.pages["requests"].queue.keys) == 13
    assert win.pages["settings"].audit_table.keys and win.pages["settings"].ifs.keys
    assert win.pages["overview"].chart.series
    assert win.nav["requests"].badge.text() == "13"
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

    flaky = Flaky(demo())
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
    assert "203.0.113.15/32" in bl.table.keys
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
    assert "142.250.74.46/32" in bl.table.keys and "10.10.0.15/32" not in bl.table.keys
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


# ---------- этап 19: решения по запросам, чёрный список, отражение в разделах ----------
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


def test_rules_analyzer_summary_text():
    from rubezh.gui.pages.rules import analysis_items, analysis_summary
    err, info = {"level": "error"}, {"level": "info"}
    assert analysis_summary([err, info]) == "Анализатор: 1 ошибка · 1 к сведению"
    assert analysis_summary([info, info, info]) == "Анализатор: 3 к сведению"
    assert analysis_summary([err] * 2) == "Анализатор: 2 ошибки"
    assert analysis_summary([err] * 5 + [info]) == "Анализатор: 5 ошибок · 1 к сведению"
    assert analysis_summary([err] * 21) == "Анализатор: 21 ошибка" and analysis_summary([err] * 11) == "Анализатор: 11 ошибок"
    # старая служба: только warnings — они становятся пунктами-ошибками
    old = analysis_items({"warnings": ["Правило input №8 никогда не сработает"]})
    assert len(old) == 1 and old[0]["level"] == "error" and old[0]["title"].startswith("Правило input №8")
    assert analysis_items({}) == [] and analysis_items({"analysis": [], "warnings": ["x"]}) == []


def test_rules_analyzer_is_compact_and_keeps_state(app):
    from rubezh.gui.pages.rules import AnalysisItem
    win = open_window()
    rl = open_section(win, "rules")
    wait_until(lambda: rl.data is not None and rl.an_box.isVisibleTo(rl))
    assert rl.an_btn.text() == "Анализатор: 1 ошибка · 1 к сведению ▸"             # свёрнут: одна строка
    assert not rl.an_card.isVisibleTo(rl) and rl.diag_card.isHidden()
    assert rl.an_btn.property("tone") == "warn" and COLORS["warn"] in rl.an_btn.styleSheet()
    rl.an_btn.click()
    assert rl.an_card.isVisibleTo(rl) and rl.an_btn.text() == "Анализатор: 1 ошибка · 1 к сведению ▾"
    items = rl.an_card.findChildren(AnalysisItem)
    assert len(items) == 2
    labels = [lb.text() for lb in items[0].findChildren(type(rl.summary))]
    assert "▲" in labels and "Правило input №8 никогда не сработает" in labels
    assert all(lb.wordWrap() for lb in items[0].findChildren(type(rl.summary)) if len(lb.text()) > 3)
    assert "ⓘ" in [lb.text() for lb in items[1].findChildren(type(rl.summary))]
    # обновление раздела не сворачивает список
    rl.refresh()
    wait_until(lambda: not rl.loading)
    QTest.qWait(50)
    assert rl.an_card.isVisibleTo(rl) and len(rl.an_card.findChildren(AnalysisItem)) == 2
    # нажатие на пункт-ошибку: вкладка цепочки input и выделенная строка с handle 10
    rl.view.set_value("text", True)
    items[0].clicked.emit()
    assert rl.view.value == "struct" and rl.chain == "input" and rl.stack.currentIndex() == 0
    assert rl.rules_table.selected_key() == ("input", "10")
    rl.an_btn.click()                                                              # повторное нажатие сворачивает
    assert not rl.an_card.isVisibleTo(rl) and rl.an_btn.text().endswith("▸")
    close(win)


def test_rules_analyzer_neutral_when_only_info(app):
    win = open_window()
    rl = open_section(win, "rules")
    wait_until(lambda: rl.data is not None)
    info = [i for i in rl.data["analysis"] if i["level"] == "info"]
    assert len(info) == 1 and "203.0.113.231" in info[0]["text"] and "нет решения за 120 с, запрос №11" in info[0]["text"]
    rl.data = dict(rl.data, analysis=info)
    rl.render_analysis()
    assert rl.an_btn.text() == "Анализатор: 1 к сведению ▸" and rl.an_btn.property("tone") == "neutral"
    assert COLORS["warn"] not in rl.an_btn.styleSheet() and COLORS["muted"] in rl.an_btn.styleSheet()
    rl.data = dict(rl.data, analysis=[])                                           # пунктов нет — строки нет совсем
    rl.render_analysis()
    assert rl.an_box.isHidden()
    rl.data = dict(rl.data, analysis=None, warnings=["Правило input №8 никогда не сработает"])    # старая служба
    rl.render_analysis()
    assert rl.an_btn.text() == "Анализатор: 1 ошибка ▸" and rl.an_btn.property("tone") == "warn"
    close(win)


def test_rules_analyzer_unban_and_open(app, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox, QPushButton
    from rubezh.gui.pages.rules import UNBAN_ASK
    win = open_window()
    c = win.client
    rl = open_section(win, "rules")
    wait_until(lambda: rl.data is not None and rl.an_box.isVisibleTo(rl))
    rl.an_btn.click()
    buttons = lambda: [b.text() for b in rl.an_card.findChildren(QPushButton)]     # noqa: E731
    assert buttons() == ["Снять запрет", "Открыть в чёрном списке"]
    asked, notes = [], []
    monkeypatch.setattr(win, "notify", lambda text, kind="ok", *a, **k: notes.append(text))
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.No)
    next(b for b in rl.an_card.findChildren(QPushButton) if b.text() == "Снять запрет").click()
    QTest.qWait(100)
    assert asked == [UNBAN_ASK] and c._find("address", "", "203.0.113.231") is not None      # отказ — запрет на месте
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.Yes)
    next(b for b in rl.an_card.findChildren(QPushButton) if b.text() == "Снять запрет").click()
    wait_until(lambda: c._find("address", "", "203.0.113.231") is None)
    wait_until(lambda: rl.an_btn.text() == "Анализатор: 1 ошибка ▾")                # пункт «к сведению» исчез, список открыт
    assert "Запрет снят" in notes and buttons() == []
    assert not any(i["level"] == "info" for i in c.rules()["analysis"])
    rl.data = dict(rl.data, analysis=[{"level": "info", "title": "t", "text": "x", "chain": "", "handle": None,
                                       "actions": [{"action": "open", "section": "blacklist",
                                                    "label": "Открыть в чёрном списке"}]}])
    rl.an_sig = None
    rl.render_analysis()
    next(b for b in rl.an_card.findChildren(QPushButton) if b.text() == "Открыть в чёрном списке").click()
    assert win.current == "blacklist"
    close(win)


def test_rules_analyzer_viewer_has_no_buttons(app):
    from PyQt6.QtWidgets import QPushButton
    win = open_window(role="viewer")
    rl = open_section(win, "rules")
    wait_until(lambda: rl.data is not None and rl.an_box.isVisibleTo(rl))
    rl.an_btn.click()
    assert rl.an_card.isVisibleTo(rl) and rl.an_card.findChildren(QPushButton) == []
    assert "203.0.113.231" in " ".join(lb.text() for lb in rl.an_card.findChildren(type(rl.summary)))     # текст виден
    close(win)


def test_apps_critical_mark_and_confirmation(app, monkeypatch):
    from rubezh.gui.pages import apps as apps_page
    win = open_window()
    c = win.client
    ap = open_section(win, "apps")
    wait_until(lambda: len(ap.table.keys) == 13)
    rows = {k: i for i, k in enumerate(ap.table.keys)}
    py = ap.table.item(rows["/usr/bin/python3.12"], 0)
    assert py.text() == "⚠ python3.12" and "интерпретатор" in py.toolTip()
    assert ap.table.item(rows["/usr/lib/systemd/systemd-resolved"], 0).toolTip().rstrip().endswith("перестанут открываться сайты по именам")
    assert ap.table.item(rows["/usr/bin/curl"], 0).text() == "curl"                     # обычная программа — без пометки
    asked = []
    answer = [False]
    monkeypatch.setattr(apps_page, "confirm_critical", lambda parent, lines: asked.append(lines) or answer[0])
    # обычная программа — без вопроса
    ap.table.select_keys(["/usr/bin/curl"])
    ap.b_deny.click()
    wait_until(lambda: c._find("app", "path", "/usr/bin/curl"))
    assert asked == []
    # важная: отказ — решение не меняется
    ap.table.select_keys(["/usr/bin/python3.12", "/usr/lib/systemd/systemd-resolved"])
    ap.b_deny.click()
    QTest.qWait(150)
    worker.wait_idle()
    assert len(asked) == 1 and len(asked[0]) == 2 and asked[0][0].startswith("python3.12 — интерпретатор")
    assert asked[0][1].startswith("systemd-resolved — системный компонент")
    assert c._find("app", "path", "/usr/bin/python3.12")["action"] == "ask"
    assert c._find("app", "path", "/usr/lib/systemd/systemd-resolved") is None
    # согласие — запрещены
    answer[0] = True
    ap.b_deny.click()
    wait_until(lambda: c._find("app", "path", "/usr/bin/python3.12")["action"] == "deny")
    assert c._find("app", "path", "/usr/lib/systemd/systemd-resolved")["action"] == "deny" and len(asked) == 2
    # «Разрешить» важной программы вопроса не вызывает
    ap.table.select_keys(["/usr/bin/python3.12"])
    ap.b_allow.click()
    wait_until(lambda: c._find("app", "path", "/usr/bin/python3.12")["action"] == "allow")
    assert len(asked) == 2
    close(win)


def test_apps_send_handles_service_confirm_replies(app, monkeypatch):
    """Служба может ответить пунктом «нужно подтверждение» (verdicts/many) или HTTP 409 с полем confirm."""
    from rubezh.gui.pages import apps as apps_page
    win = open_window()
    c = win.client
    ap = open_section(win, "apps")
    wait_until(lambda: len(ap.table.keys) == 13)
    item = [{"kind": "app", "scope": "path", "object": "/usr/bin/python3.12"}]
    asked, answer = [], [False]
    monkeypatch.setattr(apps_page, "confirm_critical", lambda parent, lines: asked.append(lines) or answer[0])
    ap.send("deny", item)                                                  # без confirm: ошибка в errors → вопрос
    QTest.qWait(150)
    worker.wait_idle()
    assert len(asked) == 1 and asked[0][0].startswith("python3.12 — интерпретатор")
    assert c._find("app", "path", "/usr/bin/python3.12")["action"] == "ask"
    answer[0] = True
    ap.send("deny", item)
    wait_until(lambda: c._find("app", "path", "/usr/bin/python3.12")["action"] == "deny")
    assert len(asked) == 2
    real, calls = c.verdict_many, []

    def many(action, items, ttl=None, confirm=False):
        calls.append(confirm)
        if not confirm:
            raise ApiError(409, "нужно подтверждение: python3.12 — интерпретатор", {"confirm": "python3.12 — интерпретатор"})
        return real(action, items, ttl, confirm)
    monkeypatch.setattr(c, "verdict_many", many)
    ap.send("deny", item)                                                  # 409 с confirm: вопрос и повтор с confirm
    wait_until(lambda: calls == [False, True])
    worker.wait_idle()
    assert len(asked) == 3 and asked[2][0].startswith("python3.12 — интерпретатор")
    answer[0] = False
    ap.send("deny", item)                                                  # отказ — повтора нет
    QTest.qWait(150)
    worker.wait_idle()
    assert calls == [False, True, False] and len(asked) == 4
    close(win)


def test_demo_critical_apps_need_confirm(app):
    c = demo()
    c.login("dorlov", "")
    crit = {a["path"]: a["critical"] for a in c.apps()["apps"]}
    assert crit["/usr/bin/python3.12"].startswith("python3.12 — интерпретатор") and "rubezh-gui" in crit["/usr/bin/python3.12"]
    assert crit["/usr/lib/systemd/systemd-resolved"].startswith("systemd-resolved — системный компонент")
    assert crit["/usr/bin/curl"] == ""
    with pytest.raises(ApiError) as e:
        c.verdict_put("app", "/usr/bin/python3.12", "deny")
    assert e.value.status == 409 and e.value.data["confirm"] == crit["/usr/bin/python3.12"]
    assert e.value.message.startswith("нужно подтверждение: ")
    many = c.verdict_many("deny", [{"kind": "app", "object": "/usr/bin/python3.12"},
                                   {"kind": "app", "object": "/usr/bin/curl"}])
    assert [d["verdict"]["object"] for d in many["done"]] == ["/usr/bin/curl"]
    assert many["errors"][0]["object"] == "/usr/bin/python3.12" and many["errors"][0]["error"].startswith("нужно подтверждение")
    assert c.verdict_put("app", "/usr/bin/python3.12", "deny", confirm=True)["verdict"]["action"] == "deny"
    assert c.verdict_put("app", "/usr/bin/python3.12", "allow")["verdict"]["action"] == "allow"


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
    p = demo().prompts()["prompts"]
    p = next(x for x in p if x["id"] == 2)
    from rubezh.gui.widgets import prompt_rows
    rows = dict(prompt_rows(p))
    assert rows["PID"] == "5127" and rows["Пользователь"] == "danila" and rows["Адрес"] == "93.184.216.34:443"
    assert rows["Направление"] == "исходящее" and rows["Протокол"] == "tcp" and rows["Программа"] == "curl"


def test_tray_service_has_no_popups(app, monkeypatch):
    """Трей только считает запросы и меняет режим: окон запросов и уведомлений на каждый запрос нет."""
    import rubezh.gui.tray as tray_mod
    assert not hasattr(tray_mod, "PromptDialog") and not hasattr(TrayService, "notify")   # уведомлений из трея нет
    shown = []
    monkeypatch.setattr(tray_mod.QSystemTrayIcon, "showMessage", lambda self, *a: shown.append(a))
    client = demo()
    svc = TrayService()
    assert not svc.available                            # offscreen: системного трея нет
    svc.attach(client, "admin")
    wait_until(lambda: svc.pending == 13)
    QTest.qWait(100)
    assert not hasattr(svc, "dialogs") and not shown
    assert not [w for w in app.topLevelWidgets() if w.isVisible()]
    assert len(client.prompts()["prompts"]) == 13       # запросы ждут решения в очереди
    svc.mode_actions["strict"].trigger()
    wait_until(lambda: svc.mode == "strict" and svc.mode_menu.title() == "Режим: Строгий")
    svc.stop()
    assert svc.pending == 0


def test_tray_service_viewer_counts_prompts(app):
    svc = TrayService()
    svc.attach(demo(role="viewer"), "viewer")
    wait_until(lambda: svc.mode == "interactive" and svc.pending == 13)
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
    ch = parse_listing(demo().rules()["listing"])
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
    ctl.login.logged_in.emit(demo(), {"login": "admin", "role": "admin"})     # успешный вход
    assert ctl.win.isVisible() and not ctl.login.isVisible()
    wait_until(lambda: ctl.win.status is not None and ctl.tray.pending == 13)      # трей считает запросы, окон нет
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


# ---------- этап 18: «Сайты» ----------
def test_sites_filter_switch_options_and_update(app):
    win = open_window()
    c = win.client
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 11)                        # 10 посещённых + «casino-bonus.top» с решением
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


def test_sites_in_overview_connections_and_journal(app):
    win = open_window()
    ov = open_section(win, "overview")
    wait_until(lambda: not ov.sites_card.isHidden())
    assert ov.sites_value.text() == "41" and "заблокировано" in ov.sites_text.text()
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


def test_demo_sites_client_rules():
    admin, viewer = demo(), demo(role="viewer")
    assert len(admin.sites()["domains"]) == 10
    assert admin.site_check("evil-bank.xyz")["cat"] == "listed" and admin.site_check("example.com")["cat"] == "normal"
    assert admin.site_check("gogle.com")["verdict"] == "block" and admin.site_check("gogle.com")["registrable"] == "gogle.com"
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


# ---------- этап 20: единые решения ----------
def yes_always(monkeypatch):
    """Подтверждения QMessageBox.question — «Да»; список заданных вопросов возвращается."""
    from PyQt6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a) or QMessageBox.StandardButton.Yes)
    return asked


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
    wait_until(lambda: len(ap.table.keys) == 13)
    ap.table.selectRow(0)
    assert not any(b.isEnabled() for b in (ap.b_allow, ap.b_deny, ap.b_ask, ap.b_mode, ap.b_add))
    assert "Недоступно" in ap.b_allow.toolTip()
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 11)
    sp.table.selectRow(0)
    assert not any(b.isEnabled() for b in (sp.b_allow, sp.b_deny, sp.b_mode, sp.b_add))
    cn = open_section(win, "connections")
    cn.table.selectRow(0)
    assert not cn.btn_kill.isEnabled() and not cn.btn_block.isEnabled()
    rq = open_section(win, "requests")
    assert rq.queue.keys and not rq.b_deny.isEnabled()
    rq.queue.select_keys([1])
    assert not any(b.isEnabled() for b in (rq.b_once, rq.b_always, rq.b_deny, rq.b_bl))
    assert "Недоступно" in rq.b_once.toolTip()
    rq.btn_all.click()
    assert len(rq.queue.selected_keys()) == 13 and not rq.b_deny.isEnabled()
    rq.table.selectRow(0)
    assert not rq.btn_del.isEnabled()
    st = open_section(win, "settings")
    assert not st.mode_buttons["strict"].isEnabled() and not st.users_box.isVisibleTo(st)
    wait_until(lambda: st.timeout is not None)
    assert not st.tm_input.isEnabled() and not st.tm_add_btn.isEnabled() and not st.tm_auto.isEnabled()
    rl = open_section(win, "rules")
    assert not rl.apply_btn.isEnabled() and not rl.rollback_btn.isEnabled()
    wait_until(lambda: rl.managed_table.keys)
    rl.managed_table.selectRow(0)
    assert not rl.managed_del.isEnabled()
    close(win)


def test_decide_request_and_delete_everywhere(app, monkeypatch):
    """Решение по одному запросу — без подтверждения; оно сразу видно в «Принятых решениях»; удаление — с вопросом."""
    asked = yes_always(monkeypatch)
    win = open_window()
    c = win.client
    rq = open_section(win, "requests")
    before = len(rq.table.keys)
    assert len(rq.queue.keys) == 13 and rq.head.text() == "Ожидают решения · 13"
    assert not any(b.isEnabled() for b in (rq.b_once, rq.b_always, rq.b_deny, rq.b_bl))      # ничего не выделено
    rq.queue.select_keys([2])
    assert rq.b_always.isEnabled() and rq.b_deny.isEnabled() and not rq.b_bl.isEnabled()      # программа — не в чёрный список
    assert rq.b_deny.text() == "Запретить"
    rq.queue.select_keys([3])
    assert rq.b_deny.text() == "Запретить порт" and rq.b_bl.isEnabled()
    rq.queue.select_keys([2])
    rq.b_always.click()                                 # «Разрешить всегда»
    wait_until(lambda: len(rq.queue.keys) == 12)
    wait_until(lambda: len(rq.table.keys) == before + 1)
    assert not asked and win.nav["requests"].badge.text() in ("12", "13")
    v = next(v for v in c.verdicts_ if v["prompt"] == 2)
    assert (v["kind"], v["object"], v["action"], v["origin"]) == ("app", "/usr/bin/curl", "allow", "prompt")
    rq.table.selectRow(rq.table.keys.index(v["id"]))
    assert rq.btn_del.isEnabled()
    rq.btn_del.click()
    wait_until(lambda: v["id"] not in rq.table.keys)
    assert asked[-1][1] == "Удалить решение" and asked[-1][2] == (
        "Решение будет удалено везде: в чёрном списке, правилах и разделах. Следующее подключение снова пойдёт "
        "по правилам и режиму работы.")
    assert c._find("app", "path", "/usr/bin/curl") is None
    close(win)


def test_requests_queue_table_filter_and_detail(app):
    """Очередь: столбцы, порядок (ближайшие к автоблокировке первыми), вид, поиск, подробности, «Выделить все»."""
    win = open_window()
    c = win.client
    rq = open_section(win, "requests")
    heads = [rq.queue.horizontalHeaderItem(i).text() for i in range(rq.queue.columnCount())]
    assert heads == ["Вид", "Откуда", "Куда", "Попыток", "Первая попытка", "Последняя", "Осталось"]
    pr = c.prompts()
    assert pr["ttl"] == 120 and all(p["deadline"] == p["created"] + 120 + 3600 for p in pr["prompts"])
    assert rq.queue.keys == [p["id"] for p in sorted(pr["prompts"], key=lambda p: (p["deadline"], p["id"]))]
    row = {k: i for i, k in enumerate(rq.queue.keys)}
    cell = lambda pid, col: rq.queue.item(row[pid], col).text()                    # noqa: E731
    assert (cell(1, 0), cell(1, 1), cell(1, 2), cell(1, 3)) == ("Соединение", "203.0.113.55", "192.168.56.102:22/tcp", "9")
    assert (cell(2, 0), cell(2, 1), cell(2, 2)) == ("Программа", "curl (danila)", "93.184.216.34:443/tcp")
    assert [rq.kind.buttons[k].text() for k in ("all", "input", "app")] == ["Все  13", "Соединения  11", "Программы  2"]
    assert "domain" not in rq.kind.buttons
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
    assert "9" in texts and "203.0.113.55:51822" in texts and "192.168.56.102:22" in texts
    rq.queue.select_keys([1, 3])
    assert rq.detail_box.isHidden()
    rq.search.setText("danila")                          # поиск по пользователю программы
    assert sorted(rq.queue.keys) == [2, 13]
    rq.search.setText("tool")
    assert rq.queue.keys == [13]
    close(win)


def test_requests_auto_note_and_countdown(app):
    """Пояснение над очередью берётся из настроек; «Осталось» идёт назад на месте: таблица не перестраивается."""
    import time as _t
    win = open_window()
    win.timer.stop()                                    # данные страницы меняются только вручную
    c = win.client
    rq = open_section(win, "requests")
    wait_until(lambda: rq.timeout is not None)
    assert rq.auto.text() == ("Без решения через 120 с: входящее — адрес источника в чёрный список на 24 ч; программа — "
                              "запрет. Адреса администратора и своей подсети блокируются только по порту. "
                              "Настройка — в «Настройках».")
    c.timeout_set(input="port")
    rq.refresh()
    wait_until(lambda: "запрет только порта" in rq.auto.text())
    now = _t.time()
    for p in rq.prompts:
        p["deadline"] = now + 3600
    rq.prompts[0]["deadline"] = now + 20
    rq.prompts[1]["deadline"] = now + 100
    rq.render()
    first, second = rq.prompts[0]["id"], rq.prompts[1]["id"]
    left = lambda pid: rq.queue.item(rq.queue.keys.index(pid), 6)               # noqa: E731
    assert left(first).text() in ("20 с", "21 с") and left(second).text() in ("100 с", "101 с")
    red = COLORS["drop"].upper()
    assert left(first).foreground().color().name().upper() == red
    assert left(second).foreground().color().name().upper() != red
    rq.queue.select_keys([first, second])
    it, sig = left(first), rq.queue._sig
    rq.prompts[0]["deadline"] = _t.time() + 7
    rq.prompts[1]["deadline"] = _t.time() + 29
    rq.tick()
    assert left(first) is it and rq.queue._sig == sig                          # ячейка обновлена на месте
    assert left(first).text() in ("7 с", "8 с") and sorted(rq.queue.selected_keys()) == sorted([first, second])
    assert left(second).foreground().color().name().upper() == red             # меньше 30 с — красным
    close(win)


def test_demo_prompt_expiry_applies_auto_block():
    """Через 120 с без решения запрос блокируется сам: адрес — в чёрный список, защищённый адрес — только порт,
    программа — запрет; настройка «только порт» действует."""
    import time as _t
    c = demo()
    mk = lambda pid, src, kind="input": {                                           # noqa: E731
        "id": pid, "created": _t.time() - 130, "last": _t.time() - 5, "hits": 1, "kind": kind, "title": "t",
        "deadline": _t.time() - 10, "info": {"src": src, "dst": "192.168.56.102", "dport": 22, "proto": "tcp",
                                             "hook": "input"}}
    c.prompts_[:] = [mk(70, "203.0.113.200"), mk(71, "10.10.0.5"), mk(72, "192.168.56.77"),
                     {"id": 73, "created": _t.time() - 130, "last": _t.time() - 5, "hits": 1, "kind": "app", "title": "t",
                      "deadline": _t.time() - 10, "info": {"path": "/home/danila/new-tool", "comm": "new-tool"}}]
    assert c.prompts()["prompts"] == []
    v = c._find("address", "", "203.0.113.200")
    assert v and v["origin"] == "auto" and v["who"] == "rubezhd" and v["action"] == "deny"
    assert v["origin_text"] == "нет решения за 120 с, запрос №70" and v["expires"] > _t.time() + 80000
    assert c._find("address", "", "10.10.0.5") is None and c._find("address", "", "192.168.56.77") is None
    assert c._find("port", "input", "10.10.0.5|tcp|22")["origin"] == "auto"               # свой адрес из списка защиты
    assert c._find("port", "input", "192.168.56.77|tcp|22")["origin"] == "auto"           # подсеть LAN (автоматически)
    assert c._find("app", "path", "/home/danila/new-tool")["action"] == "deny"
    c.timeout_set(input="port")
    c.prompts_[:] = [mk(80, "203.0.113.201")]
    c.prompts()
    assert c._find("address", "", "203.0.113.201") is None and c._find("port", "input", "203.0.113.201|tcp|22")


def test_requests_mass_decision(app, monkeypatch):
    """Массовое решение: подтверждение при нескольких запросах, итог «Запрещено: N, ошибок: M», чёрный список только
    для входящих, выделение не теряется при обновлении."""
    asked = yes_always(monkeypatch)
    win = open_window()
    c = win.client
    shown = []
    monkeypatch.setattr(win, "notify", lambda text, kind="info": shown.append((text, kind)))
    rq = open_section(win, "requests")
    # выделение сохраняется, когда данные запроса обновились
    rq.queue.select_keys([4, 5])
    next(p for p in c.prompts_ if p["id"] == 4)["hits"] = 99
    rq.refresh()
    wait_until(lambda: any(rq.queue.item(r, 3).text() == "99" for r in range(rq.queue.rowCount())))
    assert sorted(rq.queue.selected_keys()) == [4, 5]
    # один запрос исчез (решён в другом месте): ошибка не мешает остальным
    c.prompts_[:] = [p for p in c.prompts_ if p["id"] != 5]
    rq.b_deny.click()
    wait_until(lambda: shown)
    assert asked[-1][2] == "Запретить порт 2 запроса?"
    assert shown[-1] == ("Запрещено: 1, ошибок: 1 — запрос 5 уже решён", "ok")
    assert all(p["id"] not in (4, 5) for p in c.prompts()["prompts"])
    assert c._find("port", "input", "198.51.100.14|tcp|22")["action"] == "deny"
    # смешанное выделение: в чёрный список нельзя, подсказка объясняет; кнопка зовётся «Запретить»
    rq.queue.select_keys([1, 2])
    assert rq.b_deny.isEnabled() and not rq.b_bl.isEnabled() and "только адреса входящих" in rq.b_bl.toolTip()
    assert rq.b_deny.text() == "Запретить"
    # все входящие сразу — в чёрный список
    rq.kind.set_value("input", True)
    rq.btn_all.click()
    n = len(rq.queue.keys)
    assert n == 9 and rq.b_bl.isEnabled() and "Внести адрес" in rq.b_bl.toolTip()
    rq.b_bl.click()
    assert asked[-1][2] == f"Запретить и внести в чёрный список {n} запросов?"
    wait_until(lambda: not rq.queue.keys)
    nets = {i["net"] for i in c.blacklist()["items"]}
    assert {"203.0.113.55/32", "198.18.0.5/32", "203.0.113.230/32", "10.10.0.31/32"} <= nets
    assert shown[-1][0] == f"Внесено в чёрный список: {n}" and len(c.prompts()["prompts"]) == 2
    # один запрос — без подтверждения; «разрешить один раз» (60 с)
    rq.kind.set_value("all", True)
    asked.clear()
    rq.queue.select_keys([13])
    rq.b_once.click()
    wait_until(lambda: len(c.prompts()["prompts"]) == 1)
    assert not asked and shown[-1][0] == "Разрешено один раз: 1"
    assert c._find("app", "file", "/home/danila/tool")["expires"] > 0
    close(win)


def test_deny_to_blacklist_from_queue(app):
    """«В чёрный список»: адрес в чёрном списке виден на вкладке «Адреса», в «Принятых решениях» и в блоке правил."""
    win = open_window()
    c = win.client
    rq = open_section(win, "requests")
    rq.queue.select_keys([3])
    assert rq.b_bl.isEnabled()
    rq.b_bl.click()
    wait_until(lambda: any(i["net"] == "10.10.0.31/32" for i in c.blacklist()["items"]))
    item = next(i for i in c.blacklist()["items"] if i["net"] == "10.10.0.31/32")
    assert item["source"] == "по запросу №3" and item["who"] == "dorlov" and item["id"]
    wait_until(lambda: 3 not in rq.queue.keys)
    wait_until(lambda: item["id"] in rq.table.keys)
    bl = open_section(win, "blacklist")
    assert "10.10.0.31/32" in bl.table.keys
    assert "10.10.0.31" in c.rules()["managed"]["text"]
    close(win)


def test_requests_decisions_table_and_filter(app):
    win = open_window()
    c = win.client
    rq = open_section(win, "requests")
    heads = [rq.table.horizontalHeaderItem(i).text() for i in range(rq.table.columnCount())]
    assert heads == ["Время", "Кто", "Вид", "Объект", "Действие", "Происхождение", "Действует до", "Где видно"]
    vs = c.verdicts()["verdicts"]
    assert len(rq.table.keys) == len(vs) == 19
    assert rq.table.keys == [v["id"] for v in vs]
    row = rq.table.keys.index(next(v["id"] for v in vs if v["object"] == "198.51.100.140|tcp|443"))
    cell = lambda r, col: rq.table.item(r, col).text()                      # noqa: E731
    assert (cell(row, 2), cell(row, 3), cell(row, 4), cell(row, 5), cell(row, 6), cell(row, 7)) == (
        "адрес → порт", "198.51.100.140 → порт 443/tcp", "● разрешено", "по запросу №8", "бессрочно", "Соединения")
    assert {cell(r, 2) for r in range(rq.table.rowCount())} == {"адрес", "адрес → порт", "программа", "сайт"}
    assert {cell(r, 5) for r in range(rq.table.rowCount())} >= {"вручную", "разрыв соединения", "по запросу №12",
                                                                "нет решения за 120 с, запрос №27"}
    ask = next(r for r in range(rq.table.rowCount()) if cell(r, 3) == "python3.12")
    assert cell(ask, 4) == "◆ спросить"
    rq.filter.set_value("deny", True)
    assert 0 < len(rq.table.keys) < 19
    assert all(cell(r, 4) == "■ запрещено" for r in range(rq.table.rowCount()))
    assert all(cell(r, 7).startswith(("Чёрный список →", "Приложения")) or "Правила" in cell(r, 7)
               for r in range(rq.table.rowCount()))
    rq.filter.set_value("allow", True)
    assert all(cell(r, 4) == "● разрешено" for r in range(rq.table.rowCount()))
    assert rq.filter.buttons["allow"].text().startswith("Разрешено") and "ask" not in rq.filter.buttons
    close(win)


def test_blacklist_tabs_unified(app, monkeypatch):
    """Чёрный список — представление единых решений: источник, имена программ, снятие везде."""
    asked = yes_always(monkeypatch)
    win = open_window()
    c = win.client
    bl = open_section(win, "blacklist")
    assert bl.subtitle() == "Всё, что запрещено: адреса, порты, программы, сайты"
    assert [bl.view.buttons[k].text() for k in ("addr", "ports", "apps", "sites")] == [
        "Адреса  9", "Порты  2", "Приложения  3", "Сайты  2"]
    heads = [bl.table.horizontalHeaderItem(i).text() for i in range(bl.table.columnCount())]
    assert heads[:5] == ["Адрес / подсеть", "Откуда", "Причина", "Кто", "Добавлен"]
    rows = {k: i for i, k in enumerate(bl.table.keys)}
    src = lambda net: bl.table.item(rows[net], 1).text()                  # noqa: E731
    assert src("203.0.113.47/32") == "по запросу №12" and src("192.0.2.88/32") == "разрыв соединения"
    assert src("203.0.113.9/32") == "вручную" and src("198.51.100.71") == "правила / командная строка"
    assert src("203.0.113.231/32") == "нет решения за 120 с, запрос №11"
    assert bl.table.item(rows["203.0.113.47/32"], 2).text() == "перебор паролей SSH"
    assert bl.table.item(rows["203.0.113.47/32"], 3).text() == "dorlov"
    assert bl.table.item(rows["198.51.100.71"], 3).text() == "—"
    assert bl.stack.currentIndex() == 0 and not bl.del_btn.isEnabled()
    # адрес с решением снимается по id и исчезает из всех разделов
    vid = c._find("address", "", "192.0.2.88")["id"]
    bl.table.selectRow(rows["192.0.2.88/32"])
    bl.del_btn.click()
    assert asked[-1][1] == "Снять блокировку"
    wait_until(lambda: "192.0.2.88/32" not in bl.table.keys)
    assert not any(v["id"] == vid for v in c.verdicts()["verdicts"]) and "192.0.2.88" not in c.rules()["managed"]["text"]
    # адрес без решения (правила, командная строка) — через /api/blacklist
    bl.table.selectRow(bl.table.keys.index("192.0.2.0/26"))
    bl.del_btn.click()
    wait_until(lambda: "192.0.2.0/26" not in bl.table.keys)
    # порты
    bl.view.set_value("ports", True)
    assert bl.stack.currentIndex() == 1
    heads = [bl.ports_table.horizontalHeaderItem(i).text() for i in range(bl.ports_table.columnCount())]
    assert heads == ["Адрес устройства", "Порт", "Узел", "Кто", "Когда", "Действует до", "Основание"]
    t = bl.ports_table
    assert t.keys == [d["id"] for d in c.blacklist()["ports"]] and len(t.keys) == 2 and not bl.b_port.isEnabled()
    row = {t.item(r, 0).text(): r for r in range(t.rowCount())}
    cell = lambda r, col: t.item(r, col).text()                            # noqa: E731
    assert (cell(row["10.10.0.77"], 1), cell(row["10.10.0.77"], 2), cell(row["10.10.0.77"], 6)) == (
        "5432/tcp", "транзит → 10.10.0.20", "по запросу №16")
    assert cell(row["10.10.0.5"], 6) == "нет решения за 120 с, запрос №9"
    t.selectRow(row["10.10.0.77"])
    assert bl.b_port.isEnabled()
    bl.b_port.click()
    wait_until(lambda: len(t.keys) == 1)
    assert asked[-1][1] == "Снять запрет" and "10.10.0.77 → порт 5432/tcp" in asked[-1][2] and "везде" in asked[-1][2]
    # приложения: «Программа» — название, путь в подсказке, «Источник» — происхождение
    bl.view.set_value("apps", True)
    assert bl.stack.currentIndex() == 2
    a = bl.apps_table
    heads = [a.horizontalHeaderItem(i).text() for i in range(a.columnCount())]
    assert heads == ["Программа", "Область", "Пользователь", "Источник", "Кто", "Когда", "Действует до"]
    names = {a.item(r, 0).text(): r for r in range(a.rowCount())}
    assert set(names) == {"miner", "netcat", "папка /tmp/"}
    assert a.item(names["netcat"], 0).toolTip() == "/usr/bin/nc.openbsd"
    assert (a.item(names["netcat"], 1).text(), a.item(names["netcat"], 3).text()) == ("программа", "по запросу №33")
    assert (a.item(names["папка /tmp/"], 1).text(), a.item(names["папка /tmp/"], 3).text()) == ("папка", "вручную")
    assert a.item(names["miner"], 3).text() == "нет решения за 120 с, запрос №27"
    a.selectRow(names["miner"])
    bl.b_app.click()
    wait_until(lambda: "miner" not in {a.item(r, 0).text() for r in range(a.rowCount())})
    assert c.apps()["apps"][-1]["state"] == "mode"                          # программа снова — по режиму работы
    # сайты
    bl.view.set_value("sites", True)
    assert bl.stack.currentIndex() == 3
    st = bl.sites_table
    heads = [st.horizontalHeaderItem(i).text() for i in range(st.columnCount())]
    assert heads == ["Сайт", "Источник", "Кто", "Когда", "Действует до"]
    assert [st.item(r, 0).text() for r in range(st.rowCount())] == ["sberbank-online.xyz", "casino-bonus.top"]
    assert st.item(0, 1).text() == "по запросу №14" and st.item(1, 1).text() == "вручную"
    st.selectRow(0)
    bl.b_site.click()
    wait_until(lambda: len(st.keys) == 1)
    assert c._find("site", "", "sberbank-online.xyz") is None
    d = next(x for x in c.sites()["domains"] if x["name"] == "sberbank-online.xyz")
    assert d["exception"] is None
    # выбранная вкладка не сбрасывается при обновлении
    bl.refresh()
    wait_until(lambda: not bl.loading)
    assert bl.view.value == "sites" and bl.stack.currentIndex() == 3
    close(win)


def test_blacklist_operator_cannot_remove_admin_decisions(app, monkeypatch):
    yes_always(monkeypatch)
    win = open_window("operator")
    bl = open_section(win, "blacklist")
    bl.view.set_value("apps", True)
    a = bl.apps_table
    names = {a.item(r, 0).text(): r for r in range(a.rowCount())}
    a.selectRow(names["папка /tmp/"])                                        # решение по папке — администратор
    assert not bl.b_app.isEnabled() and bl.b_app.toolTip() == "Решения по пакету и папке снимает администратор"
    a.selectRow(names["netcat"])                                             # решение по пути — оператор
    assert bl.b_app.isEnabled()
    close(win)


def test_apps_single_table_states_and_filters(app, monkeypatch):
    """«Приложения»: одна таблица с названиями и состояниями, фильтр со счётчиками, поиск, подробности."""
    asked = yes_always(monkeypatch)
    win = open_window()
    c = win.client
    ap = open_section(win, "apps")
    wait_until(lambda: len(ap.table.keys) == 13)
    assert not hasattr(ap, "view") and not hasattr(ap, "stack") and not hasattr(ap, "dec") and not hasattr(ap, "b_group")
    assert "Фильтр программ включён" in ap.cg_state.text() and "«Интерактивный»" in ap.cg_hint.text()
    assert not ap.alarm.isHidden() and "Изменённых программ из пакетов: 1" in ap.alarm.text()
    heads = [ap.table.horizontalHeaderItem(i).text() for i in range(ap.table.columnCount())]
    assert heads == ["Название", "Пакет", "Происхождение", "Состояние", "Последняя активность", "Куда"]
    rows = {k: i for i, k in enumerate(ap.table.keys)}
    state = lambda path: ap.table.item(rows[path], 3).text()                    # noqa: E731
    assert state("/snap/firefox/6738/usr/lib/firefox/firefox") == "● разрешена"
    assert state("/usr/libexec/gnome-terminal-server") == "● разрешена (из пакета)"
    assert state("/usr/bin/curl") == "⏱ ждёт решения" and state("/home/danila/tool") == "⏱ ждёт решения"
    assert state("/usr/bin/python3.12") == "◆ спросить" and state("/var/ossec/bin/wazuh-modulesd") == "○ по режиму работы"
    assert state("/usr/bin/nc.openbsd") == "■ запрещена" and state("/usr/sbin/sshd") == "■ запрещена (изменена)"
    assert state("/opt/monitor/bin/agent") == "● разрешена"                      # решение по папке
    name = ap.table.item(rows["/snap/firefox/6738/usr/lib/firefox/firefox"], 0)
    assert name.text() == "Firefox" and name.font().bold()
    assert "/snap/firefox/6738/usr/lib/firefox/firefox" in name.toolTip() and "Веб-браузер" in name.toolTip()
    assert ap.table.item(rows["/usr/bin/curl"], 1).text() == "curl" and ap.table.item(rows["/home/danila/tool"], 1).text() == "—"
    assert ap.table.item(rows["/usr/bin/curl"], 5).text() == "www.gogle.com, 1.1.1.1:443/tcp"
    assert ap.table.item(rows["/usr/sbin/sshd"], 2).text().startswith("⚠ из пакета, но изменена")
    assert "8.5.0-2ubuntu10.6" in ap.table.item(rows["/usr/bin/curl"], 2).toolTip()
    assert [ap.filter.buttons[k].text() for k, _ in ap.filter.items.items()] == [
        "Все  13", "Разрешены  6", "Запрещены  3", "Спросить  1", "По режиму  1", "Ждут решения  2"]
    ap.filter.set_value("pending", True)
    assert sorted(ap.table.keys) == ["/home/danila/tool", "/usr/bin/curl"]
    ap.filter.set_value("all", True)
    ap.search.setText("ossec")                                                   # поиск по пути
    assert ap.table.keys == ["/var/ossec/bin/wazuh-modulesd"]
    ap.search.setText("netcat")                                                  # по названию и по пакету
    assert ap.table.keys == ["/usr/bin/nc.openbsd"]
    ap.search.setText("Терминал")
    assert ap.table.keys == ["/usr/libexec/gnome-terminal-server"]
    ap.search.setText("")
    # подробности одной программы; для ждущей — переход в «Запросы»
    ap.table.select_keys(["/usr/bin/curl"])
    assert not ap.detail_box.isHidden()
    texts = [w.text() for w in ap.detail_box.findChildren(type(ap.cg_state))]
    assert "/usr/bin/curl" in texts and "curl, версия 8.5.0-2ubuntu10.6" in texts
    assert any("www.gogle.com" in t for t in texts)
    btn = next(b for b in ap.detail_box.findChildren(type(ap.cg_btn)) if b.text() == "Открыть в «Запросах»")
    btn.click()
    assert win.current == "requests"
    win.show_section("apps")
    wait_until(lambda: not ap.loading)
    ap.table.select_keys(["/usr/bin/nc.openbsd"])
    texts = [w.text() for w in ap.detail_box.findChildren(type(ap.cg_state))]
    assert any("kmarina" in t and "срок: " in t for t in texts)
    # множественный выбор: запретить обе ждущие программы (verdicts/many, область path)
    ap.table.select_keys(["/usr/bin/curl", "/home/danila/tool"])
    assert ap.sel_label.text() == "Выделено: 2" and ap.detail_box.isHidden()
    ap.b_deny.click()
    wait_until(lambda: c._find("app", "path", "/home/danila/tool") and c._find("app", "path", "/usr/bin/curl"))
    wait_until(lambda: state("/usr/bin/curl") == "■ запрещена" and state("/home/danila/tool") == "■ запрещена")
    assert c._find("app", "path", "/usr/bin/curl")["scope"] == "path" and not asked
    assert [p["id"] for p in c.prompts()["prompts"] if p["kind"] == "app"] == []      # запросы по ним закрыты
    ap.table.select_keys(["/usr/bin/curl"])
    ap.b_mode.click()                                                            # «По режиму работы» снимает решение
    wait_until(lambda: c._find("app", "path", "/usr/bin/curl") is None)
    wait_until(lambda: state("/usr/bin/curl") == "● разрешена (из пакета)")
    ap.table.select_keys(["/usr/bin/python3.12"])
    ap.b_allow.click()
    wait_until(lambda: state("/usr/bin/python3.12") == "● разрешена")
    assert ap.b_ask.isEnabled()
    ap.b_ask.click()                                                             # «Спросить» — администратор
    wait_until(lambda: state("/usr/bin/python3.12") == "◆ спросить")
    # выключение фильтра программ — с подтверждением; в «Настройках» — та же кнопка
    ap.cg_btn.click()
    wait_until(lambda: not c.cgroup_on)
    assert asked[-1][1] == "Выключить фильтр программ"
    st = open_section(win, "settings")
    wait_until(lambda: st.cg_btn.text() == "Включить фильтр программ")
    st.cg_btn.click()
    wait_until(lambda: c.cgroup_on)
    close(win)


def test_apps_add_program_and_rights(app, monkeypatch):
    from PyQt6.QtWidgets import QDialog
    from rubezh.gui.pages import apps as apps_page
    win = open_window()
    c = win.client
    ap = open_section(win, "apps")
    wait_until(lambda: len(ap.table.keys) == 13)
    dlg = apps_page.AddAppDialog(ap, c, True)
    wait_until(lambda: len(dlg.table.keys) == 12)
    assert not dlg.b_allow.isEnabled()
    dlg.search.setText("vlc")
    wait_until(lambda: dlg.table.keys == ["/usr/bin/vlc"])
    assert dlg.table.item(0, 0).text() == "VLC" and dlg.table.item(0, 2).text() == "vlc"
    dlg.table.selectRow(0)
    assert dlg.b_allow.isEnabled() and dlg.b_deny.isEnabled() and dlg.b_ask.isEnabled()
    dlg.b_ask.click()
    assert dlg.choice[0] == "ask" and dlg.choice[1]["path"] == "/usr/bin/vlc"
    dlg.close()
    assert not apps_page.AddAppDialog(ap, c, False).b_ask.isEnabled()

    class FakeDialog:
        choice = ("deny", {"name": "VLC", "path": "/usr/bin/vlc", "pkg": "vlc"})

        def __init__(self, parent, client, admin):
            pass

        def exec(self):
            return QDialog.DialogCode.Accepted

    monkeypatch.setattr(apps_page, "AddAppDialog", FakeDialog)
    ap.b_add.click()
    wait_until(lambda: c._find("app", "path", "/usr/bin/vlc"))
    assert c._find("app", "path", "/usr/bin/vlc")["action"] == "deny"
    close(win)
    oper = open_window("operator")
    ap = open_section(oper, "apps")
    wait_until(lambda: len(ap.table.keys) == 13)
    ap.table.select_keys(["/usr/bin/python3.12"])
    assert ap.b_allow.isEnabled() and ap.b_mode.isEnabled() and not ap.b_ask.isEnabled()
    assert "администратор" in ap.b_ask.toolTip()
    close(oper)


# ---------- этап 18: «Сайты» (этап 20: решения в одной таблице) ----------
def test_sites_page_visits_and_decisions(app, monkeypatch):
    """«Сайты»: карточка фильтра, одна таблица посещений с решениями, фильтры, решения для нескольких сайтов сразу,
    сайты с решением без посещений, «Добавить сайт…», проверка имени."""
    from PyQt6.QtWidgets import QDialog
    from rubezh.gui.pages import sites as sites_page
    yes_always(monkeypatch)
    win = open_window()
    c = win.client
    assert [k for k, _, _ in SECTIONS].index("sites") == [k for k, _, _ in SECTIONS].index("apps") + 1
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 11)                        # 10 посещений и casino-bonus.top без посещений
    assert not hasattr(sp, "ex") and not hasattr(sp, "dec") and not hasattr(sp, "b_forget") and not hasattr(sp, "b_ask")
    assert [sp.view.buttons[k].text() for k in sp.view.buttons] == ["Посещения", "Списки"]
    heads = [sp.table.horizontalHeaderItem(i).text() for i in range(sp.table.columnCount())]
    assert heads == ["Сайт", "Категория", "Причина", "Кто", "Всего / отказов", "Последнее", "Итог", "Решение"]
    assert "Фильтр сайтов включён" in sp.f_state.text() and "сразу блокируются" in sp.f_hint.text()
    assert "запрос" not in sp.f_hint.text().replace("запросов оператору нет", "")
    assert "108\xa0756 имён, обновлены" in sp.lists_lbl.text() and sp.upd_btn.isEnabled()
    assert "ожидают решения" not in sp.counters.text() and "заблокировано за сутки: 36" in sp.counters.text()
    assert sp.noquic.isChecked() and not sp.nodoh.isChecked() and "известных серверов DoH: 37" in sp.nodoh_note.text()
    rows = {k: i for i, k in enumerate(sp.table.keys)}
    item = lambda name, col: sp.table.item(rows[name], col)             # noqa: E731
    assert item("login.evil-bank.xyz", 1).text() == "■ опасный" and item("login.evil-bank.xyz", 6).text() == "■ блокируется"
    assert item("login.evil-bank.xyz", 4).text() == "7 / 7" and item("login.evil-bank.xyz", 7).text() == "○ по режиму работы"
    assert item("www.gogle.com", 1).text() == "▲ подозрительный" and item("www.gogle.com", 6).text() == "■ блокируется"
    assert "google.com" in item("www.gogle.com", 2).text()
    assert item("sberbank-online.xyz", 7).text() == "■ запрещён" and item("vk.com", 7).text() == "● разрешён"
    assert item("vk.com", 1).text() == "◆ есть решение" and item("yandex.ru", 7).text() == "○ по режиму работы"
    assert item("casino-bonus.top", 7).text() == "■ запрещён" and item("casino-bonus.top", 4).text() == "0 / 0"
    assert item("dns.google", 1).text() == "● сервер DoH"
    assert item("yandex.ru", 1).text() == "обычный" and item("yandex.ru", 6).text() == "● разрешён"
    assert item("www.cloudflare.com", 0).text().endswith("[ECH]") and "шифрует" in item("www.cloudflare.com", 0).toolTip()
    assert item("portal.zavod-rubezh.ru", 3).text() == "10.10.0.2, 10.10.0.15 и ещё 1"
    # фильтры и поиск
    sp.filter.set_value("bad", True)                                    # с решением категория — «есть решение»
    wait_until(lambda: sorted(sp.table.keys) == ["login.evil-bank.xyz", "www.gogle.com"])
    sp.filter.set_value("denied", True)
    wait_until(lambda: sorted(sp.table.keys) == ["dns.google", "login.evil-bank.xyz", "sberbank-online.xyz"])
    sp.filter.set_value("decided", True)
    wait_until(lambda: sorted(sp.table.keys) == ["casino-bonus.top", "sberbank-online.xyz", "vk.com"])
    sp.filter.set_value("all", True)
    sp.search.setText("evil")
    wait_until(lambda: sp.table.keys == ["login.evil-bank.xyz"])
    sp.search.setText("")
    wait_until(lambda: len(sp.table.keys) == 11)
    # решение сразу для нескольких сайтов: объект — основной домен
    rows = {k: i for i, k in enumerate(sp.table.keys)}
    assert not sp.b_deny.isEnabled() and sp.sel_label.text().startswith("Выделите")
    sp.table.select_keys(["www.gogle.com", "yandex.ru"])
    assert sp.b_deny.isEnabled() and sp.sel_label.text() == "Выделено: 2"
    assert "всех его поддоменов" in sp.b_deny.toolTip()
    sp.b_deny.click()
    wait_until(lambda: c._find("site", "", "gogle.com") and c._find("site", "", "yandex.ru"))
    assert c._find("site", "", "gogle.com")["action"] == "deny" and c._find("site", "", "gogle.com")["origin"] == "manual"
    wait_until(lambda: sp.table.item(rows["www.gogle.com"], 7).text() == "■ запрещён")
    # «По режиму работы» снимает решение, и сайт без посещений исчезает из списка
    sp.table.select_keys(["vk.com", "casino-bonus.top"])
    sp.b_mode.click()
    wait_until(lambda: c._find("site", "", "vk.com") is None and c._find("site", "", "casino-bonus.top") is None)
    wait_until(lambda: "casino-bonus.top" not in sp.table.keys and len(sp.table.keys) == 10)
    assert sp.table.item(sp.table.keys.index("vk.com"), 7).text() == "○ по режиму работы"
    sp.table.select_keys(["vk.com"])
    sp.b_allow.click()
    wait_until(lambda: c._find("site", "", "vk.com") and c._find("site", "", "vk.com")["action"] == "allow")
    # «Добавить сайт…»
    class FakeDialog:
        def __init__(self, parent):
            pass

        def exec(self):
            return QDialog.DialogCode.Accepted

        def value(self):
            return "example.org", "deny"

    monkeypatch.setattr(sites_page, "AddSiteDialog", FakeDialog)
    sp.b_add.click()
    wait_until(lambda: c._find("site", "", "example.org"))
    wait_until(lambda: "example.org" in sp.table.keys)
    assert sp.table.item(sp.table.keys.index("example.org"), 7).text() == "■ запрещён"
    # проверка имени
    sp.check_in.setText("gogle.com")
    sp.check_btn.click()
    wait_until(lambda: sp.check_result is not None and sp.check_result["name"] == "gogle.com")
    assert not sp.check_res.isHidden() and "есть решение" in sp.check_res.text() and "google.com" in sp.check_res.text()
    sp.check_in.setText("evil-bank.xyz")
    sp.check_btn.click()
    wait_until(lambda: sp.check_result is not None and sp.check_result["name"] == "evil-bank.xyz")
    assert "опасный" in sp.check_res.text()
    sp.check_in.setText("не имя")
    sp.check_btn.click()
    wait_until(lambda: any("недопустимое имя" in k for k in win.recent))
    wait_until(lambda: sp.check_btn.isEnabled())
    close(win)


def test_add_site_dialog(app):
    from rubezh.gui.pages.sites import AddSiteDialog
    from PyQt6.QtWidgets import QDialogButtonBox
    d = AddSiteDialog(None)
    ok = d.bb.button(QDialogButtonBox.StandardButton.Ok)
    assert not ok.isEnabled()
    d.name.setText("  Example.org ")
    d.action.setCurrentIndex(d.action.findData("allow"))
    assert ok.isEnabled() and d.value() == ("Example.org", "allow")
    d.close()


def test_sites_lists_and_protect(app, monkeypatch, tmp_path):
    from PyQt6.QtWidgets import QDialog, QFileDialog
    from rubezh.gui.pages import sites as sites_page
    yes_always(monkeypatch)
    win = open_window()
    c = win.client
    sp = open_section(win, "sites")
    wait_until(lambda: len(sp.table.keys) == 11)
    # списки
    sp.view.set_value("lists", True)
    assert sp.stack.currentIndex() == 1 and not sp.filter.isVisibleTo(sp) and not sp.b_add.isVisibleTo(sp)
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
    wait_until(lambda: len(sp.table.keys) == 11)
    sp.table.select_keys(["sberbank-online.xyz"])
    assert not sp.f_btn.isEnabled() and not sp.upd_btn.isEnabled()
    assert not sp.noquic.isEnabled() and not sp.nodoh.isEnabled()
    assert not sp.b_allow.isEnabled() and not sp.b_deny.isEnabled() and not sp.b_mode.isEnabled() and not sp.b_add.isEnabled()
    assert not sp.b_srcadd.isEnabled() and not sp.b_import.isEnabled() and not sp.prot_add.isEnabled()
    sp.check_in.setText("evil-bank.xyz")                               # проверка имени доступна всем ролям
    assert sp.check_btn.isEnabled()
    sp.check_btn.click()
    wait_until(lambda: sp.check_result is not None and sp.check_result["cat"] == "listed")
    assert "опасный" in sp.check_res.text()
    close(viewer)
    oper = open_window("operator")
    sp = open_section(oper, "sites")
    wait_until(lambda: len(sp.table.keys) == 11)
    sp.table.select_keys(["sberbank-online.xyz"])
    assert sp.b_allow.isEnabled() and sp.b_mode.isEnabled() and sp.b_add.isEnabled() and not sp.f_btn.isEnabled()
    close(oper)


def test_rules_managed_block(app, monkeypatch):
    """«Правила → Решения»: блок только для чтения, список решений, «Снять» удаляет решение везде."""
    asked = yes_always(monkeypatch)
    win = open_window()
    c = win.client
    rl = open_section(win, "rules")
    wait_until(lambda: rl.data is not None and rl.managed_table.keys)
    assert len(rl.managed_table.keys) == 13 and rl.view.buttons["managed"].text() == "Решения  13"
    rl.view.buttons["managed"].click()
    assert rl.view.value == "managed" and rl.stack.currentIndex() == 2
    text = rl.managed_text.toPlainText()
    assert rl.managed_text.isReadOnly() and "управляется Рубежом" in text
    assert 'app path "/usr/bin/nc.openbsd" reject' in text and "elements = { 203.0.113.47" in text
    assert "rzd_sites" in text and "ip saddr 10.10.0.77 tcp dport 5432 drop" in text
    assert rl.managed_err.isHidden()
    heads = [rl.managed_table.horizontalHeaderItem(i).text() for i in range(rl.managed_table.columnCount())]
    assert heads == ["Вид", "Объект", "Происхождение", "Кто", "Срок"]
    nc = c._find("app", "path", "/usr/bin/nc.openbsd")["id"]
    r = rl.managed_table.keys.index(nc)
    assert [rl.managed_table.item(r, k).text() for k in range(4)] == ["программа", "netcat", "по запросу №33", "kmarina"]
    folder = rl.managed_table.keys.index(c._find("app", "folder", "/tmp/")["id"])
    assert rl.managed_table.item(folder, 0).text() == "программа (папка)"
    assert not rl.managed_del.isEnabled()
    rl.managed_table.selectRow(r)
    assert rl.managed_del.isEnabled()
    rl.managed_del.click()
    wait_until(lambda: nc not in rl.managed_table.keys)
    assert asked[-1][1] == "Снять решение" and "Решение будет удалено везде" in asked[-1][2]
    assert c._find("app", "path", "/usr/bin/nc.openbsd") is None and "nc.openbsd" not in c.rules()["managed"]["text"]
    wait_until(lambda: "nc.openbsd" not in rl.managed_text.toPlainText())
    # ошибка блока показывается предупреждением
    rl.data["managed"]["error"] = "ошибка компиляции блока"
    rl.render_managed()
    assert not rl.managed_err.isHidden()
    close(win)
    oper = open_window("operator")
    rl = open_section(oper, "rules")
    wait_until(lambda: rl.managed_table.keys)
    c0 = next(v["id"] for v in rl.managed()["verdicts"] if v["kind"] == "address")
    rl.managed_table.selectRow(rl.managed_table.keys.index(next(v["id"] for v in rl.managed()["verdicts"]
                                                                if v["scope"] == "folder")))
    assert not rl.managed_del.isEnabled()                               # решение по папке — администратор
    rl.managed_table.selectRow(rl.managed_table.keys.index(c0))
    assert rl.managed_del.isEnabled()                                   # решение по адресу — оператор
    close(oper)


def test_settings_timeout_card(app, monkeypatch):
    """«Настройки → Нет решения за 120 с»: действие, срок, «никогда не блокировать автоматически»."""
    win = open_window()
    c = win.client
    st = open_section(win, "settings")
    wait_until(lambda: st.timeout is not None and st.tm_protect.keys)
    assert st.tm_title.text() == "Нет решения за 120 с"
    assert st.tm_input.currentData() == "blacklist" and st.tm_ttl.currentData() == 86400
    assert st.tm_protect.keys == ["10.10.0.5/32"] and st.tm_auto.isChecked()
    assert "192.168.56.0/24 — своя подсеть (enp0s8)" in st.tm_auto_list.text()
    assert "192.168.56.1/32 — адрес входа администратора dorlov" in st.tm_auto_list.text()
    assert st.tm_input.isEnabled() and st.tm_note.isHidden()
    st.tm_input.setCurrentIndex(1)
    st.tm_input.activated.emit(1)                                      # выбор пользователя
    wait_until(lambda: c.timeout["input"] == "port")
    st.tm_ttl.setCurrentIndex(1)
    st.tm_ttl.activated.emit(1)
    wait_until(lambda: c.timeout["ttl"] == 604800)
    st.tm_net.setText("не адрес")
    st.tm_add_btn.click()
    assert c.timeout["protect"] == ["10.10.0.5/32"]
    st.tm_net.setText("192.0.2.0/24")
    st.tm_add_btn.click()
    wait_until(lambda: c.timeout["protect"] == ["10.10.0.5/32", "192.0.2.0/24"])
    wait_until(lambda: st.tm_protect.keys == ["10.10.0.5/32", "192.0.2.0/24"])
    assert not st.tm_del_btn.isEnabled()
    st.tm_protect.selectRow(0)
    st.tm_del_btn.click()
    wait_until(lambda: c.timeout["protect"] == ["192.0.2.0/24"])
    st.tm_auto.click()                                                  # снять флажок «Автоматически…»
    wait_until(lambda: not c.timeout["protect_auto"])
    st.refresh()
    wait_until(lambda: not st.loading)
    assert st.tm_input.currentData() == "port" and st.tm_ttl.currentData() == 604800 and not st.tm_auto.isChecked()
    close(win)
    oper = open_window("operator")
    st = open_section(oper, "settings")
    wait_until(lambda: st.timeout is not None)
    assert not st.tm_input.isEnabled() and not st.tm_ttl.isEnabled() and not st.tm_note.isHidden()
    close(oper)


def test_demo_verdicts_and_roles():
    c = DemoClient()
    vs = c.verdicts()["verdicts"]
    assert len(vs) == 19 and {v["kind"] for v in vs} == {"address", "port", "app", "site"}
    assert {v["origin"] for v in vs} == {"prompt", "manual", "auto", "kill"} and {v["action"] for v in vs} == {"allow", "deny", "ask"}
    assert all(v["label"] and v["origin_text"] and v["where"] for v in vs)
    assert {v["object"] for v in c.verdicts(kind="app")["verdicts"]} >= {"/usr/bin/nc.openbsd", "/opt/monitor/", "/tmp/"}
    assert all(v["action"] == "deny" for v in c.verdicts(action="deny")["verdicts"])
    bl = c.blacklist()
    assert {i["source"] for i in bl["items"] if i.get("source")} == {
        "по запросу №12", "разрыв соединения", "вручную", "нет решения за 120 с, запрос №11"}
    assert [i["net"] for i in bl["items"] if i["id"] is None] == ["198.51.100.0/24", "198.51.100.71", "192.0.2.0/26"]
    assert [(d["device"], d["port"], d["target"], d["hook"]) for d in bl["ports"]] == [
        ("10.10.0.5", 22, "192.168.56.102", "input"), ("10.10.0.77", 5432, "10.10.0.20", "forward")]
    assert {(a["name"], a["scope"], a["src"]) for a in bl["apps"]} == {
        ("netcat", "path", "operator"), ("miner", "path", "operator"), ("папка /tmp/", "folder", "admin")}
    assert [(s["object"], s["label"]) for s in bl["sites"]] == [("sberbank-online.xyz", "sberbank-online.xyz"),
                                                                ("casino-bonus.top", "casino-bonus.top")]
    with pytest.raises(ApiError) as e:
        c.decide(2, "deny", None, True)                           # программа — в чёрный список нельзя
    assert e.value.status == 400
    with pytest.raises(ApiError):
        c.decide(3, "allow", None, True)                          # разрешение — тоже
    r = c.decide(1, "deny", None, True)
    assert r["blacklisted"] == "203.0.113.55/32" and r["where"] == "Чёрный список → Адреса · Правила" and r["kind"] == "address"
    assert [i["net"] for i in c.blacklist()["items"]].count("203.0.113.55/32") == 1
    assert c.blacklist()["items"][0]["source"] == "по запросу №1"
    many = c.decide_many([4, 5, 4, 999], "deny", None, True)                  # повтор и несуществующий номер
    assert [d["prompt"] for d in many["done"]] == [4, 5] and [e["id"] for e in many["errors"]] == [999]
    assert many["errors"][0]["error"] == "запрос 999 уже решён"
    assert {"198.51.100.14/32", "198.51.100.77/32"} <= {i["net"] for i in c.blacklist()["items"]}
    assert c.decide_many([2, 13], "deny", None, True)["errors"][0]["id"] == 2        # программы — не в чёрный список
    keep = c.prompts()
    assert keep["ttl"] == 120 and "keep" not in keep and len(keep["prompts"]) == 10
    assert all(p["deadline"] == p["created"] + 120 for p in keep["prompts"])
    r = c.decide(3, "allow", 0)
    assert r["where"] == "Соединения" and r["blacklisted"] is None
    conns = {(x["src"], x["dst"]): x["decision"] for x in c.connections()["conns"]}
    assert conns[("198.51.100.140:52011", "192.168.56.102:443")]["object"] == "198.51.100.140 → порт 443/tcp"
    assert conns[("203.0.113.15:61800", "192.168.56.102:443")] is None
    # единое удаление и «по режиму работы»
    vid = c._find("site", "", "vk.com")["id"]
    assert c.verdict_put("site", "vk.com", "mode")["removed"] == vid and c._find("site", "", "vk.com") is None
    many = c.verdict_many("deny", [{"kind": "site", "object": "a.example"}, {"kind": "site", "object": "не имя"},
                                   {"kind": "app", "scope": "path", "object": "/usr/bin/x"}])
    assert len(many["done"]) == 2 and many["errors"] == [{"object": "не имя", "error": "недопустимое имя сайта"}]
    aid = c._find("site", "", "a.example")["id"]
    assert c.verdict_del(aid) == {"deleted": aid} and c._find("site", "", "a.example") is None
    with pytest.raises(ApiError) as e:
        c.verdict_put("site", "a.example", "ask")
    assert e.value.status == 400
    assert c.timeout_set(input="port", ttl=0, protect=["192.0.2.7"], protect_auto=False)["protect"] == ["192.0.2.7/32"]
    with pytest.raises(ApiError) as e:
        c.timeout_set(input="что-то")
    assert e.value.status == 400
    op, viewer = DemoClient(role="operator"), DemoClient(role="viewer")
    for call in (lambda: op.verdict_put("app", "/usr/bin/x", "ask"), lambda: op.verdict_put("app", "/opt/x", "deny", "folder"),
                 lambda: op.verdict_del(op._find("app", "folder", "/tmp/")["id"]),
                 lambda: op.verdict_del(op._find("app", "path", "/usr/bin/python3.12")["id"]),
                 lambda: op.timeout_set(ttl=5), lambda: viewer.decide(1, "deny", None, True),
                 lambda: viewer.decide_many([1], "deny"), lambda: viewer.verdict_put("site", "a.com", "deny"),
                 lambda: viewer.verdict_del(1)):
        with pytest.raises(ApiError) as e:
            call()
        assert e.value.status == 403
    op.verdict_put("app", "/usr/bin/x", "deny")                          # оператору доступны решения по пути
    assert op.apps_installed("vlc")["items"][0]["pkg"] == "vlc" and len(op.apps_installed()["items"]) == 12
    assert viewer.timeout_get()["prompt_ttl"] == 120 and len(viewer.verdicts()["verdicts"]) == 19


def test_demo_apps_states_and_managed_text():
    c = DemoClient()
    a = c.apps()
    assert a["counts"] == {"allow": 6, "deny": 3, "ask": 1, "mode": 1, "pending": 2}
    by = {x["path"]: x for x in a["apps"]}
    cur = by["/usr/bin/curl"]
    assert cur["state"] == "pending" and cur["prompt"]["id"] == 2 and cur["verdict"] is None and not cur["state_auto"]
    assert by["/usr/sbin/sshd"]["state"] == "deny" and by["/usr/sbin/sshd"]["state_auto"]
    assert by["/usr/libexec/gnome-terminal-server"]["state_auto"] and by["/opt/monitor/bin/agent"]["verdict"]["scope"] == "folder"
    assert by["/usr/bin/curl"]["dests"][0] == {"dst": "93.184.216.34", "dport": 443, "proto": "tcp", "n": 9,
                                              "site": "www.gogle.com"}
    assert {x["name"] for x in a["apps"]} >= {"Firefox", "Терминал", "curl", "python3.12", "wazuh-modulesd", "tool"}
    m = c.rules()["managed"]
    assert m["error"] is None and len(m["verdicts"]) == 13 and "table inet rubezh" in m["text"]
    c.verdict_put("app", "/usr/bin/curl", "deny")
    assert 'app path "/usr/bin/curl" reject' in c.rules()["managed"]["text"]
    assert c.apps()["counts"]["pending"] == 1 and c.verdicts()["verdicts"][0]["origin_text"] == "вручную"

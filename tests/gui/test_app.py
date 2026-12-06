"""Тесты окна настольного приложения (этап 11): QT_QPA_PLATFORM=offscreen, DemoClient вместо службы,
без root. Все 8 разделов открываются и показывают данные; окно запроса; смена режима; обрыв связи."""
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
from rubezh.gui.tray import PromptDialog, TrayService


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
    tables = {"overview": "events", "rules": "rules_table", "connections": "table", "apps": "table",
              "requests": "table", "blacklist": "table", "journal": "table", "settings": "users_table"}
    assert [k for k, _, _ in SECTIONS] == list(tables)
    for key, attr in tables.items():
        page = open_section(win, key)
        assert win.title.text() == page.title and page.subtitle()
        assert getattr(page, attr).keys, f"раздел {key}: таблица пуста"
    rules = win.pages["rules"]
    assert rules.history.keys and len(rules.chains) == 4 and "table inet rubezh" in rules.editor.toPlainText()
    assert len(win.pages["requests"].cards) == 3
    assert win.pages["settings"].audit_table.keys and win.pages["settings"].ifs.keys
    assert win.pages["overview"].chart.series
    assert win.nav["requests"].badge.text() == "3"
    close(win)


def test_status_bar_and_mode_change(app):
    win = open_window()
    assert win.sb_mode.text() == "Режим: Интерактивный" and win.sb_version.text().startswith("Правила: v42")
    assert "связь со службой есть" in win.sb_link.text()
    win.set_mode("strict")
    wait_until(lambda: win.sb_mode.text() == "Режим: Строгий")
    assert win.client.mode == "strict"
    open_section(win, "requests")
    assert win.pages["requests"].strict.isVisibleTo(win.pages["requests"]) and not win.pages["requests"].cards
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
    cn = open_section(win, "connections")
    cn.table.selectRow(0)
    assert not cn.btn_kill.isEnabled() and not cn.btn_block.isEnabled()
    rq = open_section(win, "requests")
    assert rq.cards and not any(b.isEnabled() for b in rq.cards[0].buttons)
    st = open_section(win, "settings")
    assert not st.mode_buttons["strict"].isEnabled() and not st.users_box.isVisibleTo(st)
    rl = open_section(win, "rules")
    assert not rl.apply_btn.isEnabled() and not rl.rollback_btn.isEnabled()
    close(win)


def test_blacklist_add_and_remove(app):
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


def test_decide_request_and_forget(app):
    win = open_window()
    rq = open_section(win, "requests")
    before = len(rq.table.keys)
    rq.cards[0].buttons[1].click()                      # «Разрешить всегда»
    wait_until(lambda: len(win.pages["requests"].cards) == 2)
    assert len(rq.table.keys) == before + 1
    rq.table.selectRow(0)
    assert rq.btn_forget.isEnabled()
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


def test_prompt_dialog(app):
    p = DemoClient().prompts()["prompts"][1]
    d = PromptDialog(p, 120)
    got = []
    d.decided.connect(lambda *a: got.append(a))
    assert d.windowFlags() & Qt.WindowType.WindowStaysOnTopHint
    texts = [b.text() for b in d.card.buttons]
    assert texts == ["Разрешить однократно", "Разрешить всегда", "Запретить"]
    for b in d.card.buttons:
        b.click()
    assert got == [(2, "allow", None), (2, "allow", 0), (2, "deny", None)]
    assert "Осталось" in d.card.left.text() and 0 < d.card.remaining() <= 120
    from rubezh.gui.widgets import prompt_rows
    rows = dict(prompt_rows(p))
    assert rows["PID"] == "5127" and rows["Пользователь"] == "danila" and rows["Адрес"] == "93.184.216.34:443"
    assert rows["Направление"] == "исходящее" and rows["Протокол"] == "tcp" and rows["Программа"] == "curl"
    d.timer.stop()


def test_tray_service_without_tray_shows_prompts(app):
    client = DemoClient()
    svc = TrayService()
    assert not svc.available                            # offscreen: системного трея нет — окна всё равно будут
    svc.attach(client, "admin")
    wait_until(lambda: len(svc.dialogs) == 3)
    dlg = svc.dialogs[2]
    dlg.card.buttons[2].click()                         # «Запретить»
    wait_until(lambda: 2 not in svc.dialogs)
    assert all(p["id"] != 2 for p in client.prompts()["prompts"])
    assert any(d["verdict"] == "drop" and "curl" in d["title"] for d in client.decisions()["decisions"])
    svc.mode_actions["strict"].trigger()
    wait_until(lambda: svc.mode == "strict" and svc.mode_menu.title() == "Режим: Строгий")
    svc.stop()
    assert not svc.dialogs


def test_tray_service_viewer_gets_no_dialogs(app):
    svc = TrayService()
    svc.attach(DemoClient(role="viewer"), "viewer")
    wait_until(lambda: svc.mode == "interactive")
    assert not svc.dialogs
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
    assert [c["name"] for c in ch] == ["input", "output", "forward", "lan_out"]
    assert ch[0]["hook"] == "input" and ch[0]["policy"] == "drop" and len(ch[0]["rules"]) == 11
    r = ch[2]["rules"][4]
    assert r["verb"] == "jump" and r["target"] == "lan_out" and r["pkts"] == 1022 and r["handle"]
    assert ch[3]["hook"] is None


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
    wait_until(lambda: ctl.win.status is not None and len(ctl.tray.dialogs) == 3)      # окна запросов поверх всех
    win = ctl.win
    win.logout()                                                                    # «Выйти»
    wait_until(lambda: ctl.win is None and ctl.login.isVisible())
    assert not ctl.tray.dialogs and not win.isVisible()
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

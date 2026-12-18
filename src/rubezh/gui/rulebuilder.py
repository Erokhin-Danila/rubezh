"""Окно «Добавить правило» (этапы 12–13): поля → предпросмотр строки .rbz → вставка в текст правил.
Домены в полях адресов определяются в фоне (DNS), результат показывается до добавления."""
from __future__ import annotations

import html

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (QCheckBox, QComboBox, QDialog, QFrame, QGridLayout, QLabel, QLineEdit, QVBoxLayout,
                             QWidget)

from . import worker
from .rulegen import (EARLY_KINDS, HOOKS, PROTOS, VERDICTS, WHERE, DuplicateRule, RuleSpec, build_rules, chain_name,
                      domains_of, insert_rule, notes_of, resolve_all, validate)
from .theme import COLORS, mono_font, verdict_color
from .widgets import button, hbox, label

ANY = "любой"
# подписи полей: что можно ввести (несколько значений — через запятую)
LABELS = {
    "saddr": "Адрес источника — IP, подсеть, диапазон через «-» или домен",
    "daddr": "Адрес назначения — IP, подсеть, диапазон через «-» или домен",
    "sport": "Порт источника — номер, диапазон через «-» или имя службы",
    "dport": "Порт назначения — номер, диапазон через «-» или имя службы",
    "iif": "Входной интерфейс — откуда пакет пришёл",
    "oif": "Выходной интерфейс — куда пакет уйдёт",
    "saddr_early": "Адреса источника — IP, подсеть, диапазон через «-» или домен",
}
# ранний отсев (XDP): какие ячейки формы показываются
EARLY_SHOW = {"block": {"hook", "early_kind", "saddr"}, "synlimit": {"hook", "early_kind", "syn_rate", "syn_burst"}}
EARLY_ONLY = {"early_kind", "syn_rate", "syn_burst"}
WHY_OFF = {
    "iif": {"output": "у исходящих пакетов нет входного интерфейса — они рождаются на этом узле"},
    "oif": {"input": "у входящих пакетов нет выходного интерфейса — они остаются на этом узле"},
    "sport": "порты есть только у TCP и UDP",
    "dport": "порты есть только у TCP и UDP",
}


def _combo(items) -> QComboBox:
    c = QComboBox()
    for key, text in items:
        c.addItem(text, key)
    return c


def _set_combo(c: QComboBox, key: str) -> None:
    i = c.findData(key)
    if i >= 0:
        c.setCurrentIndex(i)


class RuleBuilderDialog(QDialog):
    """Конструктор правила. После accept(): self.spec, self.lines (строки .rbz), self.dns (домен → адреса).
    text — текущий текст правил: одинаковое правило в цепочке показывается ошибкой ещё до добавления."""

    def __init__(self, parent: QWidget | None = None, spec: RuleSpec | None = None, text: str | None = None,
                 resolver=resolve_all):
        super().__init__(parent)
        self.setWindowTitle("Рубеж — новое правило")
        self.setMinimumWidth(780)
        self.spec = spec or RuleSpec()
        self.text = text
        self.resolver = resolver
        self.lines: list[str] = []
        self.dns: dict[str, list[str]] = {}
        self.pending: set[str] = set()
        self.accept_when_resolved = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(10)
        lay.addWidget(label("Новое правило", "h2"))
        lay.addWidget(label("Пустое поле — любое значение. Несколько значений — через запятую.", "muted"))

        self.hook, self.proto = _combo(HOOKS), _combo(PROTOS)
        self.verdict, self.where = _combo(VERDICTS), _combo(WHERE)
        self.early_kind = _combo(EARLY_KINDS)
        self.syn_rate, self.syn_burst = QLineEdit(), QLineEdit()
        self.syn_rate.setPlaceholderText("например, 200")
        self.syn_burst.setPlaceholderText("не меньше предела")
        self.saddr, self.daddr = QLineEdit(), QLineEdit()
        self.sport, self.dport = QLineEdit(), QLineEdit()
        self.iif, self.oif = QLineEdit(), QLineEdit()
        self.log_prefix, self.comment = QLineEdit(), QLineEdit()
        self.new_only = QCheckBox("Только новые соединения")
        self.log = QCheckBox("Записывать в журнал")
        for e in (self.saddr, self.daddr, self.sport, self.dport, self.iif, self.oif):
            e.setPlaceholderText(ANY)
        self.log_prefix.setPlaceholderText("метка записи в журнале")
        self.log_prefix.setMaxLength(32)
        self.comment.setPlaceholderText("необязательно")
        self.comment.setMaxLength(120)

        g = QGridLayout()
        g.setHorizontalSpacing(14)
        g.setVerticalSpacing(4)
        self.w: dict[str, QWidget] = {}
        self.err: dict[str, QLabel] = {}
        self.lbl: dict[str, QLabel] = {}
        rows = [("Направление (цепочка)", "hook", self.hook, "Действие", "verdict", self.verdict),
                ("Что отсеивать", "early_kind", self.early_kind, None, None, QWidget()),
                ("Предел — SYN в секунду с одного адреса", "syn_rate", self.syn_rate,
                 "Запас — сколько SYN пропустить разом, прежде чем ограничивать", "syn_burst", self.syn_burst),
                ("Протокол", "proto", self.proto, "Состояние соединения", None, self.new_only),
                (LABELS["saddr"], "saddr", self.saddr, LABELS["daddr"], "daddr", self.daddr),
                (LABELS["sport"], "sport", self.sport, LABELS["dport"], "dport", self.dport),
                (LABELS["iif"], "iif", self.iif, LABELS["oif"], "oif", self.oif),
                (None, None, self.log, "Метка в журнале", "log_prefix", self.log_prefix)]
        r = 0
        self.cells: dict[str, list[QWidget]] = {}          # ячейка формы → подпись, поле, ошибка (скрываются вместе)
        for t1, k1, w1, t2, k2, w2 in rows:
            for col, t, k, w in ((0, t1, k1, w1), (1, t2, k2, w2)):
                lb = label(t or "", "small", wrap=True)
                g.addWidget(lb, r, col)
                g.addWidget(w, r + 1, col)
                name = k or {id(self.new_only): "new_only", id(self.log): "log"}.get(id(w), "")
                if name:
                    self.cells[name] = [lb, w]
                if k:
                    self.lbl[k] = lb
                    self.w[k] = w
                    e = label("", "small", color=COLORS["drop"], wrap=True)
                    e.hide()
                    self.err[k] = e
                    self.cells[k].append(e)
                    g.addWidget(e, r + 2, col)
            r += 3
        g.addWidget(label("Комментарий (попадёт в текст правил после #)", "small"), r, 0, 1, 2)
        g.addWidget(self.comment, r + 1, 0, 1, 2)
        self.err["comment"] = label("", "small", color=COLORS["drop"])
        self.err["comment"].hide()
        g.addWidget(self.err["comment"], r + 2, 0, 1, 2)
        g.addWidget(label("Куда вставить", "small"), r + 3, 0, 1, 2)
        g.addWidget(self.where, r + 4, 0, 1, 2)
        g.setColumnStretch(0, 1)
        g.setColumnStretch(1, 1)
        lay.addLayout(g)

        self.hint = label("", "small", wrap=True)
        lay.addWidget(self.hint)
        box = QFrame()
        box.setObjectName("card")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(14, 10, 14, 10)
        bl.addWidget(label("Будет добавлено в правила", "small"))
        self.preview = QLabel()
        self.preview.setFont(mono_font(10))
        self.preview.setWordWrap(True)
        self.preview.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        bl.addWidget(self.preview)
        self.notes = label("", "small", wrap=True)
        bl.addWidget(self.notes)
        lay.addWidget(box)

        self.ok_btn = button("Добавить в правила", "primary", on_click=self.on_ok)
        lay.addLayout(hbox(label("После добавления — «Проверить» и «Применить».", "small"),
                           None, button("Отмена", on_click=self.reject), self.ok_btn))

        self.dns_timer = QTimer(self)
        self.dns_timer.setSingleShot(True)
        self.dns_timer.setInterval(400)
        self.dns_timer.timeout.connect(self.resolve_domains)

        self.load_spec(self.spec)
        for c in (self.hook, self.proto, self.verdict, self.where, self.early_kind):
            c.currentIndexChanged.connect(lambda _=0: self.update_view())
        for e in (self.sport, self.dport, self.iif, self.oif, self.log_prefix, self.comment, self.syn_rate,
                  self.syn_burst):
            e.textChanged.connect(lambda _="": self.update_view())
        for e in (self.saddr, self.daddr):
            e.textChanged.connect(lambda _="": (self.update_view(), self.dns_timer.start()))
        for b in (self.new_only, self.log):
            b.toggled.connect(lambda _=False: self.update_view())
        self.verdict.currentIndexChanged.connect(self.on_verdict)
        self.update_view()
        self.resolve_domains()

    # ---------- данные ----------
    def load_spec(self, s: RuleSpec) -> None:
        _set_combo(self.hook, s.hook)
        _set_combo(self.proto, s.proto)
        _set_combo(self.verdict, s.verdict)
        _set_combo(self.where, s.where)
        _set_combo(self.early_kind, s.early_kind)
        for f in ("saddr", "daddr", "sport", "dport", "iif", "oif", "log_prefix", "comment", "syn_rate", "syn_burst"):
            getattr(self, f).setText(getattr(s, f))
        self.new_only.setChecked(s.new_only)
        self.log.setChecked(s.log)

    def current(self) -> RuleSpec:
        """Поля, которые к выбранной цепочке / протоколу не применяются, не учитываются (они выключены)."""
        hook, proto = self.hook.currentData(), self.proto.currentData()
        if hook == "ingress":
            kind = self.early_kind.currentData()
            return RuleSpec(hook=hook, verdict="drop", early_kind=kind,
                            saddr=self.saddr.text() if kind == "block" else "",
                            syn_rate=self.syn_rate.text().strip(), syn_burst=self.syn_burst.text().strip(),
                            comment=self.comment.text(), where=self.where.currentData())
        ports = proto in ("tcp", "udp", "tcp+udp")
        return RuleSpec(hook=hook, proto=proto, saddr=self.saddr.text(),
                        daddr=self.daddr.text(), sport=self.sport.text() if ports else "",
                        dport=self.dport.text() if ports else "",
                        iif=self.iif.text() if hook != "output" else "", oif=self.oif.text() if hook != "input" else "",
                        new_only=self.new_only.isChecked(),
                        verdict=self.verdict.currentData(), log=self.log.isChecked(),
                        log_prefix=self.log_prefix.text().strip(), comment=self.comment.text(),
                        where=self.where.currentData())

    def on_verdict(self, _=0) -> None:
        v = self.verdict.currentData()
        if v == "ask":
            self.new_only.setChecked(True)
        if v == "accept" and self.where.currentData() == "top":
            _set_combo(self.where, "after_est")

    # ---------- DNS ----------
    def resolve_domains(self) -> None:
        names = [n for n in domains_of(self.current()) if n not in self.dns and n not in self.pending]
        if not names:
            return
        self.pending.update(names)
        self.update_view()

        def done(res: dict) -> None:
            self.pending.difference_update(names)
            self.dns.update(res)
            self.update_view()
            if self.accept_when_resolved and not self.pending:
                self.accept_when_resolved = False
                self.on_ok()

        def fail(_e) -> None:
            self.pending.difference_update(names)
            self.dns.update({n: [] for n in names})
            self.update_view()

        worker.call(lambda: self.resolver(names), done, fail)

    # ---------- отображение ----------
    def update_view(self) -> None:
        s = self.current()
        hook = s.hook
        early = hook == "ingress"
        show = EARLY_SHOW[s.early_kind] if early else None
        for name, ws in self.cells.items():
            vis = (name in show) if early else (name not in EARLY_ONLY)
            for w in ws:
                if w is self.err.get(name):
                    if not vis:
                        w.hide()
                else:
                    w.setVisible(vis)
        self.lbl["saddr"].setText(LABELS["saddr_early"] if early else LABELS["saddr"])
        on = {"iif": hook in ("input", "forward"), "oif": hook in ("forward", "output"),
              "sport": s.proto in ("tcp", "udp", "tcp+udp"), "dport": s.proto in ("tcp", "udp", "tcp+udp")}
        for k, enabled in on.items():
            w = self.w[k]
            w.setEnabled(enabled)
            why = WHY_OFF[k] if isinstance(WHY_OFF[k], str) else WHY_OFF[k].get(hook, "")
            w.setPlaceholderText(ANY if enabled else f"не применяется: {why}")
            w.setToolTip("" if enabled else f"Не применяется: {why}")
        self.log_prefix.setEnabled(s.log)
        domains = domains_of(s)
        waiting = [d for d in domains if d not in self.dns]
        errs = validate(s, None if waiting else self.dns)
        lines: list[str] = []
        if not errs and not waiting:
            lines = build_rules(s, self.dns)
            if self.text is not None:
                try:
                    insert_rule(self.text, hook, lines, s.where)
                except DuplicateRule as e:
                    errs["hook" if early else "proto"] = str(e)
        for k, e in self.err.items():
            msg = errs.get(k, "")
            e.setText(msg)
            e.setVisible(bool(msg) and self.w.get(k, e).isVisibleTo(self) if k in self.w else bool(msg))
            w = self.w.get(k)
            if w is not None:
                w.setStyleSheet(f"border-color: {COLORS['drop']};" if msg else "")
        self.hint.setText(self.hint_text(s))
        muted = COLORS["muted"]
        if errs:
            self.lines = []
            self.preview.setText(f'<span style="color:{muted}">исправьте поля, отмеченные красным</span>')
        elif waiting:
            self.lines = []
            self.preview.setText(f'<span style="color:{muted}">определяю адреса: {html.escape(", ".join(waiting))}…</span>')
        else:
            self.lines = lines
            color = verdict_color(s.verdict)
            self.preview.setText("<br>".join(
                f'<span style="color:{muted}">chain {html.escape(chain_name(hook))} › </span>'
                f'<span style="color:{color}">{html.escape(ln)}</span>' for ln in lines))
        notes = [] if errs or waiting else notes_of(s, self.dns)
        self.notes.setText(" · ".join(html.escape(n) for n in notes))
        self.notes.setVisible(bool(notes))
        self.ok_btn.setEnabled(not errs)

    @staticmethod
    def hint_text(s: RuleSpec) -> str:
        if s.hook == "ingress":
            base = ("Ранний отсев работает в драйвере сетевой карты (XDP) на интерфейсах, где он включён "
                    "(«Настройки» → «Сетевые интерфейсы»), — раньше всех остальных правил. Здесь только отбрасывают: "
                    "журнала, портов и состояния соединения нет. ")
            if s.early_kind == "synlimit":
                return base + ("С одного адреса пропускается не больше «предела» SYN в секунду (плюс «запас» разом), "
                               "лишние отбрасываются. Предел может быть один: прежний будет заменён.")
            return base + "Все пакеты с этих адресов отбрасываются сразу — до правил, таблицы соединений и журнала."
        what = {"input": "пакеты, адресованные этому узлу", "forward": "пакеты, которые узел пересылает между сетями",
                "output": "пакеты, которые отправляет сам узел"}[s.hook]
        act = {"drop": "будут молча отброшены", "reject": "получат отказ (TCP — сброс, UDP — «порт недоступен»)",
               "accept": "будут пропущены", "ask": "вызовут запрос оператору («Разрешить / Запретить»)"}[s.verdict]
        where = {"top": "Правило станет первым и подействует и на уже открытые соединения.",
                 "after_est": "Уже открытые соединения правило не затронет.",
                 "end": "Правило проверится последним: если выше совпадёт другое правило, сработает оно."}[s.where]
        return f"Совпавшие {what} {act}. {where}"

    def on_ok(self) -> None:
        if self.pending or [d for d in domains_of(self.current()) if d not in self.dns]:
            self.accept_when_resolved = True              # добавим, как только DNS ответит
            self.resolve_domains()
            return
        self.update_view()
        if self.lines:
            self.spec = self.current()
            self.accept()

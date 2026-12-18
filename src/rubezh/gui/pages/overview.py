"""Обзор: состояние защиты, режим, счётчики по направлениям, график пакетов, ожидающие запросы, события."""
from __future__ import annotations

import math

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPen, QPolygonF
from PyQt6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from .. import fmt
from ..theme import COLORS, draw_shield, mono_font
from ..widgets import Cell, DataTable, ModeCard, button, card, clear_layout, label, scrollable, verdict_cell
from .base import Page


def nice_max(v: float) -> float:
    if not v > 0:
        return 1
    e = 10 ** math.floor(math.log10(v))
    for m in (1, 1.5, 2, 3, 5, 7.5, 10):
        if m * e >= v:
            return m * e
    return 10 * e


class SeriesChart(QWidget):
    """Два графика: пакеты «разрешено» (линия) и «отброшено» (заливка) за интервал."""

    def __init__(self):
        super().__init__()
        self.series: list[dict] = []
        self.setMinimumHeight(270)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_series(self, series: list[dict]) -> None:
        self.series = series
        self.update()

    def paintEvent(self, _) -> None:
        ser, n = self.series, len(self.series)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if n < 2:
            p.setPen(QColor(COLORS["muted"]))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Данных для графика пока нет.")
            return
        left, right, w = 78, 8, self.width()
        pw = w - left - right
        plots = [("accept", COLORS["ok"], 4, 90), ("drop", COLORS["drop"], 118, 110)]
        small = mono_font(8.5)
        p.setFont(small)
        for key, color, y0, h in plots:
            mx = nice_max(max(float(pt.get(key) or 0) for pt in ser))
            p.setPen(QPen(QColor(COLORS["line"]), 1, Qt.PenStyle.DashLine))
            p.drawLine(left, y0 + h // 2, left + pw, y0 + h // 2)
            p.setPen(QColor(COLORS["muted"]))
            for val, y in ((mx, y0 + 8), (mx / 2, y0 + h // 2 + 4), (0, y0 + h)):
                p.drawText(QRectF(0, y - 10, left - 8, 14), Qt.AlignmentFlag.AlignRight, fmt.fmt_num(val))
            pts = [QPointF(left + i / (n - 1) * pw, y0 + h - float(pt.get(key) or 0) / mx * h)
                   for i, pt in enumerate(ser)]
            if key == "accept":
                p.setPen(QPen(QColor(color), 2))
                p.drawPolyline(QPolygonF(pts))
            else:
                poly = QPolygonF([QPointF(left, y0 + h)] + pts + [QPointF(left + pw, y0 + h)])
                fill = QColor(color)
                fill.setAlphaF(0.85)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(fill)
                p.drawPolygon(poly)
                peak = max(range(n), key=lambda i: float(ser[i].get("drop") or 0))
                if float(ser[peak].get("drop") or 0) > 0:
                    p.setPen(QColor(COLORS["text"]))
                    x = pts[peak].x()
                    txt = f"Пик · {fmt.fmt_hm(ser[peak]['t'])} · {fmt.fmt_num(ser[peak]['drop'])}"
                    tw = p.fontMetrics().horizontalAdvance(txt) + 8
                    p.drawText(QRectF(min(max(left, x - tw / 2), left + pw - tw), y0 - 2, tw, 14),
                               Qt.AlignmentFlag.AlignCenter, txt)
            p.setPen(QColor(color))
            p.setFont(self.font())
            p.drawText(QRectF(left + 6, y0 + h - 18, 120, 16),
                       Qt.AlignmentFlag.AlignLeft, "разрешено" if key == "accept" else "отброшено")
            p.setFont(small)
        p.setPen(QColor(COLORS["muted"]))
        y = plots[1][2] + plots[1][3] + 6
        for i, idx in enumerate((0, round((n - 1) / 4), round((n - 1) / 2), round(3 * (n - 1) / 4), n - 1)):
            txt = "сейчас" if idx == n - 1 else fmt.fmt_hm(ser[idx]["t"])
            x = left + idx / (n - 1) * pw
            p.drawText(QRectF(x - 30, y, 60, 14), Qt.AlignmentFlag.AlignCenter, txt)


class DirCard(QFrame):
    """Карточка направления: счётчики пакетов по вердиктам и число соединений."""

    def __init__(self, name: str, chain: str, stats: list[tuple[str, str, str, str]]):
        super().__init__()
        self.setObjectName("card")
        self.stats = stats
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 12)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(label(name, "h2"))
        head.addStretch(1)
        head.addWidget(label(chain, "small", mono=True))
        lay.addLayout(head)
        row = QHBoxLayout()
        self.values: dict[str, tuple[QLabel, QLabel]] = {}
        for key, mark, text, color in stats:
            col = QVBoxLayout()
            col.setSpacing(0)
            col.addWidget(label(f"{mark} {text}", "small", color=COLORS[color]))
            value = label("0", "stat", color=COLORS[color])
            sub = label("пакетов", "small")
            col.addWidget(value)
            col.addWidget(sub)
            row.addLayout(col)
            self.values[key] = (value, sub)
        lay.addLayout(row)
        self.foot = label("", "small", wrap=True)
        lay.addWidget(self.foot)

    def update_data(self, totals: dict, rates: dict | None, foot: str) -> None:
        for key, (value, sub) in self.values.items():
            value.setText(fmt.fmt_num(totals.get(key, 0)))
            r = (rates or {}).get(key)
            sub.setText(f"≈ {fmt.fmt_rate(r)} пак/с" if r is not None else "пакетов")
        self.foot.setText(foot)


class OverviewPage(Page):
    title = "Обзор"

    def __init__(self, win):
        super().__init__(win)
        self.data: dict | None = None
        self.prompts: dict | None = None
        self.prev: tuple[float, dict] | None = None
        self.rates: dict | None = None
        body = QWidget()
        col = QVBoxLayout(body)
        col.setContentsMargins(28, 22, 28, 22)
        col.setSpacing(16)

        # состояние защиты и режим
        top = QHBoxLayout()
        top.setSpacing(16)
        self.shield = QLabel()
        self.prot_big = label("", "big")
        self.prot_lines = [label("", "muted", wrap=True) for _ in range(3)]
        prot_text = QVBoxLayout()
        prot_text.setSpacing(2)
        prot_text.addWidget(self.prot_big)
        for ln in self.prot_lines:
            prot_text.addWidget(ln)
        prot_text.addStretch(1)
        prot_row = QHBoxLayout()
        prot_row.setSpacing(16)
        prot_row.addWidget(self.shield, 0, Qt.AlignmentFlag.AlignTop)
        prot_row.addLayout(prot_text, 1)
        top.addWidget(card(prot_row), 3)
        mode_lay = QVBoxLayout()
        mode_lay.addWidget(label("Режим работы", "h2"))
        self.mode_buttons: dict[str, ModeCard] = {}
        for m in fmt.MODES:
            b = ModeCard(m)
            b.clicked.connect(lambda _=False, mid=m["id"]: self.win.set_mode(mid))
            mode_lay.addWidget(b)
            self.mode_buttons[m["id"]] = b
        top.addWidget(card(mode_lay, spacing=8), 2)
        col.addLayout(top)

        # направления
        dirs = QGridLayout()
        dirs.setSpacing(16)
        three = [("accept", "●", "разрешено", "ok"), ("drop", "■", "отброшено", "drop"),
                 ("reject", "▲", "отклонено", "reject")]
        self.dir_cards = {"input": DirCard("Входящий", "input", three),
                          "output": DirCard("Исходящий", "output · connect", three),
                          "forward": DirCard("Транзитный", "forward", three),
                          "xdp": DirCard("Ранний отсев", "xdp", [("accept", "●", "пропущено", "ok"),
                                                                 ("drop", "■", "отброшено", "drop")])}
        for n, c in enumerate(self.dir_cards.values()):
            dirs.addWidget(c, n // 2, n % 2)
        col.addLayout(dirs)

        # сайты (этап 18): сводка фильтра по доменным именам
        sites = QHBoxLayout()
        sites.setSpacing(14)
        sites.addWidget(label("Сайты", "h2"))
        self.sites_value = label("", "stat", color=COLORS["drop"])
        sites.addWidget(self.sites_value)
        self.sites_text = label("", "muted", wrap=True)
        sites.addWidget(self.sites_text, 1)
        sites.addWidget(button("Открыть раздел →", "link", on_click=lambda: self.win.show_section("sites")))
        self.sites_card = card(sites, margins=(18, 12, 18, 12))
        self.sites_card.hide()
        col.addWidget(self.sites_card)

        # график и очередь запросов
        mid = QHBoxLayout()
        mid.setSpacing(16)
        chart_lay = QVBoxLayout()
        self.chart_title = label("Пакеты за интервал", "h2")
        chart_lay.addWidget(self.chart_title)
        self.chart = SeriesChart()
        chart_lay.addWidget(self.chart)
        mid.addWidget(card(chart_lay), 2)
        self.pend_lay = QVBoxLayout()
        self.pend_lay.setSpacing(8)
        mid.addWidget(card(self.pend_lay), 1)
        col.addLayout(mid)

        # события и «чаще всего блокируются»
        bottom = QHBoxLayout()
        bottom.setSpacing(16)
        ev_lay = QVBoxLayout()
        ev_head = QHBoxLayout()
        ev_head.setContentsMargins(18, 14, 18, 0)
        ev_head.addWidget(label("Последние события", "h2"))
        ev_head.addStretch(1)
        ev_head.addWidget(button("Открыть журнал →", "link", on_click=lambda: self.win.show_section("journal")))
        ev_lay.addLayout(ev_head)
        self.events = DataTable(["Время", "Направление", "Вердикт", "Откуда → куда", "Программа", "Правило"],
                                [80, 130, 120, None, 130, 170], "Событий пока нет.")
        self.events.setMinimumHeight(8 * 34 + 40)
        ev_lay.addWidget(self.events)
        ev_card = card(ev_lay, margins=(0, 0, 0, 0), spacing=6)
        bottom.addWidget(ev_card, 2)
        self.top_lay = QVBoxLayout()
        self.top_lay.setSpacing(6)
        bottom.addWidget(card(self.top_lay), 1)
        col.addLayout(bottom)
        col.addStretch(1)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(scrollable(body))
        self.render_status()

    def subtitle(self) -> str:
        return "Состояние защиты и трафик узла " + ((self.win.status or {}).get("host") or "rubezh-fw")

    def refresh(self) -> None:
        c = self.client
        self.load(lambda: (c.overview(), c.prompts()), self.on_data)

    def on_data(self, res) -> None:
        self.data, self.prompts = res
        self.update_rates()
        self.render()

    def on_status(self) -> None:
        self.render_status()

    # ---------- расчёты ----------
    @staticmethod
    def totals(o: dict) -> dict:
        h, x = o.get("hooks") or {}, o.get("xdp") or {}

        def s(*names):
            return {k: sum((h.get(n) or {}).get(k, 0) for n in names) for k in ("accept", "drop", "reject")}

        return {"input": s("input"), "output": s("output", "connect"), "forward": s("forward"),
                "xdp": {"accept": x.get("pass", 0),
                        "drop": x.get("drop_bl", 0) + x.get("drop_bad", 0) + x.get("drop_syn", 0)}}

    def update_rates(self) -> None:
        now, cur = self.client.now(), self.totals(self.data)
        if self.prev and now - self.prev[0] >= 1:
            dt, rates = now - self.prev[0], {}
            for k, v in cur.items():
                rates[k] = {}
                for f in v:
                    d = v[f] - self.prev[1][k].get(f, 0)
                    rates[k][f] = d / dt if d >= 0 else None
            self.rates = rates
        if not self.prev or now - self.prev[0] >= 1:
            self.prev = (now, cur)

    # ---------- отрисовка ----------
    def render_status(self) -> None:
        st = self.win.status
        for mid, b in self.mode_buttons.items():
            b.setChecked(bool(st) and st.get("mode") == mid)
            b.setEnabled(self.allowed("mode"))
            b.setToolTip("" if self.allowed("mode") else self.denied_tip())
        if not st:
            self.prot_big.setText("Загрузка…")
            return
        pend = st.get("status") == "pending"
        online = self.win.online
        self.shield.setPixmap(draw_shield(52, COLORS["warn"] if pend else COLORS["accent"] if online
                                          else COLORS["drop"]))
        self.prot_big.setText("Защита включена" if online else "Нет связи со службой")
        m = fmt.MODE.get(st.get("mode"))
        names = lambda a: ", ".join(fmt.item_name(x) for x in (a or [])) or "нет"   # noqa: E731
        self.prot_lines[0].setText(f"Активная версия правил v{st.get('version')}"
                                   + (" · ждёт подтверждения" if pend else "")
                                   + (f" · режим «{m['label']}»" if m else ""))
        self.prot_lines[1].setText(f"Программы eBPF: XDP — {names(st.get('xdp'))}; tc — {names(st.get('tc'))}; "
                                   f"cgroup — {names(st.get('cgroup'))}")
        o = self.data
        self.prot_lines[2].setText(f"Соединений в таблице ядра: {fmt.fmt_num((o.get('ct') or {}).get('total'))} · "
                                   f"адресов в @blacklist: {fmt.fmt_num(o.get('blacklist'))}" if o else "")
        self.render_pending()

    def render(self) -> None:
        o = self.data
        self.render_status()
        tot, rates = self.totals(o), self.rates or {}
        by_hook = (o.get("ct") or {}).get("by_hook") or {}
        for k in ("input", "output", "forward"):
            self.dir_cards[k].update_data(tot[k], rates.get(k), f"{fmt.fmt_num(by_hook.get(k))} соединений")
        x = o.get("xdp") or {}
        self.dir_cards["xdp"].update_data(
            tot["xdp"], rates.get("xdp"),
            f"чёрный список {fmt.fmt_num(x.get('drop_bl'))} · некорректные {fmt.fmt_num(x.get('drop_bad'))} · "
            f"SYN-флуд {fmt.fmt_num(x.get('drop_syn'))} · {fmt.fmt_num(o.get('blacklist'))} адресов в @blacklist")
        self.render_sites(o.get("domains"))
        ser = o.get("series") or []
        self.chart.set_series(ser)
        if len(ser) >= 2:
            span = ser[-1]["t"] - ser[0]["t"]
            self.chart_title.setText(f"Пакеты за интервал {fmt.fmt_dur(span / (len(ser) - 1))} · "
                                     f"последние {fmt.fmt_dur(span)}")
        self.render_pending()
        evs = sorted(o.get("events") or [], key=lambda e: (-(e.get("id") or 0), -(e.get("ts") or 0)))[:8]
        self.events.set_rows([event_row(e) for e in evs])
        clear_layout(self.top_lay)
        self.top_lay.addWidget(label("Чаще всего блокируются", "h2"))
        top = o.get("top") or []
        for b in top:
            row = QGridLayout()
            row.setHorizontalSpacing(10)
            row.addWidget(label(b["ip"], mono=True), 0, 0)
            row.addWidget(label(fmt.fmt_num(b["n"]), color=COLORS["drop"]), 0, 1, Qt.AlignmentFlag.AlignRight)
            row.addWidget(label(b.get("why") or "", "small", wrap=True), 1, 0)
            row.addWidget(label("пакетов", "small"), 1, 1, Qt.AlignmentFlag.AlignRight)
            row.setColumnStretch(0, 1)
            self.top_lay.addLayout(row)
        if not top:
            self.top_lay.addWidget(label("Пока никого.", "muted"))
        self.top_lay.addStretch(1)

    def render_sites(self, dm: dict | None) -> None:
        """Плитка «Сайты»: заблокировано N (если фильтр включён) или «фильтр сайтов выключен»."""
        self.sites_card.setVisible(dm is not None)
        if dm is None:
            return
        on = bool(dm.get("enabled"))
        self.sites_value.setVisible(on)
        if on:
            self.sites_value.setText(fmt.fmt_num(dm.get("blocked")))
            self.sites_text.setText(f"заблокировано · ожидают решения: {fmt.fmt_num(dm.get('waiting'))} · "
                                    f"распознано имён: {fmt.fmt_num(dm.get('seen'))} · отклонено QUIC: "
                                    f"{fmt.fmt_num(dm.get('quic'))}")
        else:
            self.sites_text.setText("Фильтр сайтов выключен")

    def render_pending(self) -> None:
        clear_layout(self.pend_lay)
        lst = sorted((self.prompts or {}).get("prompts") or [], key=lambda p: -p["last"])
        head = QHBoxLayout()
        head.addWidget(label("Ожидают решения", "h2"))
        head.addStretch(1)
        pill = label(str(len(lst)), color=COLORS["ask"])
        head.addWidget(pill)
        self.pend_lay.addLayout(head)
        strict = (self.win.status or {}).get("mode") == "strict"
        if strict:
            self.pend_lay.addWidget(label("Строгий режим: правила «спросить» работают как «запретить», "
                                          "запросы не создаются.", "muted", wrap=True))
        elif not lst:
            self.pend_lay.addWidget(label("Очередь пуста.", "muted"))
        now = self.client.now()
        for p in lst[:5]:
            i = p.get("info") or {}
            ends = [fmt.addr(i[k], i.get(p)) for k, p in (("src", "sport"), ("dst", "dport")) if i.get(k)]
            line = " → ".join(ends) + (f"/{i['proto']}" if ends and i.get("proto") else "")
            self.pend_lay.addWidget(label(f"◆ {fmt.KIND.get(p.get('kind'), p.get('kind'))} · "
                                          f"{fmt.ago(p['last'], now)}", "small", color=COLORS["ask"]))
            self.pend_lay.addWidget(label(p.get("title") or "", wrap=True))
            if line:
                self.pend_lay.addWidget(label(line, "small", mono=True, wrap=True))
        if len(lst) > 5:
            self.pend_lay.addWidget(label(f"и ещё {len(lst) - 5}", "muted"))
        self.pend_lay.addStretch(1)
        self.pend_lay.addWidget(button("Перейти к запросам", "primary", on_click=lambda: self.win.show_section("requests")))


def event_row(e: dict) -> list:
    """Строка таблицы событий (общая для «Обзора» и «Журнала»): время, направление, вердикт, адреса, программа, правило."""
    prog = e.get("comm") or e.get("path") or "—"
    tip = (e.get("path") or "") + (f" · uid {e['uid']}" if e.get("uid") not in (None, "") else "")
    dst = fmt.addr(e.get("dst"), e.get("dport"))
    if e.get("domain"):                               # событие фильтра сайтов: имя сайта, а в скобках — адрес
        dst = f"{e['domain']} ({dst})"
    return [Cell(fmt.fmt_time(e.get("ts")), color=COLORS["muted"], mono=True), fmt.hook_label(e.get("hook")),
            verdict_cell(e.get("verdict")),
            Cell(f"{fmt.addr(e.get('src'), e.get('sport'))} → {dst}", mono=True),
            Cell(prog, mono=True, tip=tip), Cell(e.get("prefix") or "—", color=COLORS["muted"], mono=True)]

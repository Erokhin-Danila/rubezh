"""Тёмная тема по токенам макетов Claude Design (web/app.css, :root): QSS, цвета вердиктов, шрифты."""
from __future__ import annotations

import os

from PyQt6.QtCore import QPointF, Qt
from PyQt6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPalette, QPixmap
from PyQt6.QtWidgets import QApplication

COLORS = {
    "bg": "#0E1217", "panel": "#151B23", "panel2": "#1A212B", "panel3": "#10151B",
    "hover": "#1C2430", "sel": "#222C39", "line": "#263140", "line2": "#33404F", "line3": "#5C6B7D",
    "rowline": "#1E2731", "text": "#E7ECF2", "muted": "#9AA7B6", "muted2": "#B9C4D0",
    "accent": "#5AA9FF", "ok": "#5AA9FF", "drop": "#FF8A3D", "reject": "#FFA261", "ask": "#B69CFF",
    "warn": "#E8B93C", "danger": "#FF5C5C",
}
VERDICT_COLORS = {"accept": COLORS["ok"], "drop": COLORS["drop"], "reject": COLORS["reject"],
                  "ask": COLORS["ask"], "warn": COLORS["warn"]}
MONO_FAMILIES = ["JetBrains Mono", "DejaVu Sans Mono", "Liberation Mono", "Consolas", "monospace"]


def mono_font(size: float | None = None) -> QFont:
    """Моноширинный шрифт для правил, адресов и портов."""
    f = QFont()
    f.setFamilies(MONO_FAMILIES)
    f.setStyleHint(QFont.StyleHint.Monospace)
    f.setFixedPitch(True)
    if size:
        f.setPointSizeF(size)
    return f


def verdict_color(v: str | None) -> str:
    return VERDICT_COLORS.get(v or "", COLORS["muted"])


def stylesheet() -> str:
    c = COLORS
    return f"""
QWidget {{ color: {c['text']}; }}
QMainWindow, QDialog, QWidget#root, QWidget#page, QScrollArea, QStackedWidget {{ background: {c['bg']}; }}
QScrollArea {{ border: none; }}
QWidget#scroll-body {{ background: {c['bg']}; }}
QLabel {{ background: transparent; }}
QLabel[role="muted"] {{ color: {c['muted']}; }}
QLabel[role="small"] {{ color: {c['muted']}; font-size: 12px; }}
QLabel[role="h1"] {{ font-size: 21px; font-weight: 700; }}
QLabel[role="h2"] {{ font-size: 15px; font-weight: 600; }}
QLabel[role="h3"] {{ font-size: 14px; font-weight: 600; }}
QLabel[role="big"] {{ font-size: 19px; font-weight: 700; }}
QLabel[role="stat"] {{ font-size: 24px; font-weight: 700; }}
QLabel[role="lead"] {{ color: {c['muted']}; }}
QLabel[role="error"] {{ color: {c['drop']}; }}
QLabel[role="ok"] {{ color: {c['ok']}; }}
QLabel#badge {{ background: {c['ask']}; color: #120C24; border-radius: 10px; font-size: 12px; font-weight: 700;
  padding: 1px 7px; }}
QLabel#demo-tag {{ border: 1px solid {c['warn']}; color: {c['warn']}; border-radius: 4px; padding: 1px 8px;
  font-size: 12px; font-weight: 600; }}
QLabel#avatar {{ background: {c['sel']}; border-radius: 16px; font-weight: 700; color: {c['muted2']}; }}

QFrame#card, QFrame#pcard {{ background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 8px; }}
QFrame#card QLabel, QFrame#pcard QLabel {{ background: transparent; }}
QFrame#sidebar {{ background: {c['panel']}; border: none; border-right: 1px solid {c['line']}; }}
QFrame#header {{ background: {c['bg']}; border: none; border-bottom: 1px solid {c['line']}; }}
QFrame#sep {{ background: {c['line']}; border: none; max-height: 1px; min-height: 1px; }}
QFrame#notice {{ background: {c['panel2']}; border: 1px solid {c['line2']}; border-radius: 8px; }}
QFrame#notice[kind="warn"] {{ border-color: {c['warn']}; }}
QFrame#notice[kind="err"] {{ border-color: {c['drop']}; }}
QFrame#notice[kind="ok"] {{ border-color: {c['ok']}; }}
QFrame#pending {{ background: #2A2410; border: none; border-bottom: 1px solid {c['warn']}; }}
QFrame#toast {{ background: {c['panel2']}; border: 1px solid {c['line2']}; border-radius: 8px; }}

QPushButton {{ background: {c['panel2']}; border: 1px solid {c['line2']}; border-radius: 6px;
  padding: 5px 14px; min-height: 22px; }}
QPushButton:hover {{ background: {c['hover']}; border-color: {c['line3']}; }}
QPushButton:pressed {{ background: {c['sel']}; }}
QPushButton:disabled {{ color: {c['line3']}; border-color: {c['line']}; background: {c['panel3']}; }}
QPushButton[variant="primary"] {{ background: {c['accent']}; color: #07121F; border-color: {c['accent']};
  font-weight: 600; }}
QPushButton[variant="primary"]:hover {{ background: #7FBCFF; }}
QPushButton[variant="primary"]:disabled {{ background: #20364F; color: {c['line3']}; border-color: #20364F; }}
QPushButton[variant="drop"] {{ color: {c['drop']}; border-color: {c['drop']}; background: transparent; }}
QPushButton[variant="drop"]:hover {{ background: #2A1B10; }}
QPushButton[variant="drop-solid"] {{ background: {c['drop']}; color: #1C0D03; border-color: {c['drop']};
  font-weight: 600; }}
QPushButton[variant="drop-solid"]:hover {{ background: #FFA261; }}
QPushButton[variant="ok"] {{ color: {c['ok']}; border-color: {c['ok']}; background: transparent; }}
QPushButton[variant="ok"]:hover {{ background: #11233A; }}
QPushButton[variant="link"] {{ border: none; background: transparent; color: {c['accent']}; padding: 4px 6px; }}
QPushButton[variant="link"]:hover {{ color: #8EC4FF; }}
QPushButton[variant="big"] {{ min-height: 30px; padding: 7px 16px; font-weight: 600; }}
QPushButton:disabled[variant="ok"], QPushButton:disabled[variant="drop"] {{ color: {c['line3']};
  border-color: {c['line']}; }}
QPushButton:disabled[variant="drop-solid"] {{ background: #3A2515; color: {c['line3']}; border-color: #3A2515; }}

QPushButton#nav {{ text-align: left; border: none; background: transparent; color: {c['muted2']};
  padding: 0 12px; min-height: 40px; border-radius: 6px; font-weight: 500; }}
QPushButton#nav:hover {{ background: {c['hover']}; }}
QPushButton#nav:checked {{ background: {c['sel']}; color: {c['text']}; font-weight: 600; }}
QPushButton#seg {{ border-radius: 0; padding: 5px 12px; background: {c['panel3']}; border: 1px solid {c['line2']};
  margin-left: -1px; }}
QPushButton#seg:checked {{ background: {c['sel']}; color: {c['text']}; border-color: {c['line3']}; font-weight: 600; }}
QPushButton#seg:hover:!checked {{ background: {c['hover']}; }}
QFrame#modecard {{ background: {c['panel3']}; border: 1px solid {c['line2']}; border-radius: 8px; }}
QFrame#modecard[checked="true"] {{ border: 2px solid {c['accent']}; background: {c['panel2']}; }}
QFrame#modecard:hover {{ background: {c['hover']}; }}
QFrame#modecard:disabled QLabel {{ color: {c['muted']}; }}

QLineEdit, QSpinBox, QComboBox, QPlainTextEdit, QTextEdit {{ background: {c['panel3']}; border: 1px solid {c['line2']};
  border-radius: 6px; padding: 4px 8px; min-height: 22px; selection-background-color: #2B4A6E;
  selection-color: {c['text']}; }}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QPlainTextEdit:focus {{ border-color: {c['accent']}; }}
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled {{ color: {c['line3']}; background: {c['panel3']};
  border-color: {c['line']}; }}
QLineEdit:read-only {{ color: {c['muted2']}; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{ background: {c['panel2']}; border: 1px solid {c['line2']};
  selection-background-color: {c['sel']}; selection-color: {c['text']}; outline: none; }}
QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}
QPlainTextEdit#editor {{ border-radius: 0; border: 1px solid {c['line2']}; padding: 6px; }}
QPlainTextEdit#gutter {{ background: {c['panel']}; color: {c['line3']}; border: none; border-radius: 0; }}

QTableWidget {{ background: {c['panel']}; border: none; gridline-color: {c['rowline']};
  selection-background-color: {c['sel']}; selection-color: {c['text']}; outline: none; }}
QTableWidget::item {{ padding: 0 8px; border-bottom: 1px solid {c['rowline']}; }}
QTableWidget::item:selected {{ background: {c['sel']}; }}
QTableWidget::item:hover {{ background: {c['hover']}; }}
QHeaderView {{ background: {c['panel']}; }}
QHeaderView::section {{ background: {c['panel']}; color: {c['muted']}; border: none;
  border-bottom: 1px solid {c['line']}; padding: 8px 8px; font-weight: 600; font-size: 12px; }}
QTableCornerButton::section {{ background: {c['panel']}; border: none; }}
QListWidget {{ background: transparent; border: none; outline: none; }}
QListWidget::item {{ padding: 4px 6px; border-radius: 4px; }}
QListWidget::item:hover {{ background: {c['hover']}; }}
QListWidget::item:selected {{ background: {c['sel']}; }}

QTabBar::tab {{ background: transparent; color: {c['muted2']}; padding: 8px 14px; border: none;
  border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {c['text']}; border-bottom: 2px solid {c['accent']}; font-weight: 600; }}
QTabBar::tab:hover:!selected {{ background: {c['hover']}; }}
QTabBar {{ border-bottom: 1px solid {c['line']}; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: {c['line2']}; border-radius: 4px; min-height: 28px; margin: 1px; }}
QScrollBar::handle:vertical:hover {{ background: {c['line3']}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 0; }}
QScrollBar::handle:horizontal {{ background: {c['line2']}; border-radius: 4px; min-width: 28px; margin: 1px; }}
QScrollBar::handle:horizontal:hover {{ background: {c['line3']}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QProgressBar {{ background: {c['line']}; border: none; border-radius: 3px; max-height: 6px; min-height: 6px;
  text-align: center; }}
QProgressBar::chunk {{ background: {c['ask']}; border-radius: 3px; }}
QStatusBar {{ background: {c['panel']}; border-top: 1px solid {c['line']}; color: {c['muted']}; }}
QStatusBar::item {{ border: none; }}
QStatusBar QLabel {{ color: {c['muted2']}; padding: 0 8px; }}
QToolTip {{ background: {c['panel2']}; color: {c['text']}; border: 1px solid {c['line2']}; padding: 4px 8px; }}
QMenu {{ background: {c['panel2']}; border: 1px solid {c['line2']}; padding: 4px; }}
QMenu::item {{ padding: 6px 22px; border-radius: 4px; }}
QMenu::item:selected {{ background: {c['sel']}; }}
QMenu::item:disabled {{ color: {c['line3']}; }}
QMenu::separator {{ height: 1px; background: {c['line']}; margin: 4px 6px; }}
QMessageBox {{ background: {c['panel']}; }}
QCheckBox {{ spacing: 8px; padding: 3px 0; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border-radius: 4px; border: 2px solid {c['muted2']};
    background: {c['panel3']}; }}
QCheckBox::indicator:hover {{ border-color: {c['accent']}; }}
QCheckBox::indicator:checked {{ border: 2px solid {c['accent']}; background: {c['accent']}; }}
QCheckBox::indicator:disabled {{ border-color: {c['line2']}; }}
QPushButton#toggle {{ min-height: 30px; padding: 7px 18px; font-weight: 600; font-size: 14px; }}
QRadioButton {{ spacing: 8px; padding: 3px 0; }}
QRadioButton::indicator {{ width: 14px; height: 14px; border-radius: 8px; border: 1px solid {c['line3']};
    background: {c['panel3']}; }}
QRadioButton::indicator:checked {{ border: 4px solid {c['accent']}; background: {c['text']}; width: 8px; height: 8px; }}
"""


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    p = QPalette()
    for role, color in ((QPalette.ColorRole.Window, "bg"), (QPalette.ColorRole.WindowText, "text"),
                        (QPalette.ColorRole.Base, "panel3"), (QPalette.ColorRole.AlternateBase, "panel"),
                        (QPalette.ColorRole.Text, "text"), (QPalette.ColorRole.Button, "panel2"),
                        (QPalette.ColorRole.ButtonText, "text"), (QPalette.ColorRole.Highlight, "sel"),
                        (QPalette.ColorRole.HighlightedText, "text"), (QPalette.ColorRole.ToolTipBase, "panel2"),
                        (QPalette.ColorRole.ToolTipText, "text"), (QPalette.ColorRole.PlaceholderText, "line3")):
        p.setColor(role, QColor(COLORS[color]))
    app.setPalette(p)
    f = app.font()
    f.setPointSizeF(10)
    app.setFont(f)
    app.setStyleSheet(stylesheet())


SYSTEM_ICON = "/usr/share/icons/hicolor/scalable/apps/rubezh.svg"


def draw_shield(size: int, color: str = COLORS["accent"]) -> QPixmap:
    """Щит «Рубежа» (как в макетах): контур и линия рубежа."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    k = size / 64
    path = QPainterPath()
    path.moveTo(32 * k, 4 * k)
    path.lineTo(54 * k, 12 * k)
    path.lineTo(54 * k, 30 * k)
    path.cubicTo(54 * k, 44 * k, 44.5 * k, 54.5 * k, 32 * k, 60 * k)
    path.cubicTo(19.5 * k, 54.5 * k, 10 * k, 44 * k, 10 * k, 30 * k)
    path.lineTo(10 * k, 12 * k)
    path.closeSubpath()
    p.setBrush(QColor(COLORS["panel"]))
    p.setPen(QPen(QColor(color), 3.5 * k, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawPath(path)
    p.setPen(QPen(QColor(color), 4 * k, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawLine(QPointF(19 * k, 31 * k), QPointF(45 * k, 31 * k))
    p.setPen(QPen(QColor(COLORS["text"]), 3 * k, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    for x, a, b in ((24, 22, 40), (32, 18, 44), (40, 22, 40)):
        p.drawLine(QPointF(x * k, a * k), QPointF(x * k, b * k))
    p.end()
    return pm


def app_icon() -> QIcon:
    """Системная иконка пакета, если есть; иначе нарисованный щит."""
    if os.path.exists(SYSTEM_ICON):
        icon = QIcon(SYSTEM_ICON)
        if not icon.pixmap(32, 32).isNull():
            return icon
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128):
        icon.addPixmap(draw_shield(size))
    return icon

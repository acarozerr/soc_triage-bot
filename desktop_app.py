import functools
import math
import os
import platform
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from string import Template

import pandas as pd
import qtawesome as qta
from PySide6.QtCore import (
    QAbstractTableModel, QEasingCurve, QModelIndex, QLibraryInfo, QObject, QPropertyAnimation,
    QRect, QRectF, QSize, QSortFilterProxyModel, Qt, QTimer, QTranslator, QUrl, Signal, Slot,
)
from PySide6.QtGui import (
    QAction, QColor, QDesktopServices, QFont, QIcon, QKeySequence, QPainter, QPalette, QShortcut,
)
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QCheckBox, QFileDialog, QFrame, QGraphicsOpacityEffect,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox, QProgressBar,
    QPushButton, QScrollArea, QSizePolicy, QStackedWidget, QStyle, QStyledItemDelegate, QStyleOptionButton,
    QTableView, QTabWidget, QVBoxLayout, QWidget, QGridLayout,
)

from config_manager import load_config, save_config, is_configured, keyring_available, REPORT_FILE
from splunk_collector import get_ips_from_splunk, test_splunk_connection
from wazuh_collector import get_ips_from_wazuh, test_wazuh_connection
import main as triage_core
from reporter import export_as_csv, export_as_ioc_json, export_as_summary_text
from notifier import notify_critical_threats

# ---------------- TASARIM SİSTEMİ ----------------
# Koyu operasyon paneli; renkler yalnızca anlam taşır (kritik/şüpheli/temiz/hata).
THEME = {
    "bg": "#232326",
    "sidebar": "#1C1C1F",
    "card": "#2B2B2F",
    "card_hover": "#333338",
    "border": "#38383E",
    "border_strong": "#4A4A52",
    "row_alt": "rgba(255,255,255,0.025)",
    "text": "#ECECEE",
    "muted": "#A8A8B0",
    "subtle": "#92929B",
    "on_accent": "#FFFFFF",
    "accent": "#3B82F6",
    "accent_hover": "#2563EB",
    "accent_soft": "rgba(59,130,246,0.16)",
    "focus": "#60A5FA",
    "critical": "#EF4444",
    "critical_text": "#FCA5A5",
    "critical_soft": "rgba(239,68,68,0.14)",
    "critical_border": "rgba(239,68,68,0.55)",
    "critical_hover": "rgba(239,68,68,0.10)",
    "suspicious": "#F59E0B",
    "suspicious_text": "#FCD34D",
    "suspicious_soft": "rgba(245,158,11,0.14)",
    "clean": "#22C55E",
    "clean_text": "#86EFAC",
    "clean_soft": "rgba(34,197,94,0.14)",
    "error": "#86868F",
    "error_text": "#D4D4D8",
    "error_soft": "rgba(161,161,170,0.16)",
}

# Karar -> etiket, ana renk, açık metin rengi, zemin, ikon
DECISIONS = {
    "CRITICAL": {"label": "Kritik", "main": THEME["critical"], "text": THEME["critical_text"],
                 "bg": THEME["critical_soft"], "icon": "ph.warning-octagon"},
    "SUSPICIOUS": {"label": "Şüpheli", "main": THEME["suspicious"], "text": THEME["suspicious_text"],
                   "bg": THEME["suspicious_soft"], "icon": "ph.warning"},
    "CLEAN": {"label": "Temiz", "main": THEME["clean"], "text": THEME["clean_text"],
              "bg": THEME["clean_soft"], "icon": "ph.check-circle"},
    "ERROR": {"label": "Hata", "main": THEME["error"], "text": THEME["error_text"],
              "bg": THEME["error_soft"], "icon": "ph.question"},
}
SEVERITY_ORDER = {"CRITICAL": 0, "SUSPICIOUS": 1, "ERROR": 2, "CLEAN": 3}
FILTERS = (("Tümü", None), ("Kritik", "CRITICAL"), ("Şüpheli", "SUSPICIOUS"),
           ("Temiz", "CLEAN"), ("Hata", "ERROR"))

# Etiket renk tonları (QLabel[tone="..."])
TONES = {
    "text": THEME["text"], "muted": THEME["muted"], "subtle": THEME["subtle"],
    "success": THEME["clean_text"], "danger": THEME["critical_text"],
    "warn": THEME["suspicious_text"], "accent": THEME["focus"],
    "k_critical": THEME["critical"], "k_suspicious": THEME["suspicious"], "k_clean": THEME["clean"],
}

if platform.system() == "Windows":
    FONT_FAMILIES = ["Segoe UI Variable Text", "Segoe UI"]
    MONO_FAMILIES = ["Cascadia Mono", "Consolas"]
elif platform.system() == "Darwin":
    FONT_FAMILIES = [".AppleSystemUIFont", "Helvetica Neue"]
    MONO_FAMILIES = ["Menlo"]
else:
    FONT_FAMILIES = ["DejaVu Sans"]
    MONO_FAMILIES = ["DejaVu Sans Mono"]

NAV_ITEMS = (("dashboard", "Dashboard", "ph.squares-four"), ("settings", "Ayarlar", "ph.gear-six"))
COLUMN_TITLES = ("Karar", "IP adresi", "Ülke", "ISP", "Abuse", "VT", "Kaynak")
COL_DECISION, COL_IP, COL_COUNTRY, COL_ISP, COL_ABUSE, COL_VT, COL_SOURCE = range(7)
COLUMN_WIDTHS = {COL_DECISION: 96, COL_IP: 124, COL_COUNTRY: 56, COL_ABUSE: 88, COL_VT: 64, COL_SOURCE: 64}
NUMERIC_COLUMNS = (COL_ABUSE, COL_VT)

DecisionRole = Qt.ItemDataRole.UserRole + 1
ScoreRole = Qt.ItemDataRole.UserRole + 2
PartialRole = Qt.ItemDataRole.UserRole + 3

VT_URL = "https://www.virustotal.com/gui/ip-address/{ip}"
ABUSE_URL = "https://www.abuseipdb.com/check/{ip}"
QSIZE_MAX = 16777215

QSS = Template("""
* { outline: none; }
QWidget { color: ${text}; }
QMainWindow, QWidget#Root { background: ${bg}; }
QStackedWidget, QWidget#Page { background: transparent; }
QToolTip { background: ${card}; color: ${text}; border: 1px solid ${border_strong}; padding: 4px 8px; }
QLabel { background: transparent; }
QLabel[tone="text"] { color: ${text}; }
QLabel[tone="muted"] { color: ${muted}; }
QLabel[tone="subtle"] { color: ${subtle}; }
QLabel[tone="success"] { color: ${clean_text}; }
QLabel[tone="danger"] { color: ${critical_text}; }
QLabel[tone="warn"] { color: ${suspicious_text}; }
QLabel[tone="accent"] { color: ${focus}; }
QLabel[tone="k_critical"] { color: ${critical}; }
QLabel[tone="k_suspicious"] { color: ${suspicious}; }
QLabel[tone="k_clean"] { color: ${clean}; }

QFrame#Sidebar { background: ${sidebar}; border: none; border-right: 1px solid ${border}; }
QFrame[card="true"] { background: ${card}; border: 1px solid ${border}; border-radius: 12px; }
QFrame[card="true"][alert="true"] { border-color: ${critical_border}; }
QFrame[kpi="true"]:hover { background: ${card_hover}; }
QFrame[kpi="true"]:focus { border: 2px solid ${focus}; }
QFrame#Divider { background: ${border}; border: none; max-height: 1px; min-height: 1px; }
QFrame#Dot { border-radius: 4px; background: ${subtle}; min-width: 8px; max-width: 8px; min-height: 8px; max-height: 8px; }
QFrame#Dot[ok="true"] { background: ${clean}; }

QPushButton { background: transparent; border: 1px solid transparent; border-radius: 8px;
  padding: 0 16px; min-height: 34px; color: ${text}; }
QPushButton:hover { background: ${card_hover}; }
QPushButton:focus { border: 2px solid ${focus}; }
QPushButton:disabled { color: ${subtle}; }
QPushButton[variant="primary"] { background: ${accent}; color: ${on_accent}; font-weight: 600; }
QPushButton[variant="primary"]:hover { background: ${accent_hover}; }
QPushButton[variant="primary"]:disabled { background: ${border}; color: ${subtle}; }
QPushButton[variant="secondary"] { border-color: ${border_strong}; }
QPushButton[variant="secondary"]:disabled { border-color: ${border}; }
QPushButton[variant="danger"] { border-color: ${critical_border}; color: ${critical_text}; }
QPushButton[variant="danger"]:hover { background: ${critical_hover}; }
QPushButton[variant="danger"]:disabled { border-color: ${border}; color: ${subtle}; }
QPushButton[nav="true"] { text-align: left; padding: 0 12px; color: ${muted}; border: none;
  border-left: 3px solid transparent; border-radius: 6px; }
QPushButton[nav="true"]:hover { background: ${card_hover}; color: ${text}; }
QPushButton[nav="true"]:checked { background: ${accent_soft}; color: ${text}; border-left: 3px solid ${accent}; }
QPushButton[nav="true"]:focus { border: 2px solid ${focus}; }
QFrame#Segment { background: ${card}; border: 1px solid ${border}; border-radius: 10px; }
QPushButton[segment="true"] { padding: 0 14px; min-height: 30px; color: ${muted}; border-radius: 7px;
  border: 1px solid transparent; }
QPushButton[segment="true"]:hover { background: ${card_hover}; color: ${text}; }
QPushButton[segment="true"]:checked { background: ${accent_soft}; color: ${text}; border: 1px solid ${accent}; }
QPushButton[segment="true"]:focus { border: 2px solid ${focus}; }

QLineEdit { background: ${bg}; border: 1px solid ${border_strong}; border-radius: 8px; padding: 0 12px;
  min-height: 34px; selection-background-color: ${accent}; placeholder-text-color: ${subtle}; }
QLineEdit:hover { border-color: ${subtle}; }
QLineEdit:focus { border: 2px solid ${focus}; }
QLineEdit:disabled { color: ${subtle}; }
QLineEdit[invalid="true"] { border: 2px solid ${critical}; }
QLineEdit#Search { background: ${card}; }

QCheckBox { spacing: 10px; color: ${muted}; }
QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid ${border_strong}; border-radius: 5px;
  background: ${bg}; }
QCheckBox::indicator:hover { border-color: ${focus}; }
QCheckBox::indicator:checked { background: ${accent}; border-color: ${accent}; }
QCheckBox:focus { color: ${text}; }

QProgressBar { background: ${border}; border: none; border-radius: 3px; min-height: 6px; max-height: 6px; text-align: center; }
QProgressBar::chunk { background: ${accent}; border-radius: 3px; }
QProgressBar#Meter { min-height: 4px; max-height: 4px; border-radius: 2px; }
QProgressBar#Meter::chunk { border-radius: 2px; }
QProgressBar[level="warn"]::chunk { background: ${suspicious}; }
QProgressBar[level="crit"]::chunk { background: ${critical}; }
QProgressBar[level="none"]::chunk { background: ${subtle}; }

QTableView { background: ${card}; border: none; selection-background-color: transparent; }
QHeaderView { background: ${sidebar}; border: none; }
QHeaderView::section { background: ${sidebar}; color: ${muted}; font-size: 12px; font-weight: 600;
  border: none; border-bottom: 1px solid ${border}; padding: 0 10px; }
QHeaderView::section:hover { background: ${card_hover}; }
QHeaderView::section:first { border-top-left-radius: 11px; }
QHeaderView::section:last { border-top-right-radius: 11px; }
QTableCornerButton::section { background: ${sidebar}; border: none; }

QTabWidget::pane { background: ${card}; border: 1px solid ${border}; border-radius: 12px; }
QTabWidget::tab-bar { left: 0px; }
QTabBar { background: transparent; }
QTabBar::tab { background: transparent; color: ${muted}; padding: 8px 16px; margin: 0 6px 10px 0;
  border-radius: 8px; border: 1px solid transparent; }
QTabBar::tab:hover:!selected { background: ${card_hover}; color: ${text}; }
QTabBar::tab:selected { background: ${accent_soft}; color: ${text}; border: 1px solid ${accent}; }
QTabBar::tab:focus { border: 2px solid ${focus}; }

QScrollArea { background: transparent; border: none; }
QScrollArea > QWidget > QWidget { background: transparent; }
QScrollBar:vertical { background: transparent; width: 12px; margin: 2px 2px 2px 2px; }
QScrollBar::handle:vertical { background: ${border_strong}; border-radius: 4px; min-height: 32px; }
QScrollBar::handle:vertical:hover { background: ${subtle}; }
QScrollBar:horizontal { background: transparent; height: 12px; margin: 2px; }
QScrollBar::handle:horizontal { background: ${border_strong}; border-radius: 4px; min-width: 32px; }
QScrollBar::handle:horizontal:hover { background: ${subtle}; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }

QMenu { background: ${card}; border: 1px solid ${border_strong}; padding: 4px; }
QMenu::item { padding: 8px 24px 8px 12px; border-radius: 6px; }
QMenu::item:selected { background: ${accent_soft}; }
QDialog, QMessageBox { background: ${card}; }
QMessageBox QPushButton, QDialog QPushButton { border: 1px solid ${border_strong}; min-width: 84px; }
""")


# ---------------- YARDIMCILAR ----------------
def ui_font(px=13, weight=QFont.Weight.Normal, mono=False, spacing=None):
    font = QFont()
    font.setFamilies(MONO_FAMILIES if mono else FONT_FAMILIES)
    font.setPixelSize(px)
    font.setWeight(weight)
    if spacing:
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
    return font


def qcolor(value):
    if value.startswith("rgba"):
        r, g, b, a = [part.strip() for part in value[value.index("(") + 1:value.rindex(")")].split(",")]
        color = QColor(int(r), int(g), int(b))
        color.setAlphaF(float(a))
        return color
    return QColor(value)


def icon(name, color=None, **kwargs):
    try:
        return qta.icon(name, color=color or THEME["text"], **kwargs)
    except Exception:
        return QIcon()


def repolish(widget):
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


def set_tone(label, tone):
    label.setProperty("tone", tone)
    repolish(label)


def make_label(text="", size=13, weight=QFont.Weight.Normal, tone="text", mono=False, wrap=False,
               spacing=None, shrink=True):
    label = QLabel(text)
    label.setFont(ui_font(size, weight, mono, spacing))
    label.setProperty("tone", tone)
    if wrap:
        label.setWordWrap(True)
    elif shrink:
        # uzun metin pencerenin en küçük boyutunu zorlamasın
        label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    return label


def section_label(text):
    return make_label(text.upper(), 11, QFont.Weight.DemiBold, "subtle", spacing=0.6)


def make_button(text, variant="secondary", icon_name=None, icon_color=None, on_click=None):
    btn = QPushButton(text)
    btn.setProperty("variant", variant)
    btn.setFont(ui_font(13, QFont.Weight.DemiBold if variant == "primary" else QFont.Weight.Normal))
    btn.setMinimumHeight(36)
    btn.setFocusPolicy(Qt.FocusPolicy.TabFocus)  # odak halkası yalnızca klavyede
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        color = icon_color or (THEME["on_accent"] if variant == "primary" else
                               THEME["critical_text"] if variant == "danger" else THEME["text"])
        btn.setIcon(icon(icon_name, color))
        btn.setIconSize(QSize(16, 16))
    if on_click:
        btn.clicked.connect(on_click)
    return btn


def card_frame(name=None):
    frame = QFrame()
    frame.setProperty("card", True)
    if name:
        frame.setObjectName(name)
    return frame


def as_int(value):
    try:
        if value is None or (isinstance(value, float) and math.isnan(value)):
            return 0
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def as_text(value, default=""):
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return default
    return str(value)


def known(value):
    text = as_text(value, "-")
    return "-" if text in ("", "Unknown") else text


def source_text(raw):
    text = as_text(raw, "-")
    return {"CACHE": "Cache", "API (EKSİK)": "Eksik"}.get(text, text)


def ip_sort_key(ip):
    text = as_text(ip)
    parts = text.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, *(int(p) for p in parts))
    return (1, text)


def decision_meta(decision):
    meta = DECISIONS.get(decision)
    if meta:
        return meta
    fallback = dict(DECISIONS["ERROR"])
    fallback["label"] = as_text(decision, "-") or "-"
    return fallback


def badge_width(metrics, label):
    return 8 + 14 + 6 + metrics.horizontalAdvance(label) + 10


def paint_badge(painter, rect, decision):
    """Karar rozeti: zemin + ikon + metin (tablo ve detay paneli ortak kullanır)."""
    meta = decision_meta(decision)
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(qcolor(meta["bg"]))
    painter.drawRoundedRect(QRectF(rect), 6, 6)
    icon(meta["icon"], meta["text"]).paint(
        painter, QRect(rect.left() + 8, rect.top() + (rect.height() - 14) // 2, 14, 14))
    painter.setFont(ui_font(12, QFont.Weight.DemiBold))
    painter.setPen(qcolor(meta["text"]))
    painter.drawText(QRect(rect.left() + 28, rect.top(), rect.width() - 28, rect.height()),
                     Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, meta["label"])
    painter.restore()


def level_for_score(score):
    return "crit" if score >= 50 else ("warn" if score > 0 else "none")


# ---------------- ÖZEL WIDGET'LAR ----------------
class UiBridge(QObject):
    """Worker thread'den ana thread'e callable taşır (Qt::QueuedConnection)."""
    call = Signal(object)

    def __init__(self):
        super().__init__()
        self.call.connect(self._run, Qt.ConnectionType.QueuedConnection)

    @Slot(object)
    def _run(self, func):
        func()


class Badge(QWidget):
    def __init__(self):
        super().__init__()
        self.decision = ""
        self.setFixedHeight(24)

    def set_decision(self, decision):
        self.decision = decision
        label = decision_meta(decision)["label"]
        self.setFixedWidth(badge_width(self.fontMetrics(), label) + 6)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        paint_badge(painter, QRect(0, 0, self.width(), self.height()), self.decision)


class ToggleCheck(QCheckBox):
    """Seçili durumda onay işareti çizen onay kutusu."""

    def __init__(self, text):
        super().__init__(text)
        self.setFont(ui_font(13))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._tick = icon("ph.check", THEME["on_accent"])

    def paintEvent(self, event):
        super().paintEvent(event)
        if self.isChecked():
            opt = QStyleOptionButton()
            self.initStyleOption(opt)
            rect = self.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, opt, self)
            painter = QPainter(self)
            self._tick.paint(painter, rect.adjusted(2, 2, -2, -2))


class KpiCard(QFrame):
    clicked = Signal()

    def __init__(self, title, icon_name, icon_color, value_tone, show_pct=True):
        super().__init__()
        self.setProperty("card", True)
        self.setProperty("kpi", True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(2)

        top = QHBoxLayout()
        top.setSpacing(8)
        self.icon_label = QLabel()
        self.icon_label.setPixmap(icon(icon_name, icon_color).pixmap(16, 16))
        self.title_label = make_label(title, 12, QFont.Weight.DemiBold, "muted")
        top.addWidget(self.icon_label)
        top.addWidget(self.title_label, 1)
        layout.addLayout(top)

        mid = QHBoxLayout()
        mid.setSpacing(8)
        self.value_label = make_label("0", 28, QFont.Weight.DemiBold, value_tone)
        self.value_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.pct_label = make_label("", 13, QFont.Weight.Normal, "subtle")
        mid.addWidget(self.value_label)
        mid.addWidget(self.pct_label, 1, Qt.AlignmentFlag.AlignBottom)
        layout.addLayout(mid)

        self.note_label = make_label("", 12, QFont.Weight.Normal, "subtle")
        self.note_label.setMinimumHeight(16)
        layout.addWidget(self.note_label)
        for child in (self.icon_label, self.title_label, self.value_label, self.pct_label, self.note_label):
            child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    def set_alert(self, alert):
        self.setProperty("alert", bool(alert))
        repolish(self)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
        else:
            super().keyPressEvent(event)


class Toast(QFrame):
    """Pencerenin sağ altında kısa süre görünen başarı/bilgi bildirimi."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setProperty("card", True)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 16, 10)
        layout.setSpacing(10)
        self.icon_label = QLabel()
        self.text_label = make_label("", 13, QFont.Weight.Normal, "text")
        self.text_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.icon_label)
        layout.addWidget(self.text_label)
        self.effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.effect)
        self.anim = QPropertyAnimation(self.effect, b"opacity", self)
        self.anim.setDuration(250)
        self.anim.finished.connect(self._after_fade)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._fade_out)
        self.hide()

    def show_message(self, text, icon_name="ph.check-circle", color=None):
        self.anim.stop()
        self.timer.stop()
        self.icon_label.setPixmap(icon(icon_name, color or THEME["clean"]).pixmap(18, 18))
        self.text_label.setText(text)
        self.adjustSize()
        self.reposition()
        self.effect.setOpacity(1.0)
        self.show()
        self.raise_()
        self.timer.start(3500)

    def reposition(self):
        parent = self.parentWidget()
        if parent:
            self.move((parent.width() - self.width()) // 2, parent.height() - self.height() - 24)

    def _fade_out(self):
        self.anim.setStartValue(1.0)
        self.anim.setEndValue(0.0)
        self.anim.start()

    def _after_fade(self):
        if self.effect.opacity() <= 0.01:
            self.hide()


class ResultTable(QTableView):
    def __init__(self):
        super().__init__()
        self.hover_row = -1
        self.setMouseTracking(True)

    def mouseMoveEvent(self, event):
        row = self.rowAt(int(event.position().y()))
        if row != self.hover_row:
            self.hover_row = row
            self.viewport().update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):
        if self.hover_row != -1:
            self.hover_row = -1
            self.viewport().update()
        super().leaveEvent(event)


class TriageModel(QAbstractTableModel):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.sort_col = COL_DECISION
        self.sort_desc = False

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(COLUMN_TITLES)

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = list(rows)
        self.endResetModel()

    def set_sort_indicator(self, col, desc):
        self.sort_col, self.sort_desc = col, desc
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, self.columnCount() - 1)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            title = COLUMN_TITLES[section]
            if section == self.sort_col:
                title += " ▼" if self.sort_desc else " ▲"
            return title
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        return None

    def flags(self, index):
        return Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        col = index.column()
        if role == DecisionRole:
            return as_text(row.get("decision"))
        if role == ScoreRole:
            return as_int(row.get("abuse_score"))
        if role == PartialRole:
            return row.get("source") == "API (EKSİK)"
        if role == Qt.ItemDataRole.ToolTipRole:
            return known(row.get("isp")) if col == COL_ISP else None
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if col == COL_DECISION:
            return decision_meta(row.get("decision"))["label"]
        if col == COL_IP:
            return as_text(row.get("ip"))
        if col == COL_COUNTRY:
            return known(row.get("country"))
        if col == COL_ISP:
            return known(row.get("isp"))
        if col == COL_ABUSE:
            return str(as_int(row.get("abuse_score")))
        if col == COL_VT:
            mal, sus = as_int(row.get("vt_malicious")), as_int(row.get("vt_suspicious"))
            return f"{mal}" + (f" / {sus}" if sus else "")
        return source_text(row.get("source"))

    def sort_key(self, r, col):
        row = self.rows[r]
        if col == COL_DECISION:
            return SEVERITY_ORDER.get(row.get("decision"), 9)
        if col == COL_IP:
            return ip_sort_key(row.get("ip"))
        if col == COL_ABUSE:
            return as_int(row.get("abuse_score"))
        if col == COL_VT:
            return as_int(row.get("vt_malicious")) * 1000 + as_int(row.get("vt_suspicious"))
        if col == COL_COUNTRY:
            return known(row.get("country")).lower()
        if col == COL_ISP:
            return known(row.get("isp")).lower()
        return source_text(row.get("source")).lower()


class TriageProxy(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self.decision = None
        self.query = ""

    def set_decision(self, decision):
        self.decision = decision
        self.invalidateFilter()

    def set_query(self, query):
        self.query = query.strip().lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, parent):
        row = self.sourceModel().rows[source_row]
        if self.decision and row.get("decision") != self.decision:
            return False
        if self.query:
            haystack = " ".join(as_text(row.get(k)) for k in ("ip", "country", "isp")).lower()
            if self.query not in haystack:
                return False
        return True

    def lessThan(self, left, right):
        model = self.sourceModel()
        a = model.sort_key(left.row(), left.column())
        b = model.sort_key(right.row(), right.column())
        if a != b:
            return a < b
        ra, rb = model.rows[left.row()], model.rows[right.row()]
        return ((SEVERITY_ORDER.get(ra.get("decision"), 9), ip_sort_key(ra.get("ip"))) <
                (SEVERITY_ORDER.get(rb.get("decision"), 9), ip_sort_key(rb.get("ip"))))


class RowDelegate(QStyledItemDelegate):
    """Satır zemini, karar rozeti, Abuse çubuğu ve kırpılan metni kendisi çizer."""

    def sizeHint(self, option, index):
        return QSize(COLUMN_WIDTHS.get(index.column(), 100), 40)

    def paint(self, painter, option, index):
        table = option.widget
        rect = option.rect
        col = index.column()
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        painter.save()
        if selected:
            painter.fillRect(rect, qcolor(THEME["accent_soft"]))
            if col == COL_DECISION:
                painter.fillRect(QRect(rect.left(), rect.top(), 3, rect.height()), qcolor(THEME["accent"]))
        elif getattr(table, "hover_row", -1) == index.row():
            painter.fillRect(rect, qcolor(THEME["card_hover"]))
        elif index.row() % 2:
            painter.fillRect(rect, qcolor(THEME["row_alt"]))

        partial = bool(index.data(PartialRole))
        if col == COL_DECISION:
            label = decision_meta(index.data(DecisionRole))["label"]
            width = badge_width(painter.fontMetrics(), label)
            badge = QRect(rect.left() + 12, rect.top() + (rect.height() - 24) // 2, width, 24)
            paint_badge(painter, badge, index.data(DecisionRole))
        elif col == COL_ABUSE:
            score = max(0, min(100, int(index.data(ScoreRole) or 0)))
            painter.setFont(ui_font(13, mono=True))
            painter.setPen(qcolor(THEME["muted"] if partial else THEME["text"]))
            painter.drawText(QRect(rect.left() + 10, rect.top(), 30, rect.height()),
                             Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, str(score))
            bar_x, bar_w = rect.left() + 40, max(10, rect.width() - 40 - 10)
            bar_y = rect.top() + (rect.height() - 4) // 2
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(qcolor(THEME["border"]))
            painter.drawRoundedRect(QRectF(bar_x, bar_y, bar_w, 4), 2, 2)
            if score > 0:
                level = level_for_score(score)
                fill = THEME["critical"] if level == "crit" else THEME["suspicious"]
                painter.setBrush(qcolor(fill))
                painter.drawRoundedRect(QRectF(bar_x, bar_y, max(4.0, bar_w * score / 100), 4), 2, 2)
        else:
            mono = col == COL_IP
            painter.setFont(ui_font(12 if mono else 13, mono=mono))
            color = THEME["muted"] if partial else THEME["text"]
            painter.setPen(qcolor(color))
            text = as_text(index.data(Qt.ItemDataRole.DisplayRole))
            area = rect.adjusted(10, 0, -8, 0)
            text = painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, area.width())
            painter.drawText(area, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
        painter.restore()


# ---------------- UYGULAMA KURULUMU ----------------
def setup_app(app):
    """Tema, yazı tipi, palet ve global stil sayfasını uygular."""
    app.setStyle("Fusion")
    app.styleHints().setColorScheme(Qt.ColorScheme.Dark)
    app.setFont(ui_font(13))
    palette = QPalette()
    for role, key in ((QPalette.ColorRole.Window, "bg"), (QPalette.ColorRole.WindowText, "text"),
                      (QPalette.ColorRole.Base, "card"), (QPalette.ColorRole.AlternateBase, "sidebar"),
                      (QPalette.ColorRole.Text, "text"), (QPalette.ColorRole.Button, "card"),
                      (QPalette.ColorRole.ButtonText, "text"), (QPalette.ColorRole.Highlight, "accent"),
                      (QPalette.ColorRole.HighlightedText, "on_accent"),
                      (QPalette.ColorRole.ToolTipBase, "card"), (QPalette.ColorRole.ToolTipText, "text"),
                      (QPalette.ColorRole.PlaceholderText, "subtle")):
        palette.setColor(role, qcolor(THEME[key]))
    app.setPalette(palette)
    app.setStyleSheet(QSS.substitute(THEME))
    translator = QTranslator(app)
    if translator.load("qtbase_tr", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
        app.installTranslator(translator)
        app._qt_translator = translator
    return app


class SOARTriageApp(QMainWindow):
    def __init__(self):
        super().__init__()

        # Aynı anda yalnızca bir triyaj çalışır (cache ve rapor dosyası ortak)
        self.triage_lock = threading.Lock()
        self.cancel_event = threading.Event()
        self._bridge = UiBridge()

        self.rows = []              # rapordaki kayıtlar (dict)
        self.last_scan_text = ""
        self.current_page = "dashboard"
        self._progress_busy = None
        self._progress_wanted = False

        self.setWindowTitle("SOC Triage")
        self.setWindowIcon(icon("ph.shield-check", THEME["accent"]))
        self.resize(1320, 820)
        self.setMinimumSize(1120, 700)

        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(self._build_sidebar())
        self.pages = QStackedWidget()
        self.page_index = {}
        holder = QWidget()
        holder_layout = QVBoxLayout(holder)
        holder_layout.setContentsMargins(24, 24, 24, 24)
        holder_layout.addWidget(self.pages)
        root_layout.addWidget(holder, 1)

        self.page_index["dashboard"] = self.pages.addWidget(self._build_dashboard_page())
        self.page_index["settings"] = self.pages.addWidget(self._build_settings_page())

        self.toast = Toast(root)
        self._progress_anim = QPropertyAnimation(self.progress_card, b"maximumHeight", self)
        self._progress_anim.setDuration(160)
        self._progress_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._progress_anim.finished.connect(self._progress_anim_done)

        QShortcut(QKeySequence(QKeySequence.StandardKey.Find), self, activated=self._focus_search)
        QShortcut(QKeySequence(QKeySequence.StandardKey.Save), self, activated=self._save_shortcut)
        QShortcut(QKeySequence(QKeySequence.StandardKey.Copy), self.table,
                  activated=self.copy_selected_ip, context=Qt.ShortcutContext.WidgetShortcut)
        QShortcut(QKeySequence(Qt.Key.Key_Escape), self.search_entry,
                  activated=self.search_entry.clear, context=Qt.ShortcutContext.WidgetShortcut)

        self._apply_responsive()
        self.show_page("dashboard")
        root.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        root.setFocus()  # açılışta ilk düğmede odak halkası görünmesin
        QTimer.singleShot(150, self.check_initial_setup)

    def _apply_responsive(self):
        """Dar pencerede detay panelini küçültür ve Kaynak sütununu gizler."""
        if not hasattr(self, "detail_panel"):
            return
        narrow = self.width() < 1260
        self.detail_panel.setFixedWidth(260 if narrow else 300)
        self.table.setColumnHidden(COL_SOURCE, narrow)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._apply_responsive()
        if hasattr(self, "toast") and self.toast.isVisible():
            self.toast.reposition()

    # ---------------- SOL MENÜ ----------------
    def _build_sidebar(self):
        sb = QFrame()
        sb.setObjectName("Sidebar")
        sb.setFixedWidth(232)
        layout = QVBoxLayout(sb)
        layout.setContentsMargins(16, 20, 16, 16)
        layout.setSpacing(8)

        brand = QHBoxLayout()
        brand.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(icon("ph.shield-check", THEME["accent"]).pixmap(26, 26))
        brand.addWidget(logo)
        brand.addWidget(make_label("SOC Triage", 16, QFont.Weight.DemiBold), 1)
        layout.addLayout(brand)
        layout.addSpacing(12)

        self.nav_buttons = {}
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        for key, text, icon_name in NAV_ITEMS:
            btn = QPushButton(text)
            btn.setProperty("nav", True)
            btn.setCheckable(True)
            btn.setFont(ui_font(13, QFont.Weight.DemiBold))
            btn.setMinimumHeight(38)
            btn.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIcon(icon(icon_name, THEME["muted"], color_on=THEME["focus"],
                             color_active=THEME["text"]))
            btn.setIconSize(QSize(18, 18))
            btn.clicked.connect(functools.partial(self.show_page, key))
            self.nav_group.addButton(btn)
            layout.addWidget(btn)
            self.nav_buttons[key] = btn

        layout.addSpacing(10)
        layout.addWidget(section_label("Tarama"))
        self.btn_run_splunk = make_button("Splunk taraması", "primary", "ph.database",
                                          on_click=self.start_splunk_triage_thread)
        self.btn_run_wazuh = make_button("Wazuh taraması", "secondary", "ph.broadcast",
                                         on_click=self.start_wazuh_triage_thread)
        layout.addWidget(self.btn_run_splunk)
        layout.addWidget(self.btn_run_wazuh)

        manual = QHBoxLayout()
        manual.setSpacing(6)
        self.manual_ip_entry = QLineEdit()
        self.manual_ip_entry.setPlaceholderText("8.8.8.8")
        self.manual_ip_entry.setFont(ui_font(13, mono=True))
        self.manual_ip_entry.setMinimumHeight(36)
        self.manual_ip_entry.returnPressed.connect(self.start_manual_ip_thread)
        self.btn_manual_ip = make_button("Tara", "ghost", "ph.magnifying-glass",
                                         on_click=self.start_manual_ip_thread)
        self.btn_manual_ip.setStyleSheet("padding: 0 10px;")
        manual.addWidget(self.manual_ip_entry, 1)
        manual.addWidget(self.btn_manual_ip)
        layout.addSpacing(6)
        layout.addLayout(manual)

        layout.addStretch(1)

        layout.addWidget(section_label("Durum"))
        self.integration_labels = {}
        self.integration_dots = {}
        for key in ("Splunk", "Wazuh", "API"):
            row = QHBoxLayout()
            row.setSpacing(8)
            dot = QFrame()
            dot.setObjectName("Dot")
            dot.setFixedSize(8, 8)
            label = make_label("", 12, QFont.Weight.Normal, "muted")
            row.addWidget(dot)
            row.addWidget(label, 1)
            layout.addLayout(row)
            self.integration_labels[key] = label
            self.integration_dots[key] = dot

        self.sidebar_quota = QWidget()
        quota_layout = QVBoxLayout(self.sidebar_quota)
        quota_layout.setContentsMargins(0, 8, 0, 0)
        quota_layout.setSpacing(3)
        self.quota_rows = {}
        for service in (triage_core.VIRUSTOTAL, triage_core.ABUSEIPDB):
            label = make_label("", 12, QFont.Weight.Normal, "muted")
            bar = QProgressBar()
            bar.setObjectName("Meter")
            bar.setTextVisible(False)
            bar.setRange(0, 100)
            quota_layout.addWidget(label)
            quota_layout.addWidget(bar)
            self.quota_rows[service] = (label, bar)
        layout.addWidget(self.sidebar_quota)

        self.status_label = make_label("Hazır", 12, QFont.Weight.Normal, "muted", wrap=True)
        layout.addSpacing(4)
        layout.addWidget(self.status_label)
        return sb

    def show_page(self, key):
        self.pages.setCurrentIndex(self.page_index[key])
        self.nav_buttons[key].setChecked(True)
        self.current_page = key

    def refresh_integration_status(self):
        cfg = load_config()
        states = {
            "Splunk": bool(cfg.get("SPLUNK_HOST") and cfg.get("SPLUNK_PASSWORD")),
            "Wazuh": bool(cfg.get("WAZUH_HOST") and cfg.get("WAZUH_PASSWORD")),
            "API": bool(cfg.get("ABUSEIPDB_API_KEY") or cfg.get("VIRUSTOTAL_API_KEY")),
        }
        names = {"Splunk": "Splunk", "Wazuh": "Wazuh", "API": "İstihbarat API"}
        for key, ok in states.items():
            self.integration_labels[key].setText(f"{names[key]} {'hazır' if ok else 'ayarsız'}")
            set_tone(self.integration_labels[key], "text" if ok else "subtle")
            self.integration_dots[key].setProperty("ok", ok)
            repolish(self.integration_dots[key])

    def check_initial_setup(self):
        # Ayar olsun veya olmasın, CSV varsa tabloyu mutlaka doldur
        self.load_report_table()
        self.refresh_integration_status()
        self.refresh_quota_label()

        if not is_configured():
            self.show_page("settings")
            self.set_status("Yapılandırma gerekli")
        else:
            self.set_status("Hazır")

    # ---------------- DASHBOARD ----------------
    def _build_dashboard_page(self):
        page = QWidget()
        page.setObjectName("Page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        # Başlık
        header = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(2)
        titles.addWidget(make_label("Triyaj sonuçları", 22, QFont.Weight.DemiBold))
        self.last_scan_label = make_label("Henüz tarama yok", 12, QFont.Weight.Normal, "subtle")
        titles.addWidget(self.last_scan_label)
        header.addLayout(titles, 1)
        self.btn_export = make_button("Dışa aktar", "secondary", "ph.download-simple",
                                      on_click=self.open_export_dialog)
        header.addWidget(self.btn_export, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addLayout(header)

        # KPI kartları
        kpis = QHBoxLayout()
        kpis.setSpacing(12)
        self.kpi_total = KpiCard("Toplam IP", "ph.stack", THEME["muted"], "text")
        self.kpi_critical = KpiCard("Kritik", DECISIONS["CRITICAL"]["icon"], DECISIONS["CRITICAL"]["main"], "k_critical")
        self.kpi_suspicious = KpiCard("Şüpheli", DECISIONS["SUSPICIOUS"]["icon"], DECISIONS["SUSPICIOUS"]["main"], "k_suspicious")
        self.kpi_clean = KpiCard("Temiz", DECISIONS["CLEAN"]["icon"], DECISIONS["CLEAN"]["main"], "k_clean")
        for card, key in ((self.kpi_total, None), (self.kpi_critical, "CRITICAL"),
                          (self.kpi_suspicious, "SUSPICIOUS"), (self.kpi_clean, "CLEAN")):
            card.clicked.connect(functools.partial(self.set_filter, key))
            kpis.addWidget(card, 1)
        self.card_total = self.kpi_total.value_label
        self.card_critical = self.kpi_critical.value_label
        self.card_suspicious = self.kpi_suspicious.value_label
        self.card_clean = self.kpi_clean.value_label
        self.card_total_note = self.kpi_total.note_label
        layout.addLayout(kpis)

        layout.addWidget(self._build_progress_card())

        # Arama ve filtre
        bar = QHBoxLayout()
        bar.setSpacing(12)
        self.search_entry = QLineEdit()
        self.search_entry.setObjectName("Search")
        self.search_entry.setPlaceholderText("IP, ülke veya ISP ara")
        self.search_entry.setClearButtonEnabled(True)
        self.search_entry.setMinimumHeight(36)
        self.search_entry.addAction(icon("ph.magnifying-glass", THEME["subtle"]),
                                    QLineEdit.ActionPosition.LeadingPosition)
        self.search_entry.textChanged.connect(self._on_search_changed)
        bar.addWidget(self.search_entry, 1)

        segment = QFrame()
        segment.setObjectName("Segment")
        seg_layout = QHBoxLayout(segment)
        seg_layout.setContentsMargins(2, 2, 2, 2)
        seg_layout.setSpacing(2)
        self.filter_group = QButtonGroup(self)
        self.filter_group.setExclusive(True)
        self.filter_buttons = {}
        for text, key in FILTERS:
            btn = QPushButton(text)
            btn.setProperty("segment", True)
            btn.setCheckable(True)
            btn.setFont(ui_font(12, QFont.Weight.DemiBold))
            btn.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(functools.partial(self.set_filter, key))
            self.filter_group.addButton(btn)
            seg_layout.addWidget(btn)
            self.filter_buttons[key] = (btn, text)
        self.filter_buttons[None][0].setChecked(True)
        self.current_filter = None
        bar.addWidget(segment)
        self.count_label = make_label("0 / 0 IP gösteriliyor", 12, QFont.Weight.Normal, "muted")
        self.count_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        bar.addWidget(self.count_label)
        layout.addLayout(bar)

        # Tablo + detay paneli
        content = QHBoxLayout()
        content.setSpacing(12)
        content.addWidget(self._build_table_card(), 1)
        content.addWidget(self._build_detail_panel())
        layout.addLayout(content, 1)
        return page

    def _build_progress_card(self):
        card = card_frame("ProgressCard")
        row = QHBoxLayout(card)
        row.setContentsMargins(16, 12, 12, 12)
        row.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(8)
        self.progress_label = make_label("", 12, QFont.Weight.Normal, "muted")
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setRange(0, 1000)
        left.addWidget(self.progress_label)
        left.addWidget(self.progress_bar)
        row.addLayout(left, 1)
        self.btn_cancel = make_button("İptal", "danger", "ph.x-circle", on_click=self.cancel_triage)
        row.addWidget(self.btn_cancel, 0, Qt.AlignmentFlag.AlignVCenter)
        self.progress_card = card
        card.hide()
        return card

    def _build_table_card(self):
        card = card_frame("TableCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(1, 1, 1, 1)
        self.table_stack = QStackedWidget()
        card_layout.addWidget(self.table_stack)

        self.model = TriageModel()
        self.proxy = TriageProxy()
        self.proxy.setSourceModel(self.model)
        self.proxy.setDynamicSortFilter(True)

        self.table = ResultTable()
        self.table.setModel(self.proxy)
        self.table.setItemDelegate(RowDelegate(self.table))
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setFrameShape(QFrame.Shape.NoFrame)
        self.table.setVerticalScrollMode(QTableView.ScrollMode.ScrollPerPixel)
        self.table.setHorizontalScrollMode(QTableView.ScrollMode.ScrollPerPixel)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(40)
        header = self.table.horizontalHeader()
        header.setFixedHeight(38)
        header.setSectionsClickable(True)
        header.setHighlightSections(False)
        header.setSortIndicatorShown(False)
        header.setMinimumSectionSize(40)
        header.setCursor(Qt.CursorShape.PointingHandCursor)
        for col in range(len(COLUMN_TITLES)):
            if col == COL_ISP:
                header.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
            else:
                header.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
                header.resizeSection(col, COLUMN_WIDTHS[col])
        header.sectionClicked.connect(self.sort_by)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_context_menu)
        self.table.selectionModel().selectionChanged.connect(lambda *_: self.show_detail())
        for signal in (self.proxy.rowsInserted, self.proxy.rowsRemoved, self.proxy.modelReset,
                       self.proxy.layoutChanged):
            signal.connect(lambda *_: self.update_view_state())
        self.table_stack.addWidget(self.table)

        empty = QWidget()
        empty_layout = QVBoxLayout(empty)
        empty_layout.setContentsMargins(24, 0, 24, 0)
        empty_layout.setSpacing(6)
        self.empty_icon = QLabel()
        self.empty_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        # Etiketler tam genişlikte, satır kaydırmalı (Ignored politikası ortalı düzende sıfır genişliğe çöker)
        self.empty_title = make_label("", 15, QFont.Weight.DemiBold, "muted", wrap=True)
        self.empty_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_sub = make_label("", 13, QFont.Weight.Normal, "subtle", wrap=True)
        self.empty_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_layout.addStretch(1)
        empty_layout.addWidget(self.empty_icon)
        empty_layout.addWidget(self.empty_title)
        empty_layout.addWidget(self.empty_sub)
        empty_layout.addStretch(1)
        self.table_stack.addWidget(empty)

        self.model.set_sort_indicator(COL_DECISION, False)
        self.proxy.sort(COL_DECISION, Qt.SortOrder.AscendingOrder)
        return card

    def _build_detail_panel(self):
        panel = card_frame("DetailPanel")
        panel.setFixedWidth(300)
        self.detail_panel = panel
        outer = QVBoxLayout(panel)
        outer.setContentsMargins(1, 1, 1, 1)
        self.detail_stack = QStackedWidget()
        outer.addWidget(self.detail_stack)

        # Boş durum
        empty = QWidget()
        empty_layout = QVBoxLayout(empty)
        empty_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_layout.setContentsMargins(24, 0, 24, 0)
        glyph = QLabel()
        glyph.setPixmap(icon("ph.magnifying-glass", THEME["border_strong"]).pixmap(36, 36))
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        text = make_label("Ayrıntıları görmek için tablodan bir IP seçin.", 13, QFont.Weight.Normal,
                          "subtle", wrap=True)
        text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.detail_empty_label = text
        empty_layout.addWidget(glyph)
        empty_layout.addSpacing(8)
        empty_layout.addWidget(text)
        self.detail_stack.addWidget(empty)

        # Dolu durum
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        layout.addWidget(section_label("Ayrıntı"))
        self.detail_ip = make_label("", 18, QFont.Weight.DemiBold, "text", mono=True)
        self.detail_ip.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.detail_ip)
        self.detail_badge = Badge()
        layout.addWidget(self.detail_badge, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addSpacing(4)

        layout.addWidget(make_label("AbuseIPDB güven skoru", 12, QFont.Weight.Normal, "muted"))
        score_row = QHBoxLayout()
        self.detail_abuse = make_label("", 20, QFont.Weight.DemiBold, "text", mono=True)
        self.detail_abuse.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        score_row.addWidget(self.detail_abuse)
        score_row.addWidget(make_label("/ 100", 13, QFont.Weight.Normal, "subtle"), 1, Qt.AlignmentFlag.AlignBottom)
        layout.addLayout(score_row)
        self.detail_abuse_bar = QProgressBar()
        self.detail_abuse_bar.setObjectName("Meter")
        self.detail_abuse_bar.setTextVisible(False)
        self.detail_abuse_bar.setRange(0, 100)
        layout.addWidget(self.detail_abuse_bar)
        layout.addSpacing(4)

        layout.addWidget(make_label("VirusTotal", 12, QFont.Weight.Normal, "muted"))
        self.detail_vt = make_label("", 14, QFont.Weight.DemiBold, "text", wrap=True)
        layout.addWidget(self.detail_vt)

        divider = QFrame()
        divider.setObjectName("Divider")
        layout.addSpacing(4)
        layout.addWidget(divider)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 1)
        self.detail_fields = {}
        for i, (key, label, icon_name) in enumerate((
                ("country", "Ülke", "ph.globe"), ("isp", "ISP", "ph.buildings"),
                ("source", "Kaynak", "ph.database"), ("timestamp", "Zaman", "ph.clock"))):
            key_row = QHBoxLayout()
            key_row.setSpacing(6)
            glyph = QLabel()
            glyph.setPixmap(icon(icon_name, THEME["subtle"]).pixmap(14, 14))
            key_row.addWidget(glyph)
            key_row.addWidget(make_label(label, 12, QFont.Weight.Normal, "muted", shrink=False))
            key_row.addStretch(1)
            key_box = QWidget()
            key_box.setLayout(key_row)
            key_row.setContentsMargins(0, 0, 0, 0)
            value = make_label("", 12, QFont.Weight.Normal, "text", wrap=True)
            value.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
            grid.addWidget(key_box, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(value, i, 1)
            self.detail_fields[key] = value
        layout.addLayout(grid)
        layout.addSpacing(4)

        self.detail_buttons = []
        for text, icon_name, slot in (
                ("IP'yi kopyala", "ph.copy", self.copy_selected_ip),
                ("VirusTotal'da aç", "ph.arrow-square-out", functools.partial(self.open_selected, VT_URL)),
                ("AbuseIPDB'de aç", "ph.arrow-square-out", functools.partial(self.open_selected, ABUSE_URL))):
            btn = make_button(text, "secondary", icon_name, on_click=slot)
            layout.addWidget(btn)
            self.detail_buttons.append(btn)
        layout.addStretch(1)
        scroll.setWidget(body)
        self.detail_stack.addWidget(scroll)
        self.detail_stack.setCurrentIndex(0)
        return panel

    def _focus_search(self):
        if self.current_page == "dashboard":
            self.search_entry.setFocus()
            self.search_entry.selectAll()

    def _on_search_changed(self, text):
        self.proxy.set_query(text)
        self.update_view_state()

    # ---------------- TABLO VERİSİ ----------------
    def sort_by(self, col):
        if self.model.sort_col == col:
            desc = not self.model.sort_desc
        else:
            # Sayılarda en riskli (en yüksek) olan üstte başlasın
            desc = col in NUMERIC_COLUMNS
        self.model.set_sort_indicator(col, desc)
        self.proxy.sort(col, Qt.SortOrder.DescendingOrder if desc else Qt.SortOrder.AscendingOrder)

    def set_filter(self, key):
        self.current_filter = key
        self.filter_buttons[key][0].setChecked(True)
        self.proxy.set_decision(key)
        self.update_view_state()

    def update_view_state(self):
        shown = self.proxy.rowCount()
        total = len(self.rows)
        self.count_label.setText(f"{shown} / {total} IP gösteriliyor")
        if shown:
            self.table_stack.setCurrentIndex(0)
            return
        if total:
            self.empty_icon.setPixmap(icon("ph.magnifying-glass", THEME["border_strong"]).pixmap(40, 40))
            self.empty_title.setText("Bu filtreyle eşleşen IP yok")
            self.empty_sub.setText("")
            self.empty_sub.hide()
        else:
            self.empty_icon.setPixmap(icon("ph.tray", THEME["border_strong"]).pixmap(40, 40))
            self.empty_title.setText("Henüz sonuç yok")
            self.empty_sub.setText("Soldan bir tarama başlatın.")
            self.empty_sub.show()
        self.table_stack.setCurrentIndex(1)

    def refresh_table(self):
        selected = self.selected_row()
        selected_ip = selected.get("ip") if selected else None
        self.model.set_rows(self.rows)
        self.proxy.sort(self.model.sort_col,
                        Qt.SortOrder.DescendingOrder if self.model.sort_desc else Qt.SortOrder.AscendingOrder)
        if selected_ip is not None:
            for r in range(self.proxy.rowCount()):
                src = self.proxy.mapToSource(self.proxy.index(r, 0)).row()
                if self.model.rows[src].get("ip") == selected_ip:
                    self.table.selectRow(r)
                    self.table.scrollTo(self.proxy.index(r, 0))
                    break
        self.update_view_state()
        self.show_detail()

    def selected_row(self):
        if not hasattr(self, "table"):
            return None
        indexes = self.table.selectionModel().selectedRows()
        if not indexes:
            return None
        return self.model.rows[self.proxy.mapToSource(indexes[0]).row()]

    def show_detail(self):
        row = self.selected_row()
        if not row:
            self.detail_stack.setCurrentIndex(0)
            return
        decision = as_text(row.get("decision"))
        score = as_int(row.get("abuse_score"))
        self.detail_ip.setText(as_text(row.get("ip")))
        self.detail_badge.set_decision(decision)
        self.detail_abuse.setText(str(score))
        self.detail_abuse_bar.setValue(max(0, min(100, score)))
        self.detail_abuse_bar.setProperty("level", level_for_score(score))
        repolish(self.detail_abuse_bar)
        self.detail_vt.setText(f"{as_int(row.get('vt_malicious'))} zararlı · "
                               f"{as_int(row.get('vt_suspicious'))} şüpheli motor")
        self.detail_fields["country"].setText(known(row.get("country")))
        self.detail_fields["isp"].setText(known(row.get("isp")))
        self.detail_fields["source"].setText(as_text(row.get("source"), "-"))
        self.detail_fields["timestamp"].setText(as_text(row.get("timestamp"), "-"))
        self.detail_stack.setCurrentIndex(1)

    def _show_context_menu(self, pos):
        index = self.table.indexAt(pos)
        if not index.isValid():
            return
        self.table.selectRow(index.row())
        menu = QMenu(self)
        for text, icon_name, slot in (
                ("IP'yi kopyala", "ph.copy", self.copy_selected_ip),
                ("VirusTotal'da aç", "ph.arrow-square-out", functools.partial(self.open_selected, VT_URL)),
                ("AbuseIPDB'de aç", "ph.arrow-square-out", functools.partial(self.open_selected, ABUSE_URL))):
            action = QAction(icon(icon_name, THEME["text"]), text, menu)
            action.triggered.connect(slot)
            menu.addAction(action)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def copy_selected_ip(self):
        row = self.selected_row()
        if not row:
            return
        ip = as_text(row.get("ip"))
        QApplication.clipboard().setText(ip)
        self.set_status(f"{ip} panoya kopyalandı.")
        self.show_toast(f"{ip} panoya kopyalandı")

    def open_selected(self, url_template):
        row = self.selected_row()
        if row:
            QDesktopServices.openUrl(QUrl(url_template.format(ip=as_text(row.get("ip")))))

    def show_toast(self, text, icon_name="ph.check-circle", color=None):
        self.toast.show_message(text, icon_name, color)

    def load_report_table(self):
        self.rows = []
        try:
            if os.path.exists(REPORT_FILE):
                df = pd.read_csv(REPORT_FILE)
                if not df.empty:
                    self.rows = df.to_dict("records")
                if not self.last_scan_text:
                    mtime = datetime.fromtimestamp(os.path.getmtime(REPORT_FILE))
                    self.last_scan_text = f"Son rapor: {mtime:%d.%m.%Y %H:%M}"
        except Exception as e:
            print(f"[-] Rapor tablosu yüklenemedi: {e}")
        self.last_scan_label.setText(self.last_scan_text or "Henüz tarama yok")
        self.update_kpis()
        self.refresh_table()

    def update_kpis(self):
        counts = {k: 0 for k in DECISIONS}
        for row in self.rows:
            if row.get("decision") in counts:
                counts[row["decision"]] += 1
        total = len(self.rows)

        def pct(n):
            return f"%{round(100 * n / total)}" if total else ""

        self.card_total.setText(str(total))
        self.card_critical.setText(str(counts["CRITICAL"]))
        self.card_suspicious.setText(str(counts["SUSPICIOUS"]))
        self.card_clean.setText(str(counts["CLEAN"]))
        self.kpi_critical.pct_label.setText(pct(counts["CRITICAL"]))
        self.kpi_suspicious.pct_label.setText(pct(counts["SUSPICIOUS"]))
        self.kpi_clean.pct_label.setText(pct(counts["CLEAN"]))
        self.card_total_note.setText(f"{counts['ERROR']} sorgulanamadı" if counts["ERROR"] else "")
        self.kpi_critical.set_alert(counts["CRITICAL"] > 0)
        for key, (btn, text) in self.filter_buttons.items():
            n = total if key is None else counts[key]
            btn.setText(f"{text} {n}")

    # ---------------- AYARLAR ----------------
    def _build_settings_page(self):
        cfg = load_config()
        page = QWidget()
        page.setObjectName("Page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        layout.addWidget(make_label("Entegrasyonlar ve ayarlar", 22, QFont.Weight.DemiBold))
        if keyring_available():
            secret_note = "Şifreler ve API anahtarları işletim sisteminin anahtar kasasında saklanır."
        else:
            secret_note = "Anahtar kasası bulunamadı: şifreler ~/.soar_triage/config.json içinde düz metin saklanır."
        layout.addWidget(make_label(secret_note, 12, QFont.Weight.Normal, "subtle"))

        self.settings_tabs = QTabWidget()
        self.settings_tabs.setDocumentMode(True)
        self.settings_tabs.tabBar().setDrawBase(False)
        self.settings_tabs.tabBar().setFont(ui_font(13, QFont.Weight.DemiBold))
        self.settings_tabs.tabBar().setCursor(Qt.CursorShape.PointingHandCursor)
        layout.addWidget(self.settings_tabs, 1)

        tab_spl = self._tab("Splunk SIEM")
        tab_waz = self._tab("Wazuh Indexer")
        tab_api = self._tab("Tehdit istihbaratı")

        # 1. Splunk
        self._section(tab_spl, "Splunk sunucusu", "REST API (varsayılan 8089) üzerinden arama yapılır. Son kaç saat 0 ise tüm zamanlar taranır.")
        self.entry_splunk_host = self.create_form_entry(tab_spl, "Host / IP", cfg.get("SPLUNK_HOST", ""), placeholder="splunk.sirket.local")
        self.entry_splunk_port = self.create_form_entry(tab_spl, "REST port", cfg.get("SPLUNK_PORT", "8089"))
        self.entry_splunk_user = self.create_form_entry(tab_spl, "Kullanıcı adı", cfg.get("SPLUNK_USERNAME", "admin"))
        self.entry_splunk_pass = self.create_form_entry(tab_spl, "Şifre", cfg.get("SPLUNK_PASSWORD", ""), secret=True)
        self.entry_splunk_index = self.create_form_entry(tab_spl, "Varsayılan index", cfg.get("SPLUNK_INDEX", ""), placeholder="main")
        self.entry_splunk_hours = self.create_form_entry(tab_spl, "Son kaç saat", cfg.get("SPLUNK_LOOKBACK_HOURS", "24"))
        self.chk_splunk_ssl = self._checkbox(tab_spl, "SSL sertifikasını doğrula (self-signed sertifikada kapatın)",
                                             bool(cfg.get("SPLUNK_VERIFY_SSL", True)))
        self.btn_test_splunk, self.splunk_test_result = self._test_row(tab_spl, "Bağlantıyı test et", self.test_splunk)

        # 2. Wazuh
        self._section(tab_waz, "Wazuh Indexer", "Alarmlar Indexer'da (OpenSearch, port 9200) tutulur; Manager API (55000) değil.")
        self.entry_wazuh_host = self.create_form_entry(tab_waz, "Indexer host / IP", cfg.get("WAZUH_HOST", ""), placeholder="wazuh-indexer.sirket.local")
        self.entry_wazuh_port = self.create_form_entry(tab_waz, "Indexer port", cfg.get("WAZUH_PORT", "9200"))
        self.entry_wazuh_user = self.create_form_entry(tab_waz, "Kullanıcı adı", cfg.get("WAZUH_USERNAME", "admin"))
        self.entry_wazuh_pass = self.create_form_entry(tab_waz, "Şifre", cfg.get("WAZUH_PASSWORD", ""), secret=True)
        self._section(tab_waz, "Alarm filtresi", None)
        self.entry_wazuh_level = self.create_form_entry(tab_waz, "Min. kural seviyesi", cfg.get("WAZUH_MIN_LEVEL", "3"))
        self.entry_wazuh_hours = self.create_form_entry(tab_waz, "Son kaç saat", cfg.get("WAZUH_LOOKBACK_HOURS", "24"))
        self.chk_wazuh_ssl = self._checkbox(tab_waz, "SSL sertifikasını doğrula (self-signed sertifikada kapatın)",
                                            bool(cfg.get("WAZUH_VERIFY_SSL", True)))
        self.btn_test_wazuh, self.wazuh_test_result = self._test_row(tab_waz, "Bağlantıyı test et", self.test_wazuh)

        # 3. Tehdit istihbaratı
        self._section(tab_api, "API anahtarları", "IP'ler bu servislerle skorlanır; en az biri gerekli.")
        self.entry_abuse = self.create_form_entry(tab_api, "AbuseIPDB API key", cfg.get("ABUSEIPDB_API_KEY", ""), secret=True)
        self.entry_vt = self.create_form_entry(tab_api, "VirusTotal API key", cfg.get("VIRUSTOTAL_API_KEY", ""), secret=True)
        self._section(tab_api, "Sorgu hızı ve günlük kota",
                      "Ücretsiz plan: VirusTotal dakikada 4 / günde 500, AbuseIPDB günde 1000 sorgu. "
                      "Aralık yalnızca VirusTotal sorgularına uygulanır; ücretli planda aralığı 0, limiti 0 (sınırsız) yapabilirsiniz.")
        self.entry_delay = self.create_form_entry(tab_api, "VT sorgu aralığı (sn)", cfg.get("VIRUSTOTAL_DELAY_SECONDS", "15"))
        self.entry_abuse_limit = self.create_form_entry(tab_api, "AbuseIPDB günlük limit", cfg.get("ABUSEIPDB_DAILY_LIMIT", "1000"))
        self.entry_vt_limit = self.create_form_entry(tab_api, "VirusTotal günlük limit", cfg.get("VIRUSTOTAL_DAILY_LIMIT", "500"))
        self.quota_label = make_label("", 12, QFont.Weight.Normal, "muted", wrap=True)
        tab_api.addSpacing(10)
        tab_api.addWidget(self.quota_label)

        for tab_layout in (tab_spl, tab_waz, tab_api):
            tab_layout.addStretch(1)

        footer = QHBoxLayout()
        self.save_result = make_label("", 12, QFont.Weight.Normal, "muted")
        footer.addWidget(self.save_result, 1)
        self.btn_save = make_button("Ayarları kaydet", "primary", "ph.floppy-disk", on_click=self.save_settings)
        self.btn_save.setMinimumWidth(170)
        footer.addWidget(self.btn_save)
        layout.addLayout(footer)
        return page

    def _tab(self, title):
        """Sekme ekler; kaydırılabilir form düzenini döndürür."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        outer = QHBoxLayout(body)
        outer.setContentsMargins(16, 8, 16, 16)
        content = QWidget()
        content.setMaximumWidth(820)
        form = QVBoxLayout(content)
        form.setContentsMargins(0, 0, 0, 0)
        form.setSpacing(10)
        outer.addWidget(content, 1)
        outer.addStretch(0)
        scroll.setWidget(body)
        self.settings_tabs.addTab(scroll, title)
        return form

    def set_settings_tab(self, name):
        for i in range(self.settings_tabs.count()):
            if self.settings_tabs.tabText(i) == name:
                self.settings_tabs.setCurrentIndex(i)
                return

    def _section(self, layout, title, help_text):
        layout.addSpacing(8)
        layout.addWidget(make_label(title, 15, QFont.Weight.DemiBold))
        if help_text:
            layout.addWidget(make_label(help_text, 12, QFont.Weight.Normal, "subtle", wrap=True))

    def _checkbox(self, layout, text, checked):
        row = QHBoxLayout()
        row.setContentsMargins(180, 4, 0, 0)
        chk = ToggleCheck(text)
        chk.setChecked(checked)
        row.addWidget(chk)
        row.addStretch(1)
        layout.addLayout(row)
        return chk

    def _test_row(self, layout, text, command):
        row = QHBoxLayout()
        row.setContentsMargins(180, 10, 0, 0)
        row.setSpacing(12)
        btn = make_button(text, "secondary", "ph.link")
        result = make_label("", 12, QFont.Weight.Normal, "muted", wrap=True)
        row.addWidget(btn)
        row.addWidget(result, 1)
        layout.addLayout(row)
        btn.clicked.connect(lambda: command(btn, result))
        return btn, result

    def create_form_entry(self, layout, label_text, default_val="", secret=False, placeholder=None):
        row = QHBoxLayout()
        row.setSpacing(10)
        label = make_label(label_text, 13, QFont.Weight.Normal, "muted", shrink=False)
        label.setFixedWidth(170)
        entry = QLineEdit()
        entry.setMinimumHeight(36)
        if placeholder:
            entry.setPlaceholderText(placeholder)
        if default_val:
            entry.setText(str(default_val))
        if secret:
            entry.setEchoMode(QLineEdit.EchoMode.Password)
            action = QAction(entry)
            action.setCheckable(True)
            action.setIcon(icon("ph.eye", THEME["muted"]))
            action.setToolTip("Göster / gizle")

            def toggle(checked, e=entry, a=action):
                e.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)
                a.setIcon(icon("ph.eye-slash" if checked else "ph.eye", THEME["muted"]))

            action.toggled.connect(toggle)
            entry.addAction(action, QLineEdit.ActionPosition.TrailingPosition)
        entry.textChanged.connect(lambda _t, e=entry: self._clear_invalid(e))
        row.addWidget(label)
        row.addWidget(entry, 1)
        layout.addLayout(row)
        return entry

    def _clear_invalid(self, entry):
        if entry.property("invalid"):
            entry.setProperty("invalid", False)
            repolish(entry)

    def set_status(self, text):
        self.status_label.setText(text)

    def refresh_quota_label(self):
        try:
            usage = triage_core.get_quota_usage()
        except Exception as e:
            self.quota_label.setText(f"Kota bilgisi okunamadı: {e}")
            self.sidebar_quota.hide()
            return
        self.sidebar_quota.show()
        parts = []
        for service, (used, limit) in usage.items():
            label = triage_core.SERVICE_LABELS[service]
            lim = limit if limit > 0 else "∞"
            parts.append(f"{label}: {used}/{lim}")
            text_label, bar = self.quota_rows[service]
            text_label.setText(f"{label} {used}/{lim}")
            if limit > 0:
                ratio = used / limit
                bar.setValue(min(100, int(ratio * 100)))
                bar.setProperty("level", "crit" if ratio >= 1 else "warn" if ratio >= 0.8 else "ok")
                repolish(bar)
                bar.show()
            else:
                bar.hide()
        self.quota_label.setText("Bugünkü kullanım (UTC): " + "  ·  ".join(parts))

    def _run_connection_test(self, btn, result, test_fn, args):
        btn.setEnabled(False)
        original_text = btn.text()
        btn.setText("Bağlanılıyor…")
        result.setText("")

        def worker():
            try:
                success, msg = test_fn(*args)
            except Exception as e:
                success, msg = False, str(e)
            self.ui(self._finish_connection_test, btn, result, original_text, success, msg)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_connection_test(self, btn, result, original_text, success, msg):
        prefix = "Bağlantı kuruldu. " if success else "Bağlanılamadı: "
        result.setText(prefix + str(msg))
        set_tone(result, "success" if success else "danger")
        btn.setText(original_text)
        btn.setEnabled(True)

    def test_splunk(self, btn, result):
        self._run_connection_test(btn, result, test_splunk_connection, (
            self.entry_splunk_host.text().strip(), self.entry_splunk_port.text().strip(),
            self.entry_splunk_user.text().strip(), self.entry_splunk_pass.text().strip(),
            self.chk_splunk_ssl.isChecked()))

    def test_wazuh(self, btn, result):
        self._run_connection_test(btn, result, test_wazuh_connection, (
            self.entry_wazuh_host.text().strip(), self.entry_wazuh_port.text().strip(),
            self.entry_wazuh_user.text().strip(), self.entry_wazuh_pass.text().strip(),
            self.chk_wazuh_ssl.isChecked()))

    def _save_shortcut(self):
        if self.current_page == "settings":
            self.save_settings()

    def save_settings(self):
        new_cfg = {
            "SPLUNK_HOST": self.entry_splunk_host.text().strip(),
            "SPLUNK_PORT": self.entry_splunk_port.text().strip(),
            "SPLUNK_USERNAME": self.entry_splunk_user.text().strip(),
            "SPLUNK_PASSWORD": self.entry_splunk_pass.text().strip(),
            "SPLUNK_INDEX": self.entry_splunk_index.text().strip(),
            "SPLUNK_VERIFY_SSL": bool(self.chk_splunk_ssl.isChecked()),
            "SPLUNK_LOOKBACK_HOURS": self.entry_splunk_hours.text().strip(),
            "WAZUH_HOST": self.entry_wazuh_host.text().strip(),
            "WAZUH_PORT": self.entry_wazuh_port.text().strip(),
            "WAZUH_USERNAME": self.entry_wazuh_user.text().strip(),
            "WAZUH_PASSWORD": self.entry_wazuh_pass.text().strip(),
            "WAZUH_MIN_LEVEL": self.entry_wazuh_level.text().strip(),
            "WAZUH_LOOKBACK_HOURS": self.entry_wazuh_hours.text().strip(),
            "WAZUH_VERIFY_SSL": bool(self.chk_wazuh_ssl.isChecked()),
            "ABUSEIPDB_API_KEY": self.entry_abuse.text().strip(),
            "VIRUSTOTAL_API_KEY": self.entry_vt.text().strip(),
            "VIRUSTOTAL_DELAY_SECONDS": self.entry_delay.text().strip(),
            "ABUSEIPDB_DAILY_LIMIT": self.entry_abuse_limit.text().strip(),
            "VIRUSTOTAL_DAILY_LIMIT": self.entry_vt_limit.text().strip(),
        }

        for key, label, tab, entry in (
                ("SPLUNK_LOOKBACK_HOURS", "Splunk 'Son kaç saat'", "Splunk SIEM", self.entry_splunk_hours),
                ("VIRUSTOTAL_DELAY_SECONDS", "VirusTotal sorgu aralığı", "Tehdit istihbaratı", self.entry_delay),
                ("ABUSEIPDB_DAILY_LIMIT", "AbuseIPDB günlük limit", "Tehdit istihbaratı", self.entry_abuse_limit),
                ("VIRUSTOTAL_DAILY_LIMIT", "VirusTotal günlük limit", "Tehdit istihbaratı", self.entry_vt_limit)):
            if not new_cfg[key].isdigit():
                self.set_settings_tab(tab)
                entry.setProperty("invalid", True)
                repolish(entry)
                entry.setFocus()
                self._error("Geçersiz değer", f"{label} 0 veya pozitif bir tam sayı olmalı.")
                return

        if new_cfg["VIRUSTOTAL_API_KEY"] and int(new_cfg["VIRUSTOTAL_DELAY_SECONDS"]) < 15:
            if not self._ask(
                "Sorgu aralığı düşük",
                "Ücretsiz VirusTotal planı dakikada 4 istekle sınırlıdır; 15 sn altındaki aralık "
                "429 (istek sınırı) hatalarına yol açabilir.\n\nÜcretli plan kullanıyorsanız devam edin. Kaydedilsin mi?"
            ):
                return
        try:
            save_config(new_cfg)
        except Exception as e:
            self._error("Hata", f"Ayarlar kaydedilemedi:\n{e}")
            return
        self.refresh_quota_label()
        self.refresh_integration_status()
        self.save_result.setText(f"Ayarlar kaydedildi · {datetime.now():%H:%M}")
        set_tone(self.save_result, "success")
        self.set_status("Hazır")
        self.show_toast("Ayarlar kaydedildi")

    # ---------------- İLETİŞİM KUTULARI ----------------
    def _info(self, title, text):
        QMessageBox.information(self, title, text)

    def _warn(self, title, text):
        QMessageBox.warning(self, title, text)

    def _error(self, title, text):
        QMessageBox.critical(self, title, text)

    def _ask(self, title, text):
        answer = QMessageBox.question(
            self, title, text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def open_export_dialog(self):
        if not os.path.exists(REPORT_FILE):
            self._warn("Rapor yok", "Dışa aktarılacak analiz verisi bulunamadı.")
            return

        df = pd.read_csv(REPORT_FILE)
        if df.empty:
            self._warn("Boş rapor", "Rapor dosyası boş.")
            return

        filters = {
            "Özet metin raporu (*.txt)": ".txt",
            "IoC tehdit listesi (*.json)": ".json",
            "Ham CSV tablosu (*.csv)": ".csv",
        }
        save_path, selected = QFileDialog.getSaveFileName(
            self, "Triyaj raporunu kaydet", "", ";;".join(filters), list(filters)[0])

        if not save_path:
            return
        if not Path(save_path).suffix:
            save_path += filters.get(selected, ".txt")

        try:
            if save_path.endswith(".json"):
                export_as_ioc_json(df, save_path)
            elif save_path.endswith(".csv"):
                export_as_csv(df, save_path)
            else:
                export_as_summary_text(df, save_path)

            self.set_status(f"Rapor kaydedildi: {Path(save_path).name}")
            self.show_toast(f"Rapor kaydedildi: {Path(save_path).name}")
        except Exception as e:
            self._error("Hata", f"Rapor dışa aktarılırken hata oluştu:\n{e}")

    # ---------------- ORTAK TRİYAJ AKIŞI ----------------
    def ui(self, func, *args, **kwargs):
        """Arka plan thread'inden arayüzü güvenli şekilde günceller (func ana thread'de çalışır)."""
        self._bridge.call.emit(functools.partial(func, *args, **kwargs))

    def _set_buttons_state(self, enabled):
        for btn in (self.btn_run_splunk, self.btn_run_wazuh, self.btn_manual_ip):
            btn.setEnabled(bool(enabled))

    def _show_progress(self, text, fraction=None):
        self._animate_progress(True)
        self.progress_label.setText(text)
        if fraction is None:
            if self._progress_busy is not True:
                self.progress_bar.setRange(0, 0)
                self._progress_busy = True
        else:
            if self._progress_busy is not False:
                self.progress_bar.setRange(0, 1000)
                self._progress_busy = False
            self.progress_bar.setValue(int(max(0.0, min(1.0, fraction)) * 1000))

    def _hide_progress(self):
        self._progress_busy = None
        self.progress_bar.setRange(0, 1000)
        self.progress_bar.setValue(0)
        self.btn_cancel.setEnabled(True)
        self.btn_cancel.setText("İptal")
        self._animate_progress(False)

    def _animate_progress(self, show):
        self._progress_wanted = show
        card, anim = self.progress_card, self._progress_anim
        if show:
            if card.isVisible() and card.maximumHeight() >= QSIZE_MAX:
                return
            anim.stop()
            if not card.isVisible():
                card.setMaximumHeight(0)
                card.show()
            anim.setStartValue(card.maximumHeight())
            anim.setEndValue(max(card.sizeHint().height(), 60))
            anim.start()
        else:
            if not card.isVisible():
                return
            anim.stop()
            anim.setStartValue(card.height())
            anim.setEndValue(0)
            anim.start()

    def _progress_anim_done(self):
        if not self._progress_wanted:
            self.progress_card.hide()
        self.progress_card.setMaximumHeight(QSIZE_MAX)

    def cancel_triage(self):
        self.cancel_event.set()
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.setText("Durduruluyor")
        self.progress_label.setText("İptal ediliyor… sürmekte olan sorgu bitince duracak.")

    def _on_progress(self, name, done, total, ip, phase, wait):
        if self.cancel_event.is_set():
            return
        fraction = done / total if total else 0
        if phase == "wait":
            text = f"{name} taranıyor · {done}/{total} IP · VirusTotal aralığı bekleniyor ({math.ceil(wait)} sn)"
        elif phase == "done":
            text = f"{name} tamamlanıyor · {done}/{total} IP"
            fraction = 1
        else:
            text = f"{name} taranıyor · {done}/{total} IP · {ip}"
        self._show_progress(text, fraction)

    def start_triage(self, name, collect_ips):
        """collect_ips: arka planda çalışıp IP listesi döndüren fonksiyon."""
        if not self.triage_lock.acquire(blocking=False):
            self._info("Meşgul", "Devam eden bir triyaj var, lütfen bitmesini bekleyin.")
            return

        abuse_key, vt_key = triage_core.get_api_keys()
        if not abuse_key and not vt_key:
            self.triage_lock.release()
            self._warn(
                "API anahtarı yok",
                "AbuseIPDB veya VirusTotal API anahtarı girilmemiş.\n"
                "Ayarlar > Tehdit istihbaratı bölümünden en az birini girin."
            )
            self.show_page("settings")
            self.set_settings_tab("Tehdit istihbaratı")
            return

        self.cancel_event.clear()
        self._set_buttons_state(False)
        self.show_page("dashboard")
        self._show_progress(f"{name}: IP'ler toplanıyor…", None)
        threading.Thread(
            target=self._run_triage, args=(name, collect_ips, abuse_key, vt_key), daemon=True
        ).start()

    def _run_triage(self, name, collect_ips, abuse_key, vt_key):
        try:
            self.ui(self.set_status, f"{name} taranıyor…")
            ips = collect_ips()
            if self.cancel_event.is_set():
                self.ui(self.set_status, f"{name} iptal edildi.")
                return
            if not ips:
                self.ui(self.set_status, f"{name}: IP bulunamadı.")
                self.ui(self._warn, "Sonuç yok", f"{name} kaynağında analiz edilecek IP bulunamadı.")
                return

            self.ui(self.set_status, f"{len(ips)} IP bulundu, triyajlanıyor…")
            summary = {}
            results = triage_core.triage_ips(
                ips, abuse_key=abuse_key, vt_key=vt_key, summary=summary,
                progress=lambda *a: self.ui(self._on_progress, name, *a),
                cancel=self.cancel_event
            )

            self.last_scan_text = f"Son tarama: {name} · {time.strftime('%H:%M')} · {len(results)} IP"
            if summary.get("cancelled"):
                self.last_scan_text += " · iptal edildi"
            self.ui(self.load_report_table)
            self.ui(self.refresh_quota_label)
            criticals = [r for r in results if r.get("decision") == "CRITICAL"]
            notify_critical_threats(criticals)

            errors = sum(1 for r in results if r.get("decision") == "ERROR")
            partial = sum(1 for r in results if r.get("source") == "API (EKSİK)")
            exhausted = summary.get("exhausted", {})
            if summary.get("cancelled"):
                self.ui(self.set_status, f"{name} iptal edildi; {len(results)} IP kaydedildi.")
            elif not results:
                self.ui(self.set_status, "Geçerli (public) IP yok.")
                self.ui(self._warn, "Sonuç yok", "IP'ler geçersiz veya özel (private) adres.")
            elif exhausted:
                reasons = "\n".join(f"• {triage_core.SERVICE_LABELS[s]}: {r}" for s, r in exhausted.items())
                self.ui(self.set_status, f"{name} tamamlandı (kota sınırı).")
                self.ui(self._warn, "Kota sınırı",
                        f"Bazı servisler kota/istek sınırı nedeniyle atlandı:\n{reasons}\n\n"
                        f"{partial} IP eksik veya hiç sorgulanamadı. Bu sonuçlar cache'lenmedi; "
                        "kota yenilendiğinde tekrar taranabilir.")
            elif errors:
                self.ui(self.set_status, f"{name} tamamlandı ({errors} IP sorgulanamadı).")
                self.ui(self._warn, "Eksik sonuç",
                        f"{errors} IP için istihbarat servislerinden yanıt alınamadı (ERROR).\n"
                        "API anahtarlarını ve kotanızı kontrol edin.")
            else:
                self.ui(self.set_status, f"{name} tamamlandı.")
        except Exception as e:
            self.ui(self.set_status, f"{name} hatası.")
            self.ui(self._error, "Hata", f"{name} sırasında hata oluştu:\n{e}")
        finally:
            self.triage_lock.release()
            self.ui(self._hide_progress)
            self.ui(self._set_buttons_state, True)

    # SPLUNK İŞLEMLERİ
    def start_splunk_triage_thread(self):
        cfg = load_config()
        self.start_triage("Splunk", lambda: get_ips_from_splunk(
            index_name=cfg.get("SPLUNK_INDEX"),
            lookback_hours=cfg.get("SPLUNK_LOOKBACK_HOURS", "24"),
            host=cfg.get("SPLUNK_HOST"),
            port=cfg.get("SPLUNK_PORT"),
            username=cfg.get("SPLUNK_USERNAME"),
            password=cfg.get("SPLUNK_PASSWORD"),
            verify_ssl=cfg.get("SPLUNK_VERIFY_SSL", True)
        ))

    # WAZUH İŞLEMLERİ
    def start_wazuh_triage_thread(self):
        cfg = load_config()
        self.start_triage("Wazuh", lambda: get_ips_from_wazuh(
            host=cfg.get("WAZUH_HOST"),
            port=cfg.get("WAZUH_PORT", "9200"),
            username=cfg.get("WAZUH_USERNAME"),
            password=cfg.get("WAZUH_PASSWORD"),
            min_level=cfg.get("WAZUH_MIN_LEVEL", "3"),
            lookback_hours=cfg.get("WAZUH_LOOKBACK_HOURS", "24"),
            verify_ssl=cfg.get("WAZUH_VERIFY_SSL", True)
        ))

    # MANUEL IP
    def start_manual_ip_thread(self):
        ip = self.manual_ip_entry.text().strip()
        if not ip:
            self.manual_ip_entry.setFocus()
            return
        self.start_triage("Manuel analiz", lambda: [ip])


def main():
    app = QApplication(sys.argv)
    setup_app(app)
    window = SOARTriageApp()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

import math
import platform
from string import Template

import qtawesome as qta
from PySide6.QtCore import QLibraryInfo, QRect, QRectF, QSize, Qt, QTranslator
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPalette
from PySide6.QtWidgets import QFrame, QLabel, QPushButton, QSizePolicy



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

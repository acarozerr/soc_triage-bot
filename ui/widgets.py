from PySide6.QtCore import QObject, QPropertyAnimation, QRect, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QFont, QPainter
from PySide6.QtWidgets import (
    QCheckBox, QFrame, QGraphicsOpacityEffect, QHBoxLayout, QLabel, QSizePolicy, QStyle,
    QStyleOptionButton, QVBoxLayout, QWidget,
)

from ui.theme import THEME, badge_width, decision_meta, icon, make_label, paint_badge, repolish, ui_font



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

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRect, QRectF, QSize, QSortFilterProxyModel, Qt
from PySide6.QtGui import QPainter
from PySide6.QtWidgets import QStyle, QStyledItemDelegate, QTableView

from ui.theme import (
    COL_ABUSE, COL_COUNTRY, COL_DECISION, COL_IP, COL_ISP, COL_VT, COLUMN_TITLES, COLUMN_WIDTHS,
    SEVERITY_ORDER, THEME, as_int, as_text, badge_width, decision_meta, ip_sort_key, known,
    level_for_score, paint_badge, qcolor, source_text, ui_font,
)



DecisionRole = Qt.ItemDataRole.UserRole + 1
ScoreRole = Qt.ItemDataRole.UserRole + 2
PartialRole = Qt.ItemDataRole.UserRole + 3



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

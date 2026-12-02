import functools
import os
from datetime import datetime

import pandas as pd
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QAction, QDesktopServices, QFont
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLineEdit, QMenu,
    QProgressBar, QPushButton, QScrollArea, QSizePolicy, QStackedWidget, QTableView, QVBoxLayout,
    QWidget, QLabel,
)

from config_manager import REPORT_FILE
from ui.table import ResultTable, RowDelegate, TriageModel, TriageProxy
from ui.theme import (
    ABUSE_URL, COL_DECISION, COLUMN_TITLES, COLUMN_WIDTHS, COL_ISP, DECISIONS, FILTERS,
    NUMERIC_COLUMNS, THEME, VT_URL, as_int, as_text, card_frame, icon, known, level_for_score,
    make_button, make_label, repolish, section_label, ui_font,
)
from ui.widgets import Badge, KpiCard



class DashboardMixin:
    """Dashboard sayfası: KPI kartları, ilerleme, tablo, detay paneli, rapor yükleme."""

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

import functools
import os
import sys
import threading
from pathlib import Path

import pandas as pd
from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QHBoxLayout, QMainWindow, QMessageBox, QStackedWidget, QVBoxLayout, QWidget,
)

from config_manager import REPORT_FILE
from reporter import export_as_csv, export_as_ioc_json, export_as_summary_text
from ui.dashboard import DashboardMixin
from ui.settings_page import SettingsMixin
from ui.sidebar import SidebarMixin
from ui.theme import COL_SOURCE, THEME, icon, setup_app
from ui.triage_flow import TriageMixin
from ui.widgets import Toast, UiBridge


class SOARTriageApp(SidebarMixin, DashboardMixin, SettingsMixin, TriageMixin, QMainWindow):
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

    def set_status(self, text):
        self.status_label.setText(text)

    def show_toast(self, text, icon_name="ph.check-circle", color=None):
        self.toast.show_message(text, icon_name, color)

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

    def ui(self, func, *args, **kwargs):
        """Arka plan thread'inden arayüzü güvenli şekilde günceller (func ana thread'de çalışır)."""
        self._bridge.call.emit(functools.partial(func, *args, **kwargs))


def main():
    app = QApplication(sys.argv)
    setup_app(app)
    window = SOARTriageApp()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

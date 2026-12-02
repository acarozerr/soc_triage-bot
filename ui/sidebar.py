import functools

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QButtonGroup, QFrame, QHBoxLayout, QLabel, QLineEdit, QProgressBar, QPushButton, QVBoxLayout, QWidget

import main as triage_core
from config_manager import is_configured, load_config
from ui.theme import NAV_ITEMS, THEME, icon, make_button, make_label, repolish, section_label, set_tone, ui_font



class SidebarMixin:
    """Sol menü: gezinme, tarama düğmeleri, entegrasyon/kota durumu."""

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

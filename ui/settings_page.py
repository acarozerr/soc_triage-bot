import threading
from datetime import datetime

from PySide6.QtGui import QAction, QFont
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLineEdit, QScrollArea, QTabWidget, QVBoxLayout, QWidget

import main as triage_core
from config_manager import keyring_available, load_config, save_config
from splunk_collector import test_splunk_connection
from wazuh_collector import test_wazuh_connection
from ui.theme import THEME, icon, make_button, make_label, repolish, set_tone, ui_font
from ui.widgets import ToggleCheck



class SettingsMixin:
    """Ayarlar sayfası: form kurma, bağlantı testleri, kota etiketi, kaydetme."""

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

import os
import platform
import threading
from pathlib import Path
import customtkinter as ctk
from tkinter import ttk, messagebox, filedialog
import pandas as pd

from config_manager import load_config, save_config, is_configured, keyring_available, REPORT_FILE
from splunk_collector import get_ips_from_splunk, test_splunk_connection
from wazuh_collector import get_ips_from_wazuh, test_wazuh_connection
import main as triage_core
from reporter import export_as_csv, export_as_ioc_json, export_as_summary_text
from notifier import notify_critical_threats

BASE_DIR = Path(__file__).resolve().parent

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class SOARTriageApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        # Aynı anda yalnızca bir triyaj çalışır (cache ve rapor dosyası ortak)
        self.triage_lock = threading.Lock()

        self.title("SOC Triage & Automation Platform")
        self.geometry("1150x720")
        self.minsize(980, 620)

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # ---------------- SOL YAN PANEL ----------------
        self.sidebar_frame = ctk.CTkFrame(self, width=220, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")
        self.sidebar_frame.grid_rowconfigure(8, weight=1)

        self.logo_label = ctk.CTkLabel(
            self.sidebar_frame, 
            text="SOC SOAR", 
            font=ctk.CTkFont(size=20, weight="bold")
        )
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        # Splunk Tetikleyici Buton
        self.btn_run_splunk = ctk.CTkButton(
            self.sidebar_frame, 
            text="Splunk Triyajı", 
            command=self.start_splunk_triage_thread,
            fg_color="#1f538d"
        )
        self.btn_run_splunk.grid(row=1, column=0, padx=20, pady=6)

        # Wazuh Tetikleyici Buton
        self.btn_run_wazuh = ctk.CTkButton(
            self.sidebar_frame, 
            text="Wazuh Triyajı", 
            command=self.start_wazuh_triage_thread,
            fg_color="#2b7a78"
        )
        self.btn_run_wazuh.grid(row=2, column=0, padx=20, pady=6)

        # Manuel IP
        self.manual_ip_entry = ctk.CTkEntry(self.sidebar_frame, placeholder_text="Manuel IP (Örn: 8.8.8.8)")
        self.manual_ip_entry.grid(row=3, column=0, padx=20, pady=(15, 5))

        self.btn_manual_ip = ctk.CTkButton(
            self.sidebar_frame, 
            text="Tekil IP Tara", 
            command=self.start_manual_ip_thread,
            fg_color="#333333"
        )
        self.btn_manual_ip.grid(row=4, column=0, padx=20, pady=(0, 10))

        # Dışa Aktar
        self.btn_export = ctk.CTkButton(
            self.sidebar_frame,
            text="📥 Raporu Dışa Aktar",
            command=self.open_export_dialog,
            fg_color="#4B5563"
        )
        self.btn_export.grid(row=5, column=0, padx=20, pady=10)

        self.status_label = ctk.CTkLabel(
            self.sidebar_frame, 
            text="Hazır", 
            font=ctk.CTkFont(size=12),
            text_color="gray"
        )
        self.status_label.grid(row=9, column=0, padx=20, pady=15)

        # ---------------- SAĞ ALAN (TABVIEW) ----------------
        self.tabview = ctk.CTkTabview(self)
        self.tabview.grid(row=0, column=1, padx=15, pady=15, sticky="nsew")

        self.tab_dashboard = self.tabview.add("📊 Dashboard & Rapor")
        self.tab_settings = self.tabview.add("⚙️ Entegrasyon & Ayarlar")

        self.setup_dashboard_tab()
        self.setup_settings_tab()

        self.after(150, self.check_initial_setup)

    def check_initial_setup(self):
        # Ayar olsun veya olmasın, CSV varsa tabloyu mutlaka doldur
        self.load_report_table()

        if not is_configured():
            self.tabview.set("⚙️ Entegrasyon & Ayarlar")
            self.set_status("⚠️ Yapılandırma gerekli")
        else:
            self.set_status("Hazır")

    def setup_dashboard_tab(self):
        self.tab_dashboard.grid_columnconfigure((0, 1, 2, 3), weight=1)
        self.tab_dashboard.grid_rowconfigure(2, weight=1)

        self.card_total = self.create_kpi_card(self.tab_dashboard, 0, "Toplam IP", "0", "gray")
        self.card_critical = self.create_kpi_card(self.tab_dashboard, 1, "Kritik Tehdit", "0", "#cf3a3a")
        self.card_suspicious = self.create_kpi_card(self.tab_dashboard, 2, "Şüpheli", "0", "#d48806")
        self.card_clean = self.create_kpi_card(self.tab_dashboard, 3, "Temiz", "0", "#389e0d")

        table_frame = ctk.CTkFrame(self.tab_dashboard)
        table_frame.grid(row=2, column=0, columnspan=4, padx=10, pady=10, sticky="nsew")
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(0, weight=1)

        # --- Koyu Tema Tablo Stili ---
        style = ttk.Style()
        style.theme_use("default")
        style.configure(
            "Treeview",
            background="#2b2b2b",
            foreground="#ffffff",
            fieldbackground="#2b2b2b",
            borderwidth=0,
            rowheight=28
        )
        style.configure(
            "Treeview.Heading",
            background="#1e1e1e",
            foreground="#ffffff",
            relief="flat"
        )
        style.map(
            "Treeview",
            background=[("selected", "#1f538d")],
            foreground=[("selected", "#ffffff")]
        )
        # -----------------------------

        columns = ("ip", "country", "isp", "abuse_score", "decision", "source", "timestamp")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=15)

        for col in columns:
            self.tree.heading(col, text=col.upper())
            self.tree.column(col, anchor="center", width=110)

        scrollbar = ctk.CTkScrollbar(table_frame, orientation="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns", padx=(2, 0))

        # macOS Trackpad Kaydırma Desteği (Windows/Linux'ta Treeview'in kendi kaydırması kullanılır;
        # Windows'ta delta ±120 geldiği için bu bağlama orada aşırı kaydırma yapıyordu)
        if platform.system() == "Darwin":
            def _on_tree_scroll(event):
                if event.delta:
                    self.tree.yview_scroll(int(-1 * event.delta), "units")

            self.tree.bind("<MouseWheel>", _on_tree_scroll)

    def create_kpi_card(self, parent, col, title, value, color):
        frame = ctk.CTkFrame(parent, fg_color="#1e1e24")
        frame.grid(row=0, column=col, padx=8, pady=10, sticky="nsew")
        lbl_title = ctk.CTkLabel(frame, text=title, font=ctk.CTkFont(size=12), text_color="gray")
        lbl_title.pack(pady=(10, 0))
        lbl_val = ctk.CTkLabel(frame, text=value, font=ctk.CTkFont(size=22, weight="bold"), text_color=color)
        lbl_val.pack(pady=(0, 10))
        return lbl_val

    def setup_settings_tab(self):
        cfg = load_config()

        container = ctk.CTkFrame(self.tab_settings, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=20, pady=15)

        info_label = ctk.CTkLabel(
            container, 
            text="Entegrasyon ve Kimlik Yapılandırması", 
            font=ctk.CTkFont(size=16, weight="bold")
        )
        info_label.pack(anchor="w", pady=(0, 10))

        settings_tabs = ctk.CTkTabview(container)
        settings_tabs.pack(fill="both", expand=True, pady=(0, 15))

        tab_spl = settings_tabs.add("  Splunk SIEM  ")
        tab_waz = settings_tabs.add("  Wazuh Indexer  ")
        tab_api = settings_tabs.add("  Tehdit İstihbaratı (API)  ")

        # 1. Splunk Sekmesi
        ctk.CTkLabel(tab_spl, text="Splunk Sunucu ve İndeks Bilgileri", font=ctk.CTkFont(size=13, weight="bold")).pack(anchor="w", padx=15, pady=(15, 10))
        self.entry_splunk_host = self.create_form_entry(tab_spl, "Splunk Host / IP:", cfg.get("SPLUNK_HOST", ""))
        self.entry_splunk_port = self.create_form_entry(tab_spl, "REST Port:", cfg.get("SPLUNK_PORT", "8089"))
        self.entry_splunk_user = self.create_form_entry(tab_spl, "Kullanıcı Adı:", cfg.get("SPLUNK_USERNAME", "admin"))
        self.entry_splunk_pass = self.create_form_entry(tab_spl, "Şifre:", cfg.get("SPLUNK_PASSWORD", ""), show="*")
        self.entry_splunk_index = self.create_form_entry(tab_spl, "Varsayılan Index:", cfg.get("SPLUNK_INDEX", ""))
        self.var_splunk_ssl = ctk.BooleanVar(value=bool(cfg.get("SPLUNK_VERIFY_SSL", True)))
        ctk.CTkCheckBox(tab_spl, text="SSL sertifikasını doğrula (self-signed sertifikada kapatın)", variable=self.var_splunk_ssl).pack(anchor="w", padx=15, pady=(8, 0))
        btn_test_spl = ctk.CTkButton(tab_spl, text="🔌 Splunk Bağlantısını Test Et", command=self.test_splunk, width=200, fg_color="#1f538d")
        btn_test_spl.pack(pady=20)

        # 2. Wazuh Sekmesi
        ctk.CTkLabel(tab_waz, text="Wazuh Indexer Erişimi (alarmlar burada tutulur)", font=ctk.CTkFont(size=13, weight="bold")).pack(anchor="w", padx=15, pady=(15, 10))
        self.entry_wazuh_host = self.create_form_entry(tab_waz, "Indexer Host / IP:", cfg.get("WAZUH_HOST", ""))
        self.entry_wazuh_port = self.create_form_entry(tab_waz, "Indexer Port:", cfg.get("WAZUH_PORT", "9200"))
        self.entry_wazuh_user = self.create_form_entry(tab_waz, "Kullanıcı Adı:", cfg.get("WAZUH_USERNAME", "admin"))
        self.entry_wazuh_pass = self.create_form_entry(tab_waz, "Şifre:", cfg.get("WAZUH_PASSWORD", ""), show="*")
        self.entry_wazuh_level = self.create_form_entry(tab_waz, "Min Kural Seviyesi:", cfg.get("WAZUH_MIN_LEVEL", "3"))
        self.entry_wazuh_hours = self.create_form_entry(tab_waz, "Son Kaç Saat:", cfg.get("WAZUH_LOOKBACK_HOURS", "24"))
        self.var_wazuh_ssl = ctk.BooleanVar(value=bool(cfg.get("WAZUH_VERIFY_SSL", True)))
        ctk.CTkCheckBox(tab_waz, text="SSL sertifikasını doğrula (self-signed sertifikada kapatın)", variable=self.var_wazuh_ssl).pack(anchor="w", padx=15, pady=(8, 0))
        btn_test_wazuh = ctk.CTkButton(tab_waz, text="🦅 Wazuh Bağlantısını Test Et", command=self.test_wazuh, width=200, fg_color="#2b7a78")
        btn_test_wazuh.pack(pady=20)

        # 3. Tehdit İstihbaratı Sekmesi
        ctk.CTkLabel(tab_api, text="Harici İstihbarat Servisleri", font=ctk.CTkFont(size=13, weight="bold")).pack(anchor="w", padx=15, pady=(15, 10))
        self.entry_abuse = self.create_form_entry(tab_api, "AbuseIPDB API Key:", cfg.get("ABUSEIPDB_API_KEY", ""), show="*")
        self.entry_vt = self.create_form_entry(tab_api, "VirusTotal API Key:", cfg.get("VIRUSTOTAL_API_KEY", ""), show="*")
        info_api = ctk.CTkLabel(tab_api, text="💡 Bu anahtarlar IP ve hash istihbaratı sorgularında skorlama amacıyla kullanılır.", text_color="gray")
        info_api.pack(anchor="w", padx=15, pady=(4, 10))

        ctk.CTkLabel(tab_api, text="Sorgu Hızı ve Günlük Kota", font=ctk.CTkFont(size=13, weight="bold")).pack(anchor="w", padx=15, pady=(10, 6))
        self.entry_delay = self.create_form_entry(tab_api, "VirusTotal Sorgu Aralığı (sn):", cfg.get("VIRUSTOTAL_DELAY_SECONDS", "15"))
        self.entry_abuse_limit = self.create_form_entry(tab_api, "AbuseIPDB Günlük Limit:", cfg.get("ABUSEIPDB_DAILY_LIMIT", "1000"))
        self.entry_vt_limit = self.create_form_entry(tab_api, "VirusTotal Günlük Limit:", cfg.get("VIRUSTOTAL_DAILY_LIMIT", "500"))
        ctk.CTkLabel(
            tab_api,
            text="Ücretsiz plan: VirusTotal dakikada 4 / günde 500, AbuseIPDB günde 1000 sorgu. "
                 "Aralık yalnızca VirusTotal sorgularına uygulanır; ücretli planda aralığı 0, limiti 0 (sınırsız) yapabilirsiniz.",
            text_color="gray", wraplength=620, justify="left"
        ).pack(anchor="w", padx=15, pady=(4, 2))
        self.quota_label = ctk.CTkLabel(tab_api, text="", text_color="gray")
        self.quota_label.pack(anchor="w", padx=15, pady=(2, 10))
        self.refresh_quota_label()

        if keyring_available():
            secret_note = "🔒 Şifreler ve API anahtarları işletim sisteminin anahtar kasasında saklanır."
        else:
            secret_note = "⚠️ Anahtar kasası bulunamadı: şifreler ~/.soar_triage/config.json içinde düz metin saklanır."
        ctk.CTkLabel(container, text=secret_note, text_color="gray").pack(anchor="w", pady=(0, 6))

        # Sabit Kaydet Butonu
        btn_save = ctk.CTkButton(
            container, 
            text="💾 Tüm Ayarları Kaydet ve Uygula", 
            fg_color="#238636", 
            command=self.save_settings,
            height=40,
            font=ctk.CTkFont(size=14, weight="bold")
        )
        btn_save.pack(fill="x", pady=(0, 5))

    def create_form_entry(self, parent, label_text, default_val="", show=None):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=15, pady=4)
        ctk.CTkLabel(row, text=label_text, width=150, anchor="w").pack(side="left")
        entry = ctk.CTkEntry(row, show=show)
        entry.insert(0, default_val)
        entry.pack(side="right", fill="x", expand=True)
        return entry

    def set_status(self, text):
        self.status_label.configure(text=text)

    def refresh_quota_label(self):
        try:
            usage = triage_core.get_quota_usage()
        except Exception as e:
            self.quota_label.configure(text=f"Kota bilgisi okunamadı: {e}")
            return
        parts = []
        for service, (used, limit) in usage.items():
            label = triage_core.SERVICE_LABELS[service]
            parts.append(f"{label}: {used}/{limit if limit > 0 else '∞'}")
        self.quota_label.configure(text="📊 Bugünkü kullanım (UTC) — " + " | ".join(parts))

    def test_splunk(self):
        h = self.entry_splunk_host.get().strip()
        p = self.entry_splunk_port.get().strip()
        u = self.entry_splunk_user.get().strip()
        pwd = self.entry_splunk_pass.get().strip()
        success, msg = test_splunk_connection(h, p, u, pwd, self.var_splunk_ssl.get())
        if success:
            messagebox.showinfo("Başarılı", f"Splunk bağlantısı kuruldu!\n{msg}")
        else:
            messagebox.showerror("Hata", f"Splunk bağlantı hatası:\n{msg}")

    def test_wazuh(self):
        h = self.entry_wazuh_host.get().strip()
        p = self.entry_wazuh_port.get().strip()
        u = self.entry_wazuh_user.get().strip()
        pwd = self.entry_wazuh_pass.get().strip()
        success, msg = test_wazuh_connection(h, p, u, pwd, self.var_wazuh_ssl.get())
        if success:
            messagebox.showinfo("Başarılı", f"Wazuh bağlantısı kuruldu!\n{msg}")
        else:
            messagebox.showerror("Hata", f"Wazuh bağlantı hatası:\n{msg}")

    def save_settings(self):
        new_cfg = {
            "SPLUNK_HOST": self.entry_splunk_host.get().strip(),
            "SPLUNK_PORT": self.entry_splunk_port.get().strip(),
            "SPLUNK_USERNAME": self.entry_splunk_user.get().strip(),
            "SPLUNK_PASSWORD": self.entry_splunk_pass.get().strip(),
            "SPLUNK_INDEX": self.entry_splunk_index.get().strip(),
            "SPLUNK_VERIFY_SSL": bool(self.var_splunk_ssl.get()),
            "WAZUH_HOST": self.entry_wazuh_host.get().strip(),
            "WAZUH_PORT": self.entry_wazuh_port.get().strip(),
            "WAZUH_USERNAME": self.entry_wazuh_user.get().strip(),
            "WAZUH_PASSWORD": self.entry_wazuh_pass.get().strip(),
            "WAZUH_MIN_LEVEL": self.entry_wazuh_level.get().strip(),
            "WAZUH_LOOKBACK_HOURS": self.entry_wazuh_hours.get().strip(),
            "WAZUH_VERIFY_SSL": bool(self.var_wazuh_ssl.get()),
            "ABUSEIPDB_API_KEY": self.entry_abuse.get().strip(),
            "VIRUSTOTAL_API_KEY": self.entry_vt.get().strip(),
            "VIRUSTOTAL_DELAY_SECONDS": self.entry_delay.get().strip(),
            "ABUSEIPDB_DAILY_LIMIT": self.entry_abuse_limit.get().strip(),
            "VIRUSTOTAL_DAILY_LIMIT": self.entry_vt_limit.get().strip(),
        }

        for key, label in (("VIRUSTOTAL_DELAY_SECONDS", "VirusTotal sorgu aralığı"),
                           ("ABUSEIPDB_DAILY_LIMIT", "AbuseIPDB günlük limit"),
                           ("VIRUSTOTAL_DAILY_LIMIT", "VirusTotal günlük limit")):
            if not new_cfg[key].isdigit():
                messagebox.showerror("Geçersiz Değer", f"{label} 0 veya pozitif bir tam sayı olmalı.")
                return

        if new_cfg["VIRUSTOTAL_API_KEY"] and int(new_cfg["VIRUSTOTAL_DELAY_SECONDS"]) < 15:
            if not messagebox.askyesno(
                "Sorgu Aralığı Düşük",
                "Ücretsiz VirusTotal planı dakikada 4 istekle sınırlıdır; 15 sn altındaki aralık "
                "429 (istek sınırı) hatalarına yol açabilir.\n\nÜcretli plan kullanıyorsanız devam edin. Kaydedilsin mi?"
            ):
                return
        try:
            save_config(new_cfg)
        except Exception as e:
            messagebox.showerror("Hata", f"Ayarlar kaydedilemedi:\n{e}")
            return
        self.refresh_quota_label()
        messagebox.showinfo("Kayıt Başarılı", "Tüm ayarlar başarıyla kaydedildi!")
        self.tabview.set("📊 Dashboard & Rapor")
        self.set_status("Hazır")

    def open_export_dialog(self):
        if not os.path.exists(REPORT_FILE):
            messagebox.showwarning("Rapor Yok", "Dışa aktarılacak analiz verisi bulunamadı.")
            return

        df = pd.read_csv(REPORT_FILE)
        if df.empty:
            messagebox.showwarning("Boş Rapor", "Rapor dosyası boş.")
            return

        file_types = [
            ("Özet Metin Raporu (*.txt)", "*.txt"),
            ("IoC Tehdit Listesi (*.json)", "*.json"),
            ("Ham CSV Tablosu (*.csv)", "*.csv")
        ]

        save_path = filedialog.asksaveasfilename(
            title="Triyaj Raporunu Kaydet",
            defaultextension=".txt",
            filetypes=file_types
        )

        if not save_path:
            return

        try:
            if save_path.endswith(".json"):
                export_as_ioc_json(df, save_path)
            elif save_path.endswith(".csv"):
                export_as_csv(df, save_path)
            else:
                export_as_summary_text(df, save_path)
            
            messagebox.showinfo("Başarılı", f"Rapor başarıyla kaydedildi:\n{save_path}")
        except Exception as e:
            messagebox.showerror("Hata", f"Rapor dışa aktarılırken hata oluştu:\n{e}")

    # ---------------- ORTAK TRİYAJ AKIŞI ----------------
    def ui(self, func, *args, **kwargs):
        """Arka plan thread'inden arayüzü güvenli şekilde günceller (Tkinter thread-safe değildir)."""
        self.after(0, lambda: func(*args, **kwargs))

    def _set_buttons_state(self, state):
        for btn in (self.btn_run_splunk, self.btn_run_wazuh, self.btn_manual_ip):
            btn.configure(state=state)

    def start_triage(self, name, collect_ips):
        """collect_ips: arka planda çalışıp IP listesi döndüren fonksiyon."""
        if not self.triage_lock.acquire(blocking=False):
            messagebox.showinfo("Meşgul", "Devam eden bir triyaj var, lütfen bitmesini bekleyin.")
            return

        abuse_key, vt_key = triage_core.get_api_keys()
        if not abuse_key and not vt_key:
            self.triage_lock.release()
            messagebox.showwarning(
                "API Anahtarı Yok",
                "AbuseIPDB veya VirusTotal API anahtarı girilmemiş.\n"
                "Ayarlar > Tehdit İstihbaratı sekmesinden en az birini girin."
            )
            self.tabview.set("⚙️ Entegrasyon & Ayarlar")
            return

        self._set_buttons_state("disabled")
        threading.Thread(
            target=self._run_triage, args=(name, collect_ips, abuse_key, vt_key), daemon=True
        ).start()

    def _run_triage(self, name, collect_ips, abuse_key, vt_key):
        try:
            self.ui(self.set_status, f"{name} taranıyor...")
            ips = collect_ips()
            if not ips:
                self.ui(self.set_status, f"{name}: IP bulunamadı.")
                self.ui(messagebox.showwarning, "Sonuç Yok", f"{name} kaynağında analiz edilecek IP bulunamadı.")
                return

            self.ui(self.set_status, f"{len(ips)} IP bulundu, triyajlanıyor...")
            summary = {}
            results = triage_core.triage_ips(ips, abuse_key=abuse_key, vt_key=vt_key, summary=summary)

            self.ui(self.load_report_table)
            self.ui(self.refresh_quota_label)
            criticals = [r for r in results if r.get("decision") == "CRITICAL"]
            notify_critical_threats(criticals)

            errors = sum(1 for r in results if r.get("decision") == "ERROR")
            partial = sum(1 for r in results if r.get("source") == "API (EKSİK)")
            exhausted = summary.get("exhausted", {})
            if not results:
                self.ui(self.set_status, "Geçerli (public) IP yok.")
                self.ui(messagebox.showwarning, "Sonuç Yok", "IP'ler geçersiz veya özel (private) adres.")
            elif exhausted:
                reasons = "\n".join(f"• {triage_core.SERVICE_LABELS[s]}: {r}" for s, r in exhausted.items())
                self.ui(self.set_status, f"{name} tamamlandı (kota sınırı).")
                self.ui(messagebox.showwarning, "Kota Sınırı",
                        f"Bazı servisler kota/istek sınırı nedeniyle atlandı:\n{reasons}\n\n"
                        f"{partial} IP eksik veya hiç sorgulanamadı. Bu sonuçlar cache'lenmedi; "
                        "kota yenilendiğinde tekrar taranabilir.")
            elif errors:
                self.ui(self.set_status, f"{name} tamamlandı ({errors} IP sorgulanamadı).")
                self.ui(messagebox.showwarning, "Eksik Sonuç",
                        f"{errors} IP için istihbarat servislerinden yanıt alınamadı (ERROR).\n"
                        "API anahtarlarını ve kotanızı kontrol edin.")
            else:
                self.ui(self.set_status, f"{name} triyajı tamamlandı.")
        except Exception as e:
            self.ui(self.set_status, f"{name} hatası.")
            self.ui(messagebox.showerror, "Hata", f"{name} sırasında hata oluştu:\n{e}")
        finally:
            self.triage_lock.release()
            self.ui(self._set_buttons_state, "normal")

    # SPLUNK İŞLEMLERİ
    def start_splunk_triage_thread(self):
        cfg = load_config()
        self.start_triage("Splunk", lambda: get_ips_from_splunk(
            index_name=cfg.get("SPLUNK_INDEX"),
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
        ip = self.manual_ip_entry.get().strip()
        if not ip:
            return
        self.start_triage("Manuel analiz", lambda: [ip])

    def load_report_table(self):
        if not os.path.exists(REPORT_FILE):
            return

        try:
            df = pd.read_csv(REPORT_FILE)

            for item in self.tree.get_children():
                self.tree.delete(item)

            for _, row in df.iterrows():
                values = [
                    row.get("ip", ""),
                    row.get("country", ""),
                    row.get("isp", ""),
                    row.get("abuse_score", 0),
                    row.get("decision", ""),
                    row.get("source", ""),
                    row.get("timestamp", "")
                ]
                self.tree.insert("", "end", values=values)

            if df.empty or "decision" not in df.columns:
                for card in (self.card_total, self.card_critical, self.card_suspicious, self.card_clean):
                    card.configure(text="0")
                return

            self.card_total.configure(text=str(len(df)))
            self.card_critical.configure(text=str(len(df[df["decision"] == "CRITICAL"])))
            self.card_suspicious.configure(text=str(len(df[df["decision"] == "SUSPICIOUS"])))
            self.card_clean.configure(text=str(len(df[df["decision"] == "CLEAN"])))
        except Exception as e:
            print(f"[-] Rapor tablosu yüklenemedi: {e}")

if __name__ == "__main__":
    app = SOARTriageApp()
    app.mainloop()
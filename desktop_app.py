import math
import os
import platform
import threading
import time
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import ttk, messagebox, filedialog

import customtkinter as ctk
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

# ---------------- TASARIM SİSTEMİ ----------------
# Koyu slate panel paleti; renkler yalnızca anlam taşır (kritik/şüpheli/temiz/hata).
C = {
    "bg": "#0B1120",
    "sidebar": "#0F172A",
    "card": "#111827",
    "border": "#1E293B",
    "border_strong": "#334155",
    "hover": "#1E293B",
    "row_alt": "#0F1729",
    "text": "#E2E8F0",
    "muted": "#94A3B8",
    "subtle": "#64748B",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "accent_soft": "#1E3A8A",
}

# Karar -> (Türkçe etiket, ana renk, açık metin rengi, koyu zemin)
DECISIONS = {
    "CRITICAL": ("Kritik", "#EF4444", "#FCA5A5", "#3B1219"),
    "SUSPICIOUS": ("Şüpheli", "#F59E0B", "#FCD34D", "#3A2A0B"),
    "CLEAN": ("Temiz", "#22C55E", "#86EFAC", "#0F2E1D"),
    "ERROR": ("Hata", "#64748B", "#CBD5E1", "#1E293B"),
}
SEVERITY_ORDER = {"CRITICAL": 0, "SUSPICIOUS": 1, "ERROR": 2, "CLEAN": 3}
FILTERS = {"Tümü": None, "Kritik": "CRITICAL", "Şüpheli": "SUSPICIOUS", "Temiz": "CLEAN", "Hata": "ERROR"}

if platform.system() == "Windows":
    FONT, MONO = "Segoe UI", "Consolas"
elif platform.system() == "Darwin":
    FONT, MONO = "Helvetica Neue", "Menlo"
else:
    FONT, MONO = "DejaVu Sans", "DejaVu Sans Mono"

# Tablo sütunları: (anahtar, başlık, genişlik, hizalama, esneyebilir mi)
COLUMNS = (
    ("ip", "IP adresi", 135, "w", False),
    ("country", "Ülke", 55, "center", False),
    ("isp", "ISP", 150, "w", True),
    ("abuse_score", "Abuse", 65, "center", False),
    ("vt", "VT", 65, "center", False),
    ("source", "Kaynak", 95, "center", False),
)
NUMERIC_COLUMNS = {"abuse_score", "vt"}


def font(size=13, weight="normal", mono=False):
    return ctk.CTkFont(family=MONO if mono else FONT, size=size, weight=weight)


def _dot_image(color, size=10):
    """Treeview'de karar sütunu için küçük renkli daire."""
    img = tk.PhotoImage(width=size, height=size)
    r = (size - 1) / 2
    for y in range(size):
        row = []
        for x in range(size):
            inside = (x - r) ** 2 + (y - r) ** 2 <= (r - 0.5) ** 2 + 0.5
            row.append(color if inside else "")
        for x, px in enumerate(row):
            if px:
                img.put(px, (x, y))
    return img


def _as_int(value):
    try:
        if value is None or (isinstance(value, float) and math.isnan(value)):
            return 0
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _as_text(value, default=""):
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return default
    return str(value)


def _known(value):
    text = _as_text(value, "-")
    return "-" if text in ("", "Unknown") else text


class SOARTriageApp(ctk.CTk):
    def __init__(self):
        super().__init__(fg_color=C["bg"])

        # Aynı anda yalnızca bir triyaj çalışır (cache ve rapor dosyası ortak)
        self.triage_lock = threading.Lock()
        self.cancel_event = threading.Event()

        self.rows = []              # rapordaki kayıtlar (dict)
        self.sort_key = "decision"  # varsayılan: önem derecesine göre
        self.sort_desc = False
        self.last_scan_text = ""

        self.title("SOC Triage")
        self.geometry("1280x800")
        self.minsize(1100, 680)

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()

        self.pages = {}
        self.pages["dashboard"] = ctk.CTkFrame(self, fg_color="transparent")
        self.pages["settings"] = ctk.CTkFrame(self, fg_color="transparent")
        for page in self.pages.values():
            page.grid(row=0, column=1, sticky="nsew", padx=20, pady=18)

        self.setup_dashboard_page()
        self.setup_settings_page()
        self.show_page("dashboard")

        self.after(150, self.check_initial_setup)

    # ---------------- SOL MENÜ ----------------
    def _build_sidebar(self):
        sb = ctk.CTkFrame(self, width=220, corner_radius=0, fg_color=C["sidebar"],
                          border_width=0)
        sb.grid(row=0, column=0, sticky="nsew")
        sb.grid_propagate(False)
        sb.grid_columnconfigure(0, weight=1)
        self.sidebar_frame = sb

        brand = ctk.CTkFrame(sb, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=16, pady=(20, 18))
        ctk.CTkLabel(brand, text="", width=10, height=10, corner_radius=5,
                     fg_color=C["accent"]).pack(side="left", padx=(2, 10))
        ctk.CTkLabel(brand, text="SOC Triage", font=font(17, "bold"),
                     text_color=C["text"]).pack(side="left")

        self.nav_buttons = {}
        for row, (key, text) in enumerate((("dashboard", "Dashboard"), ("settings", "Ayarlar")), start=1):
            btn = ctk.CTkButton(
                sb, text=text, anchor="w", height=36, corner_radius=8, font=font(13),
                fg_color="transparent", hover_color=C["hover"], text_color=C["muted"],
                command=lambda k=key: self.show_page(k)
            )
            btn.grid(row=row, column=0, sticky="ew", padx=12, pady=2)
            self.nav_buttons[key] = btn

        ctk.CTkLabel(sb, text="TARAMA", font=font(11, "bold"), text_color=C["subtle"],
                     anchor="w").grid(row=3, column=0, sticky="ew", padx=18, pady=(22, 6))

        self.btn_run_splunk = ctk.CTkButton(
            sb, text="Splunk taraması", height=36, corner_radius=8, font=font(13, "bold"),
            fg_color=C["accent"], hover_color=C["accent_hover"],
            command=self.start_splunk_triage_thread
        )
        self.btn_run_splunk.grid(row=4, column=0, sticky="ew", padx=12, pady=3)

        self.btn_run_wazuh = ctk.CTkButton(
            sb, text="Wazuh taraması", height=36, corner_radius=8, font=font(13),
            fg_color="transparent", border_width=1, border_color=C["border_strong"],
            hover_color=C["hover"], text_color=C["text"],
            command=self.start_wazuh_triage_thread
        )
        self.btn_run_wazuh.grid(row=5, column=0, sticky="ew", padx=12, pady=3)

        self.manual_ip_entry = ctk.CTkEntry(
            sb, placeholder_text="8.8.8.8", placeholder_text_color=C["subtle"], height=36, corner_radius=8, font=font(13, mono=True),
            fg_color=C["bg"], border_color=C["border_strong"], text_color=C["text"]
        )
        self.manual_ip_entry.grid(row=6, column=0, sticky="ew", padx=12, pady=(14, 3))
        self.manual_ip_entry.bind("<Return>", lambda e: self.start_manual_ip_thread())

        self.btn_manual_ip = ctk.CTkButton(
            sb, text="Tekil IP tara", height=36, corner_radius=8, font=font(13),
            fg_color="transparent", border_width=1, border_color=C["border_strong"],
            hover_color=C["hover"], text_color=C["text"],
            command=self.start_manual_ip_thread
        )
        self.btn_manual_ip.grid(row=7, column=0, sticky="ew", padx=12, pady=3)

        sb.grid_rowconfigure(8, weight=1)

        status = ctk.CTkFrame(sb, fg_color="transparent")
        status.grid(row=9, column=0, sticky="ew", padx=16, pady=(0, 16))
        ctk.CTkLabel(status, text="DURUM", font=font(11, "bold"), text_color=C["subtle"],
                     anchor="w").pack(fill="x", pady=(0, 4))
        self.integration_labels = {}
        for key in ("Splunk", "Wazuh", "API"):
            lbl = ctk.CTkLabel(status, text="", font=font(12), text_color=C["muted"], anchor="w")
            lbl.pack(fill="x")
            self.integration_labels[key] = lbl
        self.sidebar_quota = ctk.CTkLabel(status, text="", font=font(12), text_color=C["muted"],
                                          anchor="w", justify="left")
        self.sidebar_quota.pack(fill="x", pady=(6, 0))
        self.status_label = ctk.CTkLabel(status, text="Hazır", font=font(12), text_color=C["muted"],
                                         anchor="w", justify="left", wraplength=185)
        self.status_label.pack(fill="x", pady=(8, 0))

    def show_page(self, key):
        self.pages[key].tkraise()
        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(fg_color=C["hover"], text_color=C["text"])
            else:
                btn.configure(fg_color="transparent", text_color=C["muted"])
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
            self.integration_labels[key].configure(
                text=f"●  {names[key]} {'hazır' if ok else 'ayarsız'}",
                text_color="#86EFAC" if ok else C["subtle"]
            )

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
    def setup_dashboard_page(self):
        page = self.pages["dashboard"]
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(4, weight=1)

        # Başlık
        header = ctk.CTkFrame(page, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(header, text="Triyaj sonuçları", font=font(20, "bold"),
                     text_color=C["text"], anchor="w").grid(row=0, column=0, sticky="w")
        self.last_scan_label = ctk.CTkLabel(header, text="Henüz tarama yok", font=font(12),
                                            text_color=C["subtle"], anchor="w")
        self.last_scan_label.grid(row=1, column=0, sticky="w")
        self.btn_export = ctk.CTkButton(
            header, text="Dışa aktar", width=110, height=34, corner_radius=8, font=font(13),
            fg_color="transparent", border_width=1, border_color=C["border_strong"],
            hover_color=C["hover"], text_color=C["text"], command=self.open_export_dialog
        )
        self.btn_export.grid(row=0, column=1, rowspan=2, sticky="e")

        # KPI kartları
        kpis = ctk.CTkFrame(page, fg_color="transparent")
        kpis.grid(row=1, column=0, sticky="ew")
        kpis.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="kpi")
        self.card_total, self.card_total_note, _ = self.create_kpi_card(kpis, 0, "Toplam IP", C["text"], C["muted"])
        self.card_critical, _, self.card_critical_frame = self.create_kpi_card(
            kpis, 1, "Kritik", DECISIONS["CRITICAL"][1], DECISIONS["CRITICAL"][2])
        self.card_suspicious, _, _ = self.create_kpi_card(
            kpis, 2, "Şüpheli", DECISIONS["SUSPICIOUS"][1], DECISIONS["SUSPICIOUS"][2])
        self.card_clean, _, _ = self.create_kpi_card(
            kpis, 3, "Temiz", DECISIONS["CLEAN"][1], DECISIONS["CLEAN"][2])

        # İlerleme kartı (yalnızca tarama sırasında görünür)
        self.progress_card = ctk.CTkFrame(page, fg_color=C["card"], corner_radius=10,
                                          border_width=1, border_color=C["border"])
        self.progress_card.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        self.progress_card.grid_columnconfigure(0, weight=1)
        self.progress_label = ctk.CTkLabel(self.progress_card, text="", font=font(12),
                                           text_color=C["muted"], anchor="w")
        self.progress_label.grid(row=0, column=0, sticky="ew", padx=(14, 10), pady=(10, 4))
        self.progress_bar = ctk.CTkProgressBar(self.progress_card, height=6, corner_radius=3,
                                               fg_color=C["border"], progress_color=C["accent"])
        self.progress_bar.grid(row=1, column=0, sticky="ew", padx=(14, 10), pady=(0, 12))
        self.progress_bar.set(0)
        self.btn_cancel = ctk.CTkButton(
            self.progress_card, text="İptal", width=80, height=32, corner_radius=8, font=font(13),
            fg_color="transparent", border_width=1, border_color="#7F1D1D",
            hover_color="#3B1219", text_color="#FCA5A5", command=self.cancel_triage
        )
        self.btn_cancel.grid(row=0, column=1, rowspan=2, padx=(0, 12), pady=10)
        self.progress_card.grid_remove()

        # Arama ve filtre
        bar = ctk.CTkFrame(page, fg_color="transparent")
        bar.grid(row=3, column=0, sticky="ew", pady=(14, 10))
        bar.grid_columnconfigure(0, weight=1)
        self.search_entry = ctk.CTkEntry(
            bar, placeholder_text="IP, ülke veya ISP ara", placeholder_text_color=C["subtle"],
            height=34, corner_radius=8, font=font(13), fg_color=C["card"],
            border_color=C["border_strong"], text_color=C["text"]
        )
        self.search_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.search_entry.bind("<KeyRelease>", lambda e: self.refresh_table())
        self.filter_var = ctk.StringVar(value="Tümü")
        self.filter_buttons = ctk.CTkSegmentedButton(
            bar, values=list(FILTERS), variable=self.filter_var, height=34, font=font(12),
            fg_color=C["card"], selected_color=C["accent_soft"], selected_hover_color=C["accent_soft"],
            unselected_color=C["card"], unselected_hover_color=C["hover"],
            text_color=C["text"], command=lambda _: self.refresh_table()
        )
        self.filter_buttons.grid(row=0, column=1)

        # Tablo + detay paneli
        content = ctk.CTkFrame(page, fg_color="transparent")
        content.grid(row=4, column=0, sticky="nsew")
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(0, weight=1)

        table_frame = ctk.CTkFrame(content, fg_color=C["card"], corner_radius=10,
                                   border_width=1, border_color=C["border"])
        table_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(0, weight=1)
        self._build_table(table_frame)

        self._build_detail_panel(content)

        self.bind_all("<Control-f>", lambda e: self._focus_search())
        if platform.system() == "Darwin":
            self.bind_all("<Command-f>", lambda e: self._focus_search())

    def _focus_search(self):
        if getattr(self, "current_page", "") == "dashboard":
            self.search_entry.focus_set()

    def _build_table(self, parent):
        style = ttk.Style()
        style.theme_use("default")
        style.configure(
            "Triage.Treeview",
            background=C["card"], fieldbackground=C["card"], foreground=C["text"],
            borderwidth=0, rowheight=32, font=(FONT, 11)
        )
        style.configure(
            "Triage.Treeview.Heading",
            background=C["sidebar"], foreground=C["muted"], relief="flat",
            borderwidth=0, padding=(8, 8), font=(FONT, 10, "bold")
        )
        style.map("Triage.Treeview.Heading", background=[("active", C["hover"])])
        style.map("Triage.Treeview",
                  background=[("selected", C["accent_soft"])],
                  foreground=[("selected", "#FFFFFF")])
        style.layout("Triage.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])

        self.dot_images = {k: _dot_image(v[1]) for k, v in DECISIONS.items()}

        columns = [c[0] for c in COLUMNS]
        self.tree = ttk.Treeview(parent, columns=columns, show="tree headings",
                                 style="Triage.Treeview", selectmode="browse")
        # #0 sütunu: renkli nokta + karar (önem derecesi ilk bakışta görünsün)
        self.tree.heading("#0", text="Karar", anchor="w", command=lambda: self.sort_by("decision"))
        self.tree.column("#0", width=120, minwidth=110, stretch=False, anchor="w")
        for key, title, width, anchor, stretch in COLUMNS:
            self.tree.heading(key, text=title, anchor=anchor, command=lambda k=key: self.sort_by(k))
            self.tree.column(key, width=width, minwidth=50, anchor=anchor, stretch=stretch)

        self.tree.tag_configure("odd", background=C["row_alt"])
        self.tree.tag_configure("even", background=C["card"])
        self.tree.tag_configure("partial", foreground=C["muted"])

        scrollbar = ctk.CTkScrollbar(parent, orientation="vertical", command=self.tree.yview,
                                     button_color=C["border_strong"], button_hover_color=C["subtle"])
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=(1, 1))
        scrollbar.grid(row=0, column=1, sticky="ns", padx=(2, 4), pady=6)

        self.empty_label = ctk.CTkLabel(parent, text="", font=font(13), text_color=C["subtle"],
                                        fg_color=C["card"])

        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        self.tree.bind("<Control-c>", lambda e: self.copy_selected_ip())
        if platform.system() == "Darwin":
            self.tree.bind("<Command-c>", lambda e: self.copy_selected_ip())

            # macOS Trackpad kaydırma desteği (Windows/Linux'ta Treeview'in kendi kaydırması yeterli;
            # Windows'ta delta ±120 geldiği için bu bağlama orada aşırı kaydırma yapıyordu)
            def _on_tree_scroll(event):
                if event.delta:
                    self.tree.yview_scroll(int(-1 * event.delta), "units")
            self.tree.bind("<MouseWheel>", _on_tree_scroll)

        self._update_heading_arrows()

    def _build_detail_panel(self, parent):
        panel = ctk.CTkFrame(parent, width=260, fg_color=C["card"], corner_radius=10,
                             border_width=1, border_color=C["border"])
        panel.grid(row=0, column=1, sticky="ns")
        panel.grid_propagate(False)
        panel.grid_columnconfigure(0, weight=1)
        self.detail_panel = panel

        ctk.CTkLabel(panel, text="AYRINTI", font=font(11, "bold"), text_color=C["subtle"],
                     anchor="w").grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 4))
        self.detail_ip = ctk.CTkLabel(panel, text="", font=font(17, "bold", mono=True),
                                      text_color=C["text"], anchor="w")
        self.detail_ip.grid(row=1, column=0, sticky="ew", padx=16)
        self.detail_badge = ctk.CTkLabel(panel, text="", font=font(12, "bold"), corner_radius=6,
                                         height=24)
        self.detail_badge.grid(row=2, column=0, sticky="w", padx=16, pady=(6, 10))

        self.detail_fields = {}
        fields = (("country", "Ülke"), ("isp", "ISP"), ("abuse_score", "AbuseIPDB"),
                  ("vt_malicious", "VT zararlı"), ("vt_suspicious", "VT şüpheli"),
                  ("source", "Kaynak"), ("timestamp", "Zaman"))
        rows = ctk.CTkFrame(panel, fg_color="transparent")
        rows.grid(row=3, column=0, sticky="ew", padx=16)
        self.detail_rows = rows
        rows.grid_columnconfigure(1, weight=1)
        for i, (key, label) in enumerate(fields):
            ctk.CTkLabel(rows, text=label, font=font(12), text_color=C["muted"],
                         anchor="w").grid(row=i, column=0, sticky="nw", pady=2)
            val = ctk.CTkLabel(rows, text="", font=font(12), text_color=C["text"], anchor="e",
                               justify="right", wraplength=130)
            val.grid(row=i, column=1, sticky="ne", pady=2, padx=(10, 0))
            self.detail_fields[key] = val

        actions = ctk.CTkFrame(panel, fg_color="transparent")
        actions.grid(row=4, column=0, sticky="ew", padx=16, pady=(12, 14))
        self.detail_actions = actions
        actions.grid_columnconfigure(0, weight=1)
        self.detail_buttons = []
        for i, (text, cmd) in enumerate((
            ("IP kopyala", self.copy_selected_ip),
            ("VirusTotal'da aç", lambda: self.open_selected("https://www.virustotal.com/gui/ip-address/{ip}")),
            ("AbuseIPDB'de aç", lambda: self.open_selected("https://www.abuseipdb.com/check/{ip}")),
        )):
            btn = ctk.CTkButton(
                actions, text=text, height=32, corner_radius=8, font=font(12),
                fg_color="transparent", border_width=1, border_color=C["border_strong"],
                hover_color=C["hover"], text_color=C["text"], command=cmd
            )
            btn.grid(row=i, column=0, sticky="ew", pady=3)
            self.detail_buttons.append(btn)

        self.detail_empty = ctk.CTkLabel(
            panel, text="Ayrıntıları görmek için\ntablodan bir IP seçin.",
            font=font(12), text_color=C["subtle"], justify="center"
        )
        self.show_detail()

    def create_kpi_card(self, parent, col, title, value_color, title_color):
        frame = ctk.CTkFrame(parent, fg_color=C["card"], corner_radius=10,
                             border_width=1, border_color=C["border"])
        frame.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 6, 0 if col == 3 else 6))
        ctk.CTkLabel(frame, text=title, font=font(12), text_color=title_color,
                     anchor="w").pack(fill="x", padx=16, pady=(12, 0))
        value = ctk.CTkLabel(frame, text="0", font=font(26, "bold"), text_color=value_color, anchor="w")
        value.pack(fill="x", padx=16)
        note = ctk.CTkLabel(frame, text=" ", font=font(11), text_color=C["subtle"], anchor="w")
        note.pack(fill="x", padx=16, pady=(0, 10))
        return value, note, frame

    # ---------------- TABLO VERİSİ ----------------
    def _row_value(self, row, key):
        if key == "decision":
            return SEVERITY_ORDER.get(row.get("decision"), 9)
        if key == "vt":
            return _as_int(row.get("vt_malicious")) * 1000 + _as_int(row.get("vt_suspicious"))
        if key == "abuse_score":
            return _as_int(row.get("abuse_score"))
        if key == "ip":
            parts = _as_text(row.get("ip")).split(".")
            if len(parts) == 4 and all(p.isdigit() for p in parts):
                return tuple(int(p) for p in parts)
            return (999, _as_text(row.get("ip")))
        return _as_text(row.get(key)).lower()

    def sort_by(self, key):
        if self.sort_key == key:
            self.sort_desc = not self.sort_desc
        else:
            self.sort_key = key
            # Sayılar ve önem derecesi için en riskli olan üstte başlasın
            self.sort_desc = key in NUMERIC_COLUMNS
        self._update_heading_arrows()
        self.refresh_table()

    def _update_heading_arrows(self):
        arrow = " ▼" if self.sort_desc else " ▲"
        self.tree.heading("#0", text="Karar" + (arrow if self.sort_key == "decision" else ""))
        for key, title, *_ in COLUMNS:
            self.tree.heading(key, text=title + (arrow if self.sort_key == key else ""))

    def visible_rows(self):
        wanted = FILTERS.get(self.filter_var.get())
        query = self.search_entry.get().strip().lower()
        rows = []
        for row in self.rows:
            if wanted and row.get("decision") != wanted:
                continue
            if query:
                haystack = " ".join(_as_text(row.get(k)) for k in ("ip", "country", "isp")).lower()
                if query not in haystack:
                    continue
            rows.append(row)
        key = self.sort_key
        # İkincil sıralama: önem derecesi, sonra IP
        rows.sort(key=lambda r: (self._row_value(r, key), SEVERITY_ORDER.get(r.get("decision"), 9)),
                  reverse=self.sort_desc)
        return rows

    def refresh_table(self):
        selected = self.selected_row()
        selected_ip = selected.get("ip") if selected else None

        self.tree.delete(*self.tree.get_children())
        self._row_by_iid = {}
        reselect = None
        for i, row in enumerate(self.visible_rows()):
            decision = row.get("decision", "")
            label = DECISIONS.get(decision, (decision or "-",))[0]
            vt_mal, vt_sus = _as_int(row.get("vt_malicious")), _as_int(row.get("vt_suspicious"))
            values = (
                _as_text(row.get("ip")),
                _known(row.get("country")),
                _known(row.get("isp")),
                _as_int(row.get("abuse_score")),
                f"{vt_mal}" + (f" / {vt_sus}" if vt_sus else ""),
                _as_text(row.get("source"), "-"),
            )
            tags = ["odd" if i % 2 else "even"]
            if row.get("source") == "API (EKSİK)":
                tags.append("partial")
            iid = self.tree.insert("", "end", text=f"  {label}", image=self.dot_images.get(decision, ""),
                                   values=values, tags=tags)
            self._row_by_iid[iid] = row
            if row.get("ip") == selected_ip:
                reselect = iid

        if reselect:
            self.tree.selection_set(reselect)
            self.tree.see(reselect)
        else:
            self.show_detail()

        if self.tree.get_children():
            self.empty_label.place_forget()
        else:
            if not self.rows:
                msg = "Henüz sonuç yok.\nSoldan bir tarama başlatın."
            else:
                msg = "Bu filtreyle eşleşen IP yok."
            self.empty_label.configure(text=msg)
            self.empty_label.place(relx=0.5, rely=0.5, anchor="center")

    def selected_row(self):
        sel = self.tree.selection() if hasattr(self, "tree") else ()
        if not sel:
            return None
        return getattr(self, "_row_by_iid", {}).get(sel[0])

    def show_detail(self):
        row = self.selected_row()
        parts = (self.detail_ip, self.detail_badge, self.detail_rows, self.detail_actions)
        if not row:
            for w in parts:
                w.grid_remove()
            self.detail_empty.place(relx=0.5, rely=0.5, anchor="center")
            return
        self.detail_empty.place_forget()
        for w in parts:
            w.grid()

        decision = row.get("decision", "")
        label, _, light, dark = DECISIONS.get(decision, (decision, C["subtle"], C["text"], C["hover"]))
        self.detail_ip.configure(text=_as_text(row.get("ip")))
        self.detail_badge.configure(text=f"  {label}  ", fg_color=dark, text_color=light)
        values = {
            "country": _known(row.get("country")),
            "isp": _known(row.get("isp")),
            "abuse_score": f"{_as_int(row.get('abuse_score'))} / 100",
            "vt_malicious": f"{_as_int(row.get('vt_malicious'))} motor",
            "vt_suspicious": f"{_as_int(row.get('vt_suspicious'))} motor",
            "source": _as_text(row.get("source"), "-"),
            "timestamp": _as_text(row.get("timestamp"), "-"),
        }
        for key, val in values.items():
            self.detail_fields[key].configure(text=val)

    def copy_selected_ip(self):
        row = self.selected_row()
        if not row:
            return
        self.clipboard_clear()
        self.clipboard_append(_as_text(row.get("ip")))
        self.set_status(f"{row.get('ip')} panoya kopyalandı.")

    def open_selected(self, url_template):
        row = self.selected_row()
        if row:
            webbrowser.open(url_template.format(ip=_as_text(row.get("ip"))))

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
        self.last_scan_label.configure(text=self.last_scan_text or "Henüz tarama yok")
        self.update_kpis()
        self.refresh_table()

    def update_kpis(self):
        counts = {k: 0 for k in DECISIONS}
        for row in self.rows:
            if row.get("decision") in counts:
                counts[row["decision"]] += 1
        self.card_total.configure(text=str(len(self.rows)))
        self.card_critical.configure(text=str(counts["CRITICAL"]))
        self.card_suspicious.configure(text=str(counts["SUSPICIOUS"]))
        self.card_clean.configure(text=str(counts["CLEAN"]))
        self.card_total_note.configure(text=f"{counts['ERROR']} sorgulanamadı" if counts["ERROR"] else " ")
        self.card_critical_frame.configure(border_color="#7F1D1D" if counts["CRITICAL"] else C["border"])

    # ---------------- AYARLAR ----------------
    def setup_settings_page(self):
        cfg = load_config()
        page = self.pages["settings"]
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(page, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        ctk.CTkLabel(header, text="Entegrasyonlar ve ayarlar", font=font(20, "bold"),
                     text_color=C["text"], anchor="w").pack(anchor="w")
        if keyring_available():
            secret_note = "Şifreler ve API anahtarları işletim sisteminin anahtar kasasında saklanır."
        else:
            secret_note = "Anahtar kasası bulunamadı: şifreler ~/.soar_triage/config.json içinde düz metin saklanır."
        ctk.CTkLabel(header, text=secret_note, font=font(12), text_color=C["subtle"],
                     anchor="w").pack(anchor="w")

        tabs = ctk.CTkTabview(
            page, fg_color=C["card"], border_width=1, border_color=C["border"], corner_radius=10,
            segmented_button_fg_color=C["sidebar"], segmented_button_selected_color=C["accent_soft"],
            segmented_button_selected_hover_color=C["accent_soft"],
            segmented_button_unselected_color=C["sidebar"],
            segmented_button_unselected_hover_color=C["hover"], text_color=C["text"]
        )
        tabs.grid(row=1, column=0, sticky="nsew")
        tabs._segmented_button.configure(font=font(13))
        self.settings_tabs = tabs

        tab_spl = self._scroll(tabs.add("Splunk SIEM"))
        tab_waz = self._scroll(tabs.add("Wazuh Indexer"))
        tab_api = self._scroll(tabs.add("Tehdit istihbaratı"))

        # 1. Splunk
        self._section(tab_spl, "Splunk sunucusu", "REST API (varsayılan 8089) üzerinden arama yapılır.")
        self.entry_splunk_host = self.create_form_entry(tab_spl, "Host / IP", cfg.get("SPLUNK_HOST", ""), placeholder="splunk.sirket.local")
        self.entry_splunk_port = self.create_form_entry(tab_spl, "REST port", cfg.get("SPLUNK_PORT", "8089"))
        self.entry_splunk_user = self.create_form_entry(tab_spl, "Kullanıcı adı", cfg.get("SPLUNK_USERNAME", "admin"))
        self.entry_splunk_pass = self.create_form_entry(tab_spl, "Şifre", cfg.get("SPLUNK_PASSWORD", ""), show="•")
        self.entry_splunk_index = self.create_form_entry(tab_spl, "Varsayılan index", cfg.get("SPLUNK_INDEX", ""), placeholder="main")
        self.var_splunk_ssl = ctk.BooleanVar(value=bool(cfg.get("SPLUNK_VERIFY_SSL", True)))
        self._checkbox(tab_spl, "SSL sertifikasını doğrula (self-signed sertifikada kapatın)", self.var_splunk_ssl)
        self.splunk_test_result = self._test_row(tab_spl, "Bağlantıyı test et", self.test_splunk)

        # 2. Wazuh
        self._section(tab_waz, "Wazuh Indexer", "Alarmlar Indexer'da (OpenSearch, port 9200) tutulur; Manager API (55000) değil.")
        self.entry_wazuh_host = self.create_form_entry(tab_waz, "Indexer host / IP", cfg.get("WAZUH_HOST", ""), placeholder="wazuh-indexer.sirket.local")
        self.entry_wazuh_port = self.create_form_entry(tab_waz, "Indexer port", cfg.get("WAZUH_PORT", "9200"))
        self.entry_wazuh_user = self.create_form_entry(tab_waz, "Kullanıcı adı", cfg.get("WAZUH_USERNAME", "admin"))
        self.entry_wazuh_pass = self.create_form_entry(tab_waz, "Şifre", cfg.get("WAZUH_PASSWORD", ""), show="•")
        self._section(tab_waz, "Alarm filtresi", None)
        self.entry_wazuh_level = self.create_form_entry(tab_waz, "Min. kural seviyesi", cfg.get("WAZUH_MIN_LEVEL", "3"))
        self.entry_wazuh_hours = self.create_form_entry(tab_waz, "Son kaç saat", cfg.get("WAZUH_LOOKBACK_HOURS", "24"))
        self.var_wazuh_ssl = ctk.BooleanVar(value=bool(cfg.get("WAZUH_VERIFY_SSL", True)))
        self._checkbox(tab_waz, "SSL sertifikasını doğrula (self-signed sertifikada kapatın)", self.var_wazuh_ssl)
        self.wazuh_test_result = self._test_row(tab_waz, "Bağlantıyı test et", self.test_wazuh)

        # 3. Tehdit istihbaratı
        self._section(tab_api, "API anahtarları", "IP'ler bu servislerle skorlanır; en az biri gerekli.")
        self.entry_abuse = self.create_form_entry(tab_api, "AbuseIPDB API key", cfg.get("ABUSEIPDB_API_KEY", ""), show="•")
        self.entry_vt = self.create_form_entry(tab_api, "VirusTotal API key", cfg.get("VIRUSTOTAL_API_KEY", ""), show="•")
        self._section(tab_api, "Sorgu hızı ve günlük kota",
                      "Ücretsiz plan: VirusTotal dakikada 4 / günde 500, AbuseIPDB günde 1000 sorgu. "
                      "Aralık yalnızca VirusTotal sorgularına uygulanır; ücretli planda aralığı 0, limiti 0 (sınırsız) yapabilirsiniz.")
        self.entry_delay = self.create_form_entry(tab_api, "VT sorgu aralığı (sn)", cfg.get("VIRUSTOTAL_DELAY_SECONDS", "15"))
        self.entry_abuse_limit = self.create_form_entry(tab_api, "AbuseIPDB günlük limit", cfg.get("ABUSEIPDB_DAILY_LIMIT", "1000"))
        self.entry_vt_limit = self.create_form_entry(tab_api, "VirusTotal günlük limit", cfg.get("VIRUSTOTAL_DAILY_LIMIT", "500"))
        self.quota_label = ctk.CTkLabel(tab_api, text="", font=font(12), text_color=C["muted"], anchor="w")
        self.quota_label.pack(fill="x", padx=4, pady=(10, 4))

        footer = ctk.CTkFrame(page, fg_color="transparent")
        footer.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        footer.grid_columnconfigure(0, weight=1)
        self.save_result = ctk.CTkLabel(footer, text="", font=font(12), text_color=C["muted"], anchor="w")
        self.save_result.grid(row=0, column=0, sticky="w")
        btn_save = ctk.CTkButton(
            footer, text="Ayarları kaydet", width=170, height=38, corner_radius=8,
            font=font(13, "bold"), fg_color=C["accent"], hover_color=C["accent_hover"],
            command=self.save_settings
        )
        btn_save.grid(row=0, column=1, sticky="e")

    def _scroll(self, tab):
        frame = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        frame.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        return frame

    def _section(self, parent, title, help_text):
        ctk.CTkLabel(parent, text=title, font=font(14, "bold"), text_color=C["text"],
                     anchor="w").pack(fill="x", padx=4, pady=(14, 0))
        if help_text:
            ctk.CTkLabel(parent, text=help_text, font=font(12), text_color=C["subtle"], anchor="w",
                         justify="left", wraplength=700).pack(fill="x", padx=4, pady=(2, 4))
        else:
            ctk.CTkFrame(parent, height=4, fg_color="transparent").pack()

    def _checkbox(self, parent, text, var):
        ctk.CTkCheckBox(parent, text=text, variable=var, font=font(12), text_color=C["muted"],
                        border_color=C["border_strong"], fg_color=C["accent"],
                        hover_color=C["accent_hover"], checkbox_width=18, checkbox_height=18,
                        corner_radius=4).pack(anchor="w", padx=(184, 4), pady=(8, 0))

    def _test_row(self, parent, text, command):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=(184, 4), pady=(14, 6))
        btn = ctk.CTkButton(
            row, text=text, width=160, height=32, corner_radius=8, font=font(12),
            fg_color="transparent", border_width=1, border_color=C["border_strong"],
            hover_color=C["hover"], text_color=C["text"]
        )
        btn.pack(side="left")
        result = ctk.CTkLabel(row, text="", font=font(12), text_color=C["muted"], anchor="w",
                              justify="left", wraplength=480)
        result.pack(side="left", padx=12, fill="x", expand=True)
        btn.configure(command=lambda: command(btn, result))
        return result

    def create_form_entry(self, parent, label_text, default_val="", show=None, placeholder=None):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=4, pady=4)
        ctk.CTkLabel(row, text=label_text, width=170, anchor="w", font=font(13),
                     text_color=C["muted"]).pack(side="left")
        entry = ctk.CTkEntry(row, show=show, height=34, corner_radius=8, font=font(13),
                             fg_color=C["bg"], border_color=C["border_strong"], text_color=C["text"],
                             placeholder_text=placeholder, placeholder_text_color=C["subtle"])
        if default_val:
            entry.insert(0, default_val)
        entry.pack(side="left", fill="x", expand=True, padx=(10, 0))
        return entry

    def set_status(self, text):
        self.status_label.configure(text=text)

    def refresh_quota_label(self):
        try:
            usage = triage_core.get_quota_usage()
        except Exception as e:
            self.quota_label.configure(text=f"Kota bilgisi okunamadı: {e}")
            self.sidebar_quota.configure(text="")
            return
        parts, short = [], []
        for service, (used, limit) in usage.items():
            label = triage_core.SERVICE_LABELS[service]
            lim = limit if limit > 0 else "∞"
            parts.append(f"{label}: {used}/{lim}")
            short.append(f"{'VT' if service == triage_core.VIRUSTOTAL else 'Abuse'} {used}/{lim}")
        self.quota_label.configure(text="Bugünkü kullanım (UTC): " + "  ·  ".join(parts))
        self.sidebar_quota.configure(text="Kota: " + "  ·  ".join(short))

    def _run_connection_test(self, btn, result, test_fn, args):
        btn.configure(state="disabled")
        result.configure(text="Bağlanılıyor…", text_color=C["muted"])

        def worker():
            try:
                success, msg = test_fn(*args)
            except Exception as e:
                success, msg = False, str(e)
            color = "#86EFAC" if success else "#FCA5A5"
            prefix = "Bağlantı kuruldu. " if success else "Bağlanılamadı: "
            self.ui(result.configure, text=prefix + str(msg), text_color=color)
            self.ui(btn.configure, state="normal")

        threading.Thread(target=worker, daemon=True).start()

    def test_splunk(self, btn, result):
        self._run_connection_test(btn, result, test_splunk_connection, (
            self.entry_splunk_host.get().strip(), self.entry_splunk_port.get().strip(),
            self.entry_splunk_user.get().strip(), self.entry_splunk_pass.get().strip(),
            self.var_splunk_ssl.get()))

    def test_wazuh(self, btn, result):
        self._run_connection_test(btn, result, test_wazuh_connection, (
            self.entry_wazuh_host.get().strip(), self.entry_wazuh_port.get().strip(),
            self.entry_wazuh_user.get().strip(), self.entry_wazuh_pass.get().strip(),
            self.var_wazuh_ssl.get()))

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

        for key, label, tab in (("VIRUSTOTAL_DELAY_SECONDS", "VirusTotal sorgu aralığı", "Tehdit istihbaratı"),
                                ("ABUSEIPDB_DAILY_LIMIT", "AbuseIPDB günlük limit", "Tehdit istihbaratı"),
                                ("VIRUSTOTAL_DAILY_LIMIT", "VirusTotal günlük limit", "Tehdit istihbaratı")):
            if not new_cfg[key].isdigit():
                self.settings_tabs.set(tab)
                messagebox.showerror("Geçersiz değer", f"{label} 0 veya pozitif bir tam sayı olmalı.")
                return

        if new_cfg["VIRUSTOTAL_API_KEY"] and int(new_cfg["VIRUSTOTAL_DELAY_SECONDS"]) < 15:
            if not messagebox.askyesno(
                "Sorgu aralığı düşük",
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
        self.refresh_integration_status()
        self.save_result.configure(text=f"Ayarlar kaydedildi · {datetime.now():%H:%M}", text_color="#86EFAC")
        self.set_status("Hazır")

    def open_export_dialog(self):
        if not os.path.exists(REPORT_FILE):
            messagebox.showwarning("Rapor yok", "Dışa aktarılacak analiz verisi bulunamadı.")
            return

        df = pd.read_csv(REPORT_FILE)
        if df.empty:
            messagebox.showwarning("Boş rapor", "Rapor dosyası boş.")
            return

        file_types = [
            ("Özet metin raporu (*.txt)", "*.txt"),
            ("IoC tehdit listesi (*.json)", "*.json"),
            ("Ham CSV tablosu (*.csv)", "*.csv")
        ]

        save_path = filedialog.asksaveasfilename(
            title="Triyaj raporunu kaydet",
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

            self.set_status(f"Rapor kaydedildi: {Path(save_path).name}")
        except Exception as e:
            messagebox.showerror("Hata", f"Rapor dışa aktarılırken hata oluştu:\n{e}")

    # ---------------- ORTAK TRİYAJ AKIŞI ----------------
    def ui(self, func, *args, **kwargs):
        """Arka plan thread'inden arayüzü güvenli şekilde günceller (Tkinter thread-safe değildir)."""
        self.after(0, lambda: func(*args, **kwargs))

    def _set_buttons_state(self, state):
        for btn in (self.btn_run_splunk, self.btn_run_wazuh, self.btn_manual_ip):
            btn.configure(state=state)

    def _show_progress(self, text, fraction=None):
        self.progress_card.grid()
        self.progress_label.configure(text=text)
        if fraction is None:
            if self.progress_bar.cget("mode") != "indeterminate":
                self.progress_bar.configure(mode="indeterminate")
                self.progress_bar.start()
        else:
            if self.progress_bar.cget("mode") != "determinate":
                self.progress_bar.stop()
                self.progress_bar.configure(mode="determinate")
            self.progress_bar.set(fraction)

    def _hide_progress(self):
        self.progress_bar.stop()
        self.progress_bar.configure(mode="determinate")
        self.progress_bar.set(0)
        self.progress_card.grid_remove()
        self.btn_cancel.configure(state="normal", text="İptal")

    def cancel_triage(self):
        self.cancel_event.set()
        self.btn_cancel.configure(state="disabled", text="Durduruluyor")
        self.progress_label.configure(text="İptal ediliyor… sürmekte olan sorgu bitince duracak.")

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
            messagebox.showinfo("Meşgul", "Devam eden bir triyaj var, lütfen bitmesini bekleyin.")
            return

        abuse_key, vt_key = triage_core.get_api_keys()
        if not abuse_key and not vt_key:
            self.triage_lock.release()
            messagebox.showwarning(
                "API anahtarı yok",
                "AbuseIPDB veya VirusTotal API anahtarı girilmemiş.\n"
                "Ayarlar > Tehdit istihbaratı bölümünden en az birini girin."
            )
            self.show_page("settings")
            self.settings_tabs.set("Tehdit istihbaratı")
            return

        self.cancel_event.clear()
        self._set_buttons_state("disabled")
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
                self.ui(messagebox.showwarning, "Sonuç yok", f"{name} kaynağında analiz edilecek IP bulunamadı.")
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
                self.ui(messagebox.showwarning, "Sonuç yok", "IP'ler geçersiz veya özel (private) adres.")
            elif exhausted:
                reasons = "\n".join(f"• {triage_core.SERVICE_LABELS[s]}: {r}" for s, r in exhausted.items())
                self.ui(self.set_status, f"{name} tamamlandı (kota sınırı).")
                self.ui(messagebox.showwarning, "Kota sınırı",
                        f"Bazı servisler kota/istek sınırı nedeniyle atlandı:\n{reasons}\n\n"
                        f"{partial} IP eksik veya hiç sorgulanamadı. Bu sonuçlar cache'lenmedi; "
                        "kota yenilendiğinde tekrar taranabilir.")
            elif errors:
                self.ui(self.set_status, f"{name} tamamlandı ({errors} IP sorgulanamadı).")
                self.ui(messagebox.showwarning, "Eksik sonuç",
                        f"{errors} IP için istihbarat servislerinden yanıt alınamadı (ERROR).\n"
                        "API anahtarlarını ve kotanızı kontrol edin.")
            else:
                self.ui(self.set_status, f"{name} tamamlandı.")
        except Exception as e:
            self.ui(self.set_status, f"{name} hatası.")
            self.ui(messagebox.showerror, "Hata", f"{name} sırasında hata oluştu:\n{e}")
        finally:
            self.triage_lock.release()
            self.ui(self._hide_progress)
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
            self.manual_ip_entry.focus_set()
            return
        self.start_triage("Manuel analiz", lambda: [ip])


if __name__ == "__main__":
    app = SOARTriageApp()
    app.mainloop()

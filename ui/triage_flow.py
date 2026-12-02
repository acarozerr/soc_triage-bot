import math
import threading
import time

import main as triage_core
from notifier import notify_critical_threats
from splunk_collector import get_ips_from_splunk
from wazuh_collector import get_ips_from_wazuh
from config_manager import load_config
from ui.theme import QSIZE_MAX



class TriageMixin:
    """Triyaj akışı: ilerleme kartı, iptal, arka plan thread'i ve kaynak başlatıcıları."""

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

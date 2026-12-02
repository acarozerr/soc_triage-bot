import os
import sys
import time
import csv
import json
import ipaddress
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

from config_manager import load_config, CACHE_FILE, REPORT_FILE, DATA_DIR

BASE_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

FIELDNAMES = [
    "ip", "country", "isp", "abuse_score",
    "vt_malicious", "vt_suspicious", "decision", "source", "timestamp"
]

ABUSEIPDB = "abuseipdb"
VIRUSTOTAL = "virustotal"
SERVICE_LABELS = {ABUSEIPDB: "AbuseIPDB", VIRUSTOTAL: "VirusTotal"}

QUOTA_FILE = DATA_DIR / "quota.json"

# 429 alındığında Retry-After başlığı yoksa beklenecek süre (VT dakika sınırı)
RATE_LIMIT_WAIT_SECONDS = 60

# Önbellekteki sonuç bu süreden eskiyse IP yeniden sorgulanır (itibar zamanla değişir)
CACHE_TTL_HOURS = 24

# AbuseIPDB'nin dakika sınırı yok; IP'ler bu kadar paralel istekle önceden sorgulanır
ABUSE_WORKERS = 5

# Excel/LibreOffice bu karakterlerle başlayan hücreyi formül olarak çalıştırır
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value):
    """Dış kaynaklı metin formül gibi başlıyorsa başına ' ekler (CSV injection)."""
    return "'" + value if isinstance(value, str) and value.startswith(FORMULA_PREFIXES) else value


def _to_int(value, default, minimum=0):
    try:
        return max(minimum, int(str(value).strip()))
    except (TypeError, ValueError):
        return default


def get_api_keys():
    """Anahtarları önce uygulama ayarlarından, yoksa ortam değişkeni / .env'den alır."""
    cfg = load_config()
    abuse = cfg.get("ABUSEIPDB_API_KEY") or os.getenv("ABUSEIPDB_API_KEY", "")
    vt = cfg.get("VIRUSTOTAL_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY", "")
    return abuse, vt


def get_rate_settings(cfg=None):
    """Sorgu aralığı (sn) ve servis başına günlük limitler."""
    cfg = cfg or load_config()
    return {
        "delay": _to_int(cfg.get("VIRUSTOTAL_DELAY_SECONDS"), 15),
        "limits": {
            ABUSEIPDB: _to_int(cfg.get("ABUSEIPDB_DAILY_LIMIT"), 1000),
            VIRUSTOTAL: _to_int(cfg.get("VIRUSTOTAL_DAILY_LIMIT"), 500),
        },
    }


# ---------------- GÜNLÜK KOTA SAYACI ----------------
class QuotaTracker:
    """Servis başına gün içinde gönderilen istekleri sayar (her iki servis de UTC gece yarısı sıfırlanır)."""

    def __init__(self, limits, path=None):
        self.limits = limits
        self.path = Path(path or QUOTA_FILE)
        self.data = self._load()
        self._lock = threading.Lock()  # AbuseIPDB paralel sorgulanır

    @staticmethod
    def _today():
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            data = {}
        if data.get("date") != self._today():
            data = {"date": self._today()}
        return data

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=4)

    def used(self, service):
        if self.data.get("date") != self._today():  # gün değişti
            self.data = {"date": self._today()}
        return int(self.data.get(service, 0))

    def remaining(self, service):
        limit = self.limits.get(service, 0)
        return None if limit <= 0 else max(0, limit - self.used(service))  # 0 = sınırsız

    def available(self, service):
        remaining = self.remaining(service)
        return remaining is None or remaining > 0

    def record(self, service):
        with self._lock:
            self.data[service] = self.used(service) + 1
            self._save()


def get_quota_usage():
    """Arayüz için bugünkü kullanım: {servis: (kullanılan, limit)}."""
    rate = get_rate_settings()
    tracker = QuotaTracker(rate["limits"])
    return {s: (tracker.used(s), rate["limits"][s]) for s in (ABUSEIPDB, VIRUSTOTAL)}


# ---------------- CACHE ----------------
def load_cache():
    if CACHE_FILE.exists():
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return {}
    return {}


def save_cache(cache_data):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache_data, f, indent=4)


def is_valid_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not ip.is_private and not ip.is_loopback
    except ValueError:
        return False


class TriageCancelled(Exception):
    """Kullanıcı taramayı iptal etti."""


def _sleep(seconds, cancel=None, on_tick=None):
    """İptal edilebilir bekleme; on_tick(kalan_sn) arayüze geri sayım bildirir."""
    if cancel is None and on_tick is None:
        time.sleep(seconds)
        return
    remaining = seconds
    while remaining > 0:
        if cancel is not None and cancel.is_set():
            raise TriageCancelled()
        if on_tick:
            on_tick(remaining)
        step = min(0.25, remaining)
        time.sleep(step)
        remaining -= step
    if cancel is not None and cancel.is_set():
        raise TriageCancelled()


# ---------------- API SORGULARI ----------------
def _retry_after(response):
    try:
        return max(1, int(response.headers.get("Retry-After", "")))
    except (TypeError, ValueError):
        return RATE_LIMIT_WAIT_SECONDS


def check_abuseipdb(ip_address, api_key):
    """(veri | None, HTTP durum kodu | None, Retry-After sn) döndürür."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": api_key}
    params = {"ipAddress": ip_address, "maxAgeInDays": "90"}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code == 200:
            return response.json().get("data", {}), 200, None
        print(f" [!] AbuseIPDB HTTP {response.status_code}")
        return None, response.status_code, _retry_after(response)
    except requests.exceptions.RequestException as e:
        print(f" [!] AbuseIPDB Hatası: {e}")
        return None, None, None


def check_virustotal(ip_address, api_key):
    """(veri | None, HTTP durum kodu | None, Retry-After sn) döndürür."""
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    headers = {"x-apikey": api_key, "accept": "application/json"}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return stats, 200, None
        print(f" [!] VirusTotal HTTP {response.status_code}")
        return None, response.status_code, _retry_after(response)
    except requests.exceptions.RequestException as e:
        print(f" [!] VirusTotal Hatası: {e}")
        return None, None, None


CHECKERS = {ABUSEIPDB: check_abuseipdb, VIRUSTOTAL: check_virustotal}


def _query_service(service, ip, key, quota, exhausted, cancel=None, on_wait=None):
    """Kota ve 429 kontrolüyle tek bir servisi sorgular; veri ya da None döndürür."""
    if service in exhausted:
        return None
    if not quota.available(service):
        exhausted[service] = "günlük kota doldu"
        print(f" [!] {SERVICE_LABELS[service]} günlük kotası doldu, bu servis atlanıyor.")
        return None

    for attempt in range(2):
        quota.record(service)
        data, status, wait = CHECKERS[service](ip, key)
        if status != 429:
            return data
        if attempt == 0:
            print(f" [!] {SERVICE_LABELS[service]} istek sınırı (429), {wait} sn beklenip tekrar denenecek...")
            _sleep(wait, cancel, on_wait)

    # Bekledikten sonra da 429: büyük ihtimalle günlük kota sunucu tarafında doldu
    exhausted[service] = "servis istek sınırı (429)"
    print(f" [!] {SERVICE_LABELS[service]} tekrar 429 döndü, bu tarama boyunca atlanacak.")
    return None


# ---------------- TRİYAJ ----------------
def _cache_usable(record, services):
    """Kayıt şu an anahtarı olan tüm servisleri kapsıyor ve CACHE_TTL_HOURS'tan yeni mi?"""
    try:
        age = datetime.now() - datetime.strptime(record["timestamp"], "%Y-%m-%d %H:%M:%S")
    except (KeyError, TypeError, ValueError):
        return False
    # 'sources' alanı olmayan eski kayıtlar iki servisten de gelmiştir
    covers = set(services) <= set(record.get("sources", [ABUSEIPDB, VIRUSTOTAL]))
    return covers and age < timedelta(hours=CACHE_TTL_HOURS)


def triage_ips(ips, abuse_key=None, vt_key=None, output_csv=REPORT_FILE,
               delay_seconds=None, quota=None, summary=None, progress=None, cancel=None):
    """
    IP listesini triyajlar, raporu output_csv'ye yazar ve sonuç listesini döndürür.
    delay_seconds: iki canlı sorgu arasındaki en kısa süre (None = ayarlardan)
    summary: verilirse doldurulur -> {"exhausted": {servis: neden}, "api_queries": n,
             "cache_hits": n, "cancelled": bool}
    progress: progress(done, total, ip, phase, wait_seconds); phase "query" | "wait" | "done"
    cancel: threading.Event; set edilince tarama durur, o ana kadarki sonuçlar yazılır.
    """
    if abuse_key is None or vt_key is None:
        cfg_abuse, cfg_vt = get_api_keys()
        abuse_key = cfg_abuse if abuse_key is None else abuse_key
        vt_key = cfg_vt if vt_key is None else vt_key

    rate = get_rate_settings()
    delay = rate["delay"] if delay_seconds is None else delay_seconds
    quota = quota or QuotaTracker(rate["limits"])

    keys = {ABUSEIPDB: abuse_key, VIRUSTOTAL: vt_key}
    services = [s for s, k in keys.items() if k]  # anahtarı girilmiş servisler

    unique_ips = list(dict.fromkeys(ip.strip() for ip in ips if ip.strip()))
    print(f"[*] Toplam: {len(ips)} -> Benzersiz IP sayısı: {len(unique_ips)}")

    cache = load_cache()
    results = []
    exhausted = {}
    api_queries = cache_hits = 0
    last_vt_call = None
    cancelled = False
    total = len(unique_ips)

    def report(done, ip, phase, wait=0):
        if progress:
            progress(done, total, ip, phase, wait)

    def needs_lookup(ip):
        return is_valid_ip(ip) and not (ip in cache and _cache_usable(cache[ip], services))

    def prefetch_abuse(ip):
        if cancel is not None and cancel.is_set():
            return None
        report(0, ip, "query")
        try:
            return _query_service(ABUSEIPDB, ip, abuse_key, quota, exhausted, cancel)
        except TriageCancelled:
            return None

    # Yavaş olan VT'dir (dakika sınırı); AbuseIPDB sonuçları en baştan paralel çekilir
    prefetched = {}
    if ABUSEIPDB in services:
        todo = [ip for ip in unique_ips if needs_lookup(ip)]
        with ThreadPoolExecutor(max_workers=ABUSE_WORKERS) as pool:
            prefetched = dict(zip(todo, pool.map(prefetch_abuse, todo)))

    for idx, ip in enumerate(unique_ips, 1):
        if cancel is not None and cancel.is_set():
            cancelled = True
            break
        report(idx - 1, ip, "query")
        on_wait = None
        if progress:
            on_wait = lambda remaining, _i=idx, _ip=ip: report(_i - 1, _ip, "wait", remaining)  # noqa: E731

        if not is_valid_ip(ip):
            print(f"[{idx}/{len(unique_ips)}] {ip} -> Geçersiz veya Özel IP (Private/RFC1918). Atlanıyor.")
            continue

        if not needs_lookup(ip):
            print(f"[{idx}/{len(unique_ips)}] {ip} -> [CACHE HIT] Diskten okundu, kota harcanmadı.")
            data = dict(cache[ip])
            data["source"] = "CACHE"
            results.append(data)
            cache_hits += 1
            continue

        # Kotası dolan servisleri beklemeden önce ele (boşuna beklenmesin)
        for s in services:
            if s not in exhausted and not quota.available(s):
                exhausted[s] = "günlük kota doldu"
                print(f" [!] {SERVICE_LABELS[s]} günlük kotası doldu, bu servis atlanıyor.")

        answers = {ABUSEIPDB: prefetched.get(ip)} if ip in prefetched else {}
        active = [s for s in services if s not in exhausted and s != ABUSEIPDB]
        if active:
            # Dakika sınırı yalnızca VirusTotal'da var (ücretsiz: 4/dk); AbuseIPDB beklemez.
            # Aralık, önceki VT sorgusunun başlangıcından ölçülür.
            try:
                if VIRUSTOTAL in active:
                    if last_vt_call is not None and delay > 0:
                        wait = delay - (time.monotonic() - last_vt_call)
                        if wait > 0:
                            _sleep(wait, cancel, on_wait)
                    last_vt_call = time.monotonic()
                print(f"[{idx}/{len(unique_ips)}] {ip} -> [API SORGUSU] Canlı veri çekiliyor...")
                report(idx - 1, ip, "query")
                answers.update({s: _query_service(s, ip, keys[s], quota, exhausted, cancel, on_wait)
                                for s in active})
            except TriageCancelled:
                cancelled = True
                break
        if answers:
            api_queries += 1
        else:
            print(f"[{idx}/{len(unique_ips)}] {ip} -> Kullanılabilir servis yok (kota/anahtar), sorgulanmadı.")

        abuse_data = answers.get(ABUSEIPDB)
        vt_stats = answers.get(VIRUSTOTAL)

        abuse_score = abuse_data.get("abuseConfidenceScore", 0) if abuse_data else 0
        country = abuse_data.get("countryCode", "Unknown") if abuse_data else "Unknown"
        isp = abuse_data.get("isp", "Unknown") if abuse_data else "Unknown"

        vt_malicious = vt_stats.get("malicious", 0) if vt_stats else 0
        vt_suspicious = vt_stats.get("suspicious", 0) if vt_stats else 0

        answered = [s for s, v in answers.items() if v is not None]
        complete = bool(services) and set(answered) == set(services)

        if abuse_data is None and vt_stats is None:
            # Hiçbir kaynaktan veri alınamadı: "temiz" demek yanlış olur
            decision = "ERROR"
        elif abuse_score >= 50 or vt_malicious >= 3:
            decision = "CRITICAL"
        elif abuse_score > 0 or vt_malicious > 0 or vt_suspicious > 0:
            decision = "SUSPICIOUS"
        elif not complete:
            # Bir servis cevap vermedi: doğrulanmamış IP'ye "temiz" denmez
            decision = "ERROR"
        else:
            decision = "CLEAN"
        ip_record = {
            "ip": ip,
            "country": country,
            "isp": isp,
            "abuse_score": abuse_score,
            "vt_malicious": vt_malicious,
            "vt_suspicious": vt_suspicious,
            "decision": decision,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "sources": answered,
        }

        if complete:
            # Yalnızca anahtarı girilmiş tüm servisler yanıt verdiyse cache'le;
            # aksi halde eksik/hatalı sonuç kalıcı hale gelir.
            cache[ip] = ip_record
            save_cache(cache)

        ip_record_for_csv = dict(ip_record)
        ip_record_for_csv["source"] = "API" if complete else "API (EKSİK)"
        results.append(ip_record_for_csv)

        print(f"    └─ Karar: {decision} | Abuse: %{abuse_score} | VT: {vt_malicious} motor")

    report(total if not cancelled else idx - 1, "", "done")
    if cancelled:
        print("[!] Tarama kullanıcı tarafından iptal edildi; o ana kadarki sonuçlar kaydediliyor.")

    Path(output_csv).parent.mkdir(parents=True, exist_ok=True)
    with open(output_csv, mode="w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=FIELDNAMES, extrasaction="ignore")
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in r.items()} for r in results)

    if summary is not None:
        summary.update({"exhausted": dict(exhausted), "api_queries": api_queries,
                        "cache_hits": cache_hits, "cancelled": cancelled})
    for service, reason in exhausted.items():
        print(f"[!] {SERVICE_LABELS[service]}: {reason}")

    print(f"\n[+] Triyaj tamamlandı! Rapor: {output_csv}")
    return results


def process_ip_list(input_file="ips.txt", output_csv=REPORT_FILE):
    """Komut satırı kullanımı: dosyadaki IP'leri triyajlar."""
    if not os.path.exists(input_file):
        print(f"[-] '{input_file}' dosyası bulunamadı!")
        return []

    with open(input_file, "r", encoding="utf-8") as f:
        raw_ips = [line.strip() for line in f if line.strip()]

    return triage_ips(raw_ips, output_csv=output_csv)


if __name__ == "__main__":
    process_ip_list(sys.argv[1] if len(sys.argv) > 1 else "ips.txt")

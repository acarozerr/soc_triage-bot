import os
import sys
import time
import csv
import json
import ipaddress
from pathlib import Path

import requests
from dotenv import load_dotenv

from config_manager import load_config, CACHE_FILE, REPORT_FILE, DATA_DIR

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

FIELDNAMES = [
    "ip", "country", "isp", "abuse_score",
    "vt_malicious", "vt_suspicious", "decision", "source", "timestamp"
]

# Ücretsiz VirusTotal kotası dakikada 4 istek
API_DELAY_SECONDS = 15


def get_api_keys():
    """Anahtarları önce uygulama ayarlarından, yoksa ortam değişkeni / .env'den alır."""
    cfg = load_config()
    abuse = cfg.get("ABUSEIPDB_API_KEY") or os.getenv("ABUSEIPDB_API_KEY", "")
    vt = cfg.get("VIRUSTOTAL_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY", "")
    return abuse, vt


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


def check_abuseipdb(ip_address, api_key):
    if not api_key:
        print(" [!] AbuseIPDB API anahtarı girilmemiş")
        return None

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": api_key
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": "90"
    }

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code == 200:
            return response.json().get("data", {})
        print(f" [!] AbuseIPDB HTTP {response.status_code}")
        return None
    except requests.exceptions.RequestException as e:
        print(f" [!] AbuseIPDB Hatası: {e}")
        return None


def check_virustotal(ip_address, api_key):
    if not api_key:
        print(" [!] VirusTotal API anahtarı girilmemiş")
        return None

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    headers = {
        "x-apikey": api_key,
        "accept": "application/json"
    }

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            return response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        print(f" [!] VirusTotal HTTP {response.status_code}")
        return None
    except requests.exceptions.RequestException as e:
        print(f" [!] VirusTotal Hatası: {e}")
        return None


def triage_ips(ips, abuse_key=None, vt_key=None, output_csv=REPORT_FILE):
    """IP listesini triyajlar, raporu output_csv'ye yazar ve sonuç listesini döndürür."""
    if abuse_key is None or vt_key is None:
        cfg_abuse, cfg_vt = get_api_keys()
        abuse_key = cfg_abuse if abuse_key is None else abuse_key
        vt_key = cfg_vt if vt_key is None else vt_key

    unique_ips = list(dict.fromkeys(ip.strip() for ip in ips if ip.strip()))
    print(f"[*] Toplam: {len(ips)} -> Benzersiz IP sayısı: {len(unique_ips)}")

    cache = load_cache()
    results = []

    for idx, ip in enumerate(unique_ips, 1):
        if not is_valid_ip(ip):
            print(f"[{idx}/{len(unique_ips)}] {ip} -> Geçersiz veya Özel IP (Private/RFC1918). Atlanıyor.")
            continue

        if ip in cache:
            print(f"[{idx}/{len(unique_ips)}] {ip} -> [CACHE HIT] Diskten okundu, kota harcanmadı.")
            data = dict(cache[ip])
            data["source"] = "CACHE"
            results.append(data)
            continue

        print(f"[{idx}/{len(unique_ips)}] {ip} -> [API SORGUSU] Canlı veri çekiliyor...")
        abuse_data = check_abuseipdb(ip, abuse_key)
        vt_stats = check_virustotal(ip, vt_key)

        abuse_score = abuse_data.get("abuseConfidenceScore", 0) if abuse_data else 0
        country = abuse_data.get("countryCode", "Unknown") if abuse_data else "Unknown"
        isp = abuse_data.get("isp", "Unknown") if abuse_data else "Unknown"

        vt_malicious = vt_stats.get("malicious", 0) if vt_stats else 0
        vt_suspicious = vt_stats.get("suspicious", 0) if vt_stats else 0

        if abuse_data is None and vt_stats is None:
            # Hiçbir kaynaktan veri alınamadı: "temiz" demek yanlış olur
            decision = "ERROR"
        elif abuse_score >= 50 or vt_malicious >= 3:
            decision = "CRITICAL"
        elif abuse_score > 0 or vt_malicious > 0 or vt_suspicious > 0:
            decision = "SUSPICIOUS"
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
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }

        complete = abuse_data is not None and vt_stats is not None
        if complete:
            # Yalnızca iki kaynaktan da başarılı yanıt geldiyse cache'le;
            # aksi halde hatalı sonuç kalıcı hale gelir.
            cache[ip] = ip_record
            save_cache(cache)

        ip_record_for_csv = dict(ip_record)
        ip_record_for_csv["source"] = "API" if complete else "API (EKSİK)"
        results.append(ip_record_for_csv)

        print(f"    └─ Karar: {decision} | Abuse: %{abuse_score} | VT: {vt_malicious} motor")

        if idx < len(unique_ips):
            time.sleep(API_DELAY_SECONDS)

    Path(output_csv).parent.mkdir(parents=True, exist_ok=True)
    with open(output_csv, mode="w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(results)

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

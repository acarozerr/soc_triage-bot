import os
import re
import sys
import json
from pathlib import Path
import splunklib.client as client
from dotenv import load_dotenv
from config_manager import DATA_DIR

BASE_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent

# Splunk index adları: harf, rakam, alt çizgi, tire (SPL enjeksiyonunu önler)
INDEX_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}\Z")

def validate_index_name(index_name):
    if not index_name or not INDEX_NAME_RE.match(index_name):
        raise ValueError(f"Geçersiz Splunk index adı: {index_name!r}")
    return index_name

def get_splunk_service(host=None, port=None, username=None, password=None, verify_ssl=True):
    """Splunk REST API bağlantı objesini üretir."""
    load_dotenv(BASE_DIR / ".env", override=True)
    
    h = host or os.getenv("SPLUNK_HOST", "localhost")
    p = int(port or os.getenv("SPLUNK_PORT", 8089))
    u = username or os.getenv("SPLUNK_USERNAME", "admin")
    pwd = password or os.getenv("SPLUNK_PASSWORD", "")
    
    return client.connect(host=h, port=p, username=u, password=pwd, autologin=True, verify=bool(verify_ssl))

def test_splunk_connection(host=None, port=None, username=None, password=None, verify_ssl=True):
    """Masaüstü arayüzünden veya ayarlardan girilen bağlantıyı canlı test eder."""
    try:
        service = get_splunk_service(host, port, username, password, verify_ssl)
        version = service.splunk_version
        return True, f"Bağlantı Başarılı! (Splunk v{version})"
    except Exception as e:
        return False, str(e)

def get_ips_from_splunk(index_name="main", lookback_hours=24, host=None, port=None, username=None, password=None, verify_ssl=True):
    """Splunk REST API üzerinden belirtilen index'teki benzersiz IP'leri çeker.
    Hata durumunda RuntimeError fırlatır (boş liste "IP yok" anlamına gelir)."""
    try:
        validate_index_name(index_name)
        try:
            hours = int(str(lookback_hours).strip())
        except (TypeError, ValueError):
            raise ValueError(f"Geçersiz zaman aralığı: {lookback_hours!r}") from None
        if hours < 0:
            raise ValueError(f"Geçersiz zaman aralığı: {lookback_hours!r}")
        earliest = "0" if hours == 0 else f"-{hours}h"
        service = get_splunk_service(host, port, username, password, verify_ssl)
    except Exception as e:
        # Boş liste "IP yok" anlamına gelir; hatayı arayüze ilet
        raise RuntimeError(f"Splunk bağlantı hatası: {e}") from e

    search_query = rf'''
    search index={index_name} earliest={earliest}
    | rex max_match=0 "(?<extracted_ip>\b(?:[0-9]{{1,3}}\.){{3}}[0-9]{{1,3}}\b)"
    | mvexpand extracted_ip
    | dedup extracted_ip
    | table extracted_ip
    '''

    try:
        job = service.jobs.create(search_query, exec_mode="blocking")
        # count=0: tüm sonuçlar (varsayılan 100 satırda keser)
        result_stream = job.results(output_mode="json", count=0)
        raw_content = result_stream.read().decode("utf-8")
        
        ip_list = []
        if raw_content:
            parsed_json = json.loads(raw_content)
            rows = parsed_json.get("results", [])
            for row in rows:
                val = row.get("extracted_ip")
                if isinstance(val, list):
                    ip_list.extend(val)
                elif val:
                    ip_list.append(val)

        return list(set([ip.strip() for ip in ip_list if ip.strip()]))
    except Exception as e:
        raise RuntimeError(f"Splunk sorgu hatası: {e}") from e

def save_ips_to_file(ips, filename="ips.txt"):
    """IP listesini dosyaya kaydeder."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    target_path = DATA_DIR / filename
    with open(target_path, "w", encoding="utf-8") as f:
        for ip in ips:
            f.write(f"{ip}\n")
    print(f"[+] {len(ips)} adet IP kaydedildi -> {target_path}")

if __name__ == "__main__":
    success, msg = test_splunk_connection()
    print("[*] Splunk Test Sonucu:", msg)
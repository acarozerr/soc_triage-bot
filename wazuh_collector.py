"""
Wazuh alarmlarından IP toplama.

Wazuh 4.x'te alarmlar Manager API'de (55000) değil, Wazuh Indexer'da (OpenSearch, genelde 9200)
`wazuh-alerts-*` index'lerinde tutulur. Bu modül doğrudan Indexer'ı sorgular.
"""
import sys
import warnings
from pathlib import Path

import requests
import urllib3

BASE_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent

ALERTS_INDEX = "wazuh-alerts-*"
IP_FIELDS = ("data.srcip", "data.dstip")
MAX_BUCKETS = 10000  # alan başına en fazla benzersiz IP
MANAGER_API_PORT = "55000"


class WazuhError(Exception):
    """Kullanıcıya gösterilecek, anlaşılır Wazuh hatası."""


def _request(method, url, verify_ssl, **kwargs):
    """TLS doğrulaması kapalıysa uyarıyı yalnızca bu istek için susturur."""
    if verify_ssl:
        return requests.request(method, url, verify=True, **kwargs)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
        return requests.request(method, url, verify=False, **kwargs)


def _call(method, host, port, path, username, password, verify_ssl, **kwargs):
    """Indexer'a istek atar; ağ/kimlik hatalarını anlaşılır WazuhError'a çevirir."""
    if not host:
        raise WazuhError("Wazuh Indexer adresi girilmemiş.")
    url = f"https://{host}:{port}{path}"
    try:
        res = _request(method, url, verify_ssl, auth=(username, password), timeout=20, **kwargs)
    except requests.exceptions.SSLError:
        raise WazuhError(
            "SSL sertifikası doğrulanamadı. Self-signed sertifika kullanıyorsanız "
            "'SSL sertifikasını doğrula' kutusunu kapatın."
        )
    except requests.exceptions.RequestException as e:
        hint = ""
        if str(port) == MANAGER_API_PORT:
            hint = ("\n\n55000 Wazuh Manager API portudur. Alarmlar Wazuh Indexer'da tutulur; "
                    "Indexer portunu (genelde 9200) girin.")
        raise WazuhError(f"Wazuh Indexer'a bağlanılamadı: {e}{hint}")

    if res.status_code == 401:
        raise WazuhError("Kimlik doğrulama başarısız (401). Indexer kullanıcı adı/şifresini kontrol edin.")
    if res.status_code == 403:
        raise WazuhError(f"Yetki yok (403). Kullanıcının '{ALERTS_INDEX}' index'lerini okuma yetkisi olmalı.")
    return res


def test_wazuh_connection(host, port, username, password, verify_ssl=True):
    """Indexer bağlantısını, kimlik bilgilerini ve alarm index'ine erişimi test eder."""
    try:
        res = _call("GET", host, port, "/", username, password, verify_ssl)
        if res.status_code != 200:
            return False, f"Beklenmeyen yanıt (HTTP {res.status_code}): {res.text[:200]}"
        try:
            version = res.json().get("version", {}).get("number", "Bilinmiyor")
        except ValueError:
            return False, ("Yanıt bir Wazuh Indexer'a ait değil. "
                           "Indexer adresini ve portunu (genelde 9200) kontrol edin.")

        cnt = _call("GET", host, port, f"/{ALERTS_INDEX}/_count", username, password, verify_ssl)
        if cnt.status_code == 200:
            total = cnt.json().get("count", 0)
            return True, f"Bağlantı Başarılı! (Wazuh Indexer v{version}, {total} alarm)"
        return True, (f"Indexer'a bağlanıldı (v{version}) fakat '{ALERTS_INDEX}' okunamadı "
                      f"(HTTP {cnt.status_code}).")
    except WazuhError as e:
        return False, str(e)


def _build_query(min_level, lookback_hours, use_aggs=True):
    query = {
        "bool": {
            "filter": [
                {"range": {"rule.level": {"gte": min_level}}},
                {"range": {"timestamp": {"gte": f"now-{lookback_hours}h"}}},
            ]
        }
    }
    if use_aggs:
        return {
            "size": 0,
            "query": query,
            "aggs": {f: {"terms": {"field": f, "size": MAX_BUCKETS}} for f in IP_FIELDS},
        }
    # Alanlar keyword olarak eşlenmemişse: belgeleri çekip IP'leri istemcide topla
    return {"size": MAX_BUCKETS, "query": query, "_source": list(IP_FIELDS)}


def _ips_from_source(hit_source):
    data = hit_source.get("data", {}) or {}
    return [data.get("srcip"), data.get("dstip")]


def get_ips_from_wazuh(host, port, username, password, min_level=3, lookback_hours=24, verify_ssl=True):
    """
    Wazuh Indexer'daki alarmlardan benzersiz kaynak/hedef IP adreslerini döndürür.
    min_level: Minimum kural seviyesi (ör. 3 ve üzeri)
    lookback_hours: Kaç saat geriye bakılacağı
    Hata durumunda WazuhError fırlatır (boş liste "IP yok" anlamına gelir).
    """
    try:
        min_level = int(min_level)
        lookback_hours = int(lookback_hours)
        if lookback_hours <= 0:
            raise ValueError
    except (TypeError, ValueError):
        raise WazuhError("Min kural seviyesi ve zaman aralığı pozitif tam sayı olmalı.")

    path = f"/{ALERTS_INDEX}/_search"
    res = _call("POST", host, port, path, username, password, verify_ssl,
                json=_build_query(min_level, lookback_hours, use_aggs=True))

    raw_ips = []
    if res.status_code == 200:
        aggs = res.json().get("aggregations", {})
        for field in IP_FIELDS:
            agg = aggs.get(field, {})
            raw_ips.extend(b.get("key") for b in agg.get("buckets", []))
            if agg.get("sum_other_doc_count"):
                print(f"[!] {field}: {MAX_BUCKETS} benzersiz IP sınırı aşıldı, bir kısmı atlandı.")
    elif res.status_code == 400:
        # Ör. IP alanı 'text' olarak eşlenmiş -> terms aggregation desteklenmez
        res = _call("POST", host, port, path, username, password, verify_ssl,
                    json=_build_query(min_level, lookback_hours, use_aggs=False))
        if res.status_code != 200:
            raise WazuhError(f"Alarm sorgusu başarısız (HTTP {res.status_code}): {res.text[:200]}")
        for hit in res.json().get("hits", {}).get("hits", []):
            raw_ips.extend(_ips_from_source(hit.get("_source", {})))
    elif res.status_code == 404:
        raise WazuhError(f"'{ALERTS_INDEX}' index'i bulunamadı. Adresin Wazuh Indexer olduğundan emin olun.")
    else:
        raise WazuhError(f"Alarm sorgusu başarısız (HTTP {res.status_code}): {res.text[:200]}")

    ips = set()
    for ip in raw_ips:
        if ip and isinstance(ip, str):
            clean_ip = ip.strip()
            if clean_ip and not clean_ip.startswith("127."):
                ips.add(clean_ip)
    return sorted(ips)


if __name__ == "__main__":
    print("[*] Wazuh modülü hazır.")

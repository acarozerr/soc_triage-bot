import json
import os
from pathlib import Path

try:
    import keyring
    from keyring.errors import KeyringError
except ImportError:  # keyring kurulu değilse dosyaya düşülür
    keyring = None
    KeyringError = Exception

CONFIG_DIR = Path.home() / ".soar_triage"
CONFIG_FILE = CONFIG_DIR / "config.json"

# Çalışma verileri (cache, rapor) her zaman bu klasörde tutulur.
# Böylece uygulama hangi klasörden başlatılırsa başlatılsın aynı dosyalar kullanılır.
DATA_DIR = CONFIG_DIR
CACHE_FILE = DATA_DIR / "cache.json"
REPORT_FILE = DATA_DIR / "triage_report.csv"

KEYRING_SERVICE = "soc-soar-triage"

# Bu alanlar config.json'a düz metin yazılmaz; işletim sisteminin anahtar kasasında
# (Windows Credential Manager / macOS Keychain) saklanır.
SECRET_KEYS = (
    "SPLUNK_PASSWORD",
    "WAZUH_PASSWORD",
    "ABUSEIPDB_API_KEY",
    "VIRUSTOTAL_API_KEY",
)

DEFAULT_CONFIG = {
    # Splunk
    "SPLUNK_HOST": "",
    "SPLUNK_PORT": "8089",
    "SPLUNK_USERNAME": "admin",
    "SPLUNK_PASSWORD": "",
    "SPLUNK_INDEX": "",
    "SPLUNK_VERIFY_SSL": True,
    "SPLUNK_LOOKBACK_HOURS": "24",  # 0 = tüm zamanlar
    # Wazuh Indexer (OpenSearch) - alarmlar burada tutulur
    "WAZUH_HOST": "",
    "WAZUH_PORT": "9200",
    "WAZUH_USERNAME": "admin",
    "WAZUH_PASSWORD": "",
    "WAZUH_MIN_LEVEL": "3",
    "WAZUH_LOOKBACK_HOURS": "24",
    "WAZUH_VERIFY_SSL": True,
    # Threat Intel
    "ABUSEIPDB_API_KEY": "",
    "VIRUSTOTAL_API_KEY": "",
    # Sorgu hızı / kota (ücretsiz plan varsayılanları; 0 = sınırsız / beklemesiz).
    # Aralık yalnızca VirusTotal sorgularına uygulanır (ücretsiz: dakikada 4 istek).
    "VIRUSTOTAL_DELAY_SECONDS": "15",
    "ABUSEIPDB_DAILY_LIMIT": "1000",
    "VIRUSTOTAL_DAILY_LIMIT": "500",
}


def _ensure_dir():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(CONFIG_DIR, 0o700)


def keyring_available():
    if keyring is None:
        return False
    try:
        backend = keyring.get_keyring()
        # "fail" backend'i gerçek bir kasa değildir
        return "fail" not in type(backend).__module__
    except Exception:
        return False


def _get_secret(name):
    try:
        return keyring.get_password(KEYRING_SERVICE, name) or ""
    except KeyringError:
        return ""


def _set_secret(name, value):
    if value:
        keyring.set_password(KEYRING_SERVICE, name, value)
    else:
        try:
            keyring.delete_password(KEYRING_SERVICE, name)
        except KeyringError:
            pass  # zaten yok


def _write_file(data):
    _ensure_dir()
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)
    if os.name == "posix":
        os.chmod(CONFIG_FILE, 0o600)


def load_config():
    _ensure_dir()

    data = {}
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            data = {}

    cfg = DEFAULT_CONFIG.copy()
    cfg.update(data)

    # Eski sürümler Wazuh Manager API'yi (55000 / wazuh-wui) kullanıyordu;
    # alarmlar Indexer'da olduğu için varsayılan Indexer değerlerine geç.
    if str(cfg.get("WAZUH_PORT")) == "55000":
        cfg["WAZUH_PORT"] = DEFAULT_CONFIG["WAZUH_PORT"]
    if cfg.get("WAZUH_USERNAME") == "wazuh-wui":
        cfg["WAZUH_USERNAME"] = DEFAULT_CONFIG["WAZUH_USERNAME"]

    if keyring_available():
        # Eski sürümlerden kalan düz metin sırları kasaya taşı ve dosyadan sil
        migrated = False
        for name in SECRET_KEYS:
            plain = data.get(name)
            if plain:
                _set_secret(name, plain)
                migrated = True
        if migrated:
            _write_file({k: v for k, v in cfg.items() if k not in SECRET_KEYS})

        for name in SECRET_KEYS:
            cfg[name] = _get_secret(name)

    return cfg


def save_config(cfg_dict):
    cfg = DEFAULT_CONFIG.copy()
    cfg.update(cfg_dict)

    if keyring_available():
        for name in SECRET_KEYS:
            _set_secret(name, cfg.get(name, ""))
        _write_file({k: v for k, v in cfg.items() if k not in SECRET_KEYS})
    else:
        # Kasa yoksa (ör. masaüstü oturumu olmayan Linux) dosyaya yazılır;
        # POSIX'te dosya izni yalnızca kullanıcıya açıktır.
        _write_file(cfg)


def is_configured():
    cfg = load_config()
    # Splunk VEYA Wazuh'tan en az birinin sunucu ve şifre bilgisi girilmiş olmalı
    splunk_ready = bool(cfg.get("SPLUNK_HOST") and cfg.get("SPLUNK_PASSWORD"))
    wazuh_ready = bool(cfg.get("WAZUH_HOST") and cfg.get("WAZUH_PASSWORD"))
    return splunk_ready or wazuh_ready

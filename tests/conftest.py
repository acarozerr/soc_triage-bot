"""Test izolasyonu: gerçek ~/.soar_triage, anahtar kasası ve ağ kullanılmaz."""
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import keyring  # noqa: E402
import pytest  # noqa: E402
import requests  # noqa: E402
from keyring.backend import KeyringBackend  # noqa: E402
from keyring.errors import PasswordDeleteError  # noqa: E402

import config_manager  # noqa: E402
import main  # noqa: E402
import splunk_collector  # noqa: E402


class FakeKeyring(KeyringBackend):
    """Bellekte tutulan sahte anahtar kasası."""
    priority = 1

    def __init__(self):
        super().__init__()
        self.store = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        if self.store.pop((service, username), None) is None:
            raise PasswordDeleteError("yok")


class Resp:
    """Sahte yanıt (payload yoksa json() hata verir)."""
    text = ""

    def __init__(self, status=200, payload=None, headers=None):
        self.status_code, self._payload, self.headers = status, payload, headers or {}

    def json(self):
        if self._payload is None:
            raise ValueError("json değil")
        return self._payload


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    data = tmp_path / "soar"
    paths = {"DATA_DIR": data, "CACHE_FILE": data / "cache.json", "REPORT_FILE": data / "triage_report.csv"}
    for mod in (config_manager, main):
        for name, value in paths.items():
            monkeypatch.setattr(mod, name, value)
    monkeypatch.setattr(config_manager, "CONFIG_DIR", data)
    monkeypatch.setattr(config_manager, "CONFIG_FILE", data / "config.json")
    monkeypatch.setattr(config_manager, "KEYRING_SERVICE", "soc-soar-triage-test")
    monkeypatch.setattr(main, "QUOTA_FILE", data / "quota.json")
    monkeypatch.setattr(splunk_collector, "DATA_DIR", data)
    for name in ("ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    def blocked(*args, **kwargs):
        raise AssertionError(f"Testte gerçek ağ çağrısı yapıldı: {args[:2]}")
    for target, name in ((requests, "get"), (requests, "request"), (requests.Session, "request")):
        monkeypatch.setattr(target, name, blocked)


@pytest.fixture(autouse=True)
def fake_keyring():
    previous = keyring.get_keyring()
    fake = FakeKeyring()
    keyring.set_keyring(fake)
    yield fake
    keyring.set_keyring(previous)

import json

import keyring
import pytest
from keyring.backends import fail

import config_manager as cm

SERVICE = "soc-soar-triage-test"
SECRETS = {"SPLUNK_PASSWORD": "s3cret", "ABUSEIPDB_API_KEY": "abuse-key"}


def read_file():
    return json.loads(cm.CONFIG_FILE.read_text(encoding="utf-8"))


def write_file(data):
    cm.CONFIG_DIR.mkdir(parents=True)
    cm.CONFIG_FILE.write_text(json.dumps(data), encoding="utf-8")


def test_save_puts_secrets_in_keyring_not_file_and_load_merges(fake_keyring):
    cm.save_config({"SPLUNK_HOST": "h", **SECRETS})
    on_disk = read_file()
    assert on_disk["SPLUNK_HOST"] == "h" and not set(cm.SECRET_KEYS) & set(on_disk)
    assert "s3cret" not in cm.CONFIG_FILE.read_text(encoding="utf-8")
    assert fake_keyring.store[(SERVICE, "SPLUNK_PASSWORD")] == "s3cret"
    cfg = cm.load_config()
    assert cfg["SPLUNK_HOST"] == "h" and cfg["ABUSEIPDB_API_KEY"] == "abuse-key"
    assert cfg["SPLUNK_PORT"] == cm.DEFAULT_CONFIG["SPLUNK_PORT"] and cfg["VIRUSTOTAL_API_KEY"] == ""


def test_plaintext_secrets_are_migrated_to_keyring(fake_keyring):
    write_file({"SPLUNK_HOST": "old", **SECRETS})
    assert cm.load_config()["SPLUNK_PASSWORD"] == "s3cret"
    assert fake_keyring.store[(SERVICE, "ABUSEIPDB_API_KEY")] == "abuse-key"
    on_disk = read_file()
    assert on_disk["SPLUNK_HOST"] == "old" and not set(cm.SECRET_KEYS) & set(on_disk)


def test_without_keyring_secrets_fall_back_to_file(fake_keyring):
    keyring.set_keyring(fail.Keyring())
    assert cm.keyring_available() is False
    cm.save_config(SECRETS)
    assert read_file()["SPLUNK_PASSWORD"] == "s3cret" and fake_keyring.store == {}
    assert cm.load_config()["ABUSEIPDB_API_KEY"] == "abuse-key"


@pytest.mark.parametrize("raw,expected", [
    ({"WAZUH_PORT": "55000", "WAZUH_USERNAME": "wazuh-wui"}, {"WAZUH_PORT": "9200", "WAZUH_USERNAME": "admin"}),
    ({"WAZUH_PORT": 55000}, {"WAZUH_PORT": "9200"}),
    ({"WAZUH_PORT": "9201", "WAZUH_USERNAME": "analyst"}, {"WAZUH_PORT": "9201", "WAZUH_USERNAME": "analyst"}),
])
def test_wazuh_legacy_values_are_migrated(raw, expected):
    write_file(raw)
    cfg = cm.load_config()
    assert {k: cfg[k] for k in expected} == expected


import io
import json

import pytest

import splunk_collector as sc


class FakeService:
    splunk_version = "9.1.0"

    def __init__(self, payload):
        self.payload, self.queries, self.result_kwargs, self.jobs = payload, [], None, self

    def create(self, query, **kwargs):
        self.queries.append(query)
        return self

    def results(self, **kwargs):
        self.result_kwargs = kwargs
        if isinstance(self.payload, Exception):
            raise self.payload
        return io.BytesIO(self.payload.encode("utf-8"))


@pytest.fixture
def service(monkeypatch):
    svc = FakeService(json.dumps({"results": []}))
    monkeypatch.setattr(sc, "get_splunk_service", lambda *a, **k: svc)
    return svc


@pytest.mark.parametrize("name", ["", None, "main | delete", 'x" OR index=*', "a b", "main\n", "-lead", "a" * 81])
def test_validate_index_rejects(name):
    with pytest.raises(ValueError):
        sc.validate_index_name(name)


@pytest.mark.parametrize("bad", ["main | delete", "main\n"])
def test_injection_never_reaches_splunk(service, bad):
    with pytest.raises(RuntimeError):
        sc.get_ips_from_splunk(bad)
    assert service.queries == []


@pytest.mark.parametrize("hours,expected", [(24, "earliest=-24h"), (0, "earliest=0"), (" 6 ", "earliest=-6h")])
def test_query_time_window_and_count_zero(service, hours, expected):
    sc.get_ips_from_splunk("wazuh", lookback_hours=hours)
    assert "index=wazuh" in service.queries[0] and expected in service.queries[0]
    assert service.result_kwargs == {"output_mode": "json", "count": 0}


def test_parses_ips_and_dedupes(service):
    service.payload = json.dumps({"results": [
        {"extracted_ip": "8.8.8.8"}, {"extracted_ip": ["1.1.1.1", " 9.9.9.9 "]}, {"extracted_ip": "8.8.8.8"}, {},
    ]})
    assert sorted(sc.get_ips_from_splunk("main")) == ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


def test_failures_raise_instead_of_returning_empty_list(service, monkeypatch):
    service.payload = OSError("stream broken")
    with pytest.raises(RuntimeError, match="sorgu hatası"):
        sc.get_ips_from_splunk("main")

    def boom(*a, **k):
        raise ConnectionError("refused")
    monkeypatch.setattr(sc, "get_splunk_service", boom)
    with pytest.raises(RuntimeError, match="bağlantı hatası"):
        sc.get_ips_from_splunk("main")

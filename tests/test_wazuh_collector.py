import pytest
import requests

import wazuh_collector as wc
from conftest import Resp

CALL = dict(host="idx.local", port="9200", username="u", password="p")


class FakeHttp:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture
def http(monkeypatch):
    def install(*responses):
        fake = FakeHttp(*responses)
        monkeypatch.setattr(wc.requests, "request", fake)
        return fake
    return install


def agg(src=(), dst=()):
    return Resp(200, {"aggregations": {
        "data.srcip": {"buckets": [{"key": k} for k in src], "sum_other_doc_count": 0},
        "data.dstip": {"buckets": [{"key": k} for k in dst], "sum_other_doc_count": 0},
    }})


def test_aggregation_returns_sorted_unique_ips_with_server_side_filters(http):
    fake = http(agg(src=["8.8.8.8", "1.1.1.1", "127.0.0.1"], dst=["8.8.8.8", ""]))
    assert wc.get_ips_from_wazuh(**CALL, min_level=7, lookback_hours=48, verify_ssl=False) == ["1.1.1.1", "8.8.8.8"]
    method, url, kwargs = fake.calls[0]
    assert (method, url) == ("POST", "https://idx.local:9200/wazuh-alerts-*/_search")
    assert kwargs["auth"] == ("u", "p") and kwargs["verify"] is False
    filters = kwargs["json"]["query"]["bool"]["filter"]
    assert {"range": {"rule.level": {"gte": 7}}} in filters
    assert {"range": {"timestamp": {"gte": "now-48h"}}} in filters


def test_http_400_falls_back_to_document_fetch(http):
    docs = Resp(200, {"hits": {"hits": [
        {"_source": {"data": {"srcip": "1.1.1.1", "dstip": "2.2.2.2"}}}, {"_source": {}},
    ]}})
    fake = http(Resp(400), docs)
    assert wc.get_ips_from_wazuh(**CALL) == ["1.1.1.1", "2.2.2.2"]
    assert "aggs" in fake.calls[0][2]["json"] and "aggs" not in fake.calls[1][2]["json"]


@pytest.mark.parametrize("responses,needle", [
    ([Resp(401)], "401"),
    ([Resp(404)], "bulunamadı"),
    ([Resp(500)], "HTTP 500"),
    ([Resp(400), Resp(500)], "HTTP 500"),  # yedek yol da başarısız
    ([requests.exceptions.ConnectionError("refused")], "bağlanılamadı"),
    ([requests.exceptions.SSLError("bad cert")], "SSL"),
])
def test_errors_raise_wazuh_error(http, responses, needle):
    http(*responses)
    with pytest.raises(wc.WazuhError, match=needle):
        wc.get_ips_from_wazuh(**CALL)


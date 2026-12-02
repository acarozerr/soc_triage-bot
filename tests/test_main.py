import csv
import json
import threading
import time as real_time
from types import SimpleNamespace

import pytest
import requests

import main
from conftest import Resp
from main import ABUSEIPDB, VIRUSTOTAL, QuotaTracker

IPS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "4.4.4.4"]


def abuse_ok(score=0):
    return Resp(200, {"data": {"abuseConfidenceScore": score, "countryCode": "US", "isp": "ISP"}})


def vt_ok(malicious=0, suspicious=0):
    stats = {"malicious": malicious, "suspicious": suspicious}
    return Resp(200, {"data": {"attributes": {"last_analysis_stats": stats}}})


class FakeTime:
    def __init__(self):
        self.now, self.sleeps = 1000.0, []

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def monotonic(self):
        return self.now

    def strftime(self, fmt):
        return real_time.strftime(fmt)


class FakeApi:
    def __init__(self, clock, abuse=None, vt=None, duration=0):
        self.clock, self.resp, self.duration = clock, {ABUSEIPDB: abuse, VIRUSTOTAL: vt}, duration
        self.calls, self.after_call = [], None

    def __call__(self, url, headers=None, params=None, timeout=None):
        service = ABUSEIPDB if "abuseipdb" in url else VIRUSTOTAL
        self.calls.append(service)
        self.clock.now += self.duration
        item = self.resp[service]
        assert item is not None, f"{service} için yanıt tanımlanmamış"
        if isinstance(item, list):
            item = item.pop(0) if len(item) > 1 else item[0]
        if self.after_call:
            self.after_call(self)
        if isinstance(item, Exception):
            raise item
        return item

    def count(self, service):
        return self.calls.count(service)


@pytest.fixture
def clock(monkeypatch):
    fake = FakeTime()
    monkeypatch.setattr(main, "time", fake)
    return fake


@pytest.fixture
def api(monkeypatch, clock):
    def install(**kwargs):
        fake = FakeApi(clock, **kwargs)
        monkeypatch.setattr(main.requests, "get", fake)
        return fake
    return install


@pytest.fixture
def run(tmp_path):
    out = tmp_path / "out" / "report.csv"

    def _run(ips, abuse_key="a", vt_key="v", delay=0, quota=None, **kwargs):
        quota = quota or QuotaTracker({ABUSEIPDB: 0, VIRUSTOTAL: 0}, path=tmp_path / "q.json")
        summary = {}
        results = main.triage_ips(ips, abuse_key, vt_key, output_csv=out, delay_seconds=delay,
                                  quota=quota, summary=summary, **kwargs)
        return SimpleNamespace(results=results, summary=summary, quota=quota, csv=out)
    return _run


def limited(tmp_path, abuse=0, vt=0, used=()):
    quota = QuotaTracker({ABUSEIPDB: abuse, VIRUSTOTAL: vt}, path=tmp_path / "q.json")
    for service in used:
        quota.record(service)
    return quota


@pytest.mark.parametrize("abuse,mal,susp,decision", [
    (50, 0, 0, "CRITICAL"), (0, 3, 0, "CRITICAL"),
    (49, 0, 0, "SUSPICIOUS"), (0, 1, 0, "SUSPICIOUS"), (0, 0, 1, "SUSPICIOUS"),
    (0, 0, 0, "CLEAN"),
])
def test_decisions(api, run, abuse, mal, susp, decision):
    api(abuse=abuse_ok(abuse), vt=vt_ok(mal, susp))
    (rec,) = run(["8.8.8.8"]).results
    assert rec["decision"] == decision and rec["source"] == "API"


def test_both_apis_failing_is_error_not_clean(api, run):
    api(abuse=Resp(500), vt=requests.exceptions.ConnectionError("x"))
    (rec,) = run(["8.8.8.8"]).results
    assert rec["decision"] == "ERROR" and rec["source"] == "API (EKSİK)"
    assert not main.CACHE_FILE.exists()


def test_clean_with_a_failed_service_is_error(api, run):
    api(abuse=abuse_ok(0), vt=Resp(500))
    (rec,) = run(["8.8.8.8"]).results
    assert rec["decision"] == "ERROR" and rec["source"] == "API (EKSİK)"


def test_expired_cache_entry_is_requeried(api, run):
    fake = api(abuse=abuse_ok(), vt=vt_ok())
    run(["8.8.8.8"])
    cache = json.loads(main.CACHE_FILE.read_text(encoding="utf-8"))
    cache["8.8.8.8"]["timestamp"] = "2000-01-01 00:00:00"
    main.CACHE_FILE.write_text(json.dumps(cache), encoding="utf-8")
    assert run(["8.8.8.8"]).results[0]["source"] == "API" and len(fake.calls) == 4


def test_abuseipdb_is_prefetched_before_vt_lookups(api, run):
    fake = api(abuse=abuse_ok(), vt=vt_ok())
    run(IPS)
    assert fake.calls[:4] == [ABUSEIPDB] * 4 and fake.count(VIRUSTOTAL) == 4


def test_csv_report_neutralizes_formula_cells(api, run):
    api(abuse=Resp(200, {"data": {"abuseConfidenceScore": 0, "isp": "=1+1"}}), vt=vt_ok())
    with open(run(["8.8.8.8"]).csv, encoding="utf-8", newline="") as f:
        assert next(csv.DictReader(f))["isp"] == "'=1+1"


def test_private_and_invalid_ips_skip_lookups(api, run):
    fake = api(abuse=abuse_ok(), vt=vt_ok())
    out = run(["10.0.0.1", "192.168.0.5", "127.0.0.1", "not-an-ip", ""])
    assert out.results == [] and fake.calls == []


def test_complete_result_is_cached_and_reused(api, run):
    fake = api(abuse=abuse_ok(10), vt=vt_ok())
    run(["8.8.8.8"])
    cached = json.loads(main.CACHE_FILE.read_text(encoding="utf-8"))
    assert set(cached["8.8.8.8"]["sources"]) == {ABUSEIPDB, VIRUSTOTAL}
    out = run(["8.8.8.8"])
    assert len(fake.calls) == 2 and out.results[0]["source"] == "CACHE"
    assert out.summary["cache_hits"] == 1


def test_cache_hit_requires_all_currently_keyed_services(api, run):
    fake = api(abuse=abuse_ok(5), vt=vt_ok())
    run(["8.8.8.8"], vt_key="")  # tek anahtarla da cache'lenir
    assert run(["8.8.8.8"], vt_key="").results[0]["source"] == "CACHE"
    assert len(fake.calls) == 1
    assert run(["8.8.8.8"]).results[0]["source"] == "API"  # VT anahtarı eklendi -> yeniden sorgu
    assert len(fake.calls) == 3
    assert run(["8.8.8.8"], vt_key="").results[0]["source"] == "CACHE"  # iki servisi kapsayan kayıt geçerli


def test_quota_tracker_counts_per_service_and_day(tmp_path, monkeypatch):
    day = ["2030-01-01"]
    monkeypatch.setattr(QuotaTracker, "_today", staticmethod(lambda: day[0]))
    path = tmp_path / "q.json"
    q = QuotaTracker({ABUSEIPDB: 2, VIRUSTOTAL: 0}, path=path)
    for service in (ABUSEIPDB, VIRUSTOTAL, ABUSEIPDB):
        q.record(service)
    assert (q.used(ABUSEIPDB), q.used(VIRUSTOTAL)) == (2, 1)
    assert not q.available(ABUSEIPDB)
    assert q.available(VIRUSTOTAL) and q.remaining(VIRUSTOTAL) is None  # 0 = sınırsız
    assert QuotaTracker({ABUSEIPDB: 2}, path=path).used(ABUSEIPDB) == 2  # dosyadan okunur
    day[0] = "2030-01-02"
    assert q.used(ABUSEIPDB) == 0


def test_exhausted_service_is_skipped_before_waiting(api, run, clock, tmp_path):
    fake = api(abuse=abuse_ok(10), vt=vt_ok(5))
    # VT kotası ilk IP'de biter; ikinci IP'de 15 sn beklemeden VT atlanmalı
    out = run(["8.8.8.8", "1.1.1.1"], delay=15, quota=limited(tmp_path, vt=1))
    assert clock.sleeps == [] and fake.count(VIRUSTOTAL) == 1 and fake.count(ABUSEIPDB) == 2
    assert VIRUSTOTAL in out.summary["exhausted"] and ABUSEIPDB not in out.summary["exhausted"]


@pytest.mark.parametrize("headers,wait", [({"Retry-After": "7"}, 7), ({}, 60)])
def test_429_waits_retry_after_and_retries_once(api, run, clock, headers, wait):
    fake = api(abuse=[Resp(429, headers=headers), abuse_ok(60)])
    out = run(["8.8.8.8"], vt_key="")
    assert clock.sleeps == [wait] and fake.count(ABUSEIPDB) == 2
    assert out.results[0]["decision"] == "CRITICAL" and out.summary["exhausted"] == {}


def test_second_429_disables_service_for_rest_of_run(api, run, clock):
    fake = api(abuse=abuse_ok(), vt=Resp(429, headers={"Retry-After": "5"}))
    out = run(IPS[:3])
    assert clock.sleeps == [5]  # yalnız ilk IP'de bir kez beklendi
    assert fake.count(VIRUSTOTAL) == 2 and fake.count(ABUSEIPDB) == 3
    assert VIRUSTOTAL in out.summary["exhausted"]
    assert not main.CACHE_FILE.exists()


def test_vt_delay_measured_from_previous_lookup_start(api, run, clock):
    api(vt=vt_ok(), duration=4)  # her sorgu 4 sn sürer
    run(IPS[:3], abuse_key="", delay=15)
    assert clock.sleeps == [pytest.approx(11)] * 2


@pytest.mark.parametrize("kwargs", [dict(vt_key="", delay=15), dict(abuse_key="", delay=0)])
def test_no_wait_without_vt_interval(api, run, clock, kwargs):
    api(abuse=abuse_ok(), vt=vt_ok())
    run(IPS, **kwargs)
    assert clock.sleeps == []


def test_cache_hits_do_not_wait(api, run, clock):
    api(abuse=abuse_ok(), vt=vt_ok())
    run(["1.1.1.1"])
    out = run(["8.8.8.8", "1.1.1.1", "9.9.9.9"], delay=15)
    assert out.summary["cache_hits"] == 1 and clock.sleeps == [15]


def test_cancel_keeps_partial_results_in_report(api, run):
    cancel = threading.Event()
    fake = api(abuse=abuse_ok(), vt=vt_ok())
    fake.after_call = lambda a: cancel.set() if a.count(VIRUSTOTAL) >= 2 else None
    out = run(IPS, cancel=cancel)
    assert [r["ip"] for r in out.results] == IPS[:2] and out.summary["cancelled"] is True
    with open(out.csv, encoding="utf-8", newline="") as f:
        assert len(list(csv.DictReader(f))) == 2


def test_csv_report_columns_and_values(api, run):
    api(abuse=abuse_ok(70), vt=vt_ok(1, 2))
    out = run(["8.8.8.8"])
    with open(out.csv, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        (row,) = list(reader)
    assert reader.fieldnames == main.FIELDNAMES
    assert (row["ip"], row["abuse_score"], row["vt_malicious"], row["decision"]) == ("8.8.8.8", "70", "1", "CRITICAL")

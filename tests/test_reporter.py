import json

import pandas as pd
import pytest

import reporter

COLUMNS = ["ip", "country", "isp", "abuse_score", "vt_malicious", "vt_suspicious", "decision", "source", "timestamp"]


@pytest.fixture
def df():
    rows = [("8.8.8.8", "US", "G", 90, 5, 0, "CRITICAL"), ("1.1.1.1", "AU", "C", 10, 0, 1, "SUSPICIOUS"),
            ("9.9.9.9", "CH", "Q", 0, 0, 0, "CLEAN")]
    return pd.DataFrame([(*r, "API", "2030-01-01 10:00:00") for r in rows], columns=COLUMNS)


def test_csv_round_trip(df, tmp_path):
    assert reporter.export_as_csv(df, str(tmp_path / "o.csv")) is True
    pd.testing.assert_frame_equal(pd.read_csv(tmp_path / "o.csv"), df)


def test_csv_neutralizes_formula_cells(df, tmp_path):
    df.loc[0, "isp"] = "=HYPERLINK(\"x\")"
    reporter.export_as_csv(df, str(tmp_path / "o.csv"))
    assert pd.read_csv(tmp_path / "o.csv").loc[0, "isp"] == "'=HYPERLINK(\"x\")"


def test_ioc_json_lists_only_threats(df, tmp_path):
    assert reporter.export_as_ioc_json(df, str(tmp_path / "o.json")) is True
    data = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))
    assert data["total_threats_found"] == 2
    assert [(i["ip"], i["severity"]) for i in data["iocs"]] == [("8.8.8.8", "CRITICAL"), ("1.1.1.1", "SUSPICIOUS")]


def test_summary_text_counts_and_threats(df, tmp_path):
    assert reporter.export_as_summary_text(df, str(tmp_path / "o.txt")) is True
    text = (tmp_path / "o.txt").read_text(encoding="utf-8")
    assert "Toplam IP  : 3" in text and "Kritik  : 1" in text
    assert "[CRITICAL] 8.8.8.8" in text and "9.9.9.9" not in text

from datetime import datetime, timedelta

import pytest

from analyzer import LogAnalyzer


def make_rows():
    t0 = datetime(2026, 11, 11, 10, 0, 0)
    return [
        {"_ts": t0, "process_name": "a.exe", "operation": "Open", "path": "/x", "result": "SUCCESS", "duration": 0.1},
        {"_ts": t0 + timedelta(seconds=1), "process_name": "a.exe", "operation": "Open", "path": "/y",
         "result": "ACCESS DENIED", "result_code": 0xC0000022, "duration": 0.5},
        {"_ts": t0 + timedelta(seconds=30), "process_name": "b.exe", "operation": "Read", "path": "/y",
         "result": "NAME NOT FOUND", "result_code": 0xC0000034, "duration": 0.2},
    ]


@pytest.fixture
def analyzer() -> LogAnalyzer:
    return LogAnalyzer(make_rows())


@pytest.mark.parametrize(
    "row, expected",
    [
        ({"result_code": 0}, False),                    # SUCCESS
        ({"result_code": 0xC0000011}, False),           # END OF FILE is benign noise
        ({"result_code": 0xC0000022}, True),            # ACCESS DENIED
        ({"result": "ok"}, False),
        ({"result": "500"}, True),
        ({"level": "Error"}, True),
        ({}, False),
    ],
)
def test_is_failure(row, expected):
    assert LogAnalyzer.is_failure(row) is expected


def test_errors_and_summary(analyzer):
    assert len(analyzer.errors()) == 2
    assert analyzer.error_summary()["total_errors"] == 2


def test_top_n(analyzer):
    assert analyzer.top_n("path", 1) == [("/y", 2)]


def test_slowest(analyzer):
    assert analyzer.slowest(1)[0]["path"] == "/y"


def test_find_gaps(analyzer):
    gaps = analyzer.find_gaps(min_gap_seconds=10)
    assert len(gaps) == 1 and gaps[0]["gap_s"] == 29.0


def test_filter_and_search(analyzer):
    assert len(analyzer.filter(process_name="a.exe")) == 2
    assert len(analyzer.search("denied")) == 1


def test_export_to_csv(analyzer, tmp_path):
    out = tmp_path / "out.csv"
    analyzer.export_to_csv(str(out))
    assert out.read_text(encoding="utf-8").splitlines()[0].startswith("process_name")

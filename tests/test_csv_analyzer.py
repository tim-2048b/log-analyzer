import pytest

from analyzer import CSVAnalyzer, load
from conftest import BOM_CASES


@pytest.mark.parametrize("_id, codec, bom, _expected", BOM_CASES, ids=[c[0] for c in BOM_CASES])
def test_reads_every_bom_variant(write_csv, csv_text, _id, codec, bom, _expected):
    a = CSVAnalyzer(write_csv(csv_text, encoding=codec, bom=bom))
    assert len(a) == 3
    assert a.columns[0] == "Level"          # BOM stripped, no '﻿' on the first header
    assert a.rows[0]["Message"] == "line1\nline2, with comma"


def test_explicit_encoding_wins_over_bom(write_csv, csv_text):
    import codecs
    a = CSVAnalyzer(write_csv(csv_text, bom=codecs.BOM_UTF8), encoding="utf-8")
    assert a.columns[0] == "﻿Level"


def test_auto_maps_columns_and_parses_time(write_csv, csv_text):
    a = CSVAnalyzer(write_csv(csv_text))
    assert a.column_map["time"] == "Date And Time"
    assert a.column_map["level"] == "Level"
    assert a.rows[0]["_ts"] is not None


def test_column_map_override(write_csv):
    path = write_csv("When,What\n2026-11-11 10:00:00,boom\n")
    a = CSVAnalyzer(path, column_map={"time": "When", "detail": "What"})
    assert a.rows[0]["detail"] == "boom"
    assert a.rows[0]["_ts"] is not None


def test_semicolon_delimiter_is_sniffed(write_csv):
    a = CSVAnalyzer(write_csv("Level;Message\nError;boom\nInformation;ok\n"))
    assert [r["Level"] for r in a.rows] == ["Error", "Information"]


def test_empty_file(write_csv):
    assert len(CSVAnalyzer(write_csv(""))) == 0


def test_load_picks_csv_analyzer(write_csv, csv_text):
    assert isinstance(load(write_csv(csv_text)), CSVAnalyzer)

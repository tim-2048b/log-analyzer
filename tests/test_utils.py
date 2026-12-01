from datetime import datetime

import pytest

from analyzer.csv_analyzer import detect_bom
from analyzer.utils import parse_number, parse_time
from conftest import BOM_CASES


@pytest.mark.parametrize("_id, codec, bom, expected", BOM_CASES, ids=[c[0] for c in BOM_CASES])
def test_detect_bom(_id, codec, bom, expected):
    assert detect_bom(bom + b"abcd") == expected


def test_detect_bom_utf32_is_not_mistaken_for_utf16():
    # UTF-32 LE starts with the UTF-16 LE BOM; order of checks matters.
    assert detect_bom(b"\xff\xfe\x00\x00") == "utf-32"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("2026-11-11 10:52:23", datetime(2026, 11, 11, 10, 52, 23)),
        ("11/11/2026 10:52:23 AM", datetime(2026, 11, 11, 10, 52, 23)),
        ("2026-11-11T10:52:23Z", datetime(2026, 11, 11, 10, 52, 23)),
        ("", None),
        (None, None),
        ("not a date", None),
    ],
)
def test_parse_time(value, expected):
    assert parse_time(value) == expected


@pytest.mark.parametrize(
    "value, expected",
    [("1,234", 1234.0), ("12ms", 0.012), ("0.5 s", 0.5), (7, 7.0), ("abc", None), (None, None)],
)
def test_parse_number(value, expected):
    assert parse_number(value) == pytest.approx(expected) if expected is not None else parse_number(value) is None

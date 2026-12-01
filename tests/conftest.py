"""Shared fixtures."""

import codecs
from pathlib import Path

import pytest

CSV_TEXT = (
    "Level,Date And Time,Source,Event ID,Message\n"
    "Error,11/11/2026 10:52:23 AM,SharePoint,2159,\"line1\nline2, with comma\"\n"
    "Information,11/11/2026 10:52:53 AM,SharePoint,3,ok\n"
    "Warning,11/11/2026 10:53:23 AM,Security-SPP,16384,slow\n"
)


@pytest.fixture
def csv_text() -> str:
    """A small Windows-event-style CSV, including a quoted field with a newline."""
    return CSV_TEXT


@pytest.fixture
def write_csv(tmp_path: Path):
    """Factory: write_csv(text, encoding="utf-8", bom=b"") -> path of the new file."""

    def _write(text: str, encoding: str = "utf-8", bom: bytes = b"", name: str = "log.csv") -> str:
        path = tmp_path / name
        path.write_bytes(bom + text.encode(encoding))
        return str(path)

    return _write


# (id, codec used to encode the body, BOM bytes written in front, codec detect_bom should report)
BOM_CASES = [
    ("utf8-plain", "utf-8", b"", None),
    ("utf8-bom", "utf-8", codecs.BOM_UTF8, "utf-8-sig"),
    ("utf16-le-bom", "utf-16-le", codecs.BOM_UTF16_LE, "utf-16"),
    ("utf16-be-bom", "utf-16-be", codecs.BOM_UTF16_BE, "utf-16"),
    ("utf32-le-bom", "utf-32-le", codecs.BOM_UTF32_LE, "utf-32"),
]

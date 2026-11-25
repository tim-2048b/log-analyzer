"""
Shared parsing helpers used by every analyzer (CSV and PML).

Kept as plain functions in their own module because three other modules need
them; putting them inside any one analyzer class would force the others to
import that class just to parse a timestamp.
"""

from __future__ import annotations

import codecs
import re
import warnings
from datetime import datetime

from util.const import TIME_FORMATS

# (BOM, codec). UTF-32 LE starts with the UTF-16 LE BOM, so it must be tested first.
# The "utf-16"/"utf-32" codecs consume their BOM and pick the byte order from it;
# "utf-8-sig" strips the UTF-8 BOM.
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def detect_bom(data: bytes) -> str | None:
    """Codec name for the byte-order mark at the start of `data`, or None.

    Decoding with the returned codec strips the BOM. Pass at least the first 4 bytes.
    """
    for bom, codec in _BOMS:
        if data.startswith(bom):
            return codec
    return None


def parse_time(value) -> datetime | None:
    """Best-effort timestamp parsing (ISO, US dates, Procmon time-of-day, epoch)."""
    if isinstance(value, datetime):
        return value
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    # Procmon has 7 fractional digits; datetime supports 6
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    if re.fullmatch(r"\d{10}(\.\d+)?", s):
        return datetime.fromtimestamp(float(s))
    if re.fullmatch(r"\d{13}", s):
        return datetime.fromtimestamp(int(s) / 1000)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        for fmt in TIME_FORMATS:
            try:
                return datetime.strptime(s, fmt)
            except ValueError:
                continue
    return None


def parse_number(value) -> float | None:
    """Parse '1,234', '12ms', '0.5 s', '45%' style values into floats."""
    if isinstance(value, (int, float)):
        return float(value)
    if value is None:
        return None
    s = str(value).strip().replace(",", "")
    m = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s*(ms|s|sec|us|%|kb|mb|gb)?", s, re.I)
    if not m:
        return None
    num, unit = float(m.group(1)), (m.group(2) or "").lower()
    if unit == "ms":
        return num / 1000.0
    if unit == "us":
        return num / 1e6
    return num


"""CSVAnalyzer: load any CSV log/export and normalise it for LogAnalyzer."""

from __future__ import annotations

import csv

from util.const import COLUMN_ALIASES

from .log_analyzer import LogAnalyzer
from .utils import parse_number, parse_time

class CSVAnalyzer(LogAnalyzer):
    """Load any CSV and auto-map columns to canonical names (time, process_name,
    operation, path, result, level, detail, duration). Original columns are kept,
    and mapped ones are added alongside with canonical names.

    Override auto-detection with column_map={"time": "Event Time", ...}.
    """

    def __init__(self, csv_path: str, column_map: dict[str, str] | None = None,
                 delimiter: str | None = None, encoding: str = "utf-8-sig"):
        super().__init__()
        self.csv_path = csv_path
        self.column_map: dict[str, str] = {}
        with open(csv_path, "r", newline="", encoding=encoding, errors="replace") as f:
            sample = f.read(65536)
            f.seek(0)
            if delimiter is None:
                try:
                    delimiter = csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
                except csv.Error:
                    delimiter = ","
            reader = csv.DictReader(f, delimiter=delimiter)
            headers = reader.fieldnames or []
            self.column_map = self._detect_columns(headers, column_map)
            for raw in reader:
                self.rows.append(self._normalise(raw))

    @staticmethod
    def _detect_columns(headers: list[str], override: dict[str, str] | None) -> dict[str, str]:
        lowered = {h.strip().lower(): h for h in headers}
        mapping = {}
        for canon, aliases in COLUMN_ALIASES.items():
            for a in aliases:
                if a in lowered:
                    mapping[canon] = lowered[a]
                    break
        if override:
            mapping.update(override)
        return mapping

    def _normalise(self, raw: dict) -> dict:
        row = dict(raw)
        for canon, src in self.column_map.items():
            if canon not in row:
                row[canon] = raw.get(src)
        row["_ts"] = parse_time(row.get("time"))
        d = parse_number(row.get("duration"))
        if d is not None:
            row["duration"] = d
        return row


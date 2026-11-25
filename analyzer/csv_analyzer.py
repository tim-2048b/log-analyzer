"""CSVAnalyzer: load any CSV log/export and normalise it for LogAnalyzer."""

from __future__ import annotations

import csv
import io

from util.const import COLUMN_ALIASES

from .log_analyzer import LogAnalyzer
from .utils import detect_bom, parse_number, parse_time

class CSVAnalyzer(LogAnalyzer):
    """Load any CSV and auto-map columns to canonical names (time, process_name,
    operation, path, result, level, detail, duration). Original columns are kept,
    and mapped ones are added alongside with canonical names.

    Override auto-detection with column_map={"time": "Event Time", ...}.
    """

    def __init__(self, csv_path: str, column_map: dict[str, str] | None = None,
                 delimiter: str | None = None, encoding: str | None = None):
        super().__init__()
        self.csv_path = csv_path
        self.column_map: dict[str, str] = {}

        # 1) Read the raw bytes once; everything below works on the decoded text.
        with open(csv_path, "rb") as f:
            raw_bytes = f.read()

        # 2) Decode: an explicit `encoding` wins, otherwise follow the BOM
        #    (UTF-8/16/32, e.g. SharePoint ULS is UTF-16), otherwise UTF-8.
        #    The BOM codecs strip the BOM, so it never ends up in the first header.
        self.encoding = encoding or detect_bom(raw_bytes[:4]) or "utf-8"
        text = raw_bytes.decode(self.encoding, errors="replace")

        # 3) Sniff the delimiter from a sample of the text, then parse the whole text.
        if delimiter is None:
            try:
                delimiter = csv.Sniffer().sniff(text[:65536], delimiters=",;\t|").delimiter
            except csv.Error:
                delimiter = ","
        reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter)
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


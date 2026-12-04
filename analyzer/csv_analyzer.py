"""CSVAnalyzer: load any CSV log/export and normalise it for LogAnalyzer."""

from __future__ import annotations

import csv
from typing import Sequence
from zipfile import Path


from util.const import BOMS, DEFAULT_FILE_ENCODING

from .log_analyzer import LogAnalyzer
from .utils import parse_number, parse_time

# Canonical column -> header aliases (lower-case) used to auto-map CSVs
COLUMN_ALIASES = {
    "time": [
       "time",
       "time of day",
        "timestamp",
        "datetime",
        "date",
        "@timestamp",
        "date/time",
        "eventtime",
        "timecreated",
        "time_created",
        "logtime"
    ],

    "process_name": [
        "process name",
        "process_name",
        "process",
        "image",
        "app",
        "application",
        "service",
        "source",
        "provider",
        "providername"
    ],

    "pid": [
        "pid",
        "process id",
        "process_id",
        "processid"
    ],

    "operation": [
        "operation",
        "event",
        "action",
        "eventname",
        "event_name",
        "op",
        "event id",
        "eventid"
    ],

    "path": [
        "path",
        "file",
        "filename",
        "target",
        "resource",
        "url",
        "uri",
        "key"
    ],

    "result": ["result",
 "status",
 "outcome",
 "status_code",
 "statuscode",
 "response"],

    "level": [
        "level",
        "severity",
        "loglevel",
        "log_level",
        "levelname",
        "type"
    ],

    "detail": [
        "detail",
        "details",
        "message",
        "msg",
        "description",
        "text"
    ],

    "duration": [
        "duration",
        "elapsed",
        "latency",
        "time_ms",
        "duration_ms",
        "response_time",
        "responsetime",
        "took"
    ],

}

def detect_bom(data: bytes) -> str | None:
    # Check longer signatures (like UTF-32) before shorter ones (like UTF-16)
    for bom, encoding in sorted(BOMS.items(), key=lambda item: len(item[0]), reverse=True):
        if data.startswith(bom):
            return encoding
    return None


def _sniff_encoding(path: str, default: str = "utf-8") -> str:
    """Read only the first 4 bytes and return the codec their BOM names (or default)."""
    with open(path, "rb") as f:
        head = f.read(4)
    return detect_bom(head) or default




class CSVAnalyzer(LogAnalyzer):
    """Load any CSV and auto-map columns to canonical names (time, process_name,
    operation, path, result, level, detail, duration). Original columns are kept,
    and mapped ones are added alongside with canonical names.

    Override auto-detection with column_map={"time": "Event Time", ...}.
    """

    def __init__(self, csv_path: str, column_map: dict[str, str] | None = None,
                 delimiter: str | None = None, encoding: str | None = None, strip_whitespace: bool = True):
        super().__init__()
        self.csv_path = csv_path
        self.config = {
            "strip_whitespace": strip_whitespace,    
        }
        self.column_map: dict[str, str] = {}

        # Pick the codec: explicit argument wins, else the BOM, else UTF-8.
        self.encoding = encoding or _sniff_encoding(csv_path)

        # One streaming pass over the file in the chosen codec.
        with open(csv_path, "r", newline="", encoding=self.encoding, errors="replace") as f:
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
                self.rows.append(self._normalize(raw))

    @staticmethod
    def _detect_columns(headers: list[str] | Sequence[str], override: dict[str, str] | None) -> dict[str, str]:
        lowered = {h.strip().lower(): h for h in headers}
        mapping = {}
        for canon, aliases in COLUMN_ALIASES.items():
            for alias in aliases:
                if alias in lowered:
                    mapping[canon] = lowered[alias]
                    break
        if override:
            mapping.update(override)
        return mapping

    def _normalize(self, raw: dict) -> dict:
        row = dict(raw)
        for canon, src in self.column_map.items():
            if canon not in row:
                row[canon] = raw.get(src)
        row["_ts"] = parse_time(row.get("time"))
        duration = parse_number(row.get("duration"))
        if duration is not None:
            row["duration"] = duration
        return row


    def draw_scatter(self,  y_metric: str,  x_metric: str = "_ts" ):
        """Draw a scatter plot of the CSV data using matplotlib."""
        import matplotlib.pyplot as plt
        from plot.scatter import plot_scatter_from_log
        times = [row["_ts"] for row in self.rows if row.get("_ts") is not None]
        durations = [row["duration"] for row in self.rows if row.get("duration") is not None]

        plot_scatter_from_log(df = self.to_dataframe(), x_metric=x_metric, y_metric= y_metric, title=f"Scatter {x_metric} vs {y_metric}")


    
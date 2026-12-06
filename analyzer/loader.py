"""load(): pick the right analyzer from a file's extension."""

from __future__ import annotations

from pathlib import Path

from .csv_analyzer import CSVAnalyzer
from .log_analyzer import LogAnalyzer
from .pml_analyzer import PMLAnalyzer
from .winevt_analyzer import WinEvtAnalyzer


def load(path: str, **kwargs) -> LogAnalyzer:
    """ Simple routing function that load log file into Analyzer class.
       Parameter
            path: the path to the log file
       .pml  -> PMLAnalyzer;
       .evtx -> WinEvtAnalyzer (kwargs go to WinEvtAnalyzer, e.g. max_events);
       anything else -> CSVAnalyzer (kwargs go to CSVAnalyzer).

       Returns
            Analyzer object instance(PMLAnalyzer, WinEvtAnalyzer or CSVAnalyzer)
    """
    suffix = Path(path).suffix.lower()
    if suffix == ".pml":
        return PMLAnalyzer(path)
    if suffix == ".evtx":
        return WinEvtAnalyzer(path, **kwargs)
    return CSVAnalyzer(path, **kwargs)

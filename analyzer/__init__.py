"""
pyanalysis: analyze Process Monitor (.pml) captures, Windows Event Logs
(.evtx files and live channels) and any CSV log.

    from analyzer import PMLAnalyzer, CSVAnalyzer, WinEvtAnalyzer, load

`procmon_parser`, `evtx` and `win32evtlog` are only imported when a file or
channel that needs them is opened, so CSV-only use does not require them.
"""
print(f"loaded {__package__}.{__name__}")       # current module name

from .csv_analyzer import CSVAnalyzer
from .loader import load

from .log_analyzer import LogAnalyzer
from .pml_analyzer import PMLAnalyzer, print_pml_rows
from .winevt_analyzer import WinEvtAnalyzer, print_winevt_rows

__all__ = ["LogAnalyzer", "CSVAnalyzer", "PMLAnalyzer", "WinEvtAnalyzer", "load",
           "print_pml_rows", "print_winevt_rows"]
__doc__ = """
  General purpose logparse.
"""

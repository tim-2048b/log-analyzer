# TroubleShootKit

From a structured log and a system symptom to the culprit or performance bottleneck.
Analyzes Process Monitor (`.pml`) captures via `procmon-parser`, Windows Event Logs (`.evtx` files on any OS via `evtx`, live channels on Windows via `pywin32`), and any CSV log. Tabular logs (Windows event CSV, SharePoint ULS) can also be plotted.

## Layout

```
analyze_pml.py          # CLI shim (keeps old imports/commands working)
parse_pml.py            # basic PML parsing example
analysis.ipynb          # interactive exploration
setup.ps1               # create .venv and install requirements (Windows)
analyzer/               # log analysis (PML + winevt + CSV)
    __init__.py         # public API: LogAnalyzer, CSVAnalyzer, PMLAnalyzer, WinEvtAnalyzer, load
    log_analyzer.py     # LogAnalyzer: generic troubleshooting methods
    csv_analyzer.py     # CSVAnalyzer: any CSV, auto-mapped columns
    pml_analyzer.py     # PMLAnalyzer: Process Monitor captures
    winevt_analyzer.py  # WinEvtAnalyzer: .evtx files and live event log channels
    loader.py           # load(): choose analyzer by file extension
    utils.py            # shared time / number parsing
    cli.py, __main__.py # command line
plot/                   # plotting of tabular logs (pandas + matplotlib / plotly)
    line.py             # plot_line_from_log
    scatter.py          # plot_scatter_from_log
    tree.py             # treemap_df / cmd_treemap
util/                   # shared by plot/ and analyzer/
    load_csv.py         # load_csv_df: delimiter sniffing, include/exclude filters
    const.py            # single source for status codes, column aliases, time formats, category paths
data/                   # sample logs
```

Every analyzer turns its input into `rows` (a list of plain dicts) so every method works the same on PML, event logs and CSV, and results could load straight into pandas.

`plot/`, `analyzer/` and `util/` import `util` as a top-level package (`from util.const import ...`), so run everything from the repository root.

## Setup

Windows: run `setup.ps1`. Elsewhere:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`procmon-parser` is only imported when a `.pml` file is opened, `evtx` only when an `.evtx` file is opened, and `pywin32` only for live channels, so CSV analysis works without any of them.

## Command line

```bash
python -m analyzer <file.pml|file.csv> --report          # full troubleshooting report
python -m analyzer <file> --errors --process explorer     # failing events for a process
python -m analyzer <file> --slowest 20 --gaps 5           # slow events, stalls > 5s
python -m analyzer <file> --search timeout --csv out.csv  # grep and export
python -m analyzer <file> --columns                       # profile an unfamiliar CSV
python -m analyzer bad.pml --compare good.pml             # diff two captures
python -m analyzer System.evtx                            # event log summary + notable events
python -m analyzer System.evtx --errors --notable          # Critical/Error/audit failures, known culprit events
python -m analyzer --channel System --max-events 5000 --report            # live channel, newest first (Windows)
python -m analyzer --channel Application --query "*[System[Level<=2]]"    # XPath filter (Windows)
```

`python analyze_pml.py ...` still works and takes the same options. With no options, a `.pml` or `.evtx` prints the summary and a CSV prints the report.

## Python API

```python
from analyzer import PMLAnalyzer, CSVAnalyzer, WinEvtAnalyzer, load

pml = PMLAnalyzer("Logfile.pml")
pml.report()
pml.file_operations()
pml.registry_operations()
pml.registry_misses()
pml.dll_search_failures()

log = CSVAnalyzer("app_log.csv")                       # columns auto-detected
log = CSVAnalyzer("x.csv", column_map={"time": "Event Time"})
log.print_columns()
log.errors()
log.find_gaps(5)

df = pml.to_dataframe()

evt = WinEvtAnalyzer("System.evtx")                    # any OS
evt = WinEvtAnalyzer.from_channel("System", query="*[System[Level<=3]]", max_events=5000)  # Windows
evt = WinEvtAnalyzer("System.evtx", render_messages=True)  # Windows: full message text
evt.print_summary()
evt.notable_events()                                   # crashes, hangs, unexpected reboots, service/disk failures
evt.by_event()                                         # most frequent (provider, event id, level)
evt.errors()
```

`from analyze_pml import PMLAnalyzer` also still works.

### Troubleshooting methods (PML, event log and CSV)

- **Overview:** `report`, `column_profile`, `top_n`, `count_by`, `find_duplicates`
- **Failures:** `errors`, `error_summary`, `access_denied`, `not_found`, `sharing_violations`, `repeated_failures`, `error_keywords`, `first_error`
- **Performance:** `slowest`, `duration_by`, `process_activity`, `hot_paths`, `numeric_outliers`
- **Time:** `time_range`, `timeline`, `find_bursts`, `find_gaps`, `events_around`
- **Comparison and search:** `compare`, `filter`, `search`, `context`
- **Export:** `to_dataframe`, `export_to_csv`
- **PML only:** `loaded_modules`, `registry_misses`, `dll_search_failures`, `process_operations`, `network_operations`
- **Event log only:** `notable_events`, `by_event`, `summary_stats`, `print_summary`

### Row fields

`time`, `process_name`, `pid`, `operation`, `path`, `result`, `result_code` (PML), `level`, `detail`, `duration` (seconds). CSV rows also keep the original columns.

Event log rows map as: `process_name` = provider (Event Viewer's "Source"), `operation` = event ID, `level` = Critical/Error/Warning/Information/Verbose, `result` = `Audit Success` / `Audit Failure` for Security audits, `path` = the object the event is about (service, image, file, ...; see `WINEVT_PATH_FIELDS` in `util/const.py`), `detail` = the rendered message on Windows, else the EventData as `Name=Value; ...`. They also carry `event_id`, `record_id`, `channel`, `computer`, `provider`, `task`, `opcode`, `keywords`, `user_sid` and `event_data` (dict). Times are UTC.

Errors are Critical and Error events plus audit failures. The well-known culprit events that `notable_events` looks for are listed in `WINEVT_NOTABLE` in `util/const.py`; add your own there.

## Plotting

```python
from plot.line import plot_line_from_log
from plot.scatter import plot_scatter_from_log
from plot.tree import treemap_df
```

Each plot function loads the log with `util.load_csv.load_csv_df` unless you pass a ready `df`.

## Tips

1. Large PML files (>500MB) take time to parse.
2. Filter early (`--process`, `--search`) to reduce output.
3. Export to CSV for Excel or other tools.
4. Event log files are not rendered: without Windows you get the EventData fields, not the message text. Export with `wevtutil epl System System.evtx` and analyze anywhere, or use `render_messages=True` on the machine that wrote them.
5. Reading the live `Security` channel needs an elevated prompt.
6. `NAME NOT FOUND` is common noise in Procmon; look for repeated or `ACCESS DENIED` / `SHARING VIOLATION` entries first.

## References

- [procmon-parser GitHub](https://github.com/eronnen/procmon-parser)
- [evtx (pyevtx-rs)](https://github.com/omerbenamram/pyevtx-rs)
- [Windows Event Log XPath queries](https://learn.microsoft.com/en-us/windows/win32/wes/consuming-events)
- [Process Monitor Documentation](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon)

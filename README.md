# TroubleShootKit

From a structured log and a system symptom to the culprit or performance bottleneck.
Analyzes Process Monitor (`.pml`) captures via `procmon-parser`, and any CSV log. Tabular logs (Windows event CSV, SharePoint ULS) can also be plotted.

## Layout

```
analyze_pml.py          # CLI shim (keeps old imports/commands working)
parse_pml.py            # basic PML parsing example
analysis.ipynb          # interactive exploration
setup.ps1               # create .venv and install requirements (Windows)
troubleshoot/           # log analysis (PML + CSV)
    __init__.py         # public API: LogAnalyzer, CSVAnalyzer, PMLAnalyzer, load
    log_analyzer.py     # LogAnalyzer: generic troubleshooting methods
    csv_analyzer.py     # CSVAnalyzer: any CSV, auto-mapped columns
    pml_analyzer.py     # PMLAnalyzer: Process Monitor captures
    loader.py           # load(): choose analyzer by file extension
    utils.py            # shared time / number parsing
    cli.py, __main__.py # command line
plot/                   # plotting of tabular logs (pandas + matplotlib / plotly)
    line.py             # plot_line_from_log
    scatter.py          # plot_scatter_from_log
    tree.py             # treemap_df / cmd_treemap
util/                   # shared by plot/ and troubleshoot/
    load_csv.py         # load_csv_df: delimiter sniffing, include/exclude filters
    const.py            # single source for status codes, column aliases, time formats, category paths
data/                   # sample logs
```

Both analyzers turn their input into `rows` (a list of plain dicts) so every method works the same on PML and CSV, and results load straight into pandas.

`plot/`, `troubleshoot/` and `util/` import `util` as a top-level package (`from util.const import ...`), so run everything from the repository root.

## Setup

Windows: run `setup.ps1`. Elsewhere:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`procmon-parser` is only imported when a `.pml` file is opened, so CSV analysis works without it.

## Command line

```bash
python -m troubleshoot <file.pml|file.csv> --report          # full troubleshooting report
python -m troubleshoot <file> --errors --process explorer     # failing events for a process
python -m troubleshoot <file> --slowest 20 --gaps 5           # slow events, stalls > 5s
python -m troubleshoot <file> --search timeout --csv out.csv  # grep and export
python -m troubleshoot <file> --columns                       # profile an unfamiliar CSV
python -m troubleshoot bad.pml --compare good.pml             # diff two captures
```

`python analyze_pml.py ...` still works and takes the same options. With no options, a `.pml` prints the summary and a CSV prints the report.

## Python API

```python
from troubleshoot import PMLAnalyzer, CSVAnalyzer, load

pml = PMLAnalyzer("Logfile.pml")
pml.report()
pml.get_file_operations()
pml.get_registry_operations()
pml.registry_misses()
pml.dll_search_failures()

log = CSVAnalyzer("app_log.csv")                       # columns auto-detected
log = CSVAnalyzer("x.csv", column_map={"time": "Event Time"})
log.print_columns()
log.errors()
log.find_gaps(5)

df = pml.to_dataframe()
```

`from analyze_pml import PMLAnalyzer` also still works.

### Troubleshooting methods (PML and CSV)

- **Overview:** `report`, `column_profile`, `top_n`, `count_by`, `find_duplicates`
- **Failures:** `errors`, `error_summary`, `access_denied`, `not_found`, `sharing_violations`, `repeated_failures`, `error_keywords`, `first_error`
- **Performance:** `slowest`, `duration_by`, `process_activity`, `hot_paths`, `numeric_outliers`
- **Time:** `time_range`, `timeline`, `find_bursts`, `find_gaps`, `events_around`
- **Comparison and search:** `compare`, `filter`, `search`, `context`
- **Export:** `to_dataframe`, `export_to_csv`
- **PML only:** `loaded_modules`, `registry_misses`, `dll_search_failures`, `get_process_operations`, `get_network_operations`

### Row fields

`time`, `process_name`, `pid`, `operation`, `path`, `result`, `result_code` (PML), `level`, `detail`, `duration` (seconds). CSV rows also keep the original columns.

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
4. `NAME NOT FOUND` is common noise in Procmon; look for repeated or `ACCESS DENIED` / `SHARING VIOLATION` entries first.

## References

- [procmon-parser GitHub](https://github.com/eronnen/procmon-parser)
- [Process Monitor Documentation](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon)

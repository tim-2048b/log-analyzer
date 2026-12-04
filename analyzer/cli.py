"""Command-line interface for troubleshooting PML or any CSV log file."""

from __future__ import annotations

import argparse
import codecs

from .loader import load
from .pml_analyzer import PMLAnalyzer, print_pml_rows

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="analyze_pml", description="Troubleshoot PML or any CSV log file")
    parser.add_argument("file", help=".pml or .csv file")
    parser.add_argument("--csv", metavar="OUT", help="export (filtered) rows to CSV")
    parser.add_argument("--process", help="filter by process name")
    parser.add_argument("--search", help="grep text across all columns")
    parser.add_argument("--delimiter", help="Delimiter for log file, default ',' for most of the text log file", default=",")
    parser.add_argument("--report", action="store_true", help="full troubleshooting report")
    parser.add_argument("--errors", action="store_true", help="list failing rows")
    parser.add_argument("--slowest", type=int, metavar="N", help="N slowest events")
    parser.add_argument("--columns", action="store_true", help="profile each column (great for unknown CSVs)")
    parser.add_argument("--gaps", type=float, metavar="SECS", help="find stalls longer than SECS")
    parser.add_argument("--compare", metavar="OTHER", help="diff against another capture")
    parser.add_argument("--compare-column", default="path")
    args = parser.parse_args(argv)

    # Delimiter need to be noticed if it need escape or not
    analyzer = load(args.file, delimiter = codecs.decode(args.delimiter, "unicode_escape"))
    rows = analyzer.rows

    if args.process:
        rows = analyzer.filter(process_name=args.process, rows=rows)
        print(f"Found {len(rows)} rows for {args.process}")
    if args.search:
        rows = analyzer.search(args.search, rows=rows)
        print(f"Found {len(rows)} rows matching '{args.search}'")

    did_action = False
    if args.columns:
        analyzer.print_columns()
        did_action = True
    if args.report:
        analyzer.report()
        did_action = True
    if args.errors:
        print_pml_rows(analyzer.errors(rows), 50)
        did_action = True
    if args.slowest:
        for r in analyzer.slowest(args.slowest, rows):
            print(f"{r['duration']:.4f}s | {r.get('process_name')} | {r.get('operation')} | {str(r.get('path'))[:70]}")
        did_action = True
    if args.gaps:
        top_gaps = analyzer.find_gaps(args.gaps, rows)[:20]
        if len(top_gaps) == 0:
            print(f"No gap with {args.gaps}s interval found")
        for g in analyzer.find_gaps(args.gaps, rows)[:20]:
            print(g)
        did_action = True
    if args.compare:
        other = load(args.compare)
        for k, v in analyzer.compare(other, args.compare_column).items():
            print(f"\n{k}:\n  {v}")
        did_action = True
    if args.csv:
        analyzer.export_to_csv(args.csv, rows)
        did_action = True
    if not did_action:
        if isinstance(analyzer, PMLAnalyzer):
            analyzer.print_summary()
        else:
            analyzer.report()

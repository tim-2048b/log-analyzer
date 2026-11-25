"""
Backwards-compatible entry point.

The code now lives in the `analyzer` package. This shim keeps both
    python analyze_pml.py <file> ...
and
    from analyze_pml import PMLAnalyzer
working. New code should use `from analyzer import PMLAnalyzer` or
`python -m analyzer <file>`.
"""

from analyzer import CSVAnalyzer, LogAnalyzer, PMLAnalyzer, load
from analyzer.cli import main

__all__ = ["LogAnalyzer", "CSVAnalyzer", "PMLAnalyzer", "load", "main"]

if __name__ == "__main__":
    main()

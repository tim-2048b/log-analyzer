"""
Backwards-compatible entry point.

The code now lives in the `troubleshoot` package. This shim keeps both
    python analyze_pml.py <file> ...
and
    from analyze_pml import PMLAnalyzer
working. New code should use `from troubleshoot import PMLAnalyzer` or
`python -m troubleshoot <file>`.
"""

from troubleshoot import CSVAnalyzer, LogAnalyzer, PMLAnalyzer, load
from troubleshoot.cli import main

__all__ = ["LogAnalyzer", "CSVAnalyzer", "PMLAnalyzer", "load", "main"]

if __name__ == "__main__":
    main()

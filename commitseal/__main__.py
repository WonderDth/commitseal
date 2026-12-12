"""Punkt wejścia: python -m commitseal."""

import sys

from commitseal.cli import main

if __name__ == "__main__":
    # Polskie znaki i wielokropek w masce nie mogą wywołać błędu kodowania na terminalu bez UTF-8.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    sys.exit(main())

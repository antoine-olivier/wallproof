#!/usr/bin/env python3
"""CLI launcher shim for `python wallproof.py ...` (delegates to the `wallproof` package)."""

import sys

from wallproof.cli import main

if __name__ == "__main__":
    sys.exit(main())

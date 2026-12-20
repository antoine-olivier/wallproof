"""Allow invocation via `python -m wallproof`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())

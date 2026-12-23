"""Module entry point for python -m remmap_mcp_scan."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""CipherSmith — TUI (default) or CLI mode.

Usage:
  python run.py              → launch interactive TUI
  python run.py <command> …  → run CLI directly (e.g. python run.py encode base64 "hello")
"""

import sys

from crypto_tool.tui import run as tui_run
from crypto_tool.cli import main as cli_main

if __name__ == "__main__":
    if len(sys.argv) > 1:
        cli_main()
    else:
        tui_run()

"""Module entrypoint enabling `python -m sentinel.cli`."""

from __future__ import annotations

import sys

from sentinel.cli.main import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

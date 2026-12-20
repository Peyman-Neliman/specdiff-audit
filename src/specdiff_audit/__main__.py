"""Module entrypoint for `python -m specdiff_audit`."""

from __future__ import annotations

from specdiff_audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

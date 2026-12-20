"""specdiff-audit: Deterministic, zero-dependency structured specification diff CLI."""

from __future__ import annotations

from specdiff_audit.differ import diff_files, diff_specs
from specdiff_audit.models import (
    DiffEntry,
    DiffOptions,
    DiffReport,
    DiffStatus,
    ExitCode,
    InputError,
    SpecKind,
)

__version__ = "0.1.1"

__all__ = [
    "DiffEntry",
    "DiffOptions",
    "DiffReport",
    "DiffStatus",
    "ExitCode",
    "InputError",
    "SpecKind",
    "__version__",
    "diff_files",
    "diff_specs",
]

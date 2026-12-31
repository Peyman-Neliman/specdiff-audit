"""specdiff-audit: Deterministic, zero-dependency structured specification diff CLI."""

from __future__ import annotations

from specdiff_audit.differ import diff_directories, diff_files, diff_specs, load_policy_file
from specdiff_audit.models import (
    TOOL_VERSION,
    DiffEntry,
    DiffOptions,
    DiffPolicy,
    DiffReport,
    DiffStatus,
    DirectoryManifest,
    ExitCode,
    InputError,
    PolicyRule,
    SpecKind,
)

__version__ = TOOL_VERSION

__all__ = [
    "DiffEntry",
    "DiffOptions",
    "DiffPolicy",
    "DiffReport",
    "DiffStatus",
    "DirectoryManifest",
    "ExitCode",
    "InputError",
    "PolicyRule",
    "SpecKind",
    "__version__",
    "diff_directories",
    "diff_files",
    "diff_specs",
    "load_policy_file",
]

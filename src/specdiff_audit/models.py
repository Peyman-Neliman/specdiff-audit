"""Core data models and enums for specdiff-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum


class ExitCode(IntEnum):
    """CLI process exit codes."""

    CLEAN = 0
    DRIFT = 1
    ERROR = 2


class SpecKind(str, Enum):
    """Supported structured specification formats."""

    AUTO = "auto"
    JSON = "json"
    CSV = "csv"
    MARKDOWN = "markdown"
    KV = "kv"


class DiffStatus(str, Enum):
    """Classification of a single specification change."""

    ADDED = "ADDED"
    REMOVED = "REMOVED"
    CHANGED = "CHANGED"


class InputError(Exception):
    """Raised when input files cannot be read, detected, or parsed."""


@dataclass(frozen=True)
class DiffOptions:
    """Configuration options controlling spec parsing and comparison."""

    kind: SpecKind = SpecKind.AUTO
    key_col: str | None = None
    abs_tol: float = 0.0
    rel_tol: float = 0.0
    ignore_fields: tuple[str, ...] = ()
    ignore_case: bool = False
    ignore_whitespace: bool = False
    fail_on_diff: bool = True


@dataclass(frozen=True)
class TabularSpec:
    """Normalized keyed table parsed from CSV or Markdown."""

    headers: tuple[str, ...]
    key_col: str
    rows: dict[str, dict[str, str]]
    row_lines: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class KVSpec:
    """Normalized flat/dotted key-value spec with source line hints."""

    values: dict[str, str]
    lines: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class DiffEntry:
    """A single audited diff finding between old and new specs."""

    status: DiffStatus
    path: str
    old_value: str | None
    new_value: str | None
    old_type: str | None = None
    new_type: str | None = None
    numeric_delta: float | None = None
    pct_change: float | None = None
    redacted: bool = False
    line: int = 1


@dataclass(frozen=True)
class DiffReport:
    """Complete deterministic diff audit report."""

    tool_version: str
    kind: SpecKind
    old_path: str
    new_path: str
    old_has_bom: bool
    new_has_bom: bool
    key_col: str | None
    options: DiffOptions
    entries: tuple[DiffEntry, ...]
    compared_items: int
    ignored_fields_count: int = 0
    within_tolerance_count: int = 0

    @property
    def added_count(self) -> int:
        return sum(1 for e in self.entries if e.status is DiffStatus.ADDED)

    @property
    def removed_count(self) -> int:
        return sum(1 for e in self.entries if e.status is DiffStatus.REMOVED)

    @property
    def changed_count(self) -> int:
        return sum(1 for e in self.entries if e.status is DiffStatus.CHANGED)

    @property
    def total_drifts(self) -> int:
        return len(self.entries)

    @property
    def has_drift(self) -> bool:
        return len(self.entries) > 0

    @property
    def status_label(self) -> str:
        return "DRIFT" if self.has_drift else "CLEAN"

    @property
    def exit_code(self) -> ExitCode:
        if self.has_drift and self.options.fail_on_diff:
            return ExitCode.DRIFT
        return ExitCode.CLEAN

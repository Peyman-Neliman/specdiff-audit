"""Deterministic diff engine for JSON, CSV, Markdown tables, and key-value specs."""

from __future__ import annotations

import fnmatch
import json
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from specdiff_audit.models import (
    DiffEntry,
    DiffOptions,
    DiffReport,
    DiffStatus,
    InputError,
    KVSpec,
    SpecKind,
    TabularSpec,
)
from specdiff_audit.parsers import (
    detect_kind,
    parse_csv_spec,
    parse_json_spec,
    parse_kv_spec,
    parse_markdown_spec,
    read_text_bounded,
)
from specdiff_audit.redactor import (
    REDACTED,
    is_secret_field,
    redact_field_value,
    redact_path,
    redact_text,
)

TOOL_VERSION = "0.1.1"

_NUM_TOKEN_RE = re.compile(
    r"^([$€£])?([+-]?(?:0(?:\.\d+)?|[1-9]\d{0,2}(?:,\d{3})+(?:\.\d+)?|[1-9]\d*(?:\.\d+)?))"
    r"\s*(%|ms|s|rps|rpm|req/s|kb|mb|gb|tb|kib|mib|gib|usd|eur|gbp)?$",
    re.IGNORECASE,
)
_SIMPLE_JSON_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")


def _leaf_field_name(path: str) -> str:
    """Extract the leaf field/column name from a JSON, tabular, or dotted path."""
    cleaned = path
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned.startswith("$"):
        cleaned = cleaned[1:]
    if "::" in cleaned:
        cleaned = cleaned.split("::")[-1]
    if "." in cleaned:
        cleaned = cleaned.rsplit(".", 1)[-1]
    if "[" in cleaned and cleaned.endswith("]"):
        inner = cleaned.rsplit("[", 1)[-1][:-1].strip('"').strip("'")
        if inner and not inner.isdigit():
            return inner
        cleaned = cleaned.split("[", 1)[0]
    return cleaned


def should_ignore_path(path: str, patterns: tuple[str, ...], ignore_case: bool = False) -> bool:
    """Return True if `path` (full, stripped of '$.', or leaf field) matches any glob pattern."""
    if not patterns:
        return False
    stripped = path[2:] if path.startswith("$.") else path
    leaf = _leaf_field_name(path)
    candidates = (path, stripped, leaf)
    for pat in patterns:
        for cand in candidates:
            if ignore_case:
                if fnmatch.fnmatchcase(cand.casefold(), pat.casefold()):
                    return True
            elif fnmatch.fnmatchcase(cand, pat):
                return True
    return False


def _normalize_text(value: str, options: DiffOptions) -> str:
    out = value
    if options.ignore_whitespace:
        out = " ".join(out.split())
    if options.ignore_case:
        out = out.casefold()
    return out


def _parse_numeric_token(text: str) -> tuple[Decimal, str, str] | None:
    """Parse numeric strings with optional identical currency prefix or unit suffix.

    Values are parsed as exact Decimals: float() would collapse integers above 2**53
    (IDs, account numbers, micro-unit amounts) into "equal" values and hide real drift.
    """
    match = _NUM_TOKEN_RE.fullmatch(text.strip())
    if not match:
        return None
    prefix = match.group(1) or ""
    num_str = match.group(2).replace(",", "")
    unit = (match.group(3) or "").lower()
    try:
        value = Decimal(num_str)
    except InvalidOperation:
        return None
    if not value.is_finite():
        return None
    return value, prefix, unit


def _to_decimal(value: float | Decimal) -> Decimal:
    """Exact Decimal view of a finite int, float, or Decimal (Decimal(float) is exact)."""
    return value if isinstance(value, Decimal) else Decimal(value)


def within_tolerance(
    old_num: float | Decimal, new_num: float | Decimal, abs_tol: float, rel_tol: float
) -> bool:
    """Check whether two finite numbers are equal or within absolute/relative tolerance.

    The difference is computed exactly, so integers above 2**53 that differ are never
    treated as equal because of float rounding.
    """
    old_d = _to_decimal(old_num)
    new_d = _to_decimal(new_num)
    if old_d == new_d:
        return True
    diff = float(abs(new_d - old_d))
    if abs_tol > 0.0 and diff <= abs_tol + 1e-12:
        return True
    if rel_tol > 0.0:
        scale = float(max(abs(old_d), abs(new_d)))
        if scale > 0.0 and diff <= (rel_tol * scale) + 1e-12:
            return True
    return False


def _compute_numeric_metrics(
    old_num: float | Decimal, new_num: float | Decimal
) -> tuple[float, float | None]:
    old_d = _to_decimal(old_num)
    exact_delta = _to_decimal(new_num) - old_d
    raw_delta = round(float(exact_delta), 10)
    delta = 0.0 if raw_delta == 0.0 else raw_delta
    if old_d == 0:
        return delta, None
    raw_pct = round(float(exact_delta / abs(old_d)) * 100.0, 4)
    pct = 0.0 if raw_pct == 0.0 else raw_pct
    return delta, pct


def _json_type_name(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, (int, float)):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, dict):
        return "object"
    if isinstance(val, list):
        return "array"
    return type(val).__name__


def _format_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        return val
    return json.dumps(val, ensure_ascii=False, sort_keys=True)


def _join_json_path(base: str, key: str) -> str:
    if _SIMPLE_JSON_KEY_RE.fullmatch(key):
        return f"{base}.{key}"
    return f"{base}[{json.dumps(key, ensure_ascii=False)}]"


def _make_entry(
    *,
    status: DiffStatus,
    path: str,
    old_raw: str | None,
    new_raw: str | None,
    old_type: str | None = None,
    new_type: str | None = None,
    numeric_delta: float | None = None,
    pct_change: float | None = None,
    line: int = 1,
) -> DiffEntry:
    safe_old, old_red = redact_field_value(path, old_raw)
    safe_new, new_red = redact_field_value(path, new_raw)
    is_redacted = old_red or new_red
    return DiffEntry(
        status=status,
        path=redact_text(path),
        old_value=safe_old,
        new_value=safe_new,
        old_type=old_type,
        new_type=new_type,
        numeric_delta=None if is_redacted else numeric_delta,
        pct_change=None if is_redacted else pct_change,
        redacted=is_redacted,
        line=max(1, line),
    )


class _DiffCollector:
    """Mutable accumulator for deterministic diff collection."""

    def __init__(self, options: DiffOptions) -> None:
        self.options = options
        self.entries: list[DiffEntry] = []
        self.compared_items = 0
        self.ignored_fields_count = 0
        self.within_tolerance_count = 0

    def emit_json_subtree(
        self,
        *,
        status: DiffStatus,
        path: str,
        value: Any,
        line_hints: dict[str, int],
    ) -> None:
        if should_ignore_path(path, self.options.ignore_fields, self.options.ignore_case):
            self.ignored_fields_count += 1
            return

        if isinstance(value, dict) and value:
            for key in sorted(value):
                self.emit_json_subtree(
                    status=status,
                    path=_join_json_path(path, str(key)),
                    value=value[key],
                    line_hints=line_hints,
                )
            return

        if isinstance(value, list) and value:
            for idx, item in enumerate(value):
                self.emit_json_subtree(
                    status=status,
                    path=f"{path}[{idx}]",
                    value=item,
                    line_hints=line_hints,
                )
            return

        self.compared_items += 1
        leaf = _leaf_field_name(path)
        line_no = line_hints.get(leaf, 1)
        t_name = _json_type_name(value)
        formatted = _format_scalar(value)
        if status is DiffStatus.ADDED:
            self.entries.append(
                _make_entry(
                    status=status,
                    path=path,
                    old_raw=None,
                    new_raw=formatted,
                    new_type=t_name,
                    line=line_no,
                )
            )
        else:
            self.entries.append(
                _make_entry(
                    status=status,
                    path=path,
                    old_raw=formatted,
                    new_raw=None,
                    old_type=t_name,
                    line=line_no,
                )
            )

    def compare_json(
        self,
        path: str,
        old_val: Any,
        new_val: Any,
        old_lines: dict[str, int],
        new_lines: dict[str, int],
    ) -> None:
        if path != "$" and should_ignore_path(
            path, self.options.ignore_fields, self.options.ignore_case
        ):
            self.ignored_fields_count += 1
            return

        old_type = _json_type_name(old_val)
        new_type = _json_type_name(new_val)
        leaf = _leaf_field_name(path)
        line_no = new_lines.get(leaf, old_lines.get(leaf, 1))

        if old_type != new_type:
            self.compared_items += 1
            self.entries.append(
                _make_entry(
                    status=DiffStatus.CHANGED,
                    path=path,
                    old_raw=_format_scalar(old_val),
                    new_raw=_format_scalar(new_val),
                    old_type=old_type,
                    new_type=new_type,
                    line=line_no,
                )
            )
            return

        if isinstance(old_val, dict) and isinstance(new_val, dict):
            all_keys = sorted(set(old_val.keys()) | set(new_val.keys()))
            for key in all_keys:
                child_path = _join_json_path(path, str(key))
                in_old = key in old_val
                in_new = key in new_val
                if in_old and not in_new:
                    self.emit_json_subtree(
                        status=DiffStatus.REMOVED,
                        path=child_path,
                        value=old_val[key],
                        line_hints=old_lines,
                    )
                elif in_new and not in_old:
                    self.emit_json_subtree(
                        status=DiffStatus.ADDED,
                        path=child_path,
                        value=new_val[key],
                        line_hints=new_lines,
                    )
                else:
                    self.compare_json(child_path, old_val[key], new_val[key], old_lines, new_lines)
            return

        if isinstance(old_val, list) and isinstance(new_val, list):
            max_len = max(len(old_val), len(new_val))
            for idx in range(max_len):
                elem_path = f"{path}[{idx}]"
                if idx >= len(old_val):
                    self.emit_json_subtree(
                        status=DiffStatus.ADDED,
                        path=elem_path,
                        value=new_val[idx],
                        line_hints=new_lines,
                    )
                elif idx >= len(new_val):
                    self.emit_json_subtree(
                        status=DiffStatus.REMOVED,
                        path=elem_path,
                        value=old_val[idx],
                        line_hints=old_lines,
                    )
                else:
                    self.compare_json(elem_path, old_val[idx], new_val[idx], old_lines, new_lines)
            return

        self.compared_items += 1

        if old_type == "number":
            # Exact comparison first: JSON integers are arbitrary-precision Python ints,
            # and float() would merge e.g. 9007199254740993 and 9007199254740992.
            if old_val == new_val:
                return
            if not is_secret_field(path) and within_tolerance(
                old_val, new_val, self.options.abs_tol, self.options.rel_tol
            ):
                self.within_tolerance_count += 1
                return
            delta, pct = _compute_numeric_metrics(old_val, new_val)
            self.entries.append(
                _make_entry(
                    status=DiffStatus.CHANGED,
                    path=path,
                    old_raw=_format_scalar(old_val),
                    new_raw=_format_scalar(new_val),
                    old_type="number",
                    new_type="number",
                    numeric_delta=delta,
                    pct_change=pct,
                    line=line_no,
                )
            )
            return

        if isinstance(old_val, str) and isinstance(new_val, str):
            if _normalize_text(old_val, self.options) == _normalize_text(new_val, self.options):
                return
            self.entries.append(
                _make_entry(
                    status=DiffStatus.CHANGED,
                    path=path,
                    old_raw=old_val,
                    new_raw=new_val,
                    old_type="string",
                    new_type="string",
                    line=line_no,
                )
            )
            return

        if old_val != new_val:
            self.entries.append(
                _make_entry(
                    status=DiffStatus.CHANGED,
                    path=path,
                    old_raw=_format_scalar(old_val),
                    new_raw=_format_scalar(new_val),
                    old_type=old_type,
                    new_type=new_type,
                    line=line_no,
                )
            )

    def compare_string_cell(
        self,
        path: str,
        old_raw: str,
        new_raw: str,
        line: int,
    ) -> None:
        self.compared_items += 1
        secret = is_secret_field(path)
        num_old = None if secret else _parse_numeric_token(old_raw)
        num_new = None if secret else _parse_numeric_token(new_raw)

        if (
            num_old is not None
            and num_new is not None
            and (num_old[1], num_old[2]) == (num_new[1], num_new[2])
        ):
            if num_old[0] == num_new[0]:
                return
            if within_tolerance(num_old[0], num_new[0], self.options.abs_tol, self.options.rel_tol):
                self.within_tolerance_count += 1
                return
            delta, pct = _compute_numeric_metrics(num_old[0], num_new[0])
            self.entries.append(
                _make_entry(
                    status=DiffStatus.CHANGED,
                    path=path,
                    old_raw=old_raw,
                    new_raw=new_raw,
                    old_type="number",
                    new_type="number",
                    numeric_delta=delta,
                    pct_change=pct,
                    line=line,
                )
            )
            return

        if _normalize_text(old_raw, self.options) == _normalize_text(new_raw, self.options):
            return

        self.entries.append(
            _make_entry(
                status=DiffStatus.CHANGED,
                path=path,
                old_raw=old_raw,
                new_raw=new_raw,
                old_type="string",
                new_type="string",
                line=line,
            )
        )

    def _summarize_row(
        self,
        row_key: str,
        row: dict[str, str],
        headers: tuple[str, ...],
        key_col: str,
    ) -> tuple[str, bool]:
        parts: list[str] = []
        any_redacted = is_secret_field(row_key)
        for col in headers:
            if col == key_col:
                continue
            cell_path = f"{row_key}.{col}"
            if should_ignore_path(cell_path, self.options.ignore_fields, self.options.ignore_case):
                continue
            raw_val = row.get(col, "")
            safe_val, was_red = redact_field_value(cell_path, raw_val)
            if was_red:
                any_redacted = True
            parts.append(f"{col}={safe_val if safe_val is not None else ''}")
        if not parts:
            return "(empty row)", any_redacted
        return ", ".join(parts), any_redacted

    def compare_tabular(self, old_tab: TabularSpec, new_tab: TabularSpec) -> None:
        ordered_keys = list(old_tab.rows.keys())
        for key in new_tab.rows:
            if key not in old_tab.rows:
                ordered_keys.append(key)

        all_cols = list(old_tab.headers)
        for col in new_tab.headers:
            if col not in all_cols:
                all_cols.append(col)

        old_col_set = set(old_tab.headers)
        new_col_set = set(new_tab.headers)

        for row_key in ordered_keys:
            if should_ignore_path(row_key, self.options.ignore_fields, self.options.ignore_case):
                self.ignored_fields_count += 1
                continue

            in_old = row_key in old_tab.rows
            in_new = row_key in new_tab.rows

            if in_old and not in_new:
                self.compared_items += 1
                summary, was_red = self._summarize_row(
                    row_key, old_tab.rows[row_key], old_tab.headers, old_tab.key_col
                )
                self.entries.append(
                    DiffEntry(
                        status=DiffStatus.REMOVED,
                        path=redact_text(row_key),
                        old_value=REDACTED if is_secret_field(row_key) else summary,
                        new_value=None,
                        old_type="row",
                        new_type=None,
                        redacted=was_red,
                        line=old_tab.row_lines.get(row_key, 1),
                    )
                )
                continue

            if in_new and not in_old:
                self.compared_items += 1
                summary, was_red = self._summarize_row(
                    row_key, new_tab.rows[row_key], new_tab.headers, new_tab.key_col
                )
                self.entries.append(
                    DiffEntry(
                        status=DiffStatus.ADDED,
                        path=redact_text(row_key),
                        old_value=None,
                        new_value=REDACTED if is_secret_field(row_key) else summary,
                        old_type=None,
                        new_type="row",
                        redacted=was_red,
                        line=new_tab.row_lines.get(row_key, 1),
                    )
                )
                continue

            old_row = old_tab.rows[row_key]
            new_row = new_tab.rows[row_key]
            row_line = new_tab.row_lines.get(row_key, old_tab.row_lines.get(row_key, 1))

            for col in all_cols:
                if col == old_tab.key_col or col == new_tab.key_col:
                    continue
                cell_path = f"{row_key}.{col}"
                if should_ignore_path(
                    cell_path, self.options.ignore_fields, self.options.ignore_case
                ):
                    self.ignored_fields_count += 1
                    continue

                if col in old_col_set and col not in new_col_set:
                    self.compared_items += 1
                    self.entries.append(
                        _make_entry(
                            status=DiffStatus.REMOVED,
                            path=cell_path,
                            old_raw=old_row.get(col, ""),
                            new_raw=None,
                            old_type="string",
                            line=row_line,
                        )
                    )
                elif col in new_col_set and col not in old_col_set:
                    self.compared_items += 1
                    self.entries.append(
                        _make_entry(
                            status=DiffStatus.ADDED,
                            path=cell_path,
                            old_raw=None,
                            new_raw=new_row.get(col, ""),
                            new_type="string",
                            line=row_line,
                        )
                    )
                else:
                    self.compare_string_cell(
                        cell_path, old_row.get(col, ""), new_row.get(col, ""), row_line
                    )

    def compare_kv(self, old_kv: KVSpec, new_kv: KVSpec) -> None:
        all_keys = sorted(set(old_kv.values.keys()) | set(new_kv.values.keys()))
        for key in all_keys:
            if should_ignore_path(key, self.options.ignore_fields, self.options.ignore_case):
                self.ignored_fields_count += 1
                continue
            in_old = key in old_kv.values
            in_new = key in new_kv.values
            if in_old and not in_new:
                self.compared_items += 1
                self.entries.append(
                    _make_entry(
                        status=DiffStatus.REMOVED,
                        path=key,
                        old_raw=old_kv.values[key],
                        new_raw=None,
                        old_type="string",
                        line=old_kv.lines.get(key, 1),
                    )
                )
            elif in_new and not in_old:
                self.compared_items += 1
                self.entries.append(
                    _make_entry(
                        status=DiffStatus.ADDED,
                        path=key,
                        old_raw=None,
                        new_raw=new_kv.values[key],
                        new_type="string",
                        line=new_kv.lines.get(key, 1),
                    )
                )
            else:
                line_no = new_kv.lines.get(key, old_kv.lines.get(key, 1))
                self.compare_string_cell(key, old_kv.values[key], new_kv.values[key], line_no)


def diff_specs(
    old_text: str,
    new_text: str,
    *,
    kind: SpecKind,
    options: DiffOptions | None = None,
    old_label: str = "<old>",
    new_label: str = "<new>",
    old_has_bom: bool = False,
    new_has_bom: bool = False,
) -> DiffReport:
    """Compare two in-memory specification strings deterministically."""
    if kind is SpecKind.AUTO:
        raise InputError("diff_specs requires a concrete SpecKind (json, csv, markdown, or kv)")

    opts = options or DiffOptions(kind=kind)
    collector = _DiffCollector(opts)
    resolved_key_col: str | None = None

    if kind is SpecKind.JSON:
        old_data, old_lines = parse_json_spec(old_text, old_label)
        new_data, new_lines = parse_json_spec(new_text, new_label)
        try:
            collector.compare_json("$", old_data, new_data, old_lines, new_lines)
        except RecursionError:
            raise InputError(
                "JSON nesting is too deep to compare safely "
                f"({redact_path(old_label)} vs {redact_path(new_label)})."
            ) from None
    elif kind is SpecKind.CSV:
        old_tab = parse_csv_spec(old_text, old_label, key_col=opts.key_col)
        new_tab = parse_csv_spec(new_text, new_label, key_col=opts.key_col or old_tab.key_col)
        resolved_key_col = old_tab.key_col
        collector.compare_tabular(old_tab, new_tab)
    elif kind is SpecKind.MARKDOWN:
        old_tab = parse_markdown_spec(old_text, old_label, key_col=opts.key_col)
        new_tab = parse_markdown_spec(new_text, new_label, key_col=opts.key_col or old_tab.key_col)
        resolved_key_col = old_tab.key_col
        collector.compare_tabular(old_tab, new_tab)
    elif kind is SpecKind.KV:
        old_kv = parse_kv_spec(old_text, old_label)
        new_kv = parse_kv_spec(new_text, new_label)
        collector.compare_kv(old_kv, new_kv)

    return DiffReport(
        tool_version=TOOL_VERSION,
        kind=kind,
        old_path=redact_path(old_label),
        new_path=redact_path(new_label),
        old_has_bom=old_has_bom,
        new_has_bom=new_has_bom,
        key_col=resolved_key_col,
        options=opts,
        entries=tuple(collector.entries),
        compared_items=collector.compared_items,
        ignored_fields_count=collector.ignored_fields_count,
        within_tolerance_count=collector.within_tolerance_count,
    )


def diff_files(
    old_path: Path,
    new_path: Path,
    options: DiffOptions | None = None,
) -> DiffReport:
    """Read, auto-detect, parse, and compare two specification files (strictly read-only)."""
    opts = options or DiffOptions()
    resolved_kind = detect_kind(old_path, new_path, opts.kind)
    old_text, old_bom = read_text_bounded(old_path)
    new_text, new_bom = read_text_bounded(new_path)

    return diff_specs(
        old_text,
        new_text,
        kind=resolved_kind,
        options=opts,
        old_label=str(old_path),
        new_label=str(new_path),
        old_has_bom=old_bom,
        new_has_bom=new_bom,
    )

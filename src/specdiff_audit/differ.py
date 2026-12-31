"""Deterministic diff engine for JSON, CSV, Markdown tables, and key-value specs."""

from __future__ import annotations

import fnmatch
import json
import math
import re
from dataclasses import replace
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from pathlib import Path
from typing import Any

from specdiff_audit._paths import path_kind, safe_resolve, safe_walk_spec_dir
from specdiff_audit.models import (
    TOOL_VERSION,
    VALID_SEVERITIES,
    DiffEntry,
    DiffOptions,
    DiffPolicy,
    DiffReport,
    DiffStatus,
    DirectoryManifest,
    InputError,
    KVSpec,
    PolicyRule,
    SpecKind,
    TabularSpec,
    UnsupportedContentError,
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
    is_secret_file,
    redact_field_value,
    redact_path,
    redact_text,
    sanitize_path,
)

_NUM_TOKEN_RE = re.compile(
    r"^([$€£])?([+-]?(?:0(?:\.\d+)?|[1-9]\d{0,2}(?:,\d{3})+(?:\.\d+)?|[1-9]\d*(?:\.\d+)?))"
    r"\s*(%|ms|s|rps|rpm|req/s|kb|mb|gb|tb|kib|mib|gib|usd|eur|gbp)?$",
    re.IGNORECASE,
)
_SIMPLE_JSON_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
# `[0]`, `["/v1/users"]`, and `[*]` in a policy path or ignore pattern
_PATH_INDEX_RE = re.compile(r'\[(\d+|"(?:[^"\\]|\\.)*"|\*)\]')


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


def _path_candidates(path: str) -> tuple[str, ...]:
    """Build candidate strings for glob/field matching (full, no file prefix, no $. , leaf)."""
    out: list[str] = [path]
    prefix, separator, inner = path.partition("::")
    if separator:
        out.append(inner)
    else:
        prefix, inner = "", path
    if inner.startswith(("$.", "$[")):
        short = inner[2:] if inner.startswith("$.") else inner[1:]
        out.append(short)
        if separator:
            out.append(f"{prefix}::{short}")
    out.append(_leaf_field_name(path))
    return tuple(out)


@lru_cache(maxsize=1024)
def _glob_variants(pattern: str) -> tuple[str, ...]:
    """Return the fnmatch patterns to try: brackets as written in a path, then as a plain glob.

    fnmatch reads `[0]` as "the character 0", so an index has to be escaped to match itself.
    """
    literal = _PATH_INDEX_RE.sub(lambda m: "[[]" + m.group(1).replace("[", "[[]") + "[]]", pattern)
    return tuple(dict.fromkeys((literal, pattern.replace("[*]", "[[]*[]]"))))


def _match_glob(path: str, pattern: str, ignore_case: bool = False) -> bool:
    candidates = _path_candidates(path)
    if ignore_case:
        pattern = pattern.casefold()
        candidates = tuple(cand.casefold() for cand in candidates)
    return any(
        fnmatch.fnmatchcase(cand, variant)
        for variant in _glob_variants(pattern)
        for cand in candidates
    )


def should_ignore_path(path: str, patterns: tuple[str, ...], ignore_case: bool = False) -> bool:
    """Return True if `path` (full, stripped of '$.', or leaf field) matches any glob pattern."""
    if not patterns:
        return False
    return any(_match_glob(path, pat, ignore_case=ignore_case) for pat in patterns)


def _policy_tolerance(item: dict[str, Any], name: str, idx: int, safe_label: str) -> float | None:
    raw = item.get(name)
    if raw is None:
        return None
    value = math.nan
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        try:
            value = float(raw)
        except OverflowError:  # an integer above the range of a double
            value = math.inf
    if not math.isfinite(value) or value < 0.0:
        raise InputError(
            f"Policy rule #{idx} '{name}' must be a finite number >= 0 in {safe_label}."
        )
    return value


def load_policy_file(path: Path) -> DiffPolicy:
    """Load and validate a declarative JSON `--policy` file (Policy P1, bounded 5 MiB)."""
    text, _has_bom = read_text_bounded(path)
    safe_label = redact_path(str(path))
    data, _ = parse_json_spec(text, safe_label)
    if not isinstance(data, dict):
        raise InputError(f"Policy file must be a JSON object: {safe_label}")

    default_sev_raw = data.get("default_severity", "error")
    if not isinstance(default_sev_raw, str) or default_sev_raw.lower() not in VALID_SEVERITIES:
        raise InputError(
            f"Invalid policy default_severity in {safe_label}; expected error, warning, or info."
        )
    default_sev = default_sev_raw.lower()

    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise InputError(f"Policy 'rules' must be a JSON array in {safe_label}.")

    rules: list[PolicyRule] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise InputError(f"Policy rule #{idx} must be a JSON object in {safe_label}.")
        pat = item.get("path")
        if not isinstance(pat, str) or not pat.strip():
            raise InputError(f"Policy rule #{idx} requires a non-empty 'path' in {safe_label}.")

        abs_tol = _policy_tolerance(item, "abs_tol", idx, safe_label)
        rel_tol = _policy_tolerance(item, "rel_tol", idx, safe_label)

        ignore_raw = item.get("ignore", False)
        if not isinstance(ignore_raw, bool):
            raise InputError(f"Policy rule #{idx} 'ignore' must be a boolean in {safe_label}.")

        sev_raw = item.get("severity")
        sev: str | None = None
        if sev_raw is not None:
            if not isinstance(sev_raw, str) or sev_raw.lower() not in VALID_SEVERITIES:
                raise InputError(
                    f"Policy rule #{idx} 'severity' must be error, warning, or info "
                    f"in {safe_label}."
                )
            sev = sev_raw.lower()

        rules.append(
            PolicyRule(
                path=pat.strip(),
                abs_tol=abs_tol,
                rel_tol=rel_tol,
                ignore=ignore_raw,
                severity=sev,
            )
        )

    return DiffPolicy(default_severity=default_sev, rules=tuple(rules))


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
    diff_d, scale_d = abs(new_d - old_d), max(abs(old_d), abs(new_d))
    if not math.isfinite(float(diff_d)) or not math.isfinite(float(scale_d)):
        # Beyond the range of a double: inf <= inf would accept any change.
        return diff_d <= max(Decimal(abs_tol), Decimal(rel_tol) * scale_d)
    diff = float(diff_d)
    if abs_tol > 0.0 and diff <= abs_tol + 1e-12:
        return True
    if rel_tol > 0.0:
        scale = float(scale_d)
        if scale > 0.0 and diff <= (rel_tol * scale) + 1e-12:
            return True
    return False


def _compute_numeric_metrics(
    old_num: float | Decimal, new_num: float | Decimal
) -> tuple[float | None, float | None]:
    """Return `(delta, percent)`; None where a double cannot hold the result."""

    def rounded(value: float, digits: int) -> float | None:
        number = round(value, digits)
        if not math.isfinite(number):
            return None
        return 0.0 if number == 0.0 else number

    old_d = _to_decimal(old_num)
    exact_delta = _to_decimal(new_num) - old_d
    delta = rounded(float(exact_delta), 10)
    if old_d == 0:
        return delta, None
    return delta, rounded(float(exact_delta / abs(old_d)) * 100.0, 4)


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


def _redact_tree(value: Any, secret: bool = False) -> Any:
    """Redact a container by key before it is dumped as one value.

    Afterwards only `"name": "text"` pairs are recognisable, not numbers, lists, or maps under a
    secret name.
    """
    if isinstance(value, dict):
        return {k: _redact_tree(v, secret or is_secret_field(str(k))) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_tree(item, secret) for item in value]
    if secret:
        return REDACTED
    return redact_text(value) if isinstance(value, str) else value


def _format_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        return val
    return json.dumps(_redact_tree(val), ensure_ascii=False, sort_keys=True)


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
    severity: str = "error",
    prefix: str = "",
) -> DiffEntry:
    """Build a redacted entry; `prefix` is the `file::` part of `path` in a directory diff."""
    # "<file added>" and similar values come from the tool itself.
    if is_secret_file(prefix) and "file" not in (old_type, new_type):
        safe_old = None if old_raw is None else REDACTED
        safe_new = None if new_raw is None else REDACTED
        is_redacted = True
    else:
        safe_old, old_red = redact_field_value(path[len(prefix) :], old_raw)
        safe_new, new_red = redact_field_value(path[len(prefix) :], new_raw)
        is_redacted = old_red or new_red or REDACTED in f"{old_raw}{new_raw}"
    eff_old_type = (
        old_type if old_type is not None else ("missing" if status is DiffStatus.ADDED else None)
    )
    eff_new_type = (
        new_type if new_type is not None else ("missing" if status is DiffStatus.REMOVED else None)
    )
    return DiffEntry(
        status=status,
        path=sanitize_path(path),
        old_value=safe_old,
        new_value=safe_new,
        old_type=eff_old_type,
        new_type=eff_new_type,
        numeric_delta=None if is_redacted else numeric_delta,
        pct_change=None if is_redacted else pct_change,
        redacted=is_redacted,
        line=max(1, line),
        severity=severity,
        file=prefix.removesuffix("::") or None,
    )


class _DiffCollector:
    """Mutable accumulator for deterministic diff collection."""

    def __init__(self, options: DiffOptions, *, path_prefix: str = "") -> None:
        self.options = options
        self.path_prefix = path_prefix
        self.entries: list[DiffEntry] = []
        self.compared_items = 0
        self.ignored_fields_count = 0
        self.within_tolerance_count = 0

    def _prefixed(self, path: str) -> str:
        return f"{self.path_prefix}{path}" if self.path_prefix else path

    def _policy_for(self, path: str) -> tuple[bool, float, float, str]:
        """Resolve `(ignored, abs_tol, rel_tol, severity)` for a field path."""
        full = self._prefixed(path)
        if should_ignore_path(full, self.options.ignore_fields, self.options.ignore_case):
            return True, self.options.abs_tol, self.options.rel_tol, "error"
        policy = self.options.policy
        if policy is None:
            return False, self.options.abs_tol, self.options.rel_tol, "error"
        for rule in policy.rules:
            if _match_glob(full, rule.path, ignore_case=self.options.ignore_case):
                if rule.ignore:
                    return True, self.options.abs_tol, self.options.rel_tol, policy.default_severity
                eff_abs = rule.abs_tol if rule.abs_tol is not None else self.options.abs_tol
                eff_rel = rule.rel_tol if rule.rel_tol is not None else self.options.rel_tol
                eff_sev = rule.severity if rule.severity is not None else policy.default_severity
                return False, eff_abs, eff_rel, eff_sev
        return False, self.options.abs_tol, self.options.rel_tol, policy.default_severity

    def emit_json_subtree(
        self,
        *,
        status: DiffStatus,
        path: str,
        value: Any,
        line_hints: dict[str, int],
    ) -> None:
        ignored, _, _, sev = self._policy_for(path)
        if ignored:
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
        full_path = self._prefixed(path)
        if status is DiffStatus.ADDED:
            self.entries.append(
                _make_entry(
                    prefix=self.path_prefix,
                    status=status,
                    path=full_path,
                    old_raw=None,
                    new_raw=formatted,
                    old_type="missing",
                    new_type=t_name,
                    line=line_no,
                    severity=sev,
                )
            )
        else:
            self.entries.append(
                _make_entry(
                    prefix=self.path_prefix,
                    status=status,
                    path=full_path,
                    old_raw=formatted,
                    new_raw=None,
                    old_type=t_name,
                    new_type="missing",
                    line=line_no,
                    severity=sev,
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
        if path != "$":
            ignored, eff_abs, eff_rel, sev = self._policy_for(path)
            if ignored:
                self.ignored_fields_count += 1
                return
        else:
            _, eff_abs, eff_rel, sev = self._policy_for(path)

        old_type = _json_type_name(old_val)
        new_type = _json_type_name(new_val)
        leaf = _leaf_field_name(path)
        line_no = new_lines.get(leaf, old_lines.get(leaf, 1))
        full_path = self._prefixed(path)

        if old_type != new_type:
            self.compared_items += 1
            self.entries.append(
                _make_entry(
                    prefix=self.path_prefix,
                    status=DiffStatus.CHANGED,
                    path=full_path,
                    old_raw=_format_scalar(old_val),
                    new_raw=_format_scalar(new_val),
                    old_type=old_type,
                    new_type=new_type,
                    line=line_no,
                    severity=sev,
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
            if not is_secret_field(path) and within_tolerance(old_val, new_val, eff_abs, eff_rel):
                self.within_tolerance_count += 1
                return
            delta, pct = _compute_numeric_metrics(old_val, new_val)
            self.entries.append(
                _make_entry(
                    prefix=self.path_prefix,
                    status=DiffStatus.CHANGED,
                    path=full_path,
                    old_raw=_format_scalar(old_val),
                    new_raw=_format_scalar(new_val),
                    old_type="number",
                    new_type="number",
                    numeric_delta=delta,
                    pct_change=pct,
                    line=line_no,
                    severity=sev,
                )
            )
            return

        if isinstance(old_val, str) and isinstance(new_val, str):
            if _normalize_text(old_val, self.options) == _normalize_text(new_val, self.options):
                return
            self.entries.append(
                _make_entry(
                    prefix=self.path_prefix,
                    status=DiffStatus.CHANGED,
                    path=full_path,
                    old_raw=old_val,
                    new_raw=new_val,
                    old_type="string",
                    new_type="string",
                    line=line_no,
                    severity=sev,
                )
            )
            return

        if old_val != new_val:
            self.entries.append(
                _make_entry(
                    prefix=self.path_prefix,
                    status=DiffStatus.CHANGED,
                    path=full_path,
                    old_raw=_format_scalar(old_val),
                    new_raw=_format_scalar(new_val),
                    old_type=old_type,
                    new_type=new_type,
                    line=line_no,
                    severity=sev,
                )
            )

    def compare_string_cell(
        self,
        path: str,
        old_raw: str,
        new_raw: str,
        line: int,
    ) -> None:
        _, eff_abs, eff_rel, sev = self._policy_for(path)
        full_path = self._prefixed(path)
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
            if within_tolerance(num_old[0], num_new[0], eff_abs, eff_rel):
                self.within_tolerance_count += 1
                return
            delta, pct = _compute_numeric_metrics(num_old[0], num_new[0])
            self.entries.append(
                _make_entry(
                    prefix=self.path_prefix,
                    status=DiffStatus.CHANGED,
                    path=full_path,
                    old_raw=old_raw,
                    new_raw=new_raw,
                    old_type="number",
                    new_type="number",
                    numeric_delta=delta,
                    pct_change=pct,
                    line=line,
                    severity=sev,
                )
            )
            return

        if _normalize_text(old_raw, self.options) == _normalize_text(new_raw, self.options):
            return

        self.entries.append(
            _make_entry(
                prefix=self.path_prefix,
                status=DiffStatus.CHANGED,
                path=full_path,
                old_raw=old_raw,
                new_raw=new_raw,
                old_type="string",
                new_type="string",
                line=line,
                severity=sev,
            )
        )

    def _hides_row(self, row_key: str) -> bool:
        return is_secret_field(row_key) or is_secret_file(self.path_prefix)

    def _summarize_row(
        self,
        row_key: str,
        row: dict[str, str],
        headers: tuple[str, ...],
        key_col: str,
    ) -> tuple[str, bool]:
        parts: list[str] = []
        any_redacted = is_secret_field(row_key) or is_secret_file(self.path_prefix)
        for col in headers:
            if col == key_col:
                continue
            cell_path = f"{row_key}.{col}"
            ignored, _, _, _ = self._policy_for(cell_path)
            if ignored:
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

        all_cols = list(dict.fromkeys((*old_tab.headers, *new_tab.headers)))
        old_col_set = set(old_tab.headers)
        new_col_set = set(new_tab.headers)

        for row_key in ordered_keys:
            ignored, _, _, row_sev = self._policy_for(row_key)
            if ignored:
                self.ignored_fields_count += 1
                continue

            in_old = row_key in old_tab.rows
            in_new = row_key in new_tab.rows
            full_row = self._prefixed(row_key)

            if in_old and not in_new:
                self.compared_items += 1
                summary, was_red = self._summarize_row(
                    row_key, old_tab.rows[row_key], old_tab.headers, old_tab.key_col
                )
                self.entries.append(
                    DiffEntry(
                        status=DiffStatus.REMOVED,
                        path=sanitize_path(full_row),
                        old_value=REDACTED if self._hides_row(row_key) else summary,
                        new_value=None,
                        old_type="row",
                        new_type="missing",
                        redacted=was_red,
                        line=old_tab.row_lines.get(row_key, 1),
                        severity=row_sev,
                        file=self.path_prefix.removesuffix("::") or None,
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
                        path=sanitize_path(full_row),
                        old_value=None,
                        new_value=REDACTED if self._hides_row(row_key) else summary,
                        old_type="missing",
                        new_type="row",
                        redacted=was_red,
                        line=new_tab.row_lines.get(row_key, 1),
                        severity=row_sev,
                        file=self.path_prefix.removesuffix("::") or None,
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
                cell_ignored, _, _, cell_sev = self._policy_for(cell_path)
                if cell_ignored:
                    self.ignored_fields_count += 1
                    continue

                if col in old_col_set and col not in new_col_set:
                    self.compared_items += 1
                    self.entries.append(
                        _make_entry(
                            prefix=self.path_prefix,
                            status=DiffStatus.REMOVED,
                            path=self._prefixed(cell_path),
                            old_raw=old_row.get(col, ""),
                            new_raw=None,
                            old_type="string",
                            new_type="missing",
                            line=row_line,
                            severity=cell_sev,
                        )
                    )
                elif col in new_col_set and col not in old_col_set:
                    self.compared_items += 1
                    self.entries.append(
                        _make_entry(
                            prefix=self.path_prefix,
                            status=DiffStatus.ADDED,
                            path=self._prefixed(cell_path),
                            old_raw=None,
                            new_raw=new_row.get(col, ""),
                            old_type="missing",
                            new_type="string",
                            line=row_line,
                            severity=cell_sev,
                        )
                    )
                else:
                    self.compare_string_cell(
                        cell_path, old_row.get(col, ""), new_row.get(col, ""), row_line
                    )

    def compare_kv(self, old_kv: KVSpec, new_kv: KVSpec) -> None:
        all_keys = sorted(set(old_kv.values.keys()) | set(new_kv.values.keys()))
        for key in all_keys:
            ignored, _, _, sev = self._policy_for(key)
            if ignored:
                self.ignored_fields_count += 1
                continue
            in_old = key in old_kv.values
            in_new = key in new_kv.values
            full_key = self._prefixed(key)
            if in_old and not in_new:
                self.compared_items += 1
                self.entries.append(
                    _make_entry(
                        prefix=self.path_prefix,
                        status=DiffStatus.REMOVED,
                        path=full_key,
                        old_raw=old_kv.values[key],
                        new_raw=None,
                        old_type="string",
                        new_type="missing",
                        line=old_kv.lines.get(key, 1),
                        severity=sev,
                    )
                )
            elif in_new and not in_old:
                self.compared_items += 1
                self.entries.append(
                    _make_entry(
                        prefix=self.path_prefix,
                        status=DiffStatus.ADDED,
                        path=full_key,
                        old_raw=None,
                        new_raw=new_kv.values[key],
                        old_type="missing",
                        new_type="string",
                        line=new_kv.lines.get(key, 1),
                        severity=sev,
                    )
                )
            else:
                line_no = new_kv.lines.get(key, old_kv.lines.get(key, 1))
                self.compare_string_cell(key, old_kv.values[key], new_kv.values[key], line_no)


def _filter_entries_by_status(
    entries: list[DiffEntry], only_statuses: tuple[DiffStatus, ...]
) -> list[DiffEntry]:
    if not only_statuses:
        return entries
    allowed = frozenset(only_statuses)
    return [e for e in entries if e.status in allowed]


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
    path_prefix: str = "",
) -> DiffReport:
    """Compare two in-memory specification strings deterministically."""
    if kind in (SpecKind.AUTO, SpecKind.DIRECTORY):
        raise InputError("diff_specs requires a concrete SpecKind (json, csv, markdown, or kv)")

    opts = options or DiffOptions(kind=kind)
    collector = _DiffCollector(opts, path_prefix=path_prefix)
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

    filtered = _filter_entries_by_status(collector.entries, opts.only_statuses)

    return DiffReport(
        tool_version=TOOL_VERSION,
        kind=kind,
        old_path=redact_path(old_label),
        new_path=redact_path(new_label),
        old_has_bom=old_has_bom,
        new_has_bom=new_has_bom,
        key_col=resolved_key_col,
        options=opts,
        entries=tuple(filtered),
        compared_items=collector.compared_items,
        ignored_fields_count=collector.ignored_fields_count,
        within_tolerance_count=collector.within_tolerance_count,
    )


def diff_directories(
    old_dir: Path,
    new_dir: Path,
    options: DiffOptions | None = None,
    *,
    old_label: str | None = None,
    new_label: str | None = None,
) -> DiffReport:
    """Compare two directories of structured specs safely (Policy P1, lstat-first)."""
    opts = options or DiffOptions()
    old_files = safe_walk_spec_dir(old_dir)
    new_files = safe_walk_spec_dir(new_dir)

    all_rel = sorted(set(old_files) | set(new_files))
    added_files: list[str] = []
    removed_files: list[str] = []
    changed_files: list[str] = []
    unchanged_files: list[str] = []

    all_entries: list[DiffEntry] = []
    compared_items = 0
    ignored_fields_count = 0
    within_tolerance_count = 0
    policy_probe = _DiffCollector(opts)

    for rel in all_rel:
        in_old = rel in old_files
        in_new = rel in new_files
        if in_new and not in_old:
            added_files.append(rel)
            file_path_id = f"{rel}::<file>"
            ignored, _, _, sev = policy_probe._policy_for(file_path_id)
            if ignored:
                ignored_fields_count += 1
                continue
            compared_items += 1
            all_entries.append(
                _make_entry(
                    status=DiffStatus.ADDED,
                    path=file_path_id,
                    old_raw=None,
                    new_raw="<file added>",
                    old_type="missing",
                    new_type="file",
                    line=1,
                    severity=sev,
                    prefix=f"{rel}::",
                )
            )
            continue

        if in_old and not in_new:
            removed_files.append(rel)
            file_path_id = f"{rel}::<file>"
            ignored, _, _, sev = policy_probe._policy_for(file_path_id)
            if ignored:
                ignored_fields_count += 1
                continue
            compared_items += 1
            all_entries.append(
                _make_entry(
                    status=DiffStatus.REMOVED,
                    path=file_path_id,
                    old_raw="<file removed>",
                    new_raw=None,
                    old_type="file",
                    new_type="missing",
                    line=1,
                    severity=sev,
                    prefix=f"{rel}::",
                )
            )
            continue

        # Present in both directories
        p_old = old_files[rel]
        p_new = new_files[rel]
        texts: tuple[str, str] | None = None
        try:
            resolved_kind = detect_kind(p_old, p_new, opts.kind)
            old_text, old_bom = read_text_bounded(p_old)
            new_text, new_bom = read_text_bounded(p_new)
            texts = (old_text, new_text)
            sub_report = diff_specs(
                old_text,
                new_text,
                kind=resolved_kind,
                # Statuses are filtered at the end: here every change marks the file as changed.
                options=replace(opts, only_statuses=()),
                old_label=str(p_old),
                new_label=str(p_new),
                old_has_bom=old_bom,
                new_has_bom=new_bom,
                path_prefix=f"{rel}::",
            )
        except InputError as exc:
            # One file without comparable fields (a README, a CI workflow) must not end the audit.
            ignored, _, _, _ = policy_probe._policy_for(f"{rel}::<any field>")
            if ignored:
                ignored_fields_count += 1
                continue
            if texts is not None and texts[0] == texts[1]:
                unchanged_files.append(rel)
                continue
            if not isinstance(exc, UnsupportedContentError):
                raise
            changed_files.append(rel)
            compared_items += 1
            _, _, _, sev = policy_probe._policy_for(f"{rel}::<file>")
            all_entries.append(
                _make_entry(
                    status=DiffStatus.CHANGED,
                    path=f"{rel}::<file>",
                    old_raw="<file>",
                    new_raw="<file changed, no comparable fields>",
                    old_type="file",
                    new_type="file",
                    severity=sev,
                    prefix=f"{rel}::",
                )
            )
            continue
        compared_items += sub_report.compared_items
        ignored_fields_count += sub_report.ignored_fields_count
        within_tolerance_count += sub_report.within_tolerance_count
        if sub_report.entries:
            changed_files.append(rel)
            all_entries.extend(sub_report.entries)
        else:
            unchanged_files.append(rel)

    filtered = _filter_entries_by_status(all_entries, opts.only_statuses)
    manifest = DirectoryManifest(
        added_files=tuple(added_files),
        removed_files=tuple(removed_files),
        changed_files=tuple(changed_files),
        unchanged_files=tuple(unchanged_files),
    )

    return DiffReport(
        tool_version=TOOL_VERSION,
        kind=SpecKind.DIRECTORY,
        old_path=redact_path(old_label if old_label is not None else str(old_dir)),
        new_path=redact_path(new_label if new_label is not None else str(new_dir)),
        old_has_bom=False,
        new_has_bom=False,
        key_col=opts.key_col,
        options=opts,
        entries=tuple(filtered),
        compared_items=compared_items,
        ignored_fields_count=ignored_fields_count,
        within_tolerance_count=within_tolerance_count,
        directory_manifest=manifest,
    )


def diff_files(
    old_path: Path,
    new_path: Path,
    options: DiffOptions | None = None,
) -> DiffReport:
    """Read, auto-detect, parse, and compare two spec files or spec directories (read-only)."""
    opts = options or DiffOptions()
    old_res = safe_resolve(old_path)
    new_res = safe_resolve(new_path)

    shown = (redact_path(str(old_path)), redact_path(str(new_path)))
    kinds = (path_kind(old_res, shown[0]), path_kind(new_res, shown[1]))
    for label, found in zip(shown, kinds, strict=True):
        if not found:
            raise InputError(f"File not found: {label}")
    if "dir" in kinds:
        if kinds == ("dir", "dir"):
            return diff_directories(
                old_res,
                new_res,
                options=opts,
                old_label=str(old_path),
                new_label=str(new_path),
            )
        raise InputError(
            "Cannot compare a directory against a single file; pass two files or two directories."
        )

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

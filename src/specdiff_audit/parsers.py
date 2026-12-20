"""Stdlib-only parsers for JSON, CSV, Markdown GFM tables, and key-value specs."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any

from specdiff_audit.models import InputError, KVSpec, SpecKind, TabularSpec
from specdiff_audit.redactor import redact_path, redact_text

MAX_SPEC_BYTES = 10 * 1024 * 1024  # 10 MiB bounded read safety cap

_EXT_MAP: dict[str, SpecKind] = {
    ".json": SpecKind.JSON,
    ".csv": SpecKind.CSV,
    ".md": SpecKind.MARKDOWN,
    ".markdown": SpecKind.MARKDOWN,
    ".yml": SpecKind.KV,
    ".yaml": SpecKind.KV,
    ".toml": SpecKind.KV,
    ".ini": SpecKind.KV,
    ".cfg": SpecKind.KV,
    ".conf": SpecKind.KV,
    ".env": SpecKind.KV,
    ".properties": SpecKind.KV,
    ".txt": SpecKind.KV,
}

_MD_DELIM_CELL_RE = re.compile(r"^:?-{1,}:?$")
_MD_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*$")
_SECTION_RE = re.compile(r"^\[([^\[\]\r\n]+)\]$")
_LIST_ITEM_RE = re.compile(r"^-\s+(.*)$")


def read_text_bounded(path: Path, max_bytes: int = MAX_SPEC_BYTES) -> tuple[str, bool]:
    """Read a UTF-8 text file safely with size cap and UTF-8 BOM detection."""
    safe_path = redact_path(str(path))
    if not path.exists():
        raise InputError(f"File not found: {safe_path}")
    if not path.is_file():
        raise InputError(f"Not a regular file: {safe_path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"Cannot stat file {safe_path}: {redact_text(str(exc))}") from exc
    if size > max_bytes:
        raise InputError(f"File exceeds {max_bytes // (1024 * 1024)} MiB safety limit: {safe_path}")

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InputError(f"Cannot read file {safe_path}: {redact_text(str(exc))}") from exc

    has_bom = raw.startswith(b"\xef\xbb\xbf")
    payload = raw[3:] if has_bom else raw
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"File is not valid UTF-8 ({safe_path}): {exc.reason}") from exc
    return text, has_bom


def detect_kind(old_path: Path, new_path: Path, requested: SpecKind) -> SpecKind:
    """Resolve concrete spec kind from explicit flag or file extensions."""
    if requested is not SpecKind.AUTO:
        return requested

    old_kind = _EXT_MAP.get(old_path.suffix.lower())
    new_kind = _EXT_MAP.get(new_path.suffix.lower())

    if old_kind is not None and new_kind is not None:
        if old_kind is not new_kind:
            raise InputError(
                f"Mismatched spec formats: {redact_path(str(old_path))} ({old_kind.value}) vs "
                f"{redact_path(str(new_path))} ({new_kind.value}). Pass --kind explicitly."
            )
        return old_kind
    if old_kind is not None:
        return old_kind
    if new_kind is not None:
        return new_kind
    raise InputError(
        f"Cannot auto-detect spec format from extensions "
        f"({old_path.suffix or '<none>'}, {new_path.suffix or '<none>'}). "
        "Pass --kind json|csv|markdown|kv."
    )


def _reject_non_finite(token: str) -> Any:
    raise InputError(f"Non-standard JSON numeric literal not allowed: {token}")


def parse_json_spec(text: str, source_label: str) -> tuple[Any, dict[str, int]]:
    """Parse JSON text strictly (rejecting NaN/Infinity) and capture key line hints."""
    safe_label = redact_path(source_label)
    try:
        data = json.loads(text, parse_constant=_reject_non_finite)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"Malformed JSON in {safe_label} at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except RecursionError:
        raise InputError(f"JSON nesting in {safe_label} is too deep to parse safely.") from None

    line_hints: dict[str, int] = {}
    key_re = re.compile(r'"([^"\\]+)"\s*:')
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in key_re.finditer(line):
            key = match.group(1)
            line_hints.setdefault(key, lineno)
    return data, line_hints


def parse_csv_spec(text: str, source_label: str, key_col: str | None = None) -> TabularSpec:
    """Parse RFC 4180 CSV text into a keyed table preserving row line numbers."""
    safe_label = redact_path(source_label)
    reader = csv.reader(io.StringIO(text, newline=""))
    headers: list[str] | None = None
    rows: dict[str, dict[str, str]] = {}
    row_lines: dict[str, int] = {}
    resolved_key: str | None = None
    key_idx = 0

    for raw_row in reader:
        line_no = max(1, reader.line_num)
        if not raw_row or all(cell.strip() == "" for cell in raw_row):
            continue

        if headers is None:
            headers = [cell.strip() for cell in raw_row]
            if not headers or any(h == "" for h in headers):
                raise InputError(f"CSV header row contains empty column name in {safe_label}")
            if len(set(headers)) != len(headers):
                raise InputError(f"CSV header row contains duplicate column names in {safe_label}")
            resolved_key = key_col if key_col is not None else headers[0]
            if resolved_key not in headers:
                avail = ", ".join(headers)
                raise InputError(
                    f"Key column '{resolved_key}' not found in {safe_label} (available: {avail})"
                )
            key_idx = headers.index(resolved_key)
            continue

        padded = list(raw_row) + [""] * max(0, len(headers) - len(raw_row))
        if len(padded) > len(headers):
            raise InputError(
                f"CSV row at line {line_no} in {safe_label} has {len(raw_row)} columns "
                f"(expected {len(headers)})"
            )
        row_key = padded[key_idx].strip()
        if not row_key:
            raise InputError(
                f"Empty value in key column '{resolved_key}' at line {line_no} in {safe_label}"
            )
        if row_key in rows:
            raise InputError(
                f"Duplicate key '{redact_text(row_key)}' in column '{resolved_key}' "
                f"at line {line_no} in {safe_label}"
            )
        rows[row_key] = {headers[i]: padded[i].strip() for i in range(len(headers))}
        row_lines[row_key] = line_no

    if headers is None or resolved_key is None:
        raise InputError(f"CSV file is empty or missing header row: {safe_label}")

    return TabularSpec(
        headers=tuple(headers),
        key_col=resolved_key,
        rows=rows,
        row_lines=row_lines,
    )


def _split_md_pipe_row(line: str) -> list[str]:
    """Split a GFM Markdown table row on unescaped '|' characters."""
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith(r"\|"):
        stripped = stripped[:-1]

    cells: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in stripped:
        if escaped:
            if ch == "|":
                buf.append("|")
            else:
                buf.append("\\")
                buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "|":
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if escaped:
        buf.append("\\")
    cells.append("".join(buf).strip())
    return cells


def _is_md_delimiter_row(line: str, expected_cols: int) -> bool:
    if "|" not in line:
        return False
    cells = _split_md_pipe_row(line)
    if len(cells) != expected_cols:
        return False
    return all(bool(_MD_DELIM_CELL_RE.fullmatch(cell)) for cell in cells)


def parse_markdown_spec(text: str, source_label: str, key_col: str | None = None) -> TabularSpec:
    """Extract one or more GFM pipe tables from Markdown into a keyed TabularSpec."""
    safe_label = redact_path(source_label)
    lines = text.splitlines()
    tables: list[tuple[str, list[str], list[tuple[int, list[str]]]]] = []

    in_fence = False
    fence_char = ""
    current_heading = ""
    idx = 0

    while idx < len(lines):
        raw = lines[idx]
        stripped = raw.strip()

        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
            elif marker[0] == fence_char:
                in_fence = False
            idx += 1
            continue

        if in_fence:
            idx += 1
            continue

        heading_match = _MD_HEADING_RE.match(stripped)
        if heading_match:
            current_heading = heading_match.group(1).strip()
            idx += 1
            continue

        if "|" in stripped and idx + 1 < len(lines):
            headers = _split_md_pipe_row(raw)
            if (
                len(headers) >= 2
                and all(h != "" for h in headers)
                and _is_md_delimiter_row(lines[idx + 1], len(headers))
            ):
                table_rows: list[tuple[int, list[str]]] = []
                row_idx = idx + 2
                while row_idx < len(lines):
                    row_line = lines[row_idx].strip()
                    if not row_line or "|" not in row_line or row_line.startswith(("```", "~~~")):
                        break
                    cells = _split_md_pipe_row(lines[row_idx])
                    padded = cells[: len(headers)] + [""] * max(0, len(headers) - len(cells))
                    table_rows.append((row_idx + 1, padded))
                    row_idx += 1
                label = current_heading or f"table_{len(tables) + 1}"
                tables.append((label, headers, table_rows))
                idx = row_idx
                continue

        idx += 1

    if not tables:
        raise InputError(f"No GFM Markdown pipe table found in {safe_label}")

    all_headers: list[str] = []
    rows: dict[str, dict[str, str]] = {}
    row_lines: dict[str, int] = {}
    multi_table = len(tables) > 1
    resolved_key_global: str | None = None

    for table_idx, (label, headers, table_rows) in enumerate(tables, start=1):
        if len(set(headers)) != len(headers):
            raise InputError(
                f"Markdown table #{table_idx} contains duplicate column names in {safe_label}"
            )
        t_key = key_col if key_col is not None else headers[0]
        if t_key not in headers:
            avail = ", ".join(headers)
            raise InputError(
                f"Key column '{t_key}' not found in Markdown table #{table_idx} of {safe_label} "
                f"(available: {avail})"
            )
        if resolved_key_global is None:
            resolved_key_global = t_key
        key_idx = headers.index(t_key)
        for h in headers:
            if h not in all_headers:
                all_headers.append(h)

        for line_no, cells in table_rows:
            raw_key = cells[key_idx].strip()
            if not raw_key:
                raise InputError(
                    f"Empty value in key column '{t_key}' at line {line_no} in {safe_label}"
                )
            row_key = f"{label}::{raw_key}" if multi_table else raw_key
            if row_key in rows:
                raise InputError(
                    f"Duplicate key '{redact_text(row_key)}' at line {line_no} in {safe_label}"
                )
            rows[row_key] = {headers[i]: cells[i].strip() for i in range(len(headers))}
            row_lines[row_key] = line_no

    assert resolved_key_global is not None
    return TabularSpec(
        headers=tuple(all_headers),
        key_col=resolved_key_global,
        rows=rows,
        row_lines=row_lines,
    )


def _strip_inline_comment(val: str) -> str:
    """Strip unquoted inline `# ...` comments and unwrap matching quotes."""
    s = val.strip()
    if not s:
        return ""
    if s[0] in ('"', "'"):
        quote = s[0]
        buf: list[str] = []
        escaped = False
        for ch in s[1:]:
            if escaped:
                buf.append(ch)
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                return "".join(buf)
            else:
                buf.append(ch)
        return s.strip(quote)

    in_single = False
    in_double = False
    for idx, ch in enumerate(s):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or s[idx - 1].isspace()):
            return s[:idx].rstrip()
    return s


def _split_kv_line(stripped: str) -> tuple[str, str] | None:
    """Split a `key: value` or `key = value` line without breaking URLs."""
    eq_pos = stripped.find("=")
    colon_pos = -1
    for idx, ch in enumerate(stripped):
        if ch == ":":
            next_slice = stripped[idx + 1 :]
            if next_slice.startswith("//"):
                continue
            if not next_slice or next_slice[0].isspace() or eq_pos == -1:
                colon_pos = idx
                break

    if eq_pos != -1 and (colon_pos == -1 or eq_pos < colon_pos):
        key_part = stripped[:eq_pos].strip()
        val_part = stripped[eq_pos + 1 :]
        if key_part.startswith("export "):
            key_part = key_part[7:].strip()
        return (key_part, val_part) if key_part else None

    if colon_pos != -1:
        key_part = stripped[:colon_pos].strip()
        val_part = stripped[colon_pos + 1 :]
        return (key_part, val_part) if key_part else None

    return None


def parse_kv_spec(text: str, source_label: str) -> KVSpec:
    """Parse INI, TOML-like, .env, or simple indented YAML-like key-value specs."""
    safe_label = redact_path(source_label)
    values: dict[str, str] = {}
    line_map: dict[str, int] = {}
    section_prefix = ""
    indent_stack: list[tuple[int, str]] = []
    list_counters: dict[str, int] = {}

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        expanded = raw_line.replace("\t", "    ")
        stripped = expanded.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped in ("---", "..."):
            continue

        sec_match = _SECTION_RE.fullmatch(stripped)
        if sec_match:
            section_prefix = sec_match.group(1).strip()
            indent_stack.clear()
            continue

        indent = len(expanded) - len(expanded.lstrip(" "))
        while indent_stack and indent <= indent_stack[-1][0]:
            # Keep parent when this is a list item aligned at the same indent as the parent
            if stripped.startswith("- ") and indent == indent_stack[-1][0]:
                break
            indent_stack.pop()

        list_match = _LIST_ITEM_RE.fullmatch(stripped)
        if list_match:
            parent_parts = [p for p in (section_prefix, *(k for _, k in indent_stack)) if p]
            parent_key = ".".join(parent_parts) if parent_parts else "items"
            item_idx = list_counters.get(parent_key, 0)
            list_counters[parent_key] = item_idx + 1
            full_key = f"{parent_key}[{item_idx}]"
            values[full_key] = _strip_inline_comment(list_match.group(1))
            line_map[full_key] = line_no
            continue

        split = _split_kv_line(stripped)
        if split is None:
            raise InputError(f"Unparseable key-value syntax at line {line_no} in {safe_label}")

        raw_key, raw_val = split
        clean_key = raw_key.strip().strip('"').strip("'")
        clean_val = _strip_inline_comment(raw_val)

        if clean_val == "" and ":" in stripped and "=" not in stripped.split(":", 1)[0]:
            indent_stack.append((indent, clean_key))
            continue

        parts = [p for p in (section_prefix, *(k for _, k in indent_stack), clean_key) if p]
        full_key = ".".join(parts)
        values[full_key] = clean_val
        line_map[full_key] = line_no

    return KVSpec(values=values, lines=line_map)

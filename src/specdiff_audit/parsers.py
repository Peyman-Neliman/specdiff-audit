"""Stdlib-only parsers for JSON, CSV, Markdown GFM tables, and key-value specs."""

from __future__ import annotations

import csv
import io
import json
import math
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from specdiff_audit._paths import path_kind, safe_resolve, spec_extension
from specdiff_audit.models import (
    InputError,
    KVSpec,
    SpecKind,
    TabularSpec,
    UnsupportedContentError,
)
from specdiff_audit.redactor import redact_path, redact_text

MAX_SPEC_BYTES = 5 * 1024 * 1024  # 5 MiB bounded read safety cap
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")

_EXT_MAP: dict[str, SpecKind] = {
    ".json": SpecKind.JSON,
    ".csv": SpecKind.CSV,
    ".tsv": SpecKind.CSV,
    ".md": SpecKind.MARKDOWN,
    ".markdown": SpecKind.MARKDOWN,
    ".yml": SpecKind.KV,
    ".yaml": SpecKind.KV,
    ".toml": SpecKind.KV,
    ".ini": SpecKind.KV,
    ".cfg": SpecKind.KV,
    ".conf": SpecKind.KV,
    ".env": SpecKind.KV,
    ".kv": SpecKind.KV,
    ".properties": SpecKind.KV,
    ".txt": SpecKind.KV,
}

_MD_DELIM_CELL_RE = re.compile(r"^:?-{1,}:?$")
_MD_HEADING_RE = re.compile(r"^#{1,6}\s+(\S.*)$")
_SECTION_RE = re.compile(r"^\[([^\[\]\r\n]+)\]$")
_LIST_ITEM_RE = re.compile(r"^-\s+(.*)$")


def read_text_bounded(path: Path, max_bytes: int = MAX_SPEC_BYTES) -> tuple[str, bool]:
    """Read a UTF-8 text file safely with Policy P1, size cap, UTF-16 hint, and BOM detection."""
    safe_path = redact_path(str(path))
    resolved = safe_resolve(path)
    found = path_kind(resolved, safe_path)
    if not found:
        raise InputError(f"File not found: {safe_path}")
    if found != "file":
        raise InputError(f"Not a regular file: {safe_path}")
    try:
        with resolved.open("rb") as fh:
            if os.fstat(fh.fileno()).st_size > max_bytes:
                raise InputError(
                    f"File exceeds {max_bytes // (1024 * 1024)} MiB safety limit: {safe_path}"
                )
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise InputError(f"Cannot read file {safe_path}: {redact_text(reason)}") from None

    if len(raw) > max_bytes:
        raise InputError(f"File exceeds {max_bytes // (1024 * 1024)} MiB safety limit: {safe_path}")

    if raw[:2] in _UTF16_BOMS:
        raise InputError(
            f"File is not valid UTF-8 ({safe_path}): it is UTF-16, typical of Windows "
            "PowerShell 5.1 '>' or Out-File; re-save it as UTF-8"
        )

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

    old_kind = _EXT_MAP.get(spec_extension(old_path))
    new_kind = _EXT_MAP.get(spec_extension(new_path))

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


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):  # e.g. 1e400: comparing infinities would hide a real change
        raise InputError(f"JSON number is out of range: {token[:40]}")
    return value


def parse_json_spec(text: str, source_label: str) -> tuple[Any, dict[str, int]]:
    """Parse JSON text strictly (rejecting NaN/Infinity and >4300-digit ints) with line hints."""
    safe_label = redact_path(source_label)
    try:
        data = json.loads(text, parse_constant=_reject_non_finite, parse_float=_finite_float)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"Malformed JSON in {safe_label} at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except RecursionError:
        raise InputError(f"JSON nesting in {safe_label} is too deep to parse safely.") from None
    except ValueError as exc:
        raise InputError(
            f"JSON numeric value exceeds safe integer digit limit in {safe_label}: "
            f"{redact_text(str(exc))}"
        ) from None

    line_hints: dict[str, int] = {}
    key_re = re.compile(r'"([^"\\]+)"\s*:')
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in key_re.finditer(line):
            key = match.group(1)
            line_hints.setdefault(key, lineno)
    return data, line_hints


def _detect_csv_delimiter(text: str, source_label: str) -> str:
    """Detect tab delimiter for .tsv files or tab-delimited tabular specs."""
    if source_label.lower().endswith(".tsv"):
        return "\t"
    for line in text.splitlines():
        if line.strip():
            tabs = line.count("\t")
            commas = line.count(",")
            if tabs > 0 and tabs >= commas:
                return "\t"
            break
    return ","


def _csv_rows(text: str, delimiter: str, safe_label: str) -> Iterator[tuple[int, list[str]]]:
    """Yield `(line number, cells)`; csv.Error (oversized or broken cell) is an InputError."""
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    try:
        for row in reader:
            yield max(1, reader.line_num), row
    except csv.Error as exc:
        raise InputError(
            f"Malformed CSV in {safe_label} near line {reader.line_num} "
            f"(check for an unclosed quote): {exc}"
        ) from None


def parse_csv_spec(
    text: str,
    source_label: str,
    key_col: str | None = None,
    delimiter: str | None = None,
) -> TabularSpec:
    """Parse RFC 4180 CSV or TSV text into a keyed table preserving row line numbers."""
    safe_label = redact_path(source_label)
    delim = delimiter if delimiter is not None else _detect_csv_delimiter(text, source_label)
    headers: list[str] | None = None
    rows: dict[str, dict[str, str]] = {}
    row_lines: dict[str, int] = {}
    resolved_key: str | None = None
    key_idx = 0

    for line_no, raw_row in _csv_rows(text, delim, safe_label):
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
            current_heading = heading_match.group(1).rstrip("#").rstrip() or "#"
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
        raise UnsupportedContentError(f"No GFM Markdown pipe table found in {safe_label}")

    all_headers: dict[str, None] = {}  # insertion-ordered, with fast lookup for wide tables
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
        all_headers.update(dict.fromkeys(headers))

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
            if stripped.startswith("//", idx + 1):
                continue
            following = stripped[idx + 1 : idx + 2]
            if not following or following.isspace() or eq_pos == -1:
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


def _opens_block(text: str, value: str) -> bool:
    """`key:` without a value starts a nested block; `key=` is an empty assignment."""
    return value == "" and ":" in text and "=" not in text.split(":", 1)[0]


def _clean_key(raw_key: str) -> str:
    return raw_key.strip().strip('"').strip("'")


def parse_kv_spec(text: str, source_label: str) -> KVSpec:
    """Parse INI, TOML-like, .env, or simple indented YAML-like key-value specs."""
    safe_label = redact_path(source_label)
    values: dict[str, str] = {}
    line_map: dict[str, int] = {}
    section_prefix = ""
    # (indent, name, is_list_item): a list item is on the stack as "[index]", so that the keys of
    # one list item never overwrite the keys of another one.
    indent_stack: list[tuple[int, str, bool]] = []
    list_counters: dict[str, int] = {}

    def full_name(leaf: str = "") -> str:
        name = section_prefix
        for _indent, part, is_item in (*indent_stack, (0, leaf, False)):
            if part:
                name += part if is_item or not name else f".{part}"
        return name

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
            parent_indent, _name, is_item = indent_stack[-1]
            if stripped.startswith("- ") and indent == parent_indent and not is_item:
                break
            indent_stack.pop()

        list_match = _LIST_ITEM_RE.fullmatch(stripped)
        if list_match:
            parent_key = full_name()
            item_idx = list_counters.get(parent_key, 0)
            list_counters[parent_key] = item_idx + 1
            indent_stack.append(
                (indent, f"[{item_idx}]" if parent_key else f"items[{item_idx}]", True)
            )
            full_key = full_name()
            values[full_key] = _strip_inline_comment(list_match.group(1))
            line_map[full_key] = line_no
            item_text = list_match.group(1)
            item_kv = _split_kv_line(item_text)
            if item_kv is not None and _opens_block(item_text, _strip_inline_comment(item_kv[1])):
                # `- name:` opens a block at the column of `name`, inside this list item.
                column = indent + len(stripped) - len(item_text)
                indent_stack.append((column, _clean_key(item_kv[0]), False))
            continue

        split = _split_kv_line(stripped)
        if split is None:
            raise UnsupportedContentError(
                f"Unparseable key-value syntax at line {line_no} in {safe_label}"
            )

        raw_key, raw_val = split
        clean_key = _clean_key(raw_key)
        clean_val = _strip_inline_comment(raw_val)

        if _opens_block(stripped, clean_val):
            indent_stack.append((indent, clean_key, False))
            continue

        full_key = full_name(clean_key)
        values[full_key] = clean_val
        line_map[full_key] = line_no

    return KVSpec(values=values, lines=line_map)

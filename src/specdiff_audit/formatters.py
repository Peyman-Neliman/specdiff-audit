"""Audit-ready formatters for specdiff-audit: table, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from specdiff_audit.models import DiffEntry, DiffReport, DiffStatus
from specdiff_audit.redactor import sanitize_output, sanitize_path

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/Peyman-Neliman/specdiff-audit"

_SARIF_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "SDA001",
        "name": "SpecFieldAdded",
        "shortDescription": {"text": "Specification field or row added"},
        "fullDescription": {
            "text": "A new field, key, column, or row appeared in the updated specification."
        },
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["specdiff", "audit", "drift"]},
    },
    {
        "id": "SDA002",
        "name": "SpecFieldRemoved",
        "shortDescription": {"text": "Specification field or row removed"},
        "fullDescription": {
            "text": "An existing field, key, column, or row was removed from the specification."
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["specdiff", "audit", "breaking-change"]},
    },
    {
        "id": "SDA003",
        "name": "SpecValueChanged",
        "shortDescription": {"text": "Specification value changed beyond tolerance"},
        "fullDescription": {
            "text": (
                "A specification field changed type, text, or numeric value "
                "beyond configured tolerances."
            )
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["specdiff", "audit", "drift"]},
    },
)


def _fmt_num_compact(val: float) -> str:
    if val == int(val):
        return f"{int(val):+d}"
    text = f"{val:+.6f}".rstrip("0").rstrip(".")
    return text


def format_delta(entry: DiffEntry) -> str:
    """Format a human-readable delta string for table and Markdown outputs."""
    if entry.redacted:
        return "-"
    if entry.numeric_delta is not None:
        d_str = _fmt_num_compact(entry.numeric_delta)
        if entry.pct_change is not None:
            return f"{d_str} ({entry.pct_change:+.2f}%)"
        return d_str
    if (
        entry.status is DiffStatus.CHANGED
        and entry.old_type
        and entry.new_type
        and entry.old_type != entry.new_type
    ):
        return f"{entry.old_type} -> {entry.new_type}"
    return "-"


def _clip(safe_text: str, max_len: int = 34) -> str:
    flat = safe_text.replace("\r", " ").replace("\n", " ")
    if len(flat) <= max_len:
        return flat
    return flat[: max_len - 3] + "..."


def _tolerance_tag(report: DiffReport) -> str:
    parts: list[str] = []
    if report.options.abs_tol > 0.0:
        abs_v = (
            str(int(report.options.abs_tol))
            if report.options.abs_tol == int(report.options.abs_tol)
            else f"{report.options.abs_tol:g}"
        )
        parts.append(f"abs:{abs_v}")
    if report.options.rel_tol > 0.0:
        parts.append(f"rel:{report.options.rel_tol * 100.0:g}%")
    return ",".join(parts)


def render_table(report: DiffReport) -> str:
    """Render a crisp, aligned ASCII audit table for terminal and CI logs."""
    header_parts = [
        f"specdiff-audit v{report.tool_version}",
        f"kind={report.kind.value}",
    ]
    if report.key_col:
        header_parts.append(f"key={_clip(sanitize_output(report.key_col), 80)}")
    tol_tag = _tolerance_tag(report)
    if tol_tag:
        header_parts.append(f"tol={tol_tag}")
    header_parts.append(f"compared={report.compared_items}")
    if report.within_tolerance_count > 0:
        header_parts.append(f"within_tol={report.within_tolerance_count}")
    if report.ignored_fields_count > 0:
        header_parts.append(f"ignored={report.ignored_fields_count}")
    header_parts.append(f"drifts={report.total_drifts}")

    lines: list[str] = [" | ".join(header_parts)]

    if report.entries:
        rows: list[tuple[str, str, str, str, str]] = []
        for e in report.entries:
            old_disp = "-" if e.old_value is None else _clip(sanitize_output(e.old_value), 36)
            new_disp = "-" if e.new_value is None else _clip(sanitize_output(e.new_value), 36)
            path_disp = _clip(sanitize_path(e.path), 36)
            rows.append((e.status.value, path_disp, old_disp, new_disp, format_delta(e)))

        st_w = max(len("STATUS"), *(len(r[0]) for r in rows))
        pa_w = max(len("PATH"), *(len(r[1]) for r in rows))
        ol_w = max(len("OLD"), *(len(r[2]) for r in rows))
        nw_w = max(len("NEW"), *(len(r[3]) for r in rows))
        col_header = (
            f"{'STATUS':<{st_w}}  {'PATH':<{pa_w}}  {'OLD':<{ol_w}}  {'NEW':<{nw_w}}  DELTA"
        )
        rendered_rows = [
            f"{st:<{st_w}}  {pa:<{pa_w}}  {ol:<{ol_w}}  {nw:<{nw_w}}  {dl}".rstrip()
            for st, pa, ol, nw, dl in rows
        ]
        sep = "-" * max(len(col_header), *(len(line) for line in rendered_rows), 74)
        lines.append(sep)
        lines.append(col_header)
        lines.append(sep)
        lines.extend(rendered_rows)
        lines.append(sep)
    else:
        lines.append("-" * 74)

    extras: list[str] = []
    if report.within_tolerance_count > 0:
        extras.append(f"{report.within_tolerance_count} within tolerance")
    if report.ignored_fields_count > 0:
        extras.append(f"{report.ignored_fields_count} ignored")
    extra_suffix = f" ({', '.join(extras)})" if extras else ""

    if not report.has_drift:
        lines.append(f"CLEAN: 0 drift(s) across {report.compared_items} field(s){extra_suffix}.")
    else:
        lines.append(
            f"DRIFT: {report.total_drifts} material change(s) detected "
            f"({report.added_count} added, {report.removed_count} removed, "
            f"{report.changed_count} changed){extra_suffix}."
        )

    return "\n".join(lines)


def render_json(report: DiffReport) -> str:
    """Render deterministic schema-versioned JSON output (`schema_version: 1.0`)."""
    summary: dict[str, Any] = {
        "compared_items": report.compared_items,
        "total_drifts": report.total_drifts,
        "added": report.added_count,
        "removed": report.removed_count,
        "changed": report.changed_count,
        "within_tolerance": report.within_tolerance_count,
        "ignored_fields": report.ignored_fields_count,
    }
    if report.options.policy is not None:
        summary["errors"] = report.error_count
        summary["warnings"] = report.warning_count
        summary["infos"] = report.info_count

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "specdiff-audit",
        "tool_version": report.tool_version,
        "status": report.status_label,
        "exit_code": int(report.exit_code),
        "kind": report.kind.value,
        "old_path": sanitize_output(report.old_path),
        "new_path": sanitize_output(report.new_path),
        "old_has_bom": report.old_has_bom,
        "new_has_bom": report.new_has_bom,
        "key_col": sanitize_output(report.key_col) if report.key_col is not None else None,
        "options": {
            "abs_tol": report.options.abs_tol,
            "rel_tol": report.options.rel_tol,
            "ignore_fields": list(report.options.ignore_fields),
            "ignore_case": report.options.ignore_case,
            "ignore_whitespace": report.options.ignore_whitespace,
            "fail_on_diff": report.options.fail_on_diff,
            "strict": report.options.strict,
            "only_statuses": [s.value for s in report.options.only_statuses],
        },
        "summary": summary,
        "entries": [
            {
                "status": e.status.value,
                "severity": e.severity,
                "path": sanitize_path(e.path),
                "old_value": sanitize_output(e.old_value) if e.old_value is not None else None,
                "new_value": sanitize_output(e.new_value) if e.new_value is not None else None,
                "old_type": e.old_type,
                "new_type": e.new_type,
                "numeric_delta": e.numeric_delta,
                "pct_change": e.pct_change,
                "redacted": e.redacted,
                "line": e.line,
            }
            for e in report.entries
        ],
    }
    if report.directory_manifest is not None:
        dm = report.directory_manifest
        payload["directory"] = {
            "added_files": [sanitize_output(f) for f in dm.added_files],
            "removed_files": [sanitize_output(f) for f in dm.removed_files],
            "changed_files": [sanitize_output(f) for f in dm.changed_files],
            "unchanged_files": [sanitize_output(f) for f in dm.unchanged_files],
        }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _md_escape(safe_text: str | None) -> str:
    if safe_text is None:
        return "—"
    return (
        safe_text.replace("\\", "\\\\").replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")
    )


def render_markdown(report: DiffReport) -> str:
    """Render a GitHub PR comment-ready Markdown diff table."""
    old_disp = sanitize_output(report.old_path).replace("\\", "/")
    new_disp = sanitize_output(report.new_path).replace("\\", "/")
    key_disp = _md_escape(sanitize_output(report.key_col or ""))
    lines: list[str] = [
        f"### specdiff-audit: {report.status_label}",
        "",
        f"- **Format:** `{report.kind.value}`" + (f" (key: `{key_disp}`)" if key_disp else ""),
        f"- **Files:** `{old_disp}` -> `{new_disp}`",
        f"- **Summary:** {report.total_drifts} drift(s) "
        f"({report.added_count} added, {report.removed_count} removed, "
        f"{report.changed_count} changed) across {report.compared_items} field(s)",
    ]
    tol_tag = _tolerance_tag(report)
    if tol_tag:
        lines.append(
            f"- **Tolerances:** `{tol_tag}` ({report.within_tolerance_count} change(s) suppressed)"
        )
    if report.ignored_fields_count > 0:
        lines.append(f"- **Ignored fields:** {report.ignored_fields_count}")

    if not report.entries:
        lines.extend(["", "No material specification drift detected."])
        return "\n".join(lines)

    lines.extend(
        [
            "",
            "| Status | Path | Old | New | Delta |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for e in report.entries:
        old_cell = _md_escape(None if e.old_value is None else sanitize_output(e.old_value))
        new_cell = _md_escape(None if e.new_value is None else sanitize_output(e.new_value))
        lines.append(
            f"| `{e.status.value}` | `{_md_escape(sanitize_path(e.path))}` | "
            f"{old_cell} | {new_cell} | "
            f"{_md_escape(format_delta(e))} |"
        )
    return "\n".join(lines)


def _sarif_rule_and_level(status: DiffStatus) -> tuple[str, str]:
    if status is DiffStatus.ADDED:
        return "SDA001", "note"
    if status is DiffStatus.REMOVED:
        return "SDA002", "error"
    return "SDA003", "warning"


def _artifact_uri(report: DiffReport, entry: DiffEntry) -> str:
    """Return the file an entry belongs to; a removed file only exists on the old side."""
    gone = entry.old_type == "file" and entry.status is DiffStatus.REMOVED
    base = (report.old_path if gone else report.new_path).replace("\\", "/")
    return f"{base.rstrip('/')}/{entry.file}" if entry.file else base


def render_sarif(report: DiffReport) -> str:
    """Render SARIF 2.1.0 output compatible with GitHub Code Scanning."""
    results: list[dict[str, Any]] = []

    for e in report.entries:
        rule_id, level = _sarif_rule_and_level(e.status)
        if report.options.policy is not None:
            level = "note" if e.severity == "info" else e.severity
        safe_path = sanitize_path(e.path)
        safe_old = sanitize_output(e.old_value) if e.old_value is not None else None
        safe_new = sanitize_output(e.new_value) if e.new_value is not None else None
        delta_txt = format_delta(e)
        if e.status is DiffStatus.ADDED:
            msg = f"Spec field added at {safe_path}: {safe_new}"
        elif e.status is DiffStatus.REMOVED:
            msg = f"Spec field removed at {safe_path}: {safe_old}"
        else:
            extra = f" (delta: {delta_txt})" if delta_txt != "-" else ""
            msg = f"Spec drift at {safe_path}: {safe_old} -> {safe_new}{extra}"

        props: dict[str, Any] = {
            "status": e.status.value,
            "severity": e.severity,
            "path": safe_path,
            "oldValue": safe_old,
            "newValue": safe_new,
            "redacted": e.redacted,
        }
        if e.numeric_delta is not None:
            props["numericDelta"] = e.numeric_delta
        if e.pct_change is not None:
            props["pctChange"] = e.pct_change

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sanitize_output(_artifact_uri(report, e))},
                            "region": {"startLine": e.line},
                        }
                    }
                ],
                "properties": props,
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "specdiff-audit",
                        "version": report.tool_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": list(_SARIF_RULES),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)

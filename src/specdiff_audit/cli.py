"""Command-line interface for specdiff-audit."""

from __future__ import annotations

import argparse
import contextlib
import errno
import math
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from specdiff_audit import __version__
from specdiff_audit.differ import diff_files, load_policy_file
from specdiff_audit.formatters import render_json, render_markdown, render_sarif, render_table
from specdiff_audit.models import DiffOptions, DiffStatus, ExitCode, InputError, SpecKind
from specdiff_audit.redactor import redact_text


def configure_utf8_streams() -> None:
    """Ensure stdout/stderr emit UTF-8 cleanly on Windows cp1252 consoles."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError):
                reconfigure(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="specdiff-audit",
        description=(
            "Deterministic, zero-dependency CLI comparing two versions of structured "
            "JSON, CSV, Markdown tables, or key-value specs with numeric tolerances "
            "and audit-ready diff reports."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"specdiff-audit {__version__}",
    )

    subparsers = parser.add_subparsers(dest="subcommand")

    diff_p = subparsers.add_parser(
        "diff",
        help="Compare two spec files or directories and report material drift (read-only).",
    )
    diff_p.add_argument(
        "old_file", metavar="OLD", help="Baseline specification file or directory path."
    )
    diff_p.add_argument(
        "new_file", metavar="NEW", help="Updated specification file or directory path."
    )
    diff_p.add_argument(
        "--kind",
        choices=("auto", "json", "csv", "markdown", "kv"),
        default="auto",
        help="Specification format (default: auto-detect by file extension).",
    )
    diff_p.add_argument(
        "--key-col",
        default=None,
        metavar="COL",
        help="Key column name for CSV or Markdown table row matching (default: first column).",
    )
    diff_p.add_argument(
        "--abs-tol",
        type=float,
        default=0.0,
        metavar="FLOAT",
        help="Absolute numeric tolerance ignoring |new - old| <= FLOAT (default: 0.0).",
    )
    diff_p.add_argument(
        "--rel-tol",
        type=float,
        default=0.0,
        metavar="FLOAT",
        help=(
            "Relative numeric tolerance ignoring drift <= FLOAT * max(|old|, |new|) (default: 0.0)."
        ),
    )
    diff_p.add_argument(
        "--ignore-field",
        action="append",
        default=[],
        metavar="PATTERN",
        help=(
            "Glob or field name pattern to ignore (repeatable, e.g. generated_at or '*.timestamp')."
        ),
    )
    diff_p.add_argument(
        "--ignore-case",
        action="store_true",
        help="Case-insensitive comparison for string values and ignore patterns.",
    )
    diff_p.add_argument(
        "--ignore-whitespace",
        action="store_true",
        help="Normalize leading, trailing, and repeated internal whitespace in string values.",
    )
    diff_p.add_argument(
        "--policy",
        type=Path,
        default=None,
        metavar="FILE",
        help="Declarative JSON policy file defining per-field tolerances, ignores, and severities.",
    )
    diff_p.add_argument(
        "--strict",
        action="store_true",
        help=(
            "With --policy, also exit 1 on 'warning' severity drifts "
            "(default: fail on 'error' only)."
        ),
    )
    diff_p.add_argument(
        "--only-status",
        action="append",
        default=[],
        metavar="STATUSES",
        help="Filter drifts to comma-separated statuses: added, removed, changed.",
    )
    diff_p.add_argument(
        "--format",
        choices=("table", "json", "md", "sarif"),
        default="table",
        help="Output format: table, json, md, or sarif (default: table).",
    )
    exit_grp = diff_p.add_mutually_exclusive_group()
    exit_grp.add_argument(
        "--fail-on-diff",
        action="store_true",
        default=False,
        help="Exit with code 1 when material drift is detected (default behavior).",
    )
    exit_grp.add_argument(
        "--no-fail",
        action="store_true",
        default=False,
        help="Always exit with code 0 on valid comparisons even when drift is detected.",
    )

    subparsers.add_parser("version", help="Print the installed specdiff-audit version.")
    return parser


def _parse_only_statuses(raw_list: Sequence[str]) -> tuple[DiffStatus, ...]:
    if not raw_list:
        return ()
    status_map = {
        "added": DiffStatus.ADDED,
        "removed": DiffStatus.REMOVED,
        "changed": DiffStatus.CHANGED,
    }
    parsed: list[DiffStatus] = []
    for item in raw_list:
        for tok in item.split(","):
            key = tok.strip().lower()
            if not key:
                continue
            if key not in status_map:
                raise InputError(
                    f"Invalid --only-status value '{tok.strip()}'; "
                    "expected added, removed, or changed."
                )
            st = status_map[key]
            if st not in parsed:
                parsed.append(st)
    if not parsed:
        raise InputError("--only-status cannot be empty; expected added, removed, or changed.")
    return tuple(parsed)


def _validate_options(args: argparse.Namespace) -> DiffOptions:
    if not math.isfinite(args.abs_tol) or args.abs_tol < 0.0:
        raise InputError("--abs-tol must be a finite number >= 0.0")
    if not math.isfinite(args.rel_tol) or args.rel_tol < 0.0:
        raise InputError("--rel-tol must be a finite number >= 0.0")

    policy = load_policy_file(args.policy) if args.policy is not None else None
    only_statuses = _parse_only_statuses(args.only_status)

    return DiffOptions(
        kind=SpecKind(args.kind),
        key_col=args.key_col,
        abs_tol=float(args.abs_tol),
        rel_tol=float(args.rel_tol),
        ignore_fields=tuple(args.ignore_field),
        ignore_case=bool(args.ignore_case),
        ignore_whitespace=bool(args.ignore_whitespace),
        fail_on_diff=not bool(args.no_fail),
        policy=policy,
        strict=bool(args.strict),
        only_statuses=only_statuses,
    )


def _is_closed_pipe(exc: BaseException) -> bool:
    """Windows reports a reader that went away as EINVAL instead of EPIPE."""
    return isinstance(exc, BrokenPipeError) or (
        os.name == "nt" and isinstance(exc, OSError) and exc.errno == errno.EINVAL
    )


def _discard_stdout() -> None:
    """Point stdout at the null device so the interpreter's exit flush cannot fail again."""
    with contextlib.suppress(OSError, ValueError):
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code (0=clean, 1=drift, 2=error)."""
    try:
        code = _run(argv)
        # stdout is block-buffered on a pipe: flush here, or a closed reader only surfaces at
        # interpreter shutdown as exit code 120 plus an "Exception ignored" message.
        sys.stdout.flush()
        return code
    except Exception as exc:
        if _is_closed_pipe(exc):
            _discard_stdout()
            return int(ExitCode.ERROR)
        # Last-resort guard: a traceback exits 1, which callers read as "drift found", and leaks
        # home paths from frame filenames. Report a redacted one-liner and exit 2.
        detail = " ".join(redact_text(str(exc)).split())[:300]
        print(f"ERROR: internal error ({type(exc).__name__}): {detail}", file=sys.stderr)
        return int(ExitCode.ERROR)


def _run(argv: Sequence[str] | None) -> int:
    configure_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "version":
        print(f"specdiff-audit {__version__}")
        return int(ExitCode.CLEAN)

    if args.subcommand != "diff":
        parser.print_help(sys.stderr)
        return int(ExitCode.ERROR)

    try:
        options = _validate_options(args)
        report = diff_files(Path(args.old_file), Path(args.new_file), options=options)
    except InputError as exc:
        print(f"ERROR: {redact_text(str(exc))}", file=sys.stderr)
        return int(ExitCode.ERROR)

    if args.format == "json":
        print(render_json(report))
    elif args.format == "md":
        print(render_markdown(report))
    elif args.format == "sarif":
        print(render_sarif(report))
    else:
        print(render_table(report))
    return int(report.exit_code)


if __name__ == "__main__":
    raise SystemExit(main())

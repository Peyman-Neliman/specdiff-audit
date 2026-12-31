# Changelog

All notable changes to `specdiff-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-31

### Added
- Declarative per-field policy files (`--policy policy.json`) with per-path/glob `abs_tol`, `rel_tol`, `ignore`, `severity` (`error|warning|info`), `default_severity`, JSONPath `[*]` array wildcards, and `--strict` warning-failure mode.
- Directory-pair spec auditing (`specdiff-audit diff dir_v1/ dir_v2/`) using Policy P1 lstat-first safe directory walking (skips symlinks, Windows NTFS junctions, `.git`/`.venv`/`node_modules`, includes `.env`/`dist/`/`build/`, bounded to 500 files / 20,000 entries) with `<rel_file>::<field_path>` entries, file-level drift detection for changed non-table files (filterable via `--ignore-field "README.md::*"`), and additive JSON `directory` manifest.
- Breaking-change status filter `--only-status added,removed,changed` (comma-separated or repeatable).
- TSV delimiter auto-detection (`.tsv` extension and tab-delimited specs) and `.kv` extension support.
- Explicit omitted-vs-null distinction: `ADDED` entries set `old_type="missing"` and `REMOVED` entries set `new_type="missing"`, cleanly separated from explicit `"null"` values.

### Security & Hardening
- Policy P1 network-safe path resolution (`_paths.py`): blocks UNC, `\\wsl$\`, NT `GLOBALROOT`/MUP prefixes, mapped Windows remote drives (`GetDriveTypeW == 4`), and skips symlinks/junctions during directory walks with zero OS probes on network shares.
- Bounded 5 MiB reads, actionable UTF-16 BOM hint for Windows PowerShell 5.1, `>4,300`-digit JSON integer guard, linear-time secret & URL-credential redaction, invisible Unicode Tag / Bidi / ANSI output sanitization (`sanitize_output`), and silent exit `2` on closed pipes (`BrokenPipeError`).

## [0.1.1] - 2026-12-20

### Fixed
- Numeric comparisons are exact: integers above 2**53 in JSON (`9007199254740993` vs `9007199254740992`) and in CSV/Markdown cells are no longer reported as `CLEAN`; tolerances use the exact difference.
- Pathologically nested JSON now fails cleanly with exit code `2` instead of a `RecursionError` traceback that exited `1` (the "drift" code).

## [0.1.0] - 2026-12-20

### Added
- Zero-dependency, deterministic structured specification diff CLI (`specdiff-audit diff`, `version`, `--version`).
- Four built-in stdlib-only parsers with auto-detection (`--kind auto|json|csv|markdown|kv`) and UTF-8 BOM safety:
  - Recursive JSON spec diff (`$.pricing.tier_a`, `$.limits[0].rate`) with type-change detection and numeric deltas.
  - Keyed CSV table diff (`--key-col <COL>` or first column) handling UTF-8 BOM, CRLF, and quoted commas.
  - GitHub-Flavored Markdown (GFM) pipe table diff extracting keyed rows and per-cell numeric/text drift.
  - Key-value / INI / simple indented YAML-like spec diff (`key: value`, `key = value`, `[sections]`, `#` comments).
- Numeric tolerance gates (`--abs-tol`, `--rel-tol`), repeatable glob/path exclusions (`--ignore-field`), and text normalizers (`--ignore-case`, `--ignore-whitespace`).
- Four audit-ready output formats: terminal `table`, schema-versioned `json` (`schema_version: "1.0"`), PR-ready `md`, and GitHub Code Scanning `sarif` (SARIF 2.1.0).
- CI exit code semantics (`0` clean or `--no-fail`, `1` material drift detected, `2` operational/parse error).
- Automatic redaction of secret-like fields/columns (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), inline token formats, and local home paths across all output formats and stderr, backed by automated secret canary tests.
- Hardened 40-char SHA-pinned CI matrix (Windows/Ubuntu, Python 3.10–3.13) and OIDC Trusted Publishing release workflow.

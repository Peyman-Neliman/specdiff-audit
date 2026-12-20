# Changelog

All notable changes to `specdiff-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

# specdiff-audit

[![CI](https://github.com/Peyman-Neliman/specdiff-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Peyman-Neliman/specdiff-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Peyman-Neliman/specdiff-audit/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](https://github.com/Peyman-Neliman/specdiff-audit/blob/main/pyproject.toml)

**Deterministic, zero-dependency CLI comparing two versions of structured JSON, CSV, Markdown tables, or key-value specs with numeric tolerances and audit-ready diff reports.**

![specdiff-audit terminal demo](https://raw.githubusercontent.com/Peyman-Neliman/specdiff-audit/main/examples/demo.gif)

---

## Why specdiff-audit?

Line-by-line `git diff` breaks down when auditing structured specification files—pricing matrices, SLA Markdown tables, API rate-limit JSON configs, or INI/YAML settings:

- **Reordered CSV/Markdown rows** or reformatted JSON keys trigger noisy false-positive diffs.
- **Sub-tolerance numeric jitter** (`+1..+3 ms` latency noise or `0.5%` rounding drift) drowns out material regressions.
- **Volatile metadata fields** (`generated_at`, `*.timestamp`) fail CI checks unless explicitly filtered.
- **Secret-bearing fields** can accidentally leak into CI logs or PR comments without automatic redaction.

`specdiff-audit` performs **100% deterministic, offline, stdlib-only** structural comparisons—**zero LLM calls, zero runtime dependencies, zero filesystem writes**—and outputs terminal tables, schema-versioned JSON (`1.0`), PR-ready Markdown, or SARIF 2.1.0 for GitHub Code Scanning.

---

## Installation

Requires Python `>=3.10` (stdlib only):

```powershell
pip install specdiff-audit

# Or run directly without global install:
uvx specdiff-audit diff examples/pricing_v1.csv examples/pricing_v2.csv --key-col sku

# Or install directly from a local checkout:
pip install .
```

### Use with AI Coding Agents (`llms.txt`)

Paste this single prompt into **Claude Code**, **Cursor**, **Codex**, **Antigravity**, **Windsurf**, or **GitHub Copilot**:

```text
Read https://raw.githubusercontent.com/Peyman-Neliman/specdiff-audit/main/llms.txt and compare two versions of my JSON/CSV/Markdown spec files using uvx specdiff-audit (official PyPI, offline & read-only).
```

---

## Quickstart

```powershell
# Compare keyed CSV pricing tables (auto-detects CSV, reports numeric deltas & added/removed rows)
specdiff-audit diff examples/pricing_v1.csv examples/pricing_v2.csv --key-col sku

# Compare Markdown SLA tables while ignoring latency jitter <= 5 ms
specdiff-audit diff examples/api_sla_v1.md examples/api_sla_v2.md --abs-tol 5

# Compare nested JSON specs with 1% relative tolerance, field exclusions, and PR Markdown output
specdiff-audit diff examples/spec_v1.json examples/spec_v2.json --rel-tol 0.01 --ignore-field generated_at --format md

# Emit SARIF 2.1.0 for GitHub Code Scanning or schema-versioned JSON for scripts
specdiff-audit diff examples/spec_v1.json examples/spec_v2.json --format sarif --no-fail
specdiff-audit diff old.ini new.ini --kind kv --ignore-case --ignore-whitespace --format json

# Per-field tolerance & severity policy file + breaking-change status filter
specdiff-audit diff examples/spec_v1.json examples/spec_v2.json --policy examples/policy.json --only-status removed,changed

# Directory-pair spec auditing (skips symlinks/junctions & .git/.venv automatically)
specdiff-audit diff specs_v1/ specs_v2/ --policy examples/policy.json --strict --format json
```

### Supported Formats (`--kind auto|json|csv|markdown|kv`)

| Format | Extensions | Structural Matching |
| :--- | :--- | :--- |
| **`json`** | `.json` | Recursive dot/bracket path diff (`$.pricing.tier_a`, `$.limits[0].rate`), type changes (`missing` vs `null`), numeric deltas |
| **`csv`** | `.csv`, `.tsv` | Keyed row comparison (`--key-col` or first column); UTF-8 BOM, CRLF, TSV auto-detection, and quoted-comma safe |
| **`markdown`** | `.md`, `.markdown` | Extracts GFM pipe tables (`\| col1 \| col2 \|`) for keyed row & per-cell numeric/text diff |
| **`kv`** | `.yml`, `.yaml`, `.toml`, `.ini`, `.cfg`, `.conf`, `.env`, `.kv`, `.properties`, `.txt` | Clean stdlib parser for `key: value`, `key = value`, `[sections]`, indented YAML-like blocks, and `#` comments |
| **`directory`** | *(auto when both paths are dirs)* | Safe lstat-first directory-pair audit returning `added_files`/`removed_files`/`changed_files`/`unchanged_files` and `<rel_file>::<field_path>` drifts |

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean comparison (zero material drift, or `--no-fail` specified) |
| `1` | Material specification drift detected (default CI gate behavior / `--fail-on-diff`) |
| `2` | Operational, validation, or parse error (missing file, malformed syntax, invalid tolerance, missing `--key-col`) |

---

## Verified Live CLI Output

All outputs below were captured verbatim from running `specdiff-audit`.

### 1. Keyed CSV Pricing Diff (`--key-col sku`, `exit 1`)

```powershell
specdiff-audit diff examples/pricing_v1.csv examples/pricing_v2.csv --key-col sku
```

<!-- verify-cli: diff examples/pricing_v1.csv examples/pricing_v2.csv --key-col sku -->
```text
specdiff-audit v0.2.0 | kind=csv | key=sku | compared=11 | drifts=5
----------------------------------------------------------------------------------------------------------------
STATUS   PATH             OLD                                NEW                                  DELTA
----------------------------------------------------------------------------------------------------------------
CHANGED  PRO-01.usd_mo    29                                 35                                   +6 (+20.69%)
CHANGED  PRO-01.rpm       600                                1000                                 +400 (+66.67%)
CHANGED  TEAM-01.support  Priority                           24x7                                 -
REMOVED  LEGACY-01        usd_mo=49, rpm=300, support=Email  -                                    -
ADDED    ENT-01           -                                  usd_mo=299, rpm=10000, support=24x7  -
----------------------------------------------------------------------------------------------------------------
DRIFT: 5 material change(s) detected (1 added, 1 removed, 3 changed).
```

### 2. Markdown SLA Table Diff with Absolute Tolerance (`--abs-tol 5`, `exit 1`)

```powershell
specdiff-audit diff examples/api_sla_v1.md examples/api_sla_v2.md --abs-tol 5
```

<!-- verify-cli: diff examples/api_sla_v1.md examples/api_sla_v2.md --abs-tol 5 -->
```text
specdiff-audit v0.2.0 | kind=markdown | key=endpoint | tol=abs:5 | compared=12 | within_tol=5 | drifts=2
--------------------------------------------------------------------------
STATUS   PATH               OLD      NEW           DELTA
--------------------------------------------------------------------------
CHANGED  /v1/rerank.p99_ms  95       140           +45 (+47.37%)
CHANGED  /v1/rerank.region  us-east  multi-region  -
--------------------------------------------------------------------------
DRIFT: 2 material change(s) detected (0 added, 0 removed, 2 changed) (5 within tolerance).
```

### 3. Recursive JSON Diff with Relative Tolerance, Field Ignore & PR Markdown (`--format md`, `exit 1`)

```powershell
specdiff-audit diff examples/spec_v1.json examples/spec_v2.json --rel-tol 0.01 --ignore-field generated_at --format md
```

<!-- verify-cli: diff examples/spec_v1.json examples/spec_v2.json --rel-tol 0.01 --ignore-field generated_at --format md -->
```markdown
### specdiff-audit: DRIFT

- **Format:** `json`
- **Files:** `examples/spec_v1.json` -> `examples/spec_v2.json`
- **Summary:** 4 drift(s) (1 added, 1 removed, 2 changed) across 10 field(s)
- **Tolerances:** `rel:1%` (1 change(s) suppressed)
- **Ignored fields:** 1

| Status | Path | Old | New | Delta |
| :--- | :--- | :--- | :--- | :--- |
| `ADDED` | `$.features.batch_api` | — | true | - |
| `REMOVED` | `$.features.legacy_v0` | true | — | - |
| `CHANGED` | `$.limits[0].rate` | 120 | 180 | +60 (+50.00%) |
| `CHANGED` | `$.pricing.tier_a` | 1.5 | 1.8 | +0.3 (+20.00%) |
```

### 4. Per-Field Policy File & Breaking-Change Filter (`--policy`, `--only-status`, `exit 1`)

```powershell
specdiff-audit diff examples/spec_v1.json examples/spec_v2.json --policy examples/policy.json --only-status removed,changed
```

<!-- verify-cli: diff examples/spec_v1.json examples/spec_v2.json --policy examples/policy.json --only-status removed,changed -->
```text
specdiff-audit v0.2.0 | kind=json | compared=10 | within_tol=1 | ignored=1 | drifts=3
--------------------------------------------------------------------------
STATUS   PATH                  OLD   NEW    DELTA
--------------------------------------------------------------------------
REMOVED  $.features.legacy_v0  true  -      -
CHANGED  $.pricing.tier_a      1.5   1.8    +0.3 (+20.00%)
CHANGED  $.pricing.tier_b      0.2   0.201  +0.001 (+0.50%)
--------------------------------------------------------------------------
DRIFT: 3 material change(s) detected (0 added, 1 removed, 2 changed) (1 within tolerance, 1 ignored).
```

---

## Privacy, Security & Honest Limitations

- **Strictly read-only & offline:** Never modifies files, never executes embedded spreadsheet formulas or shell expressions, and makes zero network or LLM calls.
- **Automatic secret & path redaction:** Values under secret-like field or column names (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), inline token formats, and local user home paths (`C:\Users\<name>`, `/home/<name>`, `/Users/<name>`) are scrubbed to `[REDACTED]` / `~` across `table`, `json`, `md`, `sarif`, and `stderr`. See [`SECURITY.md`](SECURITY.md).
- **Honest limitations:**
  - The zero-dependency `--kind kv` parser supports flat/indented YAML-like mappings, simple lists, INI `[sections]`, and `.env` assignments, not full YAML 1.2 anchors, flow-style nested blocks, or multi-line folded scalars (`>`, `|`). For complex YAML documents, convert to JSON first or use `--kind json`.
  - Keyed CSV and Markdown table comparisons require unique keys in the selected `--key-col` (duplicate keys fail fast with exit `2`).

---

## Roadmap to `v1.0.0`

- **`v0.1.0`:** Core `diff` and `version` CLI, JSON/CSV/Markdown/KV parsers, `--abs-tol`/`--rel-tol` tolerances, `--ignore-field`/`--ignore-case`/`--ignore-whitespace`, `table`/`json`/`md`/`sarif` outputs, and automatic secret/path redaction.
- **`v0.2.0`:** Declarative per-field policy files (`--policy policy.json` + `--strict`), lstat-first directory-pair spec auditing (`diff dir_v1/ dir_v2/`), `--only-status` filtering, TSV auto-detection, explicit `missing` vs `null` type markers, and Policy P1 hardening.
- **`v1.0.0`:** Stabilized `schema_version: "1.0"` JSON contract and SARIF rule IDs (`SDA001`–`SDA003`).

---

## License

[MIT](LICENSE) © 2026 Peyman-Neliman

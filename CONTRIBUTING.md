# Contributing to specdiff-audit

Thank you for contributing to **specdiff-audit**!

## Development Setup

Requires Python `>=3.10`. Use an isolated virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Running Local Verification

```powershell
$env:PYTHONUTF8 = "1"
.venv\Scripts\ruff.exe check src tests
.venv\Scripts\ruff.exe format --check src tests
.venv\Scripts\mypy.exe --strict src tests
.venv\Scripts\pytest.exe --cov=src/specdiff_audit --cov-report=term-missing --cov-fail-under=90
.venv\Scripts\pip-audit.exe --local --skip-editable
```

## Contribution Guidelines

1. Keep runtime dependencies at **zero** (Python standard library only).
2. Preserve strictly read-only execution (zero filesystem writes, zero subprocesses, zero network calls).
3. Ensure secret-like fields (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`) and local home paths remain redacted across all output formats (`table`, `json`, `md`, `sarif`, and `stderr`).
4. Add deterministic unit tests for every parser, tolerance, or formatter change.

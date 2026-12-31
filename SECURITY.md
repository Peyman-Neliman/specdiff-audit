# Security Policy

## Threat Model & Safety Guarantees

`specdiff-audit` is designed as an offline, strictly read-only specification diff auditor:

1. **Zero Network Calls:** `specdiff-audit` never contacts external APIs, never invokes LLMs, and never phones home.
2. **Zero Filesystem Writes:** `specdiff-audit` never creates, modifies, or deletes files on disk.
3. **Zero Command or Formula Execution:** Input specs (JSON, CSV, Markdown tables, INI/KV) are parsed strictly as static data; embedded code, shell commands, or spreadsheet formulas are never executed.
4. **Bounded Reads & Automatic Redaction:** Input files are size-bounded (5 MiB max). Values under secret-like field or column names (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), inline token patterns, URL credentials, and local user home paths (`C:\Users\<name>`, `/home/<name>`, `/Users/<name>`) are automatically scrubbed before rendering `table`, `json`, `md`, `sarif`, or `stderr`, enforced by automated secret canary tests.
5. **Zero Runtime Dependencies:** Python standard library only.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes |

## Reporting a Vulnerability

Please report security issues privately via GitHub Private Vulnerability Reporting:
`https://github.com/Peyman-Neliman/specdiff-audit/security/advisories/new`

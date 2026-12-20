# Synthetic Examples for `specdiff-audit`

All fixtures in this directory are 100% synthetic (no real credentials, customer data, or internal URLs).

## 1. Keyed CSV Pricing Diff (`pricing_v1.csv` vs `pricing_v2.csv`)

Detects added SKUs (`ENT-01`), removed SKUs (`LEGACY-01`), numeric price/rate-limit deltas (`PRO-01`), and text tier drift (`TEAM-01`):

```powershell
specdiff-audit diff examples/pricing_v1.csv examples/pricing_v2.csv --key-col sku
```

## 2. Markdown SLA Table Diff with Absolute Tolerance (`api_sla_v1.md` vs `api_sla_v2.md`)

Suppresses sub-tolerance latency jitter (`+1..+3 ms`) via `--abs-tol 5` while flagging material `p99_ms` regression (`+45 ms`) and region drift:

```powershell
specdiff-audit diff examples/api_sla_v1.md examples/api_sla_v2.md --abs-tol 5
```

## 3. Recursive JSON Spec Diff with Relative Tolerance & Field Ignore (`spec_v1.json` vs `spec_v2.json`)

Ignores `generated_at`, suppresses `0.5%` jitter on `$.pricing.tier_b` via `--rel-tol 0.01`, and renders a PR-ready Markdown diff table:

```powershell
specdiff-audit diff examples/spec_v1.json examples/spec_v2.json --rel-tol 0.01 --ignore-field generated_at --format md
```

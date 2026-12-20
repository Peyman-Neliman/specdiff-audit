"""CLI integration and formatter contract tests (table, json, md, sarif)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from specdiff_audit import __version__
from specdiff_audit.cli import main
from specdiff_audit.models import ExitCode

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_version_and_no_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == int(ExitCode.CLEAN)
    assert capsys.readouterr().out.strip() == f"specdiff-audit {__version__}"

    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out

    assert main([]) == int(ExitCode.ERROR)
    assert "usage: specdiff-audit" in capsys.readouterr().err


def test_cli_validation_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f1 = tmp_path / "a.json"
    f2 = tmp_path / "b.json"
    f1.write_text('{"x": 1}', encoding="utf-8")
    f2.write_text('{"x": 1}', encoding="utf-8")

    assert main(["diff", str(f1), str(f2), "--abs-tol", "-1"]) == int(ExitCode.ERROR)
    assert "--abs-tol" in capsys.readouterr().err

    assert main(["diff", str(f1), str(f2), "--rel-tol", "nan"]) == int(ExitCode.ERROR)
    assert "--rel-tol" in capsys.readouterr().err

    assert main(["diff", str(f1), str(f2), "--abs-tol", "inf"]) == int(ExitCode.ERROR)
    assert "--abs-tol" in capsys.readouterr().err


def test_cli_examples_csv_table_and_no_fail(capsys: pytest.CaptureFixture[str]) -> None:
    old_csv = str(REPO_ROOT / "examples" / "pricing_v1.csv")
    new_csv = str(REPO_ROOT / "examples" / "pricing_v2.csv")

    code = main(["diff", old_csv, new_csv, "--key-col", "sku"])
    assert code == int(ExitCode.DRIFT)
    out = capsys.readouterr().out
    assert f"specdiff-audit v{__version__} | kind=csv | key=sku" in out
    assert "PRO-01.usd_mo" in out
    assert "+6 (+20.69%)" in out
    assert "LEGACY-01" in out
    assert "ENT-01" in out
    assert "DRIFT:" in out

    # --no-fail exits 0 even when drift exists
    code_nf = main(["diff", old_csv, new_csv, "--key-col", "sku", "--no-fail"])
    assert code_nf == int(ExitCode.CLEAN)
    assert "DRIFT:" in capsys.readouterr().out

    # Comparing identical file exits 0 and renders CLEAN
    code_clean = main(["diff", old_csv, old_csv, "--key-col", "sku"])
    assert code_clean == int(ExitCode.CLEAN)
    clean_out = capsys.readouterr().out
    assert "CLEAN: 0 drift(s)" in clean_out


def test_cli_examples_markdown_json_and_all_formatters(
    capsys: pytest.CaptureFixture[str],
) -> None:
    sla_v1 = str(REPO_ROOT / "examples" / "api_sla_v1.md")
    sla_v2 = str(REPO_ROOT / "examples" / "api_sla_v2.md")
    spec_v1 = str(REPO_ROOT / "examples" / "spec_v1.json")
    spec_v2 = str(REPO_ROOT / "examples" / "spec_v2.json")

    # 1. Markdown SLA with --abs-tol 5 (table)
    code_md = main(["diff", sla_v1, sla_v2, "--abs-tol", "5", "--fail-on-diff"])
    assert code_md == int(ExitCode.DRIFT)
    out_md_tbl = capsys.readouterr().out
    assert "within_tol=5" in out_md_tbl
    assert "/v1/rerank.p99_ms" in out_md_tbl
    assert "+45 (+47.37%)" in out_md_tbl

    # 2. JSON spec -> --format json schema contract
    code_json = main(
        [
            "diff",
            spec_v1,
            spec_v2,
            "--rel-tol",
            "0.01",
            "--ignore-field",
            "generated_at",
            "--format",
            "json",
        ]
    )
    assert code_json == int(ExitCode.DRIFT)
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "1.0"
    assert payload["tool"] == "specdiff-audit"
    assert payload["tool_version"] == __version__
    assert payload["kind"] == "json"
    assert payload["status"] == "DRIFT"
    assert payload["exit_code"] == 1
    assert payload["summary"]["ignored_fields"] == 1
    assert payload["summary"]["within_tolerance"] == 1
    paths = {entry["path"] for entry in payload["entries"]}
    assert "$.pricing.tier_a" in paths
    assert "$.limits[0].rate" in paths
    assert "$.features.batch_api" in paths
    assert "$.features.legacy_v0" in paths
    assert "$.generated_at" not in paths
    assert "$.pricing.tier_b" not in paths

    # 3. PR Markdown output (--format md)
    code_pr = main(
        [
            "diff",
            spec_v1,
            spec_v2,
            "--rel-tol",
            "0.01",
            "--ignore-field",
            "generated_at",
            "--format",
            "md",
        ]
    )
    assert code_pr == int(ExitCode.DRIFT)
    md_out = capsys.readouterr().out
    assert "### specdiff-audit: DRIFT" in md_out
    assert "| Status | Path | Old | New | Delta |" in md_out
    assert "`$.limits[0].rate`" in md_out

    # Clean Markdown output
    assert main(["diff", spec_v1, spec_v1, "--format", "md"]) == int(ExitCode.CLEAN)
    assert "No material specification drift detected." in capsys.readouterr().out

    # 4. SARIF 2.1.0 output (--format sarif)
    code_sarif = main(
        [
            "diff",
            spec_v1,
            spec_v2,
            "--rel-tol",
            "0.01",
            "--ignore-field",
            "generated_at",
            "--format",
            "sarif",
        ]
    )
    assert code_sarif == int(ExitCode.DRIFT)
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "specdiff-audit"
    rule_ids = {r["ruleId"] for r in run["results"]}
    assert {"SDA001", "SDA002", "SDA003"}.issubset(rule_ids)
    for res in run["results"]:
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert "\\" not in uri
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1

"""Unit tests for diff_specs, numeric tolerances, filters, and type/format edge cases."""

from __future__ import annotations

import pytest

from specdiff_audit.differ import diff_specs, should_ignore_path, within_tolerance
from specdiff_audit.models import DiffOptions, DiffStatus, InputError, SpecKind


def test_within_tolerance_boundaries() -> None:
    assert within_tolerance(10.0, 10.0, 0.0, 0.0) is True
    assert within_tolerance(10.0, 10.0001, 0.0, 0.0) is False
    assert within_tolerance(1.2, 1.3, abs_tol=0.1, rel_tol=0.0) is True
    assert within_tolerance(1.2, 1.35, abs_tol=0.1, rel_tol=0.0) is False
    assert within_tolerance(100.0, 101.0, abs_tol=0.0, rel_tol=0.01) is True
    assert within_tolerance(100.0, 102.0, abs_tol=0.0, rel_tol=0.01) is False


def test_should_ignore_path_variants() -> None:
    pats = ("generated_at", "*.timestamp", "PRO-01.*")
    assert should_ignore_path("$.meta.generated_at", pats) is True
    assert should_ignore_path("$.audit.timestamp", pats) is True
    assert should_ignore_path("PRO-01.notes", pats) is True
    assert should_ignore_path("$.pricing.tier_a", pats) is False
    assert should_ignore_path("$.Meta.GENERATED_AT", pats, ignore_case=True) is True


def test_diff_specs_rejects_auto_kind() -> None:
    with pytest.raises(InputError, match="concrete SpecKind"):
        diff_specs("{}", "{}", kind=SpecKind.AUTO)


def test_json_recursive_diff_types_arrays_and_tolerances() -> None:
    old_json = """{
      "generated_at": "2026-01-01",
      "flag": true,
      "count": 0,
      "nested": {"keep": 100.0, "drop": {"a": 1}, "empty_old": {}},
      "limits": [{"rate": 10}, {"rate": 20}],
      "special.key": "Hello   World",
      "type_shift": 42
    }"""
    new_json = """{
      "generated_at": "2026-12-20",
      "flag": 1,
      "count": 5,
      "nested": {"keep": 100.5, "added_block": [{"x": 7}], "empty_new": []},
      "limits": [{"rate": 15}],
      "special.key": "hello world",
      "type_shift": "42"
    }"""
    opts = DiffOptions(
        kind=SpecKind.JSON,
        rel_tol=0.01,
        ignore_fields=("generated_at",),
        ignore_case=True,
        ignore_whitespace=True,
    )
    report = diff_specs(old_json, new_json, kind=SpecKind.JSON, options=opts)
    by_path = {e.path: e for e in report.entries}

    assert report.ignored_fields_count == 1
    assert report.within_tolerance_count == 1  # $.nested.keep 100 -> 100.5 within 1%
    assert "$.generated_at" not in by_path
    assert "$.nested.keep" not in by_path
    assert '$["special.key"]' not in by_path  # normalized via ignore_case + ignore_whitespace

    # bool vs int must be treated as type change, NOT numeric equal
    assert by_path["$.flag"].status is DiffStatus.CHANGED
    assert by_path["$.flag"].old_type == "boolean"
    assert by_path["$.flag"].new_type == "number"
    assert by_path["$.flag"].numeric_delta is None

    # count 0 -> 5 has numeric_delta=5 but pct_change=None (division by zero avoided)
    assert by_path["$.count"].numeric_delta == 5.0
    assert by_path["$.count"].pct_change is None

    # type change number -> string
    assert by_path["$.type_shift"].old_type == "number"
    assert by_path["$.type_shift"].new_type == "string"

    # array element changed + removed + added nested
    assert by_path["$.limits[0].rate"].numeric_delta == 5.0
    assert by_path["$.limits[0].rate"].pct_change == 50.0
    assert by_path["$.limits[1].rate"].status is DiffStatus.REMOVED
    assert by_path["$.nested.drop.a"].status is DiffStatus.REMOVED
    assert by_path["$.nested.added_block[0].x"].status is DiffStatus.ADDED
    assert by_path["$.nested.empty_old"].status is DiffStatus.REMOVED
    assert by_path["$.nested.empty_new"].status is DiffStatus.ADDED


def test_csv_keyed_diff_row_order_columns_units_and_leading_zeros() -> None:
    old_csv = (
        "id,price,latency,code,legacy_col\n"
        "A,$10.00,100 ms,00123,old_val\n"
        "B,$20.00,1,000,00456,keep\n"
    )
    # Wait: use clean quoted comma number so columns align!
    old_csv = (
        "id,price,latency,code,legacy_col\n"
        "A,$10.00,100 ms,00123,old_val\n"
        'B,$20.00,"1,000",00456,keep\n'
    )
    # Row B before Row A (reordered!), latency 1000 == "1,000", currency mismatch €10 vs $10
    new_csv = (
        "id,price,latency,code,new_col\nB,$20.00,1000,00456,extra_b\nA,€10.00,100 s,00124,extra_a\n"
    )
    report = diff_specs(old_csv, new_csv, kind=SpecKind.CSV)
    by_path = {e.path: e for e in report.entries}

    # Row B's "1,000" vs "1000" is numerically identical -> no drift!
    assert "B.latency" not in by_path
    # Currency mismatch ($ vs €) and unit mismatch (ms vs s) must compare as text (no numeric delta)
    assert by_path["A.price"].numeric_delta is None
    assert by_path["A.latency"].numeric_delta is None
    # Leading-zero code 00123 -> 00124 preserved as string (no numeric delta)
    assert by_path["A.code"].numeric_delta is None
    # Added & removed columns detected per row
    assert by_path["A.legacy_col"].status is DiffStatus.REMOVED
    assert by_path["A.new_col"].status is DiffStatus.ADDED


def test_markdown_diff_with_abs_tolerance_and_ignored_row() -> None:
    old_md = (
        "| endpoint | p99_ms | status |\n"
        "| :--- | ---: | :--- |\n"
        "| /health | 10 | OK |\n"
        "| /chat | 100 | Active |\n"
        "| /drop | 50 | Active |\n"
    )
    new_md = (
        "| endpoint | p99_ms | status |\n"
        "| :--- | ---: | :--- |\n"
        "| /health | 14 | ok |\n"
        "| /chat | 125 | Active |\n"
        "| /new | 30 | Beta |\n"
    )
    opts = DiffOptions(
        kind=SpecKind.MARKDOWN,
        abs_tol=5.0,
        ignore_case=True,
        ignore_fields=("/drop",),
    )
    report = diff_specs(old_md, new_md, kind=SpecKind.MARKDOWN, options=opts)
    by_path = {e.path: e for e in report.entries}

    assert report.within_tolerance_count == 1  # /health.p99_ms 10 -> 14 within abs_tol=5
    assert report.ignored_fields_count == 1  # /drop ignored
    assert "/health.p99_ms" not in by_path
    assert "/health.status" not in by_path  # OK vs ok ignored via ignore_case
    assert "/drop" not in by_path
    assert by_path["/chat.p99_ms"].numeric_delta == 25.0
    assert by_path["/chat.p99_ms"].pct_change == 25.0
    assert by_path["/new"].status is DiffStatus.ADDED


def test_kv_diff_with_tolerances_and_add_remove() -> None:
    old_kv = "[server]\nport = 8080\ntimeout_s = 30.0\ndeprecated = true\nupdated_at = 2026-01-01\n"
    new_kv = "[server]\nport = 8080\ntimeout_s = 30.2\nworkers = 4\nupdated_at = 2026-12-20\n"
    opts = DiffOptions(kind=SpecKind.KV, abs_tol=0.5, ignore_fields=("*.updated_at",))
    report = diff_specs(old_kv, new_kv, kind=SpecKind.KV, options=opts)
    by_path = {e.path: e for e in report.entries}

    assert report.within_tolerance_count == 1
    assert report.ignored_fields_count == 1
    assert by_path["server.deprecated"].status is DiffStatus.REMOVED
    assert by_path["server.workers"].status is DiffStatus.ADDED
    assert "server.timeout_s" not in by_path


def test_large_json_integers_are_compared_exactly() -> None:
    # float() would merge these two values (2**53 + 1 vs 2**53) and report CLEAN.
    report = diff_specs('{"id": 9007199254740993}', '{"id": 9007199254740992}', kind=SpecKind.JSON)
    assert [e.path for e in report.entries] == ["$.id"]
    assert report.entries[0].numeric_delta == -1.0


def test_large_integer_csv_cells_are_compared_exactly() -> None:
    report = diff_specs(
        "account,balance\nA,12345678901234567\n",
        "account,balance\nA,12345678901234568\n",
        kind=SpecKind.CSV,
    )
    assert len(report.entries) == 1
    assert report.entries[0].numeric_delta == 1.0


def test_numerically_equal_cells_stay_clean() -> None:
    report = diff_specs("sku,price\nA,1.10\n", "sku,price\nA,1.1\n", kind=SpecKind.CSV)
    assert report.entries == ()


def test_tolerance_uses_exact_difference_for_large_integers() -> None:
    assert within_tolerance(9007199254740993, 9007199254740992, abs_tol=0.5, rel_tol=0.0) is False
    assert within_tolerance(9007199254740993, 9007199254740992, abs_tol=1.0, rel_tol=0.0) is True


def test_pathologically_deep_json_is_an_input_error() -> None:
    with pytest.raises(InputError, match="too deep"):
        diff_specs("[" * 100_000, "[]", kind=SpecKind.JSON)
    deep = '{"a":' * 3000 + "1" + "}" * 3000
    with pytest.raises(InputError, match="too deep"):
        diff_specs(deep, deep.replace("1", "2", 1), kind=SpecKind.JSON)

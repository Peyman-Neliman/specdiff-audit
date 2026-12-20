"""Unit tests for file readers, format detection, and all four spec parsers."""

from __future__ import annotations

from pathlib import Path

import pytest

from specdiff_audit.models import InputError, SpecKind
from specdiff_audit.parsers import (
    detect_kind,
    parse_csv_spec,
    parse_json_spec,
    parse_kv_spec,
    parse_markdown_spec,
    read_text_bounded,
)


def test_read_text_bounded_handles_bom_and_errors(tmp_path: Path) -> None:
    bom_file = tmp_path / "bom.csv"
    bom_file.write_bytes(b"\xef\xbb\xbfa,b\r\n1,2\r\n")
    text, has_bom = read_text_bounded(bom_file)
    assert has_bom is True
    assert text.startswith("a,b")

    plain_file = tmp_path / "plain.txt"
    plain_file.write_bytes(b"k = v\n")
    text2, has_bom2 = read_text_bounded(plain_file)
    assert has_bom2 is False
    assert text2 == "k = v\n"

    with pytest.raises(InputError, match="File not found"):
        read_text_bounded(tmp_path / "missing.json")

    with pytest.raises(InputError, match="Not a regular file"):
        read_text_bounded(tmp_path)

    oversized = tmp_path / "big.txt"
    oversized.write_bytes(b"a" * 32)
    with pytest.raises(InputError, match="safety limit"):
        read_text_bounded(oversized, max_bytes=16)

    bad_utf8 = tmp_path / "bad.txt"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(InputError, match="not valid UTF-8"):
        read_text_bounded(bad_utf8)


def test_detect_kind_rules() -> None:
    assert detect_kind(Path("a.json"), Path("b.json"), SpecKind.AUTO) is SpecKind.JSON
    assert detect_kind(Path("a.csv"), Path("b.csv"), SpecKind.AUTO) is SpecKind.CSV
    assert detect_kind(Path("a.md"), Path("b.markdown"), SpecKind.AUTO) is SpecKind.MARKDOWN
    assert detect_kind(Path("a.yml"), Path("b.ini"), SpecKind.AUTO) is SpecKind.KV
    assert detect_kind(Path("a.unknown"), Path("b.json"), SpecKind.AUTO) is SpecKind.JSON
    assert detect_kind(Path("a.csv"), Path("b.unknown"), SpecKind.AUTO) is SpecKind.CSV
    assert detect_kind(Path("a.txt"), Path("b.txt"), SpecKind.JSON) is SpecKind.JSON

    with pytest.raises(InputError, match="Mismatched spec formats"):
        detect_kind(Path("a.json"), Path("b.csv"), SpecKind.AUTO)

    with pytest.raises(InputError, match="Cannot auto-detect"):
        detect_kind(Path("a.foo"), Path("b.bar"), SpecKind.AUTO)


def test_parse_json_spec_valid_and_errors() -> None:
    data, hints = parse_json_spec('{\n  "pricing": {\n    "tier_a": 10\n  }\n}\n', "a.json")
    assert data["pricing"]["tier_a"] == 10
    assert hints["pricing"] == 2
    assert hints["tier_a"] == 3

    with pytest.raises(InputError, match="Malformed JSON"):
        parse_json_spec('{"broken": ', "bad.json")

    with pytest.raises(InputError, match="Non-standard JSON numeric literal"):
        parse_json_spec('{"val": NaN}', "nan.json")


def test_parse_csv_spec_bom_crlf_quotes_and_errors() -> None:
    csv_text = 'sku,plan,note\r\n\r\nPRO,"Pro, Plus",ok\r\nFREE,Free,"line, two"\r\n'
    spec = parse_csv_spec(csv_text, "pricing.csv", key_col="sku")
    assert spec.key_col == "sku"
    assert spec.rows["PRO"]["plan"] == "Pro, Plus"
    assert spec.rows["FREE"]["note"] == "line, two"
    assert spec.row_lines["PRO"] == 3

    with pytest.raises(InputError, match="empty or missing header"):
        parse_csv_spec("   \n\n", "empty.csv")

    with pytest.raises(InputError, match="empty column name"):
        parse_csv_spec("a,,c\n1,2,3\n", "bad_hdr.csv")

    with pytest.raises(InputError, match="duplicate column names"):
        parse_csv_spec("a,a\n1,2\n", "dup_hdr.csv")

    with pytest.raises(InputError, match="Key column 'missing' not found"):
        parse_csv_spec("sku,price\nA,1\n", "p.csv", key_col="missing")

    with pytest.raises(InputError, match="has 3 columns"):
        parse_csv_spec("sku,price\nA,1,extra\n", "wide.csv")

    with pytest.raises(InputError, match="Empty value in key column"):
        parse_csv_spec("sku,price\n,10\n", "empty_key.csv")

    with pytest.raises(InputError, match="Duplicate key"):
        parse_csv_spec("sku,price\nA,1\nA,2\n", "dup_key.csv")


def test_parse_markdown_spec_single_multi_and_errors() -> None:
    md_text = (
        "# API Spec\n\n"
        "```markdown\n"
        "| fake | col |\n"
        "| --- | --- |\n"
        "| ignored | inside_fence |\n"
        "```\n\n"
        "## Core Endpoints\n"
        "| endpoint | desc | p99_ms |\n"
        "| :--- | :--- | ---: |\n"
        "| /v1/chat | fast \\| reliable | 120 |\n\n"
        "## Admin Endpoints\n"
        "| endpoint | desc | p99_ms |\n"
        "| --- | --- | --- |\n"
        "| /admin/health | internal | 15 |\n"
    )
    spec = parse_markdown_spec(md_text, "api.md")
    assert spec.key_col == "endpoint"
    assert spec.rows["Core Endpoints::/v1/chat"]["desc"] == "fast | reliable"
    assert spec.rows["Admin Endpoints::/admin/health"]["p99_ms"] == "15"

    with pytest.raises(InputError, match="No GFM Markdown pipe table"):
        parse_markdown_spec("# Just prose\nNo table here.\n", "none.md")

    with pytest.raises(InputError, match="duplicate column names"):
        parse_markdown_spec("| a | a |\n| --- | --- |\n| 1 | 2 |\n", "dup.md")

    with pytest.raises(InputError, match="Key column 'id' not found"):
        parse_markdown_spec("| a | b |\n| --- | --- |\n| 1 | 2 |\n", "nokey.md", key_col="id")

    with pytest.raises(InputError, match="Empty value in key column"):
        parse_markdown_spec("| a | b |\n| --- | --- |\n|  | 2 |\n", "emptykey.md")

    with pytest.raises(InputError, match="Duplicate key"):
        parse_markdown_spec("| a | b |\n| --- | --- |\n| k | 1 |\n| k | 2 |\n", "dupkey.md")


def test_parse_kv_spec_ini_yaml_env_and_errors() -> None:
    kv_text = (
        "---\n"
        "# Full line comment\n"
        "; Semicolon comment\n"
        "export REGION=us-east # inline comment\n"
        "endpoint: https://api.example.com/v1\n"
        'quoted: "value # kept \\"ok\\""\n'
        "limits:\n"
        "  burst: 100\n"
        "  sustained: 50\n"
        "  tags:\n"
        "    - alpha\n"
        "    - beta\n"
        "[database]\n"
        "port = 5432\n"
        "pool_size = 10\n"
        "...\n"
    )
    spec = parse_kv_spec(kv_text, "config.yml")
    assert spec.values["REGION"] == "us-east"
    assert spec.values["endpoint"] == "https://api.example.com/v1"
    assert spec.values["quoted"] == 'value # kept "ok"'
    assert spec.values["limits.burst"] == "100"
    assert spec.values["limits.tags[0]"] == "alpha"
    assert spec.values["limits.tags[1]"] == "beta"
    assert spec.values["database.port"] == "5432"

    empty = parse_kv_spec("# comment only\n\n", "empty.ini")
    assert empty.values == {}

    with pytest.raises(InputError, match="Unparseable key-value syntax at line 2"):
        parse_kv_spec("ok: 1\nthis line has no delimiter\n", "bad.kv")

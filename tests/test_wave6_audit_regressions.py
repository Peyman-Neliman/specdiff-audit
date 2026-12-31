"""Regression tests for the Wave 6 pre-push audit (directory mode, policy paths, leaks, crashes)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from specdiff_audit import _paths, cli
from specdiff_audit.cli import main
from specdiff_audit.differ import diff_files, diff_specs
from specdiff_audit.models import DiffOptions, ExitCode, InputError, SpecKind
from specdiff_audit.parsers import parse_kv_spec, parse_markdown_spec
from specdiff_audit.redactor import redact_text, sanitize_path

SRC = Path(__file__).resolve().parents[1] / "src"
FORMATS = ("table", "json", "md", "sarif")
SECRET = "hunter2" + "-Wave6-Canary"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = main(argv)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def _dirs(tmp_path: Path, old: dict[str, str], new: dict[str, str]) -> list[str]:
    for side, files in (("v1", old), ("v2", new)):
        (tmp_path / side).mkdir()
        for name, text in files.items():
            path = tmp_path / side / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    return ["diff", str(tmp_path / "v1"), str(tmp_path / "v2")]


def _doc(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    rc, out, err = _run([*argv, "--format", "json"], capsys)
    assert err == ""
    return rc, json.loads(out)


# --- Directory mode ----------------------------------------------------------------------

PROSE = "# Specs\n\nNo table here.\n"
WORKFLOW = "jobs:\n  t:\n    steps:\n      - run: |\n          echo hello\n"


def test_files_without_comparable_fields_do_not_end_the_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = {"README.md": PROSE, "ci.yml": WORKFLOW, "a.json": '{"n": 1}', "notes.md": PROSE}
    new = {**old, "a.json": '{"n": 2}', "notes.md": PROSE + "More prose.\n"}
    argv = _dirs(tmp_path, old, new)
    rc, doc = _doc(argv, capsys)
    assert rc == int(ExitCode.DRIFT)
    assert doc["directory"]["unchanged_files"] == ["README.md", "ci.yml"]
    assert doc["directory"]["changed_files"] == ["a.json", "notes.md"]
    assert [e["path"] for e in doc["entries"]] == ["a.json::$.n", "notes.md::<file>"]
    _rc, doc = _doc([*argv, "--ignore-field", "notes.md::*"], capsys)
    assert [e["path"] for e in doc["entries"]] == ["a.json::$.n"]


def test_malformed_files_still_fail_unless_identical_or_ignored(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = _dirs(tmp_path, {"a.json": "{", "same.json": "{"}, {"a.json": "{}", "same.json": "{"})
    rc, _, err = _run(argv, capsys)
    assert rc == int(ExitCode.ERROR) and "Malformed JSON" in err and "a.json" in err
    rc, _, _ = _run([*argv, "--ignore-field", "a.json::*"], capsys)
    assert rc == int(ExitCode.CLEAN)


def test_only_status_filters_entries_but_not_the_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = _dirs(tmp_path, {"a.json": '{"n": 1}'}, {"a.json": '{"n": 2}'})
    _rc, doc = _doc([*argv, "--only-status", "added,removed"], capsys)
    assert doc["entries"] == []
    assert doc["directory"]["changed_files"] == ["a.json"]
    assert doc["directory"]["unchanged_files"] == []


def test_env_files_and_build_folders_are_compared(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    names = (".env", ".env.production", "dist/openapi.kv", "build/spec.ini")
    argv = _dirs(tmp_path, dict.fromkeys(names, "PORT=1\n"), dict.fromkeys(names, "PORT=2\n"))
    _rc, doc = _doc(argv, capsys)
    assert set(doc["directory"]["changed_files"]) == set(names)
    report = diff_files(tmp_path / "v1" / ".env", tmp_path / "v2" / ".env.production")
    assert [e.path for e in report.entries] == ["PORT"]


def test_sarif_location_names_the_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    argv = _dirs(
        tmp_path,
        {"sub/a.json": '{\n "n": 1}', "gone.kv": "a: 1\n", "t.csv": "id,v\nA,1\n"},
        {"sub/a.json": '{\n "n": 2}', "new.kv": "a: 1\n", "t.csv": "id,v\nA,1\nB,2\n"},
    )
    _rc, out, _err = _run([*argv, "--format", "sarif"], capsys)
    found = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].rsplit("/v", 1)[1]
        for r in json.loads(out)["runs"][0]["results"]
    }
    assert found == {"2/sub/a.json", "1/gone.kv", "2/new.kv", "2/t.csv"}


# --- Policy paths ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "items[0].price",
        "$.items[0].price",
        "items[*].price",
        "spec.json::items[0].price",
        "spec.json::$.items[0].price",
        "spec.json::items.price*",
        'paths["/v1/users"].timeout',
        'spec.json::paths["/v1/*"].timeout',
    ],
)
def test_policy_rule_matches_the_path_as_printed(
    path: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def spec(price: int, timeout: int) -> dict[str, str]:
        data = {"items": [{"price": price}], "paths": {"/v1/users": {"timeout": timeout}}}
        return {"spec.json": json.dumps(data)}

    argv = _dirs(tmp_path, spec(10, 30), spec(99, 1))
    policy = tmp_path / "policy.json"
    rules = [{"path": path, "severity": "error"}]
    policy.write_text(json.dumps({"default_severity": "info", "rules": rules}), encoding="utf-8")
    rc, doc = _doc([*argv, "--policy", str(policy)], capsys)
    matched = [e["path"] for e in doc["entries"] if e["severity"] == "error"]
    if path == "spec.json::items.price*":  # not a path of this file: nothing may match
        assert (rc, matched) == (0, [])
    else:
        leaf = "timeout" if "timeout" in path else "price"
        assert rc == int(ExitCode.DRIFT) and [p.rsplit(".", 1)[1] for p in matched] == [leaf]


def test_character_classes_still_work_in_ignore_patterns() -> None:
    options = DiffOptions(kind=SpecKind.JSON, ignore_fields=("f[12]",))
    report = diff_specs(
        '{"f1": 1, "f2": 1, "f3": 1}',
        '{"f1": 2, "f2": 2, "f3": 2}',
        kind=SpecKind.JSON,
        options=options,
    )
    assert [e.path for e in report.entries] == ["$.f3"]


# --- YAML-like lists ---------------------------------------------------------------------


def test_keys_of_one_list_item_never_hide_another() -> None:
    old = "servers:\n- name: a\n  port: 80\n- name:\n    port: 1\n  port: 81\n"
    assert parse_kv_spec(old, "x.yml").values == {
        "servers[0]": "name: a",
        "servers[0].port": "80",
        "servers[1]": "name:",
        "servers[1].name.port": "1",
        "servers[1].port": "81",
    }
    for before, after in (("80", "8080"), ("1\n", "2\n"), ("81", "82")):
        report = diff_specs(old, old.replace(before, after, 1), kind=SpecKind.KV)
        assert len(report.entries) == 1, before
    assert parse_kv_spec("- a: 1\n  b: 2\n- a: 3\n  b: 4\n", "x.yml").values["items[1].b"] == "4"


# --- Leaks and over-redaction ------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        {"credentials": {"user": SECRET, "extra": [SECRET]}},
        {"tokens": [SECRET]},
        {"deep": [{"db_password": SECRET}]},
        "postgres://app:" + SECRET + "@db/x",
        "redis://:" + SECRET + "@cache:6379",
    ],
)
def test_no_secret_survives_a_type_or_value_change(
    value: object, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old, new = tmp_path / "a.json", tmp_path / "b.json"
    for before, after in ((value, None), (None, value), (value, "x"), ([value], [1])):
        old.write_text(json.dumps({"svc": before}), encoding="utf-8")
        new.write_text(json.dumps({"svc": after}), encoding="utf-8")
        for fmt in FORMATS:
            rc, out, err = _run(["diff", str(old), str(new), "--format", fmt], capsys)
            assert rc == int(ExitCode.DRIFT) and SECRET not in out + err, fmt


@pytest.mark.parametrize(
    "template",
    [
        "credentials: password = %s",
        "credentials: password: %s",
        "credentials: {password: %s}",
        "key: password=%s",
        "api_key: 'x' = %s",
        "{'password': '%s'}",
        r"{\"password\": \"%s\"}",
        r'{"password": "a\"%s"}',
        "password => '%s'",
        'password := "%s"',
        r"password = 'it\'s %s'",
        'password="%s',
        "token = %sKey==",
        "Cookie: theme=dark; sessionid=%s",
        "redis://:%s@cache:6379",
        "postgres://app:P@%s@db/x",
    ],
)
def test_secrets_written_as_assignments_are_redacted(template: str) -> None:
    assert "hunter2Pw" not in redact_text(template % "hunter2Pw")


def test_ordinary_text_is_not_redacted() -> None:
    for text in (
        "Cannot read 'tokenizer.gguf': Permission denied",
        "unknown field 'token': expected a number",
        "see https://example.com/a?mail=bob@example.com",
        "key: 3 of 5, keys = [1, 2]",
    ):
        assert redact_text(text) == text


def test_file_names_do_not_hide_harmless_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    names = ("tokenizer.json", "monkey.json", "auth.json", "conf/api-keys.json")
    argv = _dirs(tmp_path, dict.fromkeys(names, '{"n": 1}'), dict.fromkeys(names, '{"n": 2}'))
    _rc, doc = _doc(argv, capsys)
    shown = {e["path"]: e["new_value"] for e in doc["entries"]}
    assert shown == {
        "tokenizer.json::$.n": "2",
        "monkey.json::$.n": "2",
        "auth.json::$.n": "[REDACTED]",
        "conf/api-keys.json::$.n": "[REDACTED]",
    }
    assert sanitize_path("auth.json::$.n") == "auth.json::$.n"
    assert redact_text("Basic plan") == "Basic plan"
    assert redact_text("auth: x1y2z3") == "auth:[REDACTED]"


def test_key_column_and_file_names_cannot_drive_the_terminal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old, new = tmp_path / "a.csv", tmp_path / "b.csv"
    old.write_text("\x1b[31msku\u202e,v\nA,1\n", encoding="utf-8")
    new.write_text("\x1b[31msku\u202e,v\nA,2\n", encoding="utf-8")
    for fmt in FORMATS:
        _rc, out, _err = _run(["diff", str(old), str(new), "--format", fmt], capsys)
        assert "\x1b" not in out and "\u202e" not in out and "u001b" not in out, fmt


# --- Crashes and extreme numbers ---------------------------------------------------------


def test_extreme_input_is_an_error_or_a_drift_but_never_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    huge = "9" * 400
    cases = {
        "json": [('{"n": 1e400}', '{"n": 1}', 2), (f'{{"n": {huge}}}', '{"n": 1}', 1)],
        "csv": [
            ("id,v\nA," + "x" * 140_000 + "\n", "id,v\nA,1\n", 2),
            (f"id,v\nA,{huge}\n", "id,v\nA,1\n", 1),
        ],
    }
    for ext, rows in cases.items():
        for old_text, new_text, expected in rows:
            old, new = tmp_path / f"a.{ext}", tmp_path / f"b.{ext}"
            old.write_text(old_text, encoding="utf-8")
            new.write_text(new_text, encoding="utf-8")
            for fmt in FORMATS:
                argv = ["diff", str(old), str(new), "--format", fmt, "--rel-tol", "0.1"]
                rc, out, err = _run(argv, capsys)
                assert rc == expected and "Traceback" not in err and "Infinity" not in out
    policy = tmp_path / "p.json"
    policy.write_text(f'{{"rules": [{{"path": "a", "abs_tol": {huge}}}]}}', encoding="utf-8")
    rc, _, err = _run(["diff", str(old), str(new), "--policy", str(policy)], capsys)
    assert rc == int(ExitCode.ERROR) and "'abs_tol' must be a finite number" in err


def test_inaccessible_and_missing_paths_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "v1").mkdir()
    rc, _, err = _run(["diff", str(tmp_path / "v1"), str(tmp_path / "v2")], capsys)
    assert rc == int(ExitCode.ERROR) and "File not found" in err

    def exists(self: Path) -> bool:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "exists", exists)
    rc, _, err = _run(["diff", "a.json", "b.json"], capsys)
    assert rc == int(ExitCode.ERROR) and "Cannot access a.json: Permission denied" in err


def test_unexpected_errors_exit_2_with_a_redacted_line(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("bad state in C:\\Users\\bob\\x")

    monkeypatch.setattr(cli, "diff_files", boom)
    rc, out, err = _run(["diff", "a.json", "b.json"], capsys)
    assert (rc, out) == (int(ExitCode.ERROR), "")
    assert err.startswith("ERROR: internal error (RuntimeError)") and "bob" not in err


def test_nt_namespace_spellings_of_a_share_are_refused(capsys: pytest.CaptureFixture[str]) -> None:
    share = r"\\?\GLOBALROOT\Device\Mup\nas\share\x.json"
    rc, _, err = _run(["diff", share, share], capsys)
    assert rc == int(ExitCode.ERROR) and "network or remote path" in err
    local = r"\\?\Volume{0f1e2d3c}\x.json"
    assert not _paths.is_network_path(local) and _paths._strip_win_device_prefix(local) == local


def test_hostile_60kb_lines_are_linear() -> None:
    table = "\n| a | b |\n| - | - |\n| 1 | 2 |\n"
    wide = ",".join(f"c{i}" for i in range(20_000)) + "\n" + ",".join("1" * 20_000) + "\n"
    start = time.perf_counter()
    parse_markdown_spec("# x" + " " * 60_000 + "y" + table, "a.md")
    parse_markdown_spec("# " + "#" * 60_000 + "x" + table, "a.md")
    parse_kv_spec("a" + ":b" * 30_000 + "=1\n", "a.env")
    diff_specs(wide, wide, kind=SpecKind.CSV)
    for unit in ("key.", '"key', "a", "a://b:", "a://b:c@", "\\", 'key="\\', "key = ", "key:(("):
        redact_text(unit * (60_000 // len(unit)))
    assert time.perf_counter() - start < 3.0


def test_markdown_heading_labels_are_unchanged() -> None:
    table = "| a | b |\n| - | - |\n| 1 | 2 |\n\n"
    text = f"## Pro plan ##\n{table}# C#\n{table}### ###\n{table}"
    assert list(parse_markdown_spec(text, "a.md").rows) == ["Pro plan::1", "C::1", "#::1"]


def test_real_closed_pipe_exits_2_silently(tmp_path: Path) -> None:
    path = tmp_path / "a.json"
    path.write_text("{}", encoding="utf-8")
    read_end, write_end = os.pipe()
    os.close(read_end)
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
    env["PYTHONPATH"] = str(SRC)
    try:
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "specdiff_audit", "diff", str(path), str(path)],
            stdout=write_end,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
    finally:
        os.close(write_end)
    assert (proc.returncode, proc.stderr) == (int(ExitCode.ERROR), b"")


def test_single_file_mode_still_rejects_unsupported_content() -> None:
    with pytest.raises(InputError, match="No GFM Markdown pipe table"):
        diff_specs(PROSE, PROSE, kind=SpecKind.MARKDOWN)

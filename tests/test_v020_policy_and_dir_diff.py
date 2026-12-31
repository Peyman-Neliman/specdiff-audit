"""v0.2.0 tests: --policy & --strict, directory-pair diff, --only-status, TSV & missing vs null."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from specdiff_audit import (
    DiffOptions,
    DiffStatus,
    ExitCode,
    InputError,
    SpecKind,
    _paths,
    diff_files,
    diff_specs,
    load_policy_file,
)
from specdiff_audit.cli import main
from specdiff_audit.parsers import MAX_SPEC_BYTES
from specdiff_audit.redactor import sanitize_output

CANARY_SECRET = "sk-" + "proj-" + "SpecDiffCanarySecret9988776655"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = main(argv)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


# --- 1. Per-field policy file (--policy) & --strict --------------------------------------


def test_policy_per_field_tolerances_ignores_severities_and_strict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "default_severity": "info",
                "rules": [
                    {"path": "latency_ms", "abs_tol": 5.0, "severity": "warning"},
                    {"path": "limits[*].rate", "abs_tol": 100.0, "severity": "warning"},
                    {"path": "pricing.*", "rel_tol": 0.0, "severity": "error"},
                    {"path": "*.updated_at", "ignore": True},
                ],
            }
        ),
        encoding="utf-8",
    )
    old_f = tmp_path / "v1.json"
    new_f = tmp_path / "v2.json"
    old_f.write_text(
        json.dumps(
            {
                "latency_ms": 100,
                "limits": [{"rate": 120}],
                "pricing": {"pro": 29},
                "meta": {"updated_at": "2026-01-01", "note": "v1"},
            }
        ),
        encoding="utf-8",
    )

    # Case A: latency +3 (within abs_tol 5.0), pricing unchanged, note changed (info) -> exit 0!
    new_f.write_text(
        json.dumps(
            {
                "latency_ms": 103,
                "limits": [{"rate": 180}],
                "pricing": {"pro": 29},
                "meta": {"updated_at": "2026-12-29", "note": "v2"},
            }
        ),
        encoding="utf-8",
    )
    rc_info, out_info, _ = _run(
        ["diff", str(old_f), str(new_f), "--policy", str(policy_file), "--format", "json"],
        capsys,
    )
    assert rc_info == int(ExitCode.CLEAN)
    doc_info = json.loads(out_info)
    assert doc_info["summary"]["within_tolerance"] == 2
    assert doc_info["summary"]["ignored_fields"] == 1
    assert doc_info["summary"]["infos"] == 1
    assert doc_info["summary"]["errors"] == 0
    assert doc_info["entries"][0]["severity"] == "info"

    # Case B: latency_ms +15 (exceeds abs_tol -> warning): exit 0 normally, exit 1 under --strict!
    new_f.write_text(
        json.dumps(
            {
                "latency_ms": 115,
                "pricing": {"pro": 29},
                "meta": {"updated_at": "2026-12-29", "note": "v1"},
            }
        ),
        encoding="utf-8",
    )
    rc_warn, _, _ = _run(["diff", str(old_f), str(new_f), "--policy", str(policy_file)], capsys)
    assert rc_warn == int(ExitCode.CLEAN)

    rc_strict, out_strict, _ = _run(
        [
            "diff",
            str(old_f),
            str(new_f),
            "--policy",
            str(policy_file),
            "--strict",
            "--format",
            "sarif",
        ],
        capsys,
    )
    assert rc_strict == int(ExitCode.DRIFT)
    sarif = json.loads(out_strict)
    assert sarif["runs"][0]["results"][0]["level"] == "warning"

    # Case C: pricing.pro changed (severity=error) -> exit 1 even without --strict!
    new_f.write_text(
        json.dumps(
            {
                "latency_ms": 100,
                "pricing": {"pro": 35},
                "meta": {"updated_at": "2026-12-29", "note": "v1"},
            }
        ),
        encoding="utf-8",
    )
    rc_err, _, _ = _run(["diff", str(old_f), str(new_f), "--policy", str(policy_file)], capsys)
    assert rc_err == int(ExitCode.DRIFT)


def test_invalid_policy_files_fail_cleanly(tmp_path: Path) -> None:
    bad_cases = [
        "[]",
        json.dumps({"default_severity": "critical"}),
        json.dumps({"rules": "not-a-list"}),
        json.dumps({"rules": ["not-an-object"]}),
        json.dumps({"rules": [{"path": ""}]}),
        json.dumps({"rules": [{"path": "a", "abs_tol": -1}]}),
        json.dumps({"rules": [{"path": "a", "rel_tol": True}]}),
        json.dumps({"rules": [{"path": "a", "ignore": "yes"}]}),
        json.dumps({"rules": [{"path": "a", "severity": "fatal"}]}),
    ]
    for idx, content in enumerate(bad_cases):
        p = tmp_path / f"bad_{idx}.json"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(InputError):
            load_policy_file(p)


# --- 2. Directory-pair spec auditing -----------------------------------------------------


def test_directory_pair_diff_manifest_and_formats(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d1 = tmp_path / "v1"
    d2 = tmp_path / "v2"
    (d1 / "sub").mkdir(parents=True)
    (d2 / "sub").mkdir(parents=True)
    (d1 / ".git").mkdir()
    (d1 / ".git" / "ignored.json").write_text('{"x": 1}', encoding="utf-8")

    (d1 / "same.json").write_text('{"ok": true}\n', encoding="utf-8")
    (d2 / "same.json").write_text('{"ok": true}\n', encoding="utf-8")

    (d1 / "sub" / "api.json").write_text('{"rate": 100}\n', encoding="utf-8")
    (d2 / "sub" / "api.json").write_text('{"rate": 250}\n', encoding="utf-8")

    (d1 / "old_only.ini").write_text("a = 1\n", encoding="utf-8")
    (d2 / "new_only.tsv").write_text("sku\tprice\nA\t10\n", encoding="utf-8")

    rc, out, err = _run(["diff", str(d1), str(d2), "--format", "json"], capsys)
    assert (rc, err) == (int(ExitCode.DRIFT), "")
    doc = json.loads(out)
    assert doc["kind"] == "directory"
    assert doc["directory"] == {
        "added_files": ["new_only.tsv"],
        "removed_files": ["old_only.ini"],
        "changed_files": ["sub/api.json"],
        "unchanged_files": ["same.json"],
    }
    entry_paths = {e["path"] for e in doc["entries"]}
    assert "sub/api.json::$.rate" in entry_paths
    assert "new_only.tsv::<file>" in entry_paths
    assert "old_only.ini::<file>" in entry_paths

    # Mismatched dir vs file fails with exit 2
    rc_mix, _, err_mix = _run(["diff", str(d1), str(d2 / "same.json")], capsys)
    assert rc_mix == int(ExitCode.ERROR)
    assert "directory against a single file" in err_mix


# --- 3. --only-status, TSV auto-detection, omitted vs null -------------------------------


def test_only_status_filter_and_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f1 = tmp_path / "a.json"
    f2 = tmp_path / "b.json"
    f1.write_text(json.dumps({"keep": 1, "drop": 2, "edit": 3}), encoding="utf-8")
    f2.write_text(json.dumps({"keep": 1, "added": 4, "edit": 9}), encoding="utf-8")

    # Filter strictly to removed -> sees only $.drop
    rc, out, _ = _run(
        ["diff", str(f1), str(f2), "--only-status", "removed", "--format", "json"], capsys
    )
    assert rc == int(ExitCode.DRIFT)
    doc = json.loads(out)
    assert [e["path"] for e in doc["entries"]] == ["$.drop"]
    assert doc["options"]["only_statuses"] == ["REMOVED"]

    # Filter to removed,changed -> excludes $.added
    rc2, out2, _ = _run(
        ["diff", str(f1), str(f2), "--only-status", "removed,changed", "--format", "json"],
        capsys,
    )
    assert rc2 == int(ExitCode.DRIFT)
    assert {e["path"] for e in json.loads(out2)["entries"]} == {"$.drop", "$.edit"}

    # Invalid status value -> exit 2
    rc_bad, _, err_bad = _run(["diff", str(f1), str(f2), "--only-status", "bogus"], capsys)
    assert rc_bad == int(ExitCode.ERROR)
    assert "--only-status" in err_bad


def test_tsv_auto_detection_and_omitted_vs_null_types(tmp_path: Path) -> None:
    t1 = tmp_path / "v1.tsv"
    t2 = tmp_path / "v2.tsv"
    t1.write_text("sku\tprice\tregion\nPRO\t10\tUS\n", encoding="utf-8")
    t2.write_text("sku\tprice\tregion\nPRO\t12\tEU\n", encoding="utf-8")
    rep_tsv = diff_files(t1, t2)
    assert rep_tsv.kind is SpecKind.CSV
    assert {e.path for e in rep_tsv.entries} == {"PRO.price", "PRO.region"}

    # Omitted key vs explicit null distinction (claude-code#92081)
    old_j = json.dumps({"null_to_int": None, "dropped": 5})
    new_j = json.dumps({"null_to_int": 42, "added_null": None, "added_int": 7})
    rep = diff_specs(old_j, new_j, kind=SpecKind.JSON)
    by_path = {e.path: e for e in rep.entries}
    # Changed null -> number
    assert by_path["$.null_to_int"].status is DiffStatus.CHANGED
    assert (by_path["$.null_to_int"].old_type, by_path["$.null_to_int"].new_type) == (
        "null",
        "number",
    )
    # Added explicit null has old_type="missing", new_type="null"
    assert by_path["$.added_null"].status is DiffStatus.ADDED
    assert (by_path["$.added_null"].old_type, by_path["$.added_null"].new_type) == (
        "missing",
        "null",
    )
    # Added int has old_type="missing", new_type="number"
    assert (by_path["$.added_int"].old_type, by_path["$.added_int"].new_type) == (
        "missing",
        "number",
    )
    # Removed key has old_type="number", new_type="missing"
    assert (by_path["$.dropped"].old_type, by_path["$.dropped"].new_type) == (
        "number",
        "missing",
    )


# --- 4. Wave 5 hardening parity (Policy P1, 5 MiB, UTF-16, >4300 digits, junction, pipe) -


def test_5mib_cap_utf16_hint_and_huge_digit_json_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert MAX_SPEC_BYTES == 5 * 1024 * 1024

    # UTF-16 BOM hint
    u16 = tmp_path / "u16.json"
    u16.write_bytes(b"\xff\xfe" + '{"a": 1}'.encode("utf-16-le"))
    ok_f = tmp_path / "ok.json"
    ok_f.write_text('{"a": 1}', encoding="utf-8")
    rc, _, err = _run(["diff", str(u16), str(ok_f)], capsys)
    assert rc == int(ExitCode.ERROR)
    assert "UTF-16" in err and "PowerShell" in err

    # >4,300-digit integer JSON guard (exits 2 cleanly, no ValueError traceback)
    huge_int = tmp_path / "huge_int.json"
    huge_int.write_text('{"n": ' + ("9" * 5000) + "}", encoding="utf-8")
    rc_hi, _, err_hi = _run(["diff", str(huge_int), str(ok_f)], capsys)
    assert rc_hi == int(ExitCode.ERROR)
    assert "digit limit" in err_hi


def _is_test_harness_frame() -> bool:
    """Return True if an OS hook came from pytest/coverage/gettext rather than app code."""
    frame: Any = sys._getframe(2)
    for _ in range(8):
        if frame is None:
            break
        fname = str(frame.f_code.co_filename).replace("\\", "/")
        if (
            "/coverage/" in fname
            or "/_pytest/" in fname
            or "/pluggy/" in fname
            or fname.endswith("/gettext.py")
        ):
            return True
        if "/specdiff_audit/" in fname:
            return False
        frame = frame.f_back
    return False


def test_policy_p1_zero_os_calls_on_network_paths(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[str] = []
    real_lstat = os.lstat
    real_open = Path.open

    def guarded(real_fn: Any) -> Any:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if _is_test_harness_frame():
                return real_fn(*args, **kwargs)
            calls.append(str(args))
            raise AssertionError(f"OS probed network path: {args}")

        return wrapper

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", guarded(real_lstat))
        mp.setattr(Path, "open", guarded(real_open))
        mp.setattr(
            _paths,
            "_get_drive_type",
            lambda root: _paths.DRIVE_REMOTE if root.startswith("Z:") else 3,
        )

        for net in (
            r"\\nas\share\a.json",
            "//nas/share/a.json",
            r"\\wsl$\Ubuntu\home\bob\a.json",
            r"Z:\specs\a.json",
        ):
            rc, _, err = _run(["diff", net, net], capsys)
            assert rc == int(ExitCode.ERROR)
            assert "network or remote path" in err
    assert calls == []


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS junction test")
def test_real_windows_ntfs_junction_skipped_in_directory_diff(tmp_path: Path) -> None:
    secret_outside = tmp_path / "outside"
    secret_outside.mkdir()
    (secret_outside / "leak.json").write_text('{"secret": 1}\n', encoding="utf-8")

    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "spec.json").write_text('{"a": 1}\n', encoding="utf-8")
    (d2 / "spec.json").write_text('{"a": 1}\n', encoding="utf-8")

    junc = d2 / "linked_outside"
    comspec = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
    res = subprocess.run(  # noqa: S603
        [comspec, "/c", "mklink", "/J", str(junc), str(secret_outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    try:
        rep = diff_files(d1, d2)
        assert rep.exit_code is ExitCode.CLEAN
        assert rep.directory_manifest is not None
        assert rep.directory_manifest.added_files == ()
    finally:
        subprocess.run([comspec, "/c", "rmdir", str(junc)], check=False)  # noqa: S603


def test_60kb_linear_perf_sanitize_output_and_broken_pipe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    big_old = json.dumps({f"k_{i}": i for i in range(4000)})
    big_new = json.dumps({f"k_{i}": i + (1 if i == 3999 else 0) for i in range(4000)})
    assert len(big_old) > 60_000
    t0 = time.perf_counter()
    rep = diff_specs(big_old, big_new, kind=SpecKind.JSON, options=DiffOptions())
    assert len(rep.entries) == 1
    assert time.perf_counter() - t0 < 1.5

    dirty = f"val {CANARY_SECRET} \U000e0041 \u202e \x1b[31m"
    cleaned = sanitize_output(dirty)
    assert CANARY_SECRET not in cleaned
    assert "\U000e0041" not in cleaned
    assert "\u202e" not in cleaned
    assert "\x1b" not in cleaned

    class BrokenStdout(io.StringIO):
        def write(self, s: str) -> int:
            raise BrokenPipeError("pipe closed")

    monkeypatch.setattr(sys, "stdout", BrokenStdout())
    assert main(["version"]) == int(ExitCode.ERROR)

"""Security, home-path redaction, read-only, and secret canary non-leak tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from specdiff_audit.cli import main
from specdiff_audit.models import ExitCode
from specdiff_audit.redactor import REDACTED, is_secret_field, redact_path, redact_text

CANARY_OLD = "CANARY_SECRET_DO_NOT_LEAK_99"
CANARY_NEW = "CANARY_SECRET_DO_NOT_LEAK_88"


def test_user_home_paths_and_secret_fields_redacted() -> None:
    assert redact_path(r"C:\Users\Alice\specs\v1.json") == r"~\specs\v1.json"
    assert redact_path("C:/Users/Alice/specs/v1.json") == "~/specs/v1.json"
    assert redact_path("/home/alice/specs/v1.json") == "~/specs/v1.json"
    assert redact_path("/Users/alice/specs/v1.json") == "~/specs/v1.json"
    assert redact_path("") == ""
    assert redact_text("") == ""
    assert is_secret_field("") is False

    for kw in (
        "api_key",
        "auth_token",
        "client_secret",
        "db_pass",
        "auth_header",
        "user_credential",
        "bearer_val",
        "private_pem",
        "postgres_dsn",
        "slack_webhook",
        "session_cookie",
    ):
        assert is_secret_field(kw) is True, f"Expected {kw} to match secret field detector"


@pytest.mark.parametrize("fmt", ["table", "json", "md", "sarif"])
def test_canary_secrets_never_leak_across_all_formats_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fmt: str,
) -> None:
    v1 = tmp_path / "v1.json"
    v2 = tmp_path / "v2.json"
    v1.write_text(
        json.dumps(
            {
                "api_key": CANARY_OLD,
                "removed_token": CANARY_OLD,
                "nested": {"db_password": CANARY_OLD, "dsn": f"postgres://u:{CANARY_OLD}@h/db"},
                "note": f"owner=C:\\Users\\AlicePrivate\\proj Bearer {CANARY_OLD}",
            }
        ),
        encoding="utf-8",
    )
    v2.write_text(
        json.dumps(
            {
                "api_key": CANARY_NEW,
                "added_webhook": f"https://hooks.example/{CANARY_NEW}",
                "nested": {"db_password": CANARY_NEW, "cookie": CANARY_NEW},
                "note": f"owner=/home/aliceprivate/proj hf_{CANARY_NEW}",
            }
        ),
        encoding="utf-8",
    )

    code = main(["diff", str(v1), str(v2), "--format", fmt])
    assert code == int(ExitCode.DRIFT)
    cap = capsys.readouterr()
    combined = cap.out + cap.err
    assert CANARY_OLD not in combined
    assert CANARY_NEW not in combined
    assert "AlicePrivate" not in combined
    assert "aliceprivate" not in combined
    assert REDACTED in combined


@pytest.mark.parametrize("fmt", ["table", "json", "md", "sarif"])
def test_canary_secrets_never_leak_in_csv_markdown_kv(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fmt: str,
) -> None:
    # CSV with secret column + added/removed rows + formula-like inert cell
    csv1 = tmp_path / "s1.csv"
    csv2 = tmp_path / "s2.csv"
    csv1.write_text(
        f"svc,api_token,formula\nsvc-a,{CANARY_OLD},=1+1\nsvc-old,{CANARY_OLD},ok\n",
        encoding="utf-8",
    )
    csv2.write_text(
        f"svc,api_token,formula\nsvc-a,{CANARY_NEW},=2+2\nsvc-new,{CANARY_NEW},ok\n",
        encoding="utf-8",
    )
    assert main(["diff", str(csv1), str(csv2), "--format", fmt]) == int(ExitCode.DRIFT)
    out_csv = capsys.readouterr().out
    assert CANARY_OLD not in out_csv
    assert CANARY_NEW not in out_csv
    assert REDACTED in out_csv

    # Markdown table with secret column
    md1 = tmp_path / "m1.md"
    md2 = tmp_path / "m2.md"
    md1.write_text(
        f"| env | secret_key |\n| --- | --- |\n| prod | {CANARY_OLD} |\n",
        encoding="utf-8",
    )
    md2.write_text(
        f"| env | secret_key |\n| --- | --- |\n| prod | {CANARY_NEW} |\n",
        encoding="utf-8",
    )
    assert main(["diff", str(md1), str(md2), "--format", fmt]) == int(ExitCode.DRIFT)
    out_md = capsys.readouterr().out
    assert CANARY_OLD not in out_md
    assert CANARY_NEW not in out_md
    assert REDACTED in out_md

    # KV spec with secret keys
    kv1 = tmp_path / "k1.ini"
    kv2 = tmp_path / "k2.ini"
    kv1.write_text(f"[auth]\nclient_secret = {CANARY_OLD}\n", encoding="utf-8")
    kv2.write_text(f"[auth]\nclient_secret = {CANARY_NEW}\n", encoding="utf-8")
    assert main(["diff", str(kv1), str(kv2), "--format", fmt]) == int(ExitCode.DRIFT)
    out_kv = capsys.readouterr().out
    assert CANARY_OLD not in out_kv
    assert CANARY_NEW not in out_kv
    assert REDACTED in out_kv


def test_canary_and_home_paths_never_leak_on_stderr_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(
        ["diff", r"C:\Users\AlicePrivate\missing_v1.json", r"C:\Users\AlicePrivate\missing_v2.json"]
    ) == int(ExitCode.ERROR)
    cap = capsys.readouterr()
    assert "AlicePrivate" not in (cap.out + cap.err)
    assert "~" in cap.err

    broken1 = tmp_path / "broken.json"
    broken2 = tmp_path / "ok.json"
    broken1.write_text(f'{{"API_TOKEN": "{CANARY_OLD}", "x":', encoding="utf-8")
    broken2.write_text("{}", encoding="utf-8")
    assert main(["diff", str(broken1), str(broken2)]) == int(ExitCode.ERROR)
    cap2 = capsys.readouterr()
    assert CANARY_OLD not in (cap2.out + cap2.err)


def test_cli_is_strictly_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    spec_dir = tmp_path / "inputs"
    spec_dir.mkdir()
    a = spec_dir / "a.json"
    b = spec_dir / "b.json"
    a.write_text('{"x": 1}', encoding="utf-8")
    b.write_text('{"x": 2}', encoding="utf-8")

    work_dir = tmp_path / "workdir"
    work_dir.mkdir()
    monkeypatch.chdir(work_dir)

    for fmt in ("table", "json", "md", "sarif"):
        assert main(["diff", str(a), str(b), "--format", fmt]) == int(ExitCode.DRIFT)

    assert list(work_dir.iterdir()) == []

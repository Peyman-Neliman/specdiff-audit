"""Privacy home-path redaction and automatic secret-field scrubbing."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_WIN_USER_PATH_RE = re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\/\s\"']+")
_WIN_USER_FWD_RE = re.compile(r"(?i)[A-Za-z]:/Users/[^\\/\s\"']+")
_POSIX_HOME_RE = re.compile(r"/(?:home|Users)/[^/\s\"']+")

_SECRET_FIELD_RE = re.compile(
    r"(?i)(?:KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL|BEARER|PRIVATE|DSN|WEBHOOK|COOKIE)"
)

_SECRET_KV_RE = re.compile(
    r"""(?i)\b([A-Z0-9_.-]*(?:KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL|BEARER|PRIVATE|DSN|WEBHOOK|COOKIE)[A-Z0-9_.-]*)\s*([:=])\s*(\[REDACTED\]|"[^"]*"|'[^']*'|[^\s,;&"'\]]+)"""
)
_JSON_SECRET_KV_RE = re.compile(
    r"""(?i)("([^"]*(?:KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL|BEARER|PRIVATE|DSN|WEBHOOK|COOKIE)[^"]*)"\s*:\s*")([^"]*)(")"""
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+(\[REDACTED\]|[^\s\"',;\]}]+)")
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:hf_[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|"
    r"pypi-AgEI[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)


def is_secret_field(field_path: str) -> bool:
    """Return True if any field or column name in `field_path` looks secret-bearing."""
    if not field_path:
        return False
    return bool(_SECRET_FIELD_RE.search(field_path))


def redact_path(path_text: str) -> str:
    """Replace absolute Windows/POSIX user home prefixes with '~'."""
    if not path_text:
        return path_text
    out = _WIN_USER_PATH_RE.sub("~", path_text)
    out = _WIN_USER_FWD_RE.sub("~", out)
    out = _POSIX_HOME_RE.sub("~", out)
    return out


def redact_text(text: str) -> str:
    """Scrub user home paths and sensitive secret tokens from arbitrary text."""
    if not text:
        return text
    out = redact_path(text)
    out = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _JSON_SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(4)}", out)
    out = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", out)
    out = _PROVIDER_TOKEN_RE.sub(REDACTED, out)
    return out


def redact_field_value(field_path: str, value: str | None) -> tuple[str | None, bool]:
    """Redact a value if its field/column name is secret-like or if it embeds secrets/paths."""
    if value is None:
        return None, is_secret_field(field_path)
    if is_secret_field(field_path):
        return REDACTED, True
    scrubbed = redact_text(value)
    return scrubbed, scrubbed != value

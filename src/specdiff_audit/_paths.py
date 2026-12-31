"""Network-safe, symlink/junction-aware path resolution and directory walker (Policy P1)."""

from __future__ import annotations

import contextlib
import ctypes
import os
import stat
import sys
from pathlib import Path

from specdiff_audit.models import InputError
from specdiff_audit.redactor import redact_path

DRIVE_REMOTE = 4
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
IO_REPARSE_TAG_SYMLINK = 0xA000000C
_LINK_REPARSE_TAGS = frozenset({IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK})
_MAX_SYMLINK_HOPS = 16
# `\\?\` device paths that stay on this machine. Every other device path is refused, because the
# NT namespace can spell a share without `UNC` (`\\?\GLOBALROOT\Device\Mup\host\share`).
_LOCAL_DEVICE_ROOTS = ("volume{", "containermappeddirectories\\", "vmsmb\\")

MAX_WALK_FILES = 500
MAX_WALK_ENTRIES = 20_000

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

SUPPORTED_DIR_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".json",
        ".csv",
        ".tsv",
        ".md",
        ".markdown",
        ".env",
        ".ini",
        ".kv",
        ".properties",
        ".yml",
        ".yaml",
        ".toml",
        ".cfg",
        ".conf",
    }
)


def _get_drive_type(root: str) -> int:
    """Return Win32 GetDriveTypeW code without touching network shares (0 on non-Windows)."""
    # One positive platform test and one exit: an early `return` for non-Windows makes the rest
    # of the body unreachable for `mypy --strict` (warn_unreachable) on the Linux CI runners.
    code = 0
    if sys.platform == "win32":
        windll = getattr(ctypes, "windll", None)
        if windll is not None:
            with contextlib.suppress(AttributeError, OSError):
                code = int(windll.kernel32.GetDriveTypeW(root))
    return code


def _strip_win_device_prefix(path_text: str) -> str:
    for prefix in ("\\\\?\\UNC\\", "\\??\\UNC\\", "//?/UNC/"):
        if path_text.upper().startswith(prefix.upper()):
            return "\\\\" + path_text[len(prefix) :]
    for prefix in ("\\\\?\\", "\\??\\", "//?/"):
        if path_text.startswith(prefix):
            rest = path_text[len(prefix) :]
            if len(rest) >= 2 and rest[0].isalpha() and rest[1] == ":":
                return rest
            # Volume mount points, container bind mounts and other NT namespace paths only
            # stay absolute (and recognisable) with their device prefix.
            return "\\\\?\\" + rest
    return path_text


def is_network_path(path_text: str) -> bool:
    """Return True if path_text targets UNC, WSL UNC, or a mapped Windows network drive."""
    if not path_text:
        return False
    norm = _strip_win_device_prefix(path_text.strip())
    if norm.startswith("\\\\?\\") and norm[4:].lower().startswith(_LOCAL_DEVICE_ROOTS):
        return False
    if norm.startswith(("\\\\", "//")):
        return True
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        drive_root = f"{norm[0].upper()}:\\"
        if _get_drive_type(drive_root) == DRIVE_REMOTE:
            return True
    return False


def is_link_stat(st: os.stat_result) -> bool:
    """Return True for POSIX symlinks and Windows symlinks/NTFS junctions (not OneDrive)."""
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return bool(reparse_tag in _LINK_REPARSE_TAGS)


def _reject_network(path_text: str, shown: str) -> None:
    if is_network_path(path_text):
        raise InputError(
            f"Refusing to access network or remote path (offline read-only policy): {shown}"
        )


def path_kind(path: Path, shown: str) -> str:
    """Return "file", "dir", "other", or "" when missing.

    `Path.exists()` raises on unreadable parents and over-long names (Python 3.10-3.13), so an
    inaccessible path becomes an InputError here instead of a traceback with exit code 1.
    """
    try:
        if not path.exists():
            return ""
        if path.is_file():
            return "file"
        return "dir" if path.is_dir() else "other"
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "strerror", None) or type(exc).__name__
        raise InputError(f"Cannot access {shown}: {reason}") from None


def spec_extension(path: Path) -> str:
    """Lower-case extension of a spec file; `.env` and `.env.<name>` count as `.env`."""
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_DIR_EXTENSIONS and path.name.lower().startswith(".env"):
        return ".env"
    return suffix


def safe_resolve(path: Path) -> Path:
    """Resolve symlinks and Windows NTFS junctions safely without probing network shares."""
    raw = str(path)
    shown = redact_path(raw)
    _reject_network(raw, shown)

    if path.is_absolute():
        current = path
    else:
        cwd_str = os.getcwd()
        _reject_network(cwd_str, shown)
        current = Path(cwd_str) / path

    for _ in range(_MAX_SYMLINK_HOPS):
        _reject_network(str(current), shown)
        parts = current.parts
        if not parts:
            return current
        built = Path(parts[0])
        restarted = False
        for idx, part in enumerate(parts[1:], start=1):
            built = built / part
            _reject_network(str(built), shown)
            try:
                st = os.lstat(built)
            except OSError:
                return current
            if is_link_stat(st):
                try:
                    raw_target = os.readlink(built)
                except OSError as exc:
                    reason = exc.strerror or type(exc).__name__
                    raise InputError(f"Unable to read link target for {shown}: {reason}") from None
                target_str = _strip_win_device_prefix(raw_target)
                _reject_network(target_str, shown)
                target_path = Path(target_str)
                if not target_path.is_absolute():
                    target_path = built.parent / target_path
                rest = parts[idx + 1 :]
                current = target_path.joinpath(*rest) if rest else target_path
                restarted = True
                break
        if not restarted:
            return built

    raise InputError(f"Path exceeds maximum symlink/junction depth ({_MAX_SYMLINK_HOPS}): {shown}")


def safe_walk_spec_dir(
    root: Path,
    *,
    max_files: int = MAX_WALK_FILES,
    max_entries: int = MAX_WALK_ENTRIES,
) -> dict[str, Path]:
    """Deterministically collect supported spec files under root (lstat-first, skips links)."""
    resolved_root = safe_resolve(root)
    shown = redact_path(str(root))
    if path_kind(resolved_root, shown) != "dir":
        raise InputError(f"Directory not found: {shown}")

    found: dict[str, Path] = {}
    scanned_entries = 0
    stack: list[Path] = [resolved_root]

    while stack:
        current_dir = stack.pop()
        try:
            with os.scandir(current_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise InputError(f"Cannot scan directory {shown}: {reason}") from None

        subdirs: list[Path] = []
        for entry in entries:
            scanned_entries += 1
            if scanned_entries > max_entries:
                raise InputError(
                    f"Directory scan exceeded {max_entries:,} entry safety limit: {shown}"
                )
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if is_link_stat(st):
                continue
            entry_path = Path(entry.path)
            if stat.S_ISDIR(st.st_mode):
                if entry.name not in _SKIP_DIRS:
                    subdirs.append(entry_path)
            elif (
                stat.S_ISREG(st.st_mode) and spec_extension(entry_path) in SUPPORTED_DIR_EXTENSIONS
            ):
                rel = entry_path.relative_to(resolved_root).as_posix()
                found[rel] = entry_path
                if len(found) > max_files:
                    raise InputError(
                        f"Directory diff exceeded {max_files:,} spec file safety limit: {shown}"
                    )
        # Push reversed so lexicographical traversal is deterministic
        stack.extend(reversed(subdirs))

    return dict(sorted(found.items()))

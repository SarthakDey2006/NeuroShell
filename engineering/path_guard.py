"""Hardened path, file-type, encoding, and Git staged-state guards for Phase 5 patching."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath

from core.config import IGNORE_DIRS
from core.process_runner import (
    ProcessTimeoutError,
    build_safe_subprocess_env,
    resolve_safe_executable,
    run_process,
)
from core.security_validator import is_credential_path
from engineering.models import PatchSecurityError


PROTECTED_DIR_NAMES = frozenset(name.casefold() for name in IGNORE_DIRS) | frozenset({
    ".git",
    ".hg",
    ".svn",
    "venv",
    ".venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
    ".secrets",
    ".ssh",
    ".aws",
})

MANIFEST_AND_LOCKFILES = frozenset({
    "requirements.txt",
    "requirements-lock.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "pipfile",
    "pipfile.lock",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "cmakelists.txt",
    "cargo.toml",
    "cargo.lock",
})

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_RESERVED = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_reparse_point(path: Path) -> bool:
    """Detect symlinks, NTFS junctions, and any Windows reparse point without following it."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    try:
        if path.is_junction():
            return True
    except (AttributeError, OSError):
        pass
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def is_manifest_or_lockfile(rel_posix: str) -> bool:
    return Path(rel_posix).name.casefold() in MANIFEST_AND_LOCKFILES


def is_protected_path(rel_posix: str) -> str | None:
    """Return a refusal reason if rel_posix targets credentials or protected directories."""
    parts = [p for p in PurePosixPath(rel_posix).parts if p not in {"", "."}]
    if not parts:
        return "Empty or root target path is not allowed."
    for part in parts[:-1]:
        if part.rstrip(" .").casefold() in PROTECTED_DIR_NAMES:
            return f"Modifications inside protected directory {part!r} are blocked."
    leaf = parts[-1].rstrip(" .").casefold()
    if leaf in {".git", ".gitignore"} and leaf == ".git":
        return "Modifications to .git are blocked."
    if is_credential_path(rel_posix):
        return f"Modifications to protected credential/environment file {rel_posix!r} are blocked."
    return None


def validate_patch_target_path(
    raw_path: str,
    project_root: str | os.PathLike[str],
    *,
    must_exist: bool = False,
    allow_missing: bool = False,
) -> tuple[str, Path]:
    """Validate and normalize a relative patch target path strictly inside project_root.

    Returns (canonical_posix_rel_path, absolute_resolved_path).
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PatchSecurityError("Patch target path must be a non-empty relative string.")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise PatchSecurityError("Patch target path contains forbidden control characters.")
    if raw_path.startswith(("\\\\", "//")):
        raise PatchSecurityError("UNC and network paths are not allowed.")
    if _DRIVE_PREFIX_RE.match(raw_path):
        raise PatchSecurityError("Drive-qualified or drive-relative paths are not allowed.")
    if ":" in raw_path:
        raise PatchSecurityError("Alternate data stream syntax (':') is not allowed in patch paths.")
    if raw_path.startswith(("/", "\\")):
        raise PatchSecurityError("Absolute paths are not allowed in patch proposals; use project-relative paths.")

    win_parts = PureWindowsPath(raw_path).parts
    normalized = raw_path.replace("\\", "/")
    posix_parts = [p for p in normalized.split("/") if p != ""]
    if not posix_parts:
        raise PatchSecurityError("Patch target path must name a file inside the project.")

    for part in (*posix_parts, *win_parts):
        if part == "..":
            raise PatchSecurityError("Parent-directory traversal ('..') is not allowed in patch paths.")
        if part == ".":
            continue
        if part.endswith(" ") or part.endswith("."):
            raise PatchSecurityError("Trailing spaces or dots in path segments are not allowed.")
        stem = part.split(".", 1)[0].casefold()
        if stem in _WINDOWS_RESERVED:
            raise PatchSecurityError(f"Reserved Windows device name {part!r} is not allowed in patch paths.")

    clean_parts = [p for p in posix_parts if p != "."]
    if not clean_parts:
        raise PatchSecurityError("Patch target path must name a file, not the project root.")
    rel_posix = "/".join(clean_parts)

    protected_reason = is_protected_path(rel_posix)
    if protected_reason:
        raise PatchSecurityError(protected_reason)

    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        raise PatchSecurityError("Authorized project root does not exist or is not a directory.")

    # Walk every segment to catch symlinks, junctions, and Windows reparse points.
    current = root
    for part in clean_parts:
        current = current / part
        if is_reparse_point(current):
            raise PatchSecurityError(f"Symlinks, junctions, and reparse points are blocked: {rel_posix!r}.")

    candidate = root.joinpath(*clean_parts)
    try:
        resolved = candidate.resolve(strict=must_exist)
        resolved.relative_to(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise PatchSecurityError(f"Patch target {rel_posix!r} resolves outside the project root.") from exc

    if resolved == root:
        raise PatchSecurityError("Patch target cannot be the project root directory.")

    if must_exist:
        if not resolved.exists():
            raise PatchSecurityError(f"Target file {rel_posix!r} does not exist.")
        if not resolved.is_file():
            raise PatchSecurityError(f"Target path {rel_posix!r} is not a regular file.")
        try:
            st = os.lstat(resolved)
        except OSError as exc:
            raise PatchSecurityError(f"Cannot stat target file {rel_posix!r}.") from exc
        if st.st_nlink > 1:
            raise PatchSecurityError(
                f"Target file {rel_posix!r} has multiple hard links (st_nlink={st.st_nlink}); refusing modification."
            )
    elif allow_missing and resolved.exists() and not resolved.is_file():
        raise PatchSecurityError(f"Target path {rel_posix!r} already exists and is not a regular file.")

    # Verify case-insensitive collision safety against the requested leaf name
    # (Windows resolve() canonicalizes casing to match the existing entry on disk).
    if not must_exist and allow_missing:
        requested_name = clean_parts[-1]
        parent = resolved.parent
        if parent.is_dir():
            target_folded = requested_name.casefold()
            for sibling in parent.iterdir():
                if sibling.name.casefold() == target_folded and sibling.name != requested_name:
                    raise PatchSecurityError(
                        f"Case-insensitive collision detected for {rel_posix!r} (existing: {sibling.name!r})."
                    )

    return rel_posix, resolved


def read_text_file_exact(path: Path, max_bytes: int) -> tuple[bytes, str, str, str]:
    """Read a regular non-binary UTF-8 file, preserving encoding and dominant line ending.

    Returns (raw_bytes, text_normalized_lf, encoding, line_ending).
    """
    st = os.lstat(path)
    if st.st_size > max_bytes:
        raise PatchSecurityError(f"File {path.name!r} exceeds max_file_bytes={max_bytes}.")
    raw = path.read_bytes()
    if b"\x00" in raw:
        raise PatchSecurityError(f"Binary file {path.name!r} cannot be patched as text.")
    if raw.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
        decoded = raw.decode("utf-8-sig")
    else:
        encoding = "utf-8"
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PatchSecurityError(f"File {path.name!r} is not valid UTF-8 text.") from exc
    crlf_count = decoded.count("\r\n")
    lf_only_count = decoded.count("\n") - crlf_count
    line_ending = "\r\n" if crlf_count > lf_only_count and crlf_count > 0 else "\n"
    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    return raw, normalized, encoding, line_ending


def encode_text_preserving_style(text: str, encoding: str, line_ending: str) -> bytes:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    styled = normalized.replace("\n", "\r\n") if line_ending == "\r\n" else normalized
    return styled.encode(encoding)


def get_git_staged_files(project_root: str | os.PathLike[str]) -> set[str]:
    """Return normalized project-relative paths currently staged in Git (read-only)."""
    root = Path(project_root).resolve(strict=True)
    if not (root / ".git").exists():
        return set()
    git_exe = resolve_safe_executable("git", project_root=root)
    if git_exe is None:
        return set()
    try:
        res = run_process(
            [git_exe, "diff", "--cached", "--name-only", "-z"],
            cwd=root,
            env=build_safe_subprocess_env({"GIT_PAGER": "cat", "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"}),
            timeout=10.0,
            capture_output=True,
        )
    except (OSError, ProcessTimeoutError):
        return set()
    if res.returncode != 0:
        return set()
    return {p.replace("\\", "/") for p in res.stdout.split("\x00") if p}

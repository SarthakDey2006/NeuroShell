"""Hardened destination, parent-chain, collision, and atomic temp-file guards."""

from __future__ import annotations

import os
import re
import stat
import unicodedata
import uuid
from pathlib import Path

from core.security_validator import is_credential_path
from engineering.path_guard import _WINDOWS_RESERVED, is_reparse_point
from download_manager.filename_policy import validate_user_filename
from download_manager.models import DownloadPathError


_PROTECTED_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    ".ssh",
    ".aws",
    ".secrets",
})

_CONTROL_OR_DEL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WIN_DRIVE_ANCHOR_RE = re.compile(r"^[A-Za-z]:[\\/]")
_BIDI_CODEPOINTS: frozenset[int] = frozenset({
    0x200E,
    0x200F,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
})


def get_dev_ino(path: str | os.PathLike[str]) -> tuple[int, int]:
    """Return (st_dev, st_ino) for path via os.lstat without following symlinks."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise DownloadPathError(f"Cannot inspect filesystem identity for {path!r}: {exc}") from exc
    return (st.st_dev, st.st_ino)


def get_fd_dev_ino(fd: int) -> tuple[int, int]:
    """Return (st_dev, st_ino) for an open file descriptor via os.fstat."""
    try:
        st = os.fstat(fd)
    except OSError as exc:
        raise DownloadPathError(f"Cannot inspect open file descriptor identity: {exc}") from exc
    return (st.st_dev, st.st_ino)


def is_protected_or_credential_path(path: str | os.PathLike[str]) -> bool:
    """Return True if path targets credentials or protected directories (.git/.ssh/.aws/.secrets)."""
    if is_credential_path(path):
        return True
    candidate = Path(path)
    for part in candidate.parts:
        if part.rstrip(" .").casefold() in _PROTECTED_DIR_NAMES:
            return True
    return False


def _validate_raw_path_syntax(raw_str: str) -> None:
    if not raw_str or not raw_str.strip():
        raise DownloadPathError("Path must be a non-empty string.")
    if _CONTROL_OR_DEL_RE.search(raw_str):
        raise DownloadPathError("Path contains NUL or control characters.")
    if any(ord(ch) in _BIDI_CODEPOINTS or unicodedata.category(ch) == "Cf" for ch in raw_str):
        raise DownloadPathError("Path contains forbidden Unicode directional or format characters.")
    if raw_str.startswith(("\\\\", "//")):
        raise DownloadPathError("UNC and network paths are not allowed.")

    if os.name == "nt":
        if ":" in raw_str:
            if not _WIN_DRIVE_ANCHOR_RE.match(raw_str) or ":" in raw_str[2:]:
                raise DownloadPathError("Drive-relative paths and NTFS alternate data streams (':') are not allowed.")
    else:
        if ":" in raw_str:
            raise DownloadPathError("Colons / alternate data stream syntax (':') are not allowed in paths.")

    # Inspect individual segments (excluding drive/root anchor).
    p = Path(raw_str)
    parts = p.parts
    start_idx = 1 if p.anchor else 0
    for part in parts[start_idx:]:
        if part in {".", ".."}:
            continue
        if part.endswith(" ") or part.endswith("."):
            raise DownloadPathError(f"Trailing spaces or dots in path component {part!r} are not allowed.")
        stem = part.split(".", 1)[0].rstrip(" ").casefold()
        if stem in _WINDOWS_RESERVED:
            raise DownloadPathError(f"Reserved Windows device name {part!r} is not allowed in path.")


def _anchor_uncollapsed_path(
    path: str | os.PathLike[str],
    *,
    base_dir: Path | None = None,
) -> Path:
    """Anchor path against base_dir/cwd without collapsing '..' components."""
    raw = Path(path)
    if raw.is_absolute():
        return raw
    anchor_base = base_dir if base_dir is not None else Path.cwd()
    if os.name == "nt" and raw.drive and not raw.root:
        drive_cwd = Path(os.path.abspath(raw.drive))
        return drive_cwd.joinpath(*raw.parts[1:]) if len(raw.parts) > 1 else drive_cwd
    return anchor_base / raw


def verify_parent_chain_safe(path: str | os.PathLike[str]) -> None:
    """Walk every segment from root/anchor to path, rejecting symlinks, junctions, and reparse points."""
    anchored = _anchor_uncollapsed_path(path)
    parts = anchored.parts
    if not parts:
        raise DownloadPathError("Empty path cannot be verified.")

    current = Path(parts[0])
    if is_reparse_point(current):
        raise DownloadPathError(f"Symlinks, junctions, and reparse points are blocked at {current}.")

    for part in parts[1:]:
        if part == ".":
            continue
        if part == "..":
            current = current.parent
            if is_reparse_point(current):
                raise DownloadPathError(f"Symlinks, junctions, and reparse points are blocked at {current}.")
            continue
        current = current / part
        if is_reparse_point(current):
            raise DownloadPathError(f"Symlinks, junctions, and reparse points are blocked at {current}.")


def validate_destination_dir(
    dest_dir: str | os.PathLike[str],
    *,
    allowed_root: str | os.PathLike[str] | None = None,
    must_exist: bool = True,
) -> Path:
    """Validate destination directory safety, containment, credentials, and full reparse chain."""
    if not isinstance(dest_dir, (str, os.PathLike)):
        raise DownloadPathError("Destination directory must be a path or string.")
    raw_str = os.fspath(dest_dir)
    if not isinstance(raw_str, str):
        raise DownloadPathError("Destination directory must be a text path.")
    _validate_raw_path_syntax(raw_str)

    root_resolved: Path | None = None
    if allowed_root is not None:
        if not isinstance(allowed_root, (str, os.PathLike)):
            raise DownloadPathError("Allowed root must be a path or string.")
        root_str = os.fspath(allowed_root)
        if not isinstance(root_str, str):
            raise DownloadPathError("Allowed root must be a text path.")
        _validate_raw_path_syntax(root_str)
        root_candidate = _anchor_uncollapsed_path(root_str)
        verify_parent_chain_safe(root_candidate)
        root_lexical = Path(os.path.abspath(root_candidate))
        try:
            root_resolved = root_lexical.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise DownloadPathError(f"Allowed root does not exist or cannot be resolved: {exc}") from exc
        if not root_resolved.is_dir() or is_reparse_point(root_resolved):
            raise DownloadPathError("Allowed root must be a real, existing directory.")

    base_dir = root_resolved if root_resolved is not None else Path.cwd()
    candidate = _anchor_uncollapsed_path(raw_str, base_dir=base_dir)
    lexical = Path(os.path.abspath(candidate))

    if root_resolved is not None:
        try:
            lexical.relative_to(root_resolved)
        except ValueError as exc:
            raise DownloadPathError("Destination directory escapes the authorized root directory.") from exc

    if is_protected_or_credential_path(candidate) or is_protected_or_credential_path(lexical):
        raise DownloadPathError("Destination directory targets a protected or credential path.")

    verify_parent_chain_safe(candidate)

    try:
        resolved = lexical.resolve(strict=must_exist)
    except (OSError, RuntimeError) as exc:
        raise DownloadPathError(f"Destination directory cannot be resolved: {exc}") from exc

    if root_resolved is not None:
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise DownloadPathError("Resolved destination directory escapes the authorized root directory.") from exc

    if is_protected_or_credential_path(resolved):
        raise DownloadPathError("Resolved destination directory targets a protected or credential path.")

    if must_exist:
        if not resolved.exists() or not resolved.is_dir() or is_reparse_point(resolved):
            raise DownloadPathError(f"Destination directory does not exist or is not a safe directory: {resolved}")
    elif resolved.exists():
        if not resolved.is_dir() or is_reparse_point(resolved):
            raise DownloadPathError(f"Destination path exists and is not a safe directory: {resolved}")

    return resolved


def _check_case_insensitive_collision(dest_path: Path, filename: str) -> None:
    folded = filename.casefold()
    try:
        entries = list(dest_path.iterdir())
    except OSError as exc:
        raise DownloadPathError(f"Cannot inspect destination directory entries: {exc}") from exc
    for sibling in entries:
        if sibling.name.casefold() == folded and sibling.name != filename:
            raise DownloadPathError(
                f"Case-insensitive filename collision detected in {dest_path}: "
                f"requested {filename!r}, existing {sibling.name!r}."
            )


def _check_target_metadata(target: Path, *, allow_overwrite: bool) -> None:
    if is_reparse_point(target):
        raise DownloadPathError(f"Target path is a symlink, junction, or reparse point: {target}")
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise DownloadPathError(f"Cannot stat target path {target}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise DownloadPathError(f"Target path is a symlink: {target}")
    if not stat.S_ISREG(st.st_mode):
        raise DownloadPathError(f"Target path exists and is not a regular file: {target}")
    if st.st_nlink > 1:
        raise DownloadPathError(
            f"Target file {target.name!r} has multiple hard links (st_nlink={st.st_nlink}); refusing."
        )
    if not allow_overwrite:
        raise DownloadPathError(f"Target file already exists and overwrite is disabled: {target}")


def resolve_download_target(
    dest_dir: str | os.PathLike[str],
    safe_filename: str,
    *,
    allow_overwrite: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> Path:
    """Validate destination dir and target file against reparse, hardlink, collision, and overwrite rules."""
    dest_path = validate_destination_dir(dest_dir, allowed_root=allowed_root, must_exist=True)
    clean_name = validate_user_filename(safe_filename)
    verify_parent_chain_safe(dest_path)

    target = dest_path / clean_name
    if is_protected_or_credential_path(target):
        raise DownloadPathError(f"Target path {target} is a protected or credential path.")

    _check_case_insensitive_collision(dest_path, clean_name)
    _check_target_metadata(target, allow_overwrite=allow_overwrite)
    return target


def create_controlled_temp_file(
    dest_dir: str | os.PathLike[str],
    prefix: str = ".neuroshell-dl-",
    *,
    expected_dest_inode: tuple[int, int] | None = None,
) -> tuple[Path, int]:
    """Exclusively create a 0o600 temporary file inside validated dest_dir; return (temp_path, fd)."""
    dest_path = validate_destination_dir(dest_dir, must_exist=True)
    dest_dev_ino = get_dev_ino(dest_path)
    if expected_dest_inode is not None and dest_dev_ino != expected_dest_inode:
        raise DownloadPathError("Destination directory identity changed before temp file creation.")

    flags = (
        os.O_CREAT
        | os.O_EXCL
        | os.O_WRONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )

    for _ in range(16):
        candidate = dest_path / f"{prefix}{uuid.uuid4().hex[:12]}.part"
        try:
            fd = os.open(candidate, flags, 0o600)
        except FileExistsError:
            continue
        except OSError as exc:
            raise DownloadPathError(f"Failed to create temporary file in {dest_path}: {exc}") from exc

        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
                raise DownloadPathError("Created temporary file failed regular/single-link verification.")
            return candidate, fd
        except Exception:
            temp_dev_ino: tuple[int, int] | None = None
            try:
                fst = os.fstat(fd)
                temp_dev_ino = (fst.st_dev, fst.st_ino)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
            if temp_dev_ino is not None:
                cleanup_owned_temp_file(candidate, temp_dev_ino)
            raise

    raise DownloadPathError("Unable to allocate a unique temporary file after multiple attempts.")


def atomic_finalize_temp_file(
    temp_path: Path,
    temp_inode: tuple[int, int],
    target_path: Path,
    dest_inode: tuple[int, int],
    *,
    allow_overwrite: bool = False,
    fd: int | None = None,
) -> Path:
    """Re-verify parent & temp identities, flush/fsync/close if fd given, and atomically place target."""
    if fd is not None:
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    dest_dir = target_path.parent
    if temp_path.parent != dest_dir:
        raise DownloadPathError("Temporary file must reside in the same directory as target_path.")

    verify_parent_chain_safe(dest_dir)
    try:
        dir_st = os.lstat(dest_dir)
    except OSError as exc:
        raise DownloadPathError(f"Cannot inspect destination directory {dest_dir}: {exc}") from exc

    if not stat.S_ISDIR(dir_st.st_mode) or (dir_st.st_dev, dir_st.st_ino) != dest_inode:
        raise DownloadPathError("Destination directory changed before finalization (parent substitution blocked).")

    if is_reparse_point(temp_path):
        raise DownloadPathError("Temporary file is a symlink or reparse point.")
    try:
        tmp_st = os.lstat(temp_path)
    except OSError as exc:
        raise DownloadPathError(f"Cannot stat temporary file {temp_path}: {exc}") from exc

    if not stat.S_ISREG(tmp_st.st_mode):
        raise DownloadPathError("Temporary file is not a regular file.")
    if tmp_st.st_nlink != 1:
        raise DownloadPathError("Temporary file has unexpected hard links (st_nlink != 1).")
    if (tmp_st.st_dev, tmp_st.st_ino) != temp_inode:
        raise DownloadPathError("Temporary file identity changed before finalization.")

    clean_name = validate_user_filename(target_path.name)
    if is_protected_or_credential_path(target_path):
        raise DownloadPathError(f"Target path {target_path} is a protected or credential path.")

    _check_case_insensitive_collision(dest_dir, clean_name)
    _check_target_metadata(target_path, allow_overwrite=allow_overwrite)

    try:
        if allow_overwrite:
            os.replace(temp_path, target_path)
        elif os.name == "nt":
            # On Windows, os.rename fails atomically with FileExistsError if target_path exists.
            os.rename(temp_path, target_path)
        else:
            # On POSIX, os.link fails closed with FileExistsError if target_path appeared.
            os.link(temp_path, target_path)
            os.unlink(temp_path)
    except OSError as exc:
        raise DownloadPathError(f"Failed to finalize download to {target_path}: {exc}") from exc

    return target_path


def cleanup_owned_temp_file(temp_path: Path, expected_dev_ino: tuple[int, int]) -> bool:
    """Unlink temp_path ONLY if lstat confirms it is a regular file matching expected_dev_ino."""
    try:
        if is_reparse_point(temp_path):
            return False
        st = os.lstat(temp_path)
    except OSError:
        return False

    if not stat.S_ISREG(st.st_mode):
        return False
    if (st.st_dev, st.st_ino) != expected_dev_ino:
        return False

    try:
        os.unlink(temp_path)
        return True
    except OSError:
        return False

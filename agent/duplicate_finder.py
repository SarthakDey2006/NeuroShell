"""Bounded, deterministic duplicate file finder with TOCTOU-safe preview deletion."""

from __future__ import annotations

import hashlib
import math
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from core.config import (
    DISK_SCAN_MAX_DEPTH,
    DISK_SCAN_MAX_FILES,
    DISK_SCAN_TIMEOUT_SECONDS,
    IGNORE_DIRS,
    get_timeout_seconds,
)
from core.security_validator import is_credential_path, resolve_project_path


CancelCallback = Callable[[], bool]
DuplicateApproval = Callable[[list[str]], bool]

PARTIAL_HASH_CHUNK_BYTES = 64 * 1024
FULL_HASH_CHUNK_BYTES = 64 * 1024
DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB per file safety cap
DEFAULT_MAX_TOTAL_HASH_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB total hash budget


@dataclass(frozen=True)
class DuplicateGroup:
    """One verified set of identical regular files under the scan root."""

    sha256: str
    size_bytes: int
    paths: tuple[str, ...]
    wasted_bytes: int
    hardlink_aliases_skipped: int = 0


@dataclass(frozen=True)
class DuplicateScanReport:
    """Structured result of a bounded duplicate-file scan."""

    root: str
    groups: tuple[DuplicateGroup, ...]
    files_scanned: int
    directories_visited: int
    files_skipped: int
    errors_encountered: int
    bytes_hashed: int
    total_duplicate_files: int
    total_wasted_bytes: int
    hardlink_aliases_skipped: int
    limit_reached: bool
    limit_reasons: tuple[str, ...]
    cancelled: bool = False


@dataclass(frozen=True)
class DuplicateDeleteResult:
    """Result of an explicitly approved duplicate-file deletion pass."""

    deleted: tuple[str, ...]
    failed: tuple[str, ...]
    kept_paths: tuple[str, ...]
    bytes_reclaimed: int
    cancelled: bool = False


def _is_link_or_junction(path: Path) -> bool:
    try:
        junction = path.is_junction()
    except (AttributeError, OSError):
        junction = False
    try:
        symlink = path.is_symlink()
    except OSError:
        symlink = False
    return symlink or junction


def _is_within_root(candidate: Path, scan_root: Path) -> bool:
    try:
        resolved = candidate.resolve(strict=False)
        resolved.relative_to(scan_root)
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _ascii_path(path: str) -> str:
    """Keep terminal output safe for legacy Windows console encodings."""
    return path.encode("ascii", errors="backslashreplace").decode("ascii")


def _format_bytes(num_bytes: int) -> str:
    if num_bytes >= 1024 ** 3:
        return f"{num_bytes / (1024 ** 3):.2f} GiB"
    if num_bytes >= 1024 ** 2:
        return f"{num_bytes / (1024 ** 2):.2f} MiB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes} B"


def _is_ignored_path(rel_posix: str, ignored_names: set[str]) -> bool:
    parts = [p.casefold() for p in Path(rel_posix).parts]
    return any(part in ignored_names for part in parts)


def _is_protected_file_path(rel_posix: str) -> bool:
    """Block credentials and VCS internals regardless of include_ignored."""
    if is_credential_path(rel_posix):
        return True
    parts = [p.rstrip(" .").casefold() for p in Path(rel_posix).parts]
    if ".git" in parts:
        return True
    name = parts[-1] if parts else ""
    return name.endswith(".env")


def _hash_partial(
    file_path: Path,
    file_size: int,
    *,
    check_stop: Callable[[], bool],
    consume_bytes: Callable[[int], bool],
) -> tuple[str | None, bool]:
    """Hash first and last 64 KiB of a regular file without reading the whole file."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as handle:
        st_start = os.fstat(handle.fileno())
        if st_start.st_size != file_size:
            return None, False
        head = handle.read(PARTIAL_HASH_CHUNK_BYTES)
        if not consume_bytes(len(head)):
            return None, True
        hasher.update(head)
        if file_size > PARTIAL_HASH_CHUNK_BYTES:
            if check_stop():
                return None, True
            seek_pos = max(PARTIAL_HASH_CHUNK_BYTES, file_size - PARTIAL_HASH_CHUNK_BYTES)
            handle.seek(seek_pos)
            tail = handle.read(PARTIAL_HASH_CHUNK_BYTES)
            if not consume_bytes(len(tail)):
                return None, True
            hasher.update(tail)
        st_end = os.fstat(handle.fileno())
        if st_end.st_size != file_size or st_end.st_mtime_ns != st_start.st_mtime_ns:
            return None, False
    return hasher.hexdigest(), False


def _hash_full(
    file_path: Path,
    file_size: int,
    *,
    check_stop: Callable[[], bool],
    consume_bytes: Callable[[int], bool],
) -> tuple[str | None, bool]:
    """Stream full SHA-256 of a regular file with cancellation and byte budgets."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as handle:
        st_start = os.fstat(handle.fileno())
        if st_start.st_size != file_size:
            return None, False
        while True:
            if check_stop():
                return None, True
            chunk = handle.read(FULL_HASH_CHUNK_BYTES)
            if not chunk:
                break
            if not consume_bytes(len(chunk)):
                return None, True
            hasher.update(chunk)
        st_end = os.fstat(handle.fileno())
        if st_end.st_size != file_size or st_end.st_mtime_ns != st_start.st_mtime_ns:
            return None, False
    return hasher.hexdigest(), False


def _sha256_file_exact(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(FULL_HASH_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def find_duplicates(
    path: str | os.PathLike[str] = ".",
    *,
    min_size_bytes: int = 1,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_hash_bytes: int = DEFAULT_MAX_TOTAL_HASH_BYTES,
    max_files: int = DISK_SCAN_MAX_FILES,
    max_depth: int = DISK_SCAN_MAX_DEPTH,
    timeout_seconds: float | None = None,
    include_ignored: bool = False,
    cancel_event: threading.Event | None = None,
    should_cancel: CancelCallback | None = None,
) -> DuplicateScanReport:
    """Find duplicate regular files under path via size -> partial SHA-256 -> full SHA-256."""
    if min_size_bytes < 0:
        raise ValueError("min_size_bytes must be zero or greater.")
    if max_file_bytes <= 0:
        raise ValueError("max_file_bytes must be greater than zero.")
    if max_total_hash_bytes <= 0:
        raise ValueError("max_total_hash_bytes must be greater than zero.")
    if max_files <= 0:
        raise ValueError("max_files must be greater than zero.")
    if max_depth < 0:
        raise ValueError("max_depth must be zero or greater.")
    effective_timeout = (
        get_timeout_seconds("DISK_SCAN_TIMEOUT_SECONDS", DISK_SCAN_TIMEOUT_SECONDS)
        if timeout_seconds is None
        else float(timeout_seconds)
    )
    if not math.isfinite(effective_timeout) or effective_timeout <= 0:
        raise ValueError("timeout_seconds must be finite and greater than zero.")

    scan_root = Path(path).resolve(strict=True)
    if not scan_root.is_dir():
        raise NotADirectoryError(f"Scan root is not a directory: {scan_root}")

    ignored_names = set() if include_ignored else {name.casefold() for name in IGNORE_DIRS}
    files_scanned = 0
    directories_visited = 0
    files_skipped = 0
    errors_encountered = 0
    bytes_hashed = 0
    hardlink_aliases_skipped = 0
    limit_reasons: list[str] = []
    cancelled = False
    stop_scan = False
    started = time.monotonic()

    # size -> list of (rel_posix, full_path, inode_key_or_none)
    by_size: dict[int, list[tuple[str, Path, tuple[int, int] | None]]] = {}

    def _record_reason(reason: str) -> None:
        if reason not in limit_reasons:
            limit_reasons.append(reason)

    def _check_stop() -> bool:
        nonlocal cancelled, stop_scan
        if (cancel_event is not None and cancel_event.is_set()) or (
            should_cancel is not None and should_cancel()
        ):
            cancelled = True
            _record_reason("cancelled")
            stop_scan = True
            return True
        if (time.monotonic() - started) >= effective_timeout:
            _record_reason("timeout")
            stop_scan = True
            return True
        return False

    def _consume_bytes(count: int) -> bool:
        nonlocal bytes_hashed, stop_scan
        if bytes_hashed + count > max_total_hash_bytes:
            _record_reason("max_total_hash_bytes")
            stop_scan = True
            return False
        bytes_hashed += count
        return True

    def _on_walk_error(_exc: OSError) -> None:
        nonlocal errors_encountered
        errors_encountered += 1

    groups: list[DuplicateGroup] = []

    try:
        # Stage 1: bounded traversal & size grouping
        for current, dirs, files in os.walk(
            scan_root,
            topdown=True,
            onerror=_on_walk_error,
            followlinks=False,
        ):
            if _check_stop():
                dirs[:] = []
                break

            current_path = Path(current)
            if not _is_within_root(current_path, scan_root):
                dirs[:] = []
                files_skipped += 1
                errors_encountered += 1
                continue

            directories_visited += 1
            depth = len(current_path.relative_to(scan_root).parts)
            if depth >= max_depth:
                if dirs:
                    _record_reason("max_depth")
                dirs[:] = []
            else:
                kept_dirs: list[str] = []
                for name in sorted(dirs, key=lambda item: (item.casefold(), item)):
                    candidate = current_path / name
                    try:
                        folded = name.casefold()
                        if folded == ".git" or folded in ignored_names:
                            files_skipped += 1
                            continue
                        if _is_link_or_junction(candidate) or not _is_within_root(candidate, scan_root):
                            files_skipped += 1
                            continue
                    except OSError:
                        errors_encountered += 1
                        files_skipped += 1
                        continue
                    kept_dirs.append(name)
                dirs[:] = kept_dirs

            for filename in sorted(files, key=lambda item: (item.casefold(), item)):
                if _check_stop():
                    dirs[:] = []
                    break
                full_path = current_path / filename
                try:
                    rel_posix = full_path.relative_to(scan_root).as_posix()
                except ValueError:
                    files_skipped += 1
                    errors_encountered += 1
                    continue

                if _is_protected_file_path(rel_posix):
                    files_skipped += 1
                    continue
                if ignored_names and _is_ignored_path(rel_posix, ignored_names):
                    files_skipped += 1
                    continue

                try:
                    if _is_link_or_junction(full_path) or not _is_within_root(full_path, scan_root):
                        files_skipped += 1
                        continue
                    if files_scanned >= max_files:
                        _record_reason("max_files")
                        stop_scan = True
                        dirs[:] = []
                        break
                    st = os.lstat(full_path)
                    # Only regular files
                    if not (st.st_mode & 0o170000 == 0o100000):
                        files_skipped += 1
                        continue
                except OSError:
                    errors_encountered += 1
                    files_skipped += 1
                    continue

                files_scanned += 1
                size = st.st_size
                if size < min_size_bytes or size > max_file_bytes:
                    files_skipped += 1
                    continue

                inode_key: tuple[int, int] | None = None
                if st.st_nlink > 1 and st.st_ino != 0:
                    inode_key = (st.st_dev, st.st_ino)
                by_size.setdefault(size, []).append((rel_posix, full_path, inode_key))

            if stop_scan:
                break

        # Stage 2 & 3: partial hash -> full SHA-256 verification on size collisions
        for size in sorted(by_size.keys()):
            if stop_scan or _check_stop():
                break
            entries = by_size[size]
            if len(entries) < 2:
                continue

            # Deduplicate hardlinks pointing to the same inode before hashing
            unique_entries: list[tuple[str, Path]] = []
            seen_inodes: set[tuple[int, int]] = set()
            size_hardlinks_skipped = 0
            for rel_posix, full_path, inode_key in entries:
                if inode_key is not None:
                    if inode_key in seen_inodes:
                        size_hardlinks_skipped += 1
                        hardlink_aliases_skipped += 1
                        continue
                    seen_inodes.add(inode_key)
                unique_entries.append((rel_posix, full_path))

            if len(unique_entries) < 2:
                continue

            # Special case: 0-byte files are trivially identical without disk reads
            if size == 0:
                empty_digest = hashlib.sha256(b"").hexdigest()
                paths_sorted = tuple(sorted((r for r, _ in unique_entries), key=lambda p: (p.casefold(), p)))
                groups.append(
                    DuplicateGroup(
                        sha256=empty_digest,
                        size_bytes=0,
                        paths=paths_sorted,
                        wasted_bytes=0,
                        hardlink_aliases_skipped=size_hardlinks_skipped,
                    )
                )
                continue

            # Stage 2: partial hash
            by_partial: dict[str, list[tuple[str, Path]]] = {}
            for rel_posix, full_path in unique_entries:
                if stop_scan or _check_stop():
                    break
                try:
                    if _is_link_or_junction(full_path) or not _is_within_root(full_path, scan_root):
                        files_skipped += 1
                        continue
                    digest, aborted = _hash_partial(
                        full_path,
                        size,
                        check_stop=_check_stop,
                        consume_bytes=_consume_bytes,
                    )
                except OSError:
                    errors_encountered += 1
                    files_skipped += 1
                    continue
                if aborted:
                    break
                if digest is None:
                    files_skipped += 1
                    continue
                by_partial.setdefault(digest, []).append((rel_posix, full_path))

            if stop_scan:
                break

            # Stage 3: full SHA-256 hash
            for partial_entries in by_partial.values():
                if stop_scan or _check_stop():
                    break
                if len(partial_entries) < 2:
                    continue
                by_full: dict[str, list[str]] = {}
                for rel_posix, full_path in partial_entries:
                    if stop_scan or _check_stop():
                        break
                    try:
                        if _is_link_or_junction(full_path) or not _is_within_root(full_path, scan_root):
                            files_skipped += 1
                            continue
                        full_digest, aborted = _hash_full(
                            full_path,
                            size,
                            check_stop=_check_stop,
                            consume_bytes=_consume_bytes,
                        )
                    except OSError:
                        errors_encountered += 1
                        files_skipped += 1
                        continue
                    if aborted:
                        break
                    if full_digest is None:
                        files_skipped += 1
                        continue
                    by_full.setdefault(full_digest, []).append(rel_posix)

                for full_digest, matched_paths in by_full.items():
                    if len(matched_paths) < 2:
                        continue
                    paths_sorted = tuple(sorted(matched_paths, key=lambda p: (p.casefold(), p)))
                    groups.append(
                        DuplicateGroup(
                            sha256=full_digest,
                            size_bytes=size,
                            paths=paths_sorted,
                            wasted_bytes=size * (len(paths_sorted) - 1),
                            hardlink_aliases_skipped=size_hardlinks_skipped,
                        )
                    )
    except KeyboardInterrupt:
        cancelled = True
        _record_reason("cancelled")

    groups.sort(key=lambda g: (-g.wasted_bytes, -g.size_bytes, g.paths[0].casefold(), g.paths[0]))
    total_dup_files = sum(len(g.paths) - 1 for g in groups)
    total_wasted = sum(g.wasted_bytes for g in groups)

    return DuplicateScanReport(
        root=str(scan_root),
        groups=tuple(groups),
        files_scanned=files_scanned,
        directories_visited=directories_visited,
        files_skipped=files_skipped,
        errors_encountered=errors_encountered,
        bytes_hashed=bytes_hashed,
        total_duplicate_files=total_dup_files,
        total_wasted_bytes=total_wasted,
        hardlink_aliases_skipped=hardlink_aliases_skipped,
        limit_reached=bool(limit_reasons),
        limit_reasons=tuple(limit_reasons),
        cancelled=cancelled,
    )


def plan_duplicate_deletions(
    report: DuplicateScanReport,
    *,
    keep_strategy: str = "first",
) -> dict[str, list[str]]:
    """Build a deterministic keep/delete plan that always retains one copy per group."""
    strategy = keep_strategy.casefold().strip()
    if strategy not in {"first", "shortest"}:
        raise ValueError("keep_strategy must be 'first' or 'shortest'.")

    keep: list[str] = []
    delete: list[str] = []
    for group in report.groups:
        if len(group.paths) < 2:
            continue
        if strategy == "shortest":
            ordered = sorted(group.paths, key=lambda p: (len(p), p.casefold(), p))
        else:
            ordered = sorted(group.paths, key=lambda p: (p.casefold(), p))
        keep.append(ordered[0])
        delete.extend(ordered[1:])
    return {"keep": keep, "delete": delete}


def delete_duplicate_files(
    delete_paths: list[str],
    keep_paths: list[str],
    root: str | os.PathLike[str] = ".",
    *,
    expected_hashes: dict[str, str] | None = None,
    approve: DuplicateApproval | None = None,
) -> DuplicateDeleteResult:
    """Delete approved duplicate files only after verifying kept copies and SHA-256 hashes."""
    project_root = Path(root).resolve(strict=True)
    if not delete_paths:
        return DuplicateDeleteResult((), (), tuple(keep_paths), 0)
    if not keep_paths:
        raise ValueError("Refusing to delete duplicates without at least one kept path.")

    keep_folded = {p.replace("\\", "/").casefold() for p in keep_paths}
    normalized_deletes: list[str] = []
    seen_deletes: set[str] = set()
    for rel in delete_paths:
        norm = rel.replace("\\", "/")
        folded = norm.casefold()
        if folded in keep_folded:
            raise ValueError(f"Refusing to delete protected kept path: {rel}")
        if folded in seen_deletes:
            continue
        seen_deletes.add(folded)
        normalized_deletes.append(norm)

    if approve is None or not approve(list(normalized_deletes)):
        return DuplicateDeleteResult((), (), tuple(keep_paths), 0, cancelled=True)

    # Index verified surviving kept hashes if expected_hashes is supplied
    kept_hashes_by_digest: dict[str, list[str]] = {}
    if expected_hashes is not None:
        for kp in keep_paths:
            try:
                ktarget = resolve_project_path(kp, root=project_root, must_exist=True)
                if _is_link_or_junction(ktarget) or not ktarget.is_file():
                    continue
                if _is_protected_file_path(ktarget.relative_to(project_root).as_posix()):
                    continue
                digest = _sha256_file_exact(ktarget)
                kept_hashes_by_digest.setdefault(digest, []).append(kp)
            except (OSError, ValueError, RuntimeError):
                continue

    deleted: list[str] = []
    failed: list[str] = []
    bytes_reclaimed = 0

    for rel in normalized_deletes:
        try:
            target = resolve_project_path(rel, root=project_root, must_exist=True)
            if target == project_root:
                raise ValueError("Cannot delete scan root.")
            rel_posix = target.relative_to(project_root).as_posix()
            if _is_protected_file_path(rel_posix):
                raise ValueError("Protected or credential files cannot be deleted.")
            if _is_link_or_junction(target):
                raise ValueError("Refusing to delete symlink or junction.")
            st = os.lstat(target)
            if not (st.st_mode & 0o170000 == 0o100000):
                raise ValueError("Target is not a regular file.")
            if st.st_nlink > 1:
                raise ValueError("Refusing to delete hard-linked file.")
            if expected_hashes is not None:
                expected = expected_hashes.get(rel) or expected_hashes.get(rel_posix)
                if not expected:
                    raise ValueError("Missing expected SHA-256 hash for target.")
                if expected not in kept_hashes_by_digest:
                    raise ValueError("No verified surviving kept copy matches this duplicate's hash.")
                actual = _sha256_file_exact(target)
                if actual != expected:
                    raise ValueError("File changed since preview; aborting stale deletion.")
            file_size = st.st_size
            os.unlink(target)
            deleted.append(rel_posix)
            bytes_reclaimed += file_size
        except (OSError, ValueError, RuntimeError):
            failed.append(rel)

    return DuplicateDeleteResult(
        deleted=tuple(deleted),
        failed=tuple(failed),
        kept_paths=tuple(keep_paths),
        bytes_reclaimed=bytes_reclaimed,
    )


def format_duplicate_report(report: DuplicateScanReport, *, limit: int = 20) -> str:
    """Format a human-readable duplicate-file report safe for Windows consoles."""
    lines = [
        f"Duplicate scan root: {_ascii_path(report.root)}",
        (
            f"Scanned: {report.files_scanned} files, {report.directories_visited} dirs | "
            f"Skipped: {report.files_skipped} | Errors: {report.errors_encountered} | "
            f"Hashed: {_format_bytes(report.bytes_hashed)}"
        ),
        (
            f"Duplicate groups: {len(report.groups)} | "
            f"Redundant files: {report.total_duplicate_files} | "
            f"Reclaimable space: {_format_bytes(report.total_wasted_bytes)}"
        ),
    ]
    if report.hardlink_aliases_skipped:
        lines.append(
            f"Hardlink aliases skipped (not counted as duplicate space): {report.hardlink_aliases_skipped}"
        )
    if report.limit_reached:
        lines.append(f"Limits reached: {', '.join(report.limit_reasons)}")
    if report.cancelled:
        lines.append("Scan was cancelled before completion.")

    if not report.groups:
        lines.append("No duplicate files found.")
        return "\n".join(lines)

    shown = max(1, limit)
    for idx, group in enumerate(report.groups[:shown], start=1):
        lines.append(
            f"\n[{idx}] {_format_bytes(group.size_bytes)} each "
            f"({len(group.paths)} copies, {_format_bytes(group.wasted_bytes)} wasted) "
            f"sha256={group.sha256[:12]}..."
        )
        for p in group.paths:
            lines.append(f"    - {_ascii_path(p)}")
    if len(report.groups) > shown:
        lines.append(f"\n... and {len(report.groups) - shown} more duplicate group(s).")
    return "\n".join(lines)

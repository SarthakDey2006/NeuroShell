"""Bounded, deterministic disk scanner with cancellation and link protection."""

from __future__ import annotations

import heapq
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
    get_timeout_seconds,
)


CancelCallback = Callable[[], bool]


@dataclass(frozen=True)
class DiskScanReport:
    root: str
    largest_files: tuple[tuple[int, str], ...]
    files_scanned: int
    directories_visited: int
    files_skipped: int
    errors_encountered: int
    limit_reached: bool
    limit_reasons: tuple[str, ...]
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


def scan_disk_detailed(
    path: str | os.PathLike[str] = ".",
    top_n: int = 5,
    *,
    max_files: int = DISK_SCAN_MAX_FILES,
    max_depth: int = DISK_SCAN_MAX_DEPTH,
    timeout_seconds: float | None = None,
    cancel_event: threading.Event | None = None,
    should_cancel: CancelCallback | None = None,
) -> DiskScanReport:
    """Scan a directory tree with bounded files, depth, time, memory, and link safety."""
    if top_n < 0:
        raise ValueError("top_n must be zero or greater.")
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

    top_heap: list[tuple[int, str]] = []
    files_scanned = 0
    directories_visited = 0
    files_skipped = 0
    errors_encountered = 0
    limit_reasons: list[str] = []
    cancelled = False
    stop_scan = False
    started = time.monotonic()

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

    def _on_walk_error(_exc: OSError) -> None:
        nonlocal errors_encountered
        errors_encountered += 1

    try:
        for root, dirs, files in os.walk(
            scan_root,
            topdown=True,
            onerror=_on_walk_error,
            followlinks=False,
        ):
            if _check_stop():
                dirs[:] = []
                break

            root_path = Path(root)
            if not _is_within_root(root_path, scan_root):
                dirs[:] = []
                files_skipped += 1
                errors_encountered += 1
                continue

            directories_visited += 1
            depth = len(root_path.relative_to(scan_root).parts)

            if depth >= max_depth:
                if dirs:
                    _record_reason("max_depth")
                dirs[:] = []
            else:
                kept_dirs: list[str] = []
                for name in sorted(dirs, key=lambda item: (item.casefold(), item)):
                    candidate = root_path / name
                    try:
                        if _is_link_or_junction(candidate) or not _is_within_root(
                            candidate, scan_root
                        ):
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
                full_path = root_path / filename
                try:
                    if _is_link_or_junction(full_path) or not _is_within_root(
                        full_path, scan_root
                    ):
                        files_skipped += 1
                        continue
                    if files_scanned >= max_files:
                        _record_reason("max_files")
                        stop_scan = True
                        dirs[:] = []
                        break
                    size = os.path.getsize(full_path)
                except OSError:
                    errors_encountered += 1
                    files_skipped += 1
                    continue

                files_scanned += 1
                if top_n > 0:
                    entry = (size, str(full_path))
                    if len(top_heap) < top_n:
                        heapq.heappush(top_heap, entry)
                    elif size > top_heap[0][0]:
                        heapq.heapreplace(top_heap, entry)

            if stop_scan:
                break
    except KeyboardInterrupt:
        cancelled = True
        _record_reason("cancelled")

    largest_files = tuple(sorted(top_heap, key=lambda item: (-item[0], item[1])))
    return DiskScanReport(
        root=str(scan_root),
        largest_files=largest_files,
        files_scanned=files_scanned,
        directories_visited=directories_visited,
        files_skipped=files_skipped,
        errors_encountered=errors_encountered,
        limit_reached=bool(limit_reasons),
        limit_reasons=tuple(limit_reasons),
        cancelled=cancelled,
    )


def scan_disk(
    path: str | os.PathLike[str] = ".",
    top_n: int = 5,
    *,
    max_files: int = DISK_SCAN_MAX_FILES,
    max_depth: int = DISK_SCAN_MAX_DEPTH,
    timeout_seconds: float | None = None,
    cancel_event: threading.Event | None = None,
    should_cancel: CancelCallback | None = None,
) -> list[tuple[int, str]]:
    """Return the top_n largest files under path using bounded traversal."""
    report = scan_disk_detailed(
        path,
        top_n=top_n,
        max_files=max_files,
        max_depth=max_depth,
        timeout_seconds=timeout_seconds,
        cancel_event=cancel_event,
        should_cancel=should_cancel,
    )
    return list(report.largest_files)

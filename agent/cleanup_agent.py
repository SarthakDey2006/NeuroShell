"""Scoped, preview-first cleanup for known disposable project directories."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from core.config import IGNORE_DIRS, JUNK_DIRS
from core.security_validator import resolve_project_path


@dataclass(frozen=True)
class CleanupResult:
    deleted: tuple[str, ...]
    failed: tuple[str, ...]
    cancelled: bool = False


CleanupApproval = Callable[[list[str]], bool]


def _is_link_or_junction(path: Path) -> bool:
    try:
        junction = path.is_junction()
    except (AttributeError, OSError):
        junction = False
    return path.is_symlink() or junction


def _ascii_path(path: str) -> str:
    """Keep cleanup status output safe for legacy Windows console encodings."""
    return path.encode("ascii", errors="backslashreplace").decode("ascii")


def plan_cleanup(root: str | os.PathLike[str] = ".") -> list[str]:
    """Return project-relative junk directories without following links."""
    project_root = Path(root).resolve(strict=True)
    junk_names = {name.casefold() for name in JUNK_DIRS}
    ignored_names = {name.casefold() for name in IGNORE_DIRS}
    actions: list[str] = []

    for current, dirs, _files in os.walk(project_root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept_dirs: list[str] = []
        for name in sorted(dirs, key=str.casefold):
            candidate = current_path / name
            if _is_link_or_junction(candidate):
                continue
            folded = name.casefold()
            if folded in junk_names:
                actions.append(candidate.relative_to(project_root).as_posix())
                continue
            if folded in ignored_names:
                continue
            kept_dirs.append(name)
        dirs[:] = kept_dirs

    return actions


def execute_cleanup(
    actions: list[str],
    root: str | os.PathLike[str] = ".",
    *,
    approve: CleanupApproval | None = None,
) -> CleanupResult:
    """Delete only listed junk directories under root after explicit approval."""
    project_root = Path(root).resolve(strict=True)
    if not actions:
        return CleanupResult((), ())
    if approve is None or not approve(list(actions)):
        return CleanupResult((), (), cancelled=True)

    deleted: list[str] = []
    failed: list[str] = []
    junk_names = {name.casefold() for name in JUNK_DIRS}
    for relative in actions:
        try:
            target = resolve_project_path(relative, root=project_root, must_exist=True)
            if target == project_root or target.name.casefold() not in junk_names:
                raise ValueError("Target is not an allowed cleanup directory.")
            if _is_link_or_junction(target) or not target.is_dir():
                raise ValueError("Target is not a regular directory.")
            shutil.rmtree(target)
            deleted.append(target.relative_to(project_root).as_posix())
        except (OSError, ValueError, RuntimeError):
            failed.append(relative)

    for path in deleted:
        print(f"[deleted] {_ascii_path(path)}")
    for path in failed:
        print(f"[failed] {_ascii_path(path)}")
    return CleanupResult(tuple(deleted), tuple(failed))

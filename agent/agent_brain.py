"""Read-only project organization suggestions."""

from __future__ import annotations

import os
from pathlib import Path

from core.config import IGNORE_DIRS, LARGE_FILE_BYTES


def organize_project(root: str | os.PathLike[str] = ".") -> list[str]:
    project_root = Path(root).resolve(strict=True)
    report: list[str] = []
    seen: set[str] = set()
    ignored = {name.casefold() for name in IGNORE_DIRS}

    for current, dirs, files in os.walk(project_root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept: list[str] = []
        for name in sorted(dirs, key=str.casefold):
            candidate = current_path / name
            try:
                is_junction = candidate.is_junction()
            except (AttributeError, OSError):
                is_junction = False
            if candidate.is_symlink() or is_junction:
                continue
            if name.casefold() in {"venv", ".venv"} and name.casefold() not in seen:
                report.append(f"Virtual environment folder -> {candidate.relative_to(project_root)}")
                seen.add(name.casefold())
            if name.casefold() not in ignored:
                kept.append(name)
        dirs[:] = kept

        for filename in sorted(files, key=str.casefold):
            if not filename.casefold().endswith(".exe"):
                continue
            path = current_path / filename
            try:
                if path.stat().st_size > LARGE_FILE_BYTES:
                    report.append(f"Large executable -> {path.relative_to(project_root)}")
            except OSError:
                continue

    return report or ["Project looks clean."]

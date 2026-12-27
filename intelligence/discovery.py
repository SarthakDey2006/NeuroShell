"""Safe, bounded project file discovery, .gitignore filtering, and language detection."""

from __future__ import annotations

import fnmatch
import math
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from core.config import IGNORE_DIRS
from core.security_validator import is_credential_path


DEFAULT_INDEX_MAX_FILES = 2_000
DEFAULT_INDEX_MAX_FILE_BYTES = 512 * 1024
DEFAULT_INDEX_MAX_TOTAL_BYTES = 20 * 1024 * 1024
DEFAULT_INDEX_TIMEOUT_SECONDS = 30.0

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".java": "java",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".sql": "sql",
}

MANIFEST_FILENAMES: dict[str, str] = {
    "requirements.txt": "requirements.txt",
    "pyproject.toml": "pyproject.toml",
    "package.json": "package.json",
    "package-lock.json": "package-lock.json",
    "pom.xml": "pom.xml",
    "build.gradle": "build.gradle",
    "build.gradle.kts": "build.gradle.kts",
    "cmakelists.txt": "CMakeLists.txt",
}

CancelCallback = Callable[[], bool]


@dataclass(frozen=True)
class DiscoveredFile:
    abs_path: Path
    rel_path: str
    language: str
    size_bytes: int
    is_manifest: bool = False
    manifest_type: str = ""


@dataclass(frozen=True)
class DiscoveryResult:
    root: Path
    files: tuple[DiscoveredFile, ...]
    manifests: tuple[DiscoveredFile, ...]
    skipped_count: int
    error_count: int
    limit_reached: bool
    limit_reasons: tuple[str, ...]
    cancelled: bool = False


def detect_language(path: str | os.PathLike[str]) -> str | None:
    suffix = Path(path).suffix.casefold()
    return EXTENSION_TO_LANGUAGE.get(suffix)


def detect_manifest(path: str | os.PathLike[str]) -> str | None:
    return MANIFEST_FILENAMES.get(Path(path).name.casefold())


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


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve(strict=False).relative_to(root)
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            chunk = handle.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def _load_gitignore_rules(root: Path) -> list[tuple[str, bool, bool]]:
    """Parse simple .gitignore rules: (pattern, negated, dir_only)."""
    gitignore = root / ".gitignore"
    if not gitignore.is_file() or _is_link_or_junction(gitignore):
        return []
    rules: list[tuple[str, bool, bool]] = []
    try:
        lines = gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    for raw in lines[:1000]:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        dir_only = line.endswith("/")
        pattern = line.strip("/")
        if not pattern:
            continue
        rules.append((pattern, negated, dir_only))
    return rules


def _matches_gitignore(rel_posix: str, is_dir: bool, rules: list[tuple[str, bool, bool]]) -> bool:
    if not rules:
        return False
    ignored = False
    name = rel_posix.rsplit("/", 1)[-1]
    parts = rel_posix.split("/")
    for pattern, negated, dir_only in rules:
        if dir_only and not is_dir:
            # Check if any parent directory matches this dir-only pattern.
            matched = any(fnmatch.fnmatch(part, pattern) for part in parts[:-1])
        else:
            if "/" in pattern:
                matched = fnmatch.fnmatch(rel_posix, pattern)
            else:
                matched = fnmatch.fnmatch(name, pattern) or (
                    is_dir and any(fnmatch.fnmatch(part, pattern) for part in parts)
                )
        if matched:
            ignored = not negated
    return ignored


def discover_project_files(
    project_root: str | os.PathLike[str],
    *,
    max_files: int = DEFAULT_INDEX_MAX_FILES,
    max_file_bytes: int = DEFAULT_INDEX_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_INDEX_MAX_TOTAL_BYTES,
    timeout_seconds: float = DEFAULT_INDEX_TIMEOUT_SECONDS,
    respect_gitignore: bool = True,
    cancel_event: threading.Event | None = None,
    should_cancel: CancelCallback | None = None,
) -> DiscoveryResult:
    """Discover supported source files and dependency manifests safely under project_root."""
    if max_files <= 0 or max_file_bytes <= 0 or max_total_bytes <= 0:
        raise ValueError("Discovery limits must be greater than zero.")
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be finite and greater than zero.")

    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Project root is not a directory: {root}")

    ignored_dirs = {name.casefold() for name in IGNORE_DIRS}
    gitignore_rules = _load_gitignore_rules(root) if respect_gitignore else []
    source_files: list[DiscoveredFile] = []
    manifest_files: list[DiscoveredFile] = []
    skipped = 0
    errors = 0
    total_bytes = 0
    limit_reasons: list[str] = []
    cancelled = False
    started = time.monotonic()

    def _record_limit(reason: str) -> None:
        if reason not in limit_reasons:
            limit_reasons.append(reason)

    def _check_stop() -> bool:
        nonlocal cancelled
        if (cancel_event is not None and cancel_event.is_set()) or (
            should_cancel is not None and should_cancel()
        ):
            cancelled = True
            _record_limit("cancelled")
            return True
        if (time.monotonic() - started) >= timeout_seconds:
            _record_limit("timeout")
            return True
        return False

    def _on_error(_exc: OSError) -> None:
        nonlocal errors
        errors += 1

    stop_all = False
    for current, dirs, files in os.walk(root, topdown=True, onerror=_on_error, followlinks=False):
        if _check_stop():
            dirs[:] = []
            break
        current_path = Path(current)
        if not _is_within_root(current_path, root):
            dirs[:] = []
            skipped += 1
            errors += 1
            continue

        kept_dirs: list[str] = []
        for name in sorted(dirs, key=lambda item: (item.casefold(), item)):
            candidate = current_path / name
            if name.casefold() in ignored_dirs or _is_link_or_junction(candidate) or not _is_within_root(candidate, root):
                skipped += 1
                continue
            rel_dir = candidate.relative_to(root).as_posix()
            if respect_gitignore and _matches_gitignore(rel_dir, True, gitignore_rules):
                skipped += 1
                continue
            kept_dirs.append(name)
        dirs[:] = kept_dirs

        for filename in sorted(files, key=lambda item: (item.casefold(), item)):
            if _check_stop():
                dirs[:] = []
                stop_all = True
                break
            path = current_path / filename
            rel = path.relative_to(root).as_posix()
            if is_credential_path(path) or _is_link_or_junction(path) or not _is_within_root(path, root):
                skipped += 1
                continue
            if respect_gitignore and _matches_gitignore(rel, False, gitignore_rules):
                skipped += 1
                continue

            manifest_type = detect_manifest(path)
            language = detect_language(path)
            if manifest_type is None and language is None:
                continue

            try:
                if not path.is_file():
                    skipped += 1
                    continue
                size = path.stat().st_size
            except OSError:
                errors += 1
                skipped += 1
                continue

            if size > max_file_bytes:
                skipped += 1
                _record_limit("max_file_bytes")
                continue
            if total_bytes + size > max_total_bytes:
                skipped += 1
                _record_limit("max_total_bytes")
                continue
            if _is_binary_file(path):
                skipped += 1
                continue

            if manifest_type is not None:
                manifest_files.append(
                    DiscoveredFile(
                        abs_path=path,
                        rel_path=rel,
                        language="manifest",
                        size_bytes=size,
                        is_manifest=True,
                        manifest_type=manifest_type,
                    )
                )
            if language is not None:
                if len(source_files) >= max_files:
                    _record_limit("max_files")
                    dirs[:] = []
                    stop_all = True
                    break
                source_files.append(
                    DiscoveredFile(
                        abs_path=path,
                        rel_path=rel,
                        language=language,
                        size_bytes=size,
                    )
                )
                total_bytes += size

        if stop_all:
            break

    return DiscoveryResult(
        root=root,
        files=tuple(source_files),
        manifests=tuple(manifest_files),
        skipped_count=skipped,
        error_count=errors,
        limit_reached=bool(limit_reasons),
        limit_reasons=tuple(limit_reasons),
        cancelled=cancelled,
    )

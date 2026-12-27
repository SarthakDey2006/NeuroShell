"""Read-only archive inspector and preflight security/bomb analyzer for Phase 8."""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import re
import stat
import struct
import tarfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from engineering.path_guard import _WINDOWS_RESERVED, is_reparse_point
from download_manager.integrity import compute_file_sha256
from download_manager.models import (
    ArchiveEntryInfo,
    ArchiveError,
    ArchiveInspectionReport,
    ArchiveLimits,
    ArchiveSecurityError,
    DownloadPathError,
    sanitize_untrusted_text,
)
from download_manager.path_guard import validate_destination_dir, verify_parent_chain_safe


SUPPORTED_ARCHIVE_FORMATS: frozenset[str] = frozenset({
    "zip",
    "tar",
    "tar.gz",
    "tar.bz2",
    "tar.xz",
})

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_CONTROL_OR_DEL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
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

_SUPPORTED_ZIP_COMPRESSIONS: frozenset[int] = frozenset({
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    zipfile.ZIP_BZIP2,
    zipfile.ZIP_LZMA,
})

_ALLOWED_TAR_TYPES: frozenset[bytes] = frozenset({
    tarfile.REGTYPE,
    tarfile.AREGTYPE,
    tarfile.DIRTYPE,
})

_TAR_FRAMING_ALLOWANCE_BYTES = 64 * 1024

_TAR_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    tarfile.TarError,
    EOFError,
    gzip.BadGzipFile,
    lzma.LZMAError,
    zlib.error,
    ValueError,
    KeyError,
    IndexError,
    OverflowError,
    UnicodeDecodeError,
    struct.error,
    OSError,
)

_ZIP_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    EOFError,
    zlib.error,
    lzma.LZMAError,
    struct.error,
    ValueError,
    OverflowError,
    UnicodeDecodeError,
    RuntimeError,
    OSError,
)


class _StreamLimitExceeded(Exception):
    """Internal signal raised when a decompressed TAR stream exceeds safety bounds."""


class _BoundedDecompressedStream:
    """Metered read/seek stream wrapper preventing compressed TAR bombs from OOM/stalling."""

    def __init__(self, inner: BinaryIO, max_bytes: int) -> None:
        self._inner = inner
        self._max_bytes = max_bytes
        self._pos = 0

    def tell(self) -> int:
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        remaining = self._max_bytes - self._pos
        if remaining < 0:
            raise _StreamLimitExceeded("Decompressed archive stream exceeded maximum inspection byte budget.")
        to_read = remaining + 1 if size < 0 or size > remaining else size
        data = self._inner.read(to_read)
        self._pos += len(data)
        if self._pos > self._max_bytes:
            raise _StreamLimitExceeded("Decompressed archive stream exceeded maximum inspection byte budget.")
        return data

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._pos + offset
        else:
            raise OSError("Unsupported seek whence on bounded archive stream.")
        if target < 0:
            raise OSError("Negative seek offset is invalid.")
        if target > self._max_bytes:
            raise _StreamLimitExceeded(
                f"Decompressed archive stream offset ({target} bytes) exceeded inspection limit ({self._max_bytes} bytes)."
            )
        new_pos = self._inner.seek(target, os.SEEK_SET)
        self._pos = new_pos
        if self._pos > self._max_bytes:
            raise _StreamLimitExceeded("Decompressed archive stream exceeded maximum inspection byte budget.")
        return self._pos


@dataclass(frozen=True)
class NormalizedEntryCheck:
    normalized_path: str
    segments: tuple[str, ...]
    is_root_dot: bool
    issues: tuple[str, ...]


def detect_archive_format(path: Path) -> tuple[str, bool]:
    """Return (format_label, is_supported) from archive filename suffixes."""
    lower_name = path.name.casefold()
    if lower_name.endswith(".tar.gz") or lower_name.endswith(".tgz"):
        return ("tar.gz", True)
    if lower_name.endswith(".tar.bz2") or lower_name.endswith(".tbz2"):
        return ("tar.bz2", True)
    if lower_name.endswith(".tar.xz") or lower_name.endswith(".txz"):
        return ("tar.xz", True)
    if lower_name.endswith(".tar"):
        return ("tar", True)
    if lower_name.endswith(".zip"):
        return ("zip", True)

    suffixes = "".join(path.suffixes[-2:]).lower().lstrip(".")
    if not suffixes:
        suffixes = path.suffix.lower().lstrip(".") or "unknown"
    return (suffixes, False)


def _contains_bidi_or_format(value: str) -> bool:
    for ch in value:
        if ord(ch) in _BIDI_CODEPOINTS or unicodedata.category(ch) == "Cf":
            return True
    return False


def _is_windows_reserved(segment: str) -> bool:
    stem = segment.split(".", 1)[0].rstrip(" ").casefold()
    return stem in _WINDOWS_RESERVED


def _verify_uncollapsed_reparse_chain(candidate: Path) -> None:
    """Walk every segment of an uncollapsed path before abspath collapses '..'."""
    parts = candidate.parts
    if not parts:
        raise DownloadPathError("Archive path cannot be empty.")

    current = Path(parts[0])
    if len(parts) == 1:
        if is_reparse_point(current):
            raise ArchiveSecurityError(f"Archive path is a symlink, junction, or reparse point: {current}")
        return
    if is_reparse_point(current):
        raise DownloadPathError(f"Symlinks, junctions, and reparse points are blocked at {current}.")

    last_idx = len(parts) - 1
    for idx, part in enumerate(parts[1:], start=1):
        current = current / part
        if is_reparse_point(current):
            if idx == last_idx and part not in {".", ".."}:
                raise ArchiveSecurityError(f"Archive path is a symlink, junction, or reparse point: {current}")
            raise DownloadPathError(f"Symlinks, junctions, and reparse points are blocked at {current}.")


def verify_archive_file_path(
    archive_path: str | os.PathLike[str],
    *,
    allowed_root: str | os.PathLike[str] | None = None,
) -> tuple[Path, int]:
    """Verify archive file existence, containment, regular-file type, and reparse/hardlink safety."""
    if not isinstance(archive_path, (str, os.PathLike)):
        raise DownloadPathError("Archive path must be a string or path-like object.")
    raw_str = os.fspath(archive_path)
    if not isinstance(raw_str, str) or not raw_str.strip():
        raise DownloadPathError("Archive path must not be empty.")
    if _CONTROL_OR_DEL_RE.search(raw_str) or _contains_bidi_or_format(raw_str):
        raise DownloadPathError("Archive path contains forbidden control or Unicode directional characters.")

    raw_path = Path(raw_str)
    if os.name == "nt" and raw_path.drive and not raw_path.is_absolute():
        raise DownloadPathError("Drive-relative archive paths are not allowed.")

    if allowed_root is not None:
        root_path = validate_destination_dir(allowed_root, must_exist=True)
        candidate = raw_path if raw_path.is_absolute() else root_path / raw_path
        _verify_uncollapsed_reparse_chain(candidate)
        lexical = Path(os.path.abspath(candidate))
        try:
            lexical.relative_to(root_path)
        except ValueError as exc:
            raise DownloadPathError("Archive path escapes the authorized root directory.") from exc
        file_path = lexical
    else:
        candidate = raw_path if raw_path.is_absolute() else Path.cwd() / raw_path
        _verify_uncollapsed_reparse_chain(candidate)
        file_path = Path(os.path.abspath(candidate))

    verify_parent_chain_safe(candidate)
    verify_parent_chain_safe(file_path)
    if is_reparse_point(file_path):
        raise ArchiveSecurityError(f"Archive path is a symlink, junction, or reparse point: {file_path}")

    try:
        st = os.lstat(file_path)
    except FileNotFoundError as exc:
        raise ArchiveError(f"Archive file does not exist: {file_path}") from exc
    except OSError as exc:
        raise ArchiveError(f"Cannot inspect archive file {file_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise ArchiveSecurityError(f"Archive file is a symlink: {file_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ArchiveSecurityError(f"Archive path is not a regular file: {file_path}")
    if st.st_nlink > 1:
        raise ArchiveSecurityError(
            f"Archive file {file_path.name!r} has multiple hard links (st_nlink={st.st_nlink}); refusing."
        )

    return file_path, st.st_size


def normalize_and_check_entry_name(raw_name: str, *, is_dir: bool) -> NormalizedEntryCheck:
    """Inspect a raw archive entry name for traversal, absolute/UNC/ADS, reserved names, and control chars."""
    issues: list[str] = []

    if not isinstance(raw_name, str) or not raw_name:
        return NormalizedEntryCheck(
            normalized_path="",
            segments=(),
            is_root_dot=False,
            issues=("Archive entry has an empty name.",),
        )

    if "\x00" in raw_name or _CONTROL_OR_DEL_RE.search(raw_name):
        issues.append("Entry path contains NUL or control characters.")
    if _contains_bidi_or_format(raw_name):
        issues.append("Entry path contains Unicode directional or invisible format characters.")

    if raw_name.startswith(("\\\\", "//")):
        issues.append("UNC / network path is not allowed in archive entry.")
    if _DRIVE_PREFIX_RE.match(raw_name):
        issues.append("Drive-qualified or drive-relative path is not allowed in archive entry.")
    if raw_name.startswith(("/", "\\")):
        issues.append("Absolute path is not allowed in archive entry.")
    if ":" in raw_name:
        issues.append("Colon / NTFS alternate data stream syntax (':') is not allowed in archive entry.")

    # Detect pure root '.' or './' entry (tar -czf ... .).
    stripped_slashes = raw_name.replace("\\", "/")
    if stripped_slashes in {".", "./"}:
        return NormalizedEntryCheck(
            normalized_path=".",
            segments=(),
            is_root_dot=True,
            issues=tuple(issues),
        )

    # Strip trailing directory slashes before segment splitting.
    trimmed = stripped_slashes.rstrip("/") if is_dir else stripped_slashes
    if not trimmed and is_dir:
        issues.append("Root '/' directory entry is not allowed in archive.")
        return NormalizedEntryCheck(
            normalized_path="",
            segments=(),
            is_root_dot=False,
            issues=tuple(issues),
        )

    # Strip leading './' prefix emitted by tar when archiving '.', but keep '..' intact.
    while trimmed.startswith("./"):
        trimmed = trimmed[2:]
    if trimmed == ".":
        return NormalizedEntryCheck(
            normalized_path=".",
            segments=(),
            is_root_dot=True,
            issues=tuple(issues),
        )
    if not trimmed:
        issues.append("Archive entry resolved to an empty path.")
        return NormalizedEntryCheck(
            normalized_path="",
            segments=(),
            is_root_dot=False,
            issues=tuple(issues),
        )

    raw_segments = trimmed.split("/")
    if not is_dir and trimmed.endswith("/"):
        issues.append("Non-directory entry ends with a path separator.")

    clean_segments: list[str] = []
    for seg in raw_segments:
        if seg == "":
            issues.append("Archive entry contains empty path segment ('//').")
            continue
        if seg == "..":
            issues.append("Parent-directory traversal ('..') is not allowed in archive entry.")
            continue
        if seg == ".":
            issues.append("Embedded '.' path segment is not allowed in archive entry.")
            continue
        if seg.endswith(" ") or seg.endswith("."):
            issues.append(f"Trailing spaces or dots in path segment {sanitize_untrusted_text(seg, 60)!r} are not allowed.")
        if _is_windows_reserved(seg):
            issues.append(f"Reserved Windows device name {sanitize_untrusted_text(seg, 60)!r} is not allowed.")
        clean_segments.append(seg)

    normalized_path = "/".join(clean_segments)
    if not normalized_path and not issues:
        issues.append("Archive entry has no valid path components.")

    return NormalizedEntryCheck(
        normalized_path=normalized_path,
        segments=tuple(clean_segments),
        is_root_dot=False,
        issues=tuple(issues),
    )


class _InspectionTracker:
    """Shared collision, conflict, and preflight-limit accumulator for ZIP and TAR inspection."""

    def __init__(self, limits: ArchiveLimits) -> None:
        self.limits = limits
        self.entries: list[ArchiveEntryInfo] = []
        self.suspicious_reasons: list[str] = []
        self.limit_violations: list[str] = []
        self._seen_suspicious: set[str] = set()
        self._seen_limits: set[str] = set()

        self.entry_count = 0
        self.directory_count = 0
        self.file_count = 0
        self.total_compressed_bytes = 0
        self.total_uncompressed_bytes = 0
        self.largest_entry_path = ""
        self.largest_entry_bytes = 0

        self._seen_exact: dict[str, str] = {}
        self._seen_casefold: dict[str, tuple[str, str]] = {}
        self._file_paths_cf: set[str] = set()
        self._explicit_dirs_cf: set[str] = set()
        self._implicit_dirs_cf: set[str] = set()
        self._dir_paths: set[str] = set()

    def add_suspicious(self, reason: str) -> None:
        safe = sanitize_untrusted_text(reason, max_chars=300)
        if safe and safe not in self._seen_suspicious:
            self._seen_suspicious.add(safe)
            self.suspicious_reasons.append(safe)

    def add_limit_violation(self, reason: str) -> None:
        safe = sanitize_untrusted_text(reason, max_chars=300)
        if safe and safe not in self._seen_limits:
            self._seen_limits.add(safe)
            self.limit_violations.append(safe)

    def record_entry(
        self,
        *,
        raw_name: str,
        entry_type: str,
        compressed_size: int,
        uncompressed_size: int,
        mode: int,
        is_encrypted: bool,
        metadata_issues: list[str],
        check: NormalizedEntryCheck,
        compression_ratio: float | None,
    ) -> None:
        self.entry_count += 1
        if entry_type == "dir":
            self.directory_count += 1
        elif entry_type == "file":
            self.file_count += 1

        entry_issues = list(metadata_issues)
        entry_issues.extend(check.issues)

        norm = check.normalized_path
        safe_display = sanitize_untrusted_text(norm or raw_name, max_chars=240)

        if uncompressed_size < 0 or compressed_size < 0:
            entry_issues.append("Negative entry size reported in archive header.")

        if norm and not check.is_root_dot:
            norm_cf = norm.casefold()
            if norm in self._seen_exact:
                entry_issues.append(f"Duplicate archive entry path: {safe_display!r}.")
            elif norm_cf in self._seen_casefold:
                existing_norm, _ = self._seen_casefold[norm_cf]
                entry_issues.append(
                    f"Case-insensitive path collision: {safe_display!r} collides with {sanitize_untrusted_text(existing_norm, 200)!r}."
                )
            else:
                self._seen_exact[norm] = entry_type
                self._seen_casefold[norm_cf] = (norm, entry_type)

            # Check file/directory hierarchy conflicts.
            parts = check.segments
            for idx in range(1, len(parts)):
                parent_path = "/".join(parts[:idx])
                parent_cf = parent_path.casefold()
                if parent_cf in self._file_paths_cf:
                    entry_issues.append(
                        f"File/directory conflict: parent path {sanitize_untrusted_text(parent_path, 200)!r} is already a file."
                    )
                self._implicit_dirs_cf.add(parent_cf)
                self._dir_paths.add(sanitize_untrusted_text(parent_path, max_chars=260))

            if entry_type == "dir":
                if norm_cf in self._file_paths_cf:
                    entry_issues.append(f"File/directory conflict: {safe_display!r} exists as both file and directory.")
                self._explicit_dirs_cf.add(norm_cf)
                self._dir_paths.add(safe_display)
            elif entry_type == "file":
                if norm_cf in self._explicit_dirs_cf or norm_cf in self._implicit_dirs_cf:
                    entry_issues.append(f"File/directory conflict: {safe_display!r} exists as both file and directory.")
                self._file_paths_cf.add(norm_cf)

            if len(parts) > self.limits.max_path_depth:
                self.add_limit_violation(
                    f"Path depth ({len(parts)}) exceeds max_path_depth ({self.limits.max_path_depth}) at {safe_display!r}."
                )
            if len(norm) > self.limits.max_path_length:
                self.add_limit_violation(
                    f"Path length ({len(norm)}) exceeds max_path_length ({self.limits.max_path_length}) at {safe_display!r}."
                )

        if self.entry_count > self.limits.max_entries:
            self.add_limit_violation(
                f"Archive entry count exceeds max_entries ({self.limits.max_entries})."
            )

        safe_uncompressed = max(uncompressed_size, 0)
        safe_compressed = max(compressed_size, 0)
        self.total_compressed_bytes += safe_compressed
        self.total_uncompressed_bytes += safe_uncompressed

        if entry_type == "file" and safe_uncompressed > self.largest_entry_bytes:
            self.largest_entry_bytes = safe_uncompressed
            self.largest_entry_path = safe_display
        elif not self.largest_entry_path and safe_uncompressed > self.largest_entry_bytes:
            self.largest_entry_bytes = safe_uncompressed
            self.largest_entry_path = safe_display

        if safe_uncompressed > self.limits.max_file_bytes:
            self.add_limit_violation(
                f"Entry {safe_display!r} ({safe_uncompressed} bytes) exceeds max_file_bytes ({self.limits.max_file_bytes} bytes)."
            )

        if self.total_uncompressed_bytes > self.limits.max_total_uncompressed_bytes:
            self.add_limit_violation(
                f"Total uncompressed size ({self.total_uncompressed_bytes} bytes) exceeds "
                f"max_total_uncompressed_bytes ({self.limits.max_total_uncompressed_bytes} bytes)."
            )

        if compression_ratio is not None and compression_ratio > self.limits.max_compression_ratio:
            ratio_desc = "infinite" if compression_ratio == float("inf") else f"{compression_ratio:.2f}:1"
            self.add_limit_violation(
                f"Entry {safe_display!r} compression ratio ({ratio_desc}) exceeds "
                f"max_compression_ratio ({self.limits.max_compression_ratio:.1f}:1)."
            )

        for issue in entry_issues:
            self.add_suspicious(f"{safe_display}: {issue}" if safe_display else issue)

        self.entries.append(
            ArchiveEntryInfo(
                raw_name=sanitize_untrusted_text(raw_name, max_chars=260),
                normalized_path=safe_display,
                entry_type=entry_type,
                compressed_size=safe_compressed,
                uncompressed_size=safe_uncompressed,
                compression_ratio=compression_ratio,
                mode=mode,
                is_encrypted=is_encrypted,
                issues=tuple(sanitize_untrusted_text(i, max_chars=240) for i in entry_issues),
            )
        )


def _inspect_zip_archive(file_path: Path, limits: ArchiveLimits) -> _InspectionTracker:
    tracker = _InspectionTracker(limits)
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
    except _ZIP_PARSE_ERRORS as exc:
        raise ArchiveError(f"Invalid or corrupt ZIP archive {file_path.name!r}: {exc}") from exc

    for zinfo in infos:
        meta_issues: list[str] = []
        unix_mode = (zinfo.external_attr >> 16) & 0xFFFF
        is_encrypted = bool(zinfo.flag_bits & 0x1)

        if is_encrypted:
            meta_issues.append("Encrypted ZIP entries are not permitted.")
        if zinfo.compress_type not in _SUPPORTED_ZIP_COMPRESSIONS:
            meta_issues.append(f"Unsupported ZIP compression method ({zinfo.compress_type}).")

        if stat.S_ISLNK(unix_mode):
            entry_type = "symlink"
            meta_issues.append("Symlinks inside archives are forbidden.")
        elif stat.S_ISCHR(unix_mode) or stat.S_ISBLK(unix_mode):
            entry_type = "device"
            meta_issues.append("Device files inside archives are forbidden.")
        elif stat.S_ISFIFO(unix_mode):
            entry_type = "fifo"
            meta_issues.append("FIFO special files inside archives are forbidden.")
        elif stat.S_ISSOCK(unix_mode):
            entry_type = "socket"
            meta_issues.append("Socket special files inside archives are forbidden.")
        elif zinfo.is_dir():
            entry_type = "dir"
        else:
            entry_type = "file"

        check = normalize_and_check_entry_name(zinfo.filename, is_dir=(entry_type == "dir"))
        if check.is_root_dot:
            meta_issues.append("Root '.' entry is not allowed in ZIP archives.")

        uncompressed_size = zinfo.file_size
        compressed_size = zinfo.compress_size
        ratio: float | None = None
        if entry_type != "dir":
            if compressed_size == 0 and uncompressed_size > 0:
                ratio = float("inf")
            elif compressed_size > 0:
                ratio = uncompressed_size / compressed_size
            else:
                ratio = 0.0

        tracker.record_entry(
            raw_name=zinfo.filename,
            entry_type=entry_type,
            compressed_size=compressed_size,
            uncompressed_size=uncompressed_size,
            mode=unix_mode,
            is_encrypted=is_encrypted,
            metadata_issues=meta_issues,
            check=check,
            compression_ratio=ratio,
        )

        if tracker.entry_count > limits.max_entries:
            break

    return tracker


def open_tar_stream_bounded(
    raw_handle: BinaryIO,
    archive_format: str,
    archive_file_size: int,
    limits: ArchiveLimits,
) -> tuple[tarfile.TarFile, BinaryIO | None]:
    """Open a TAR or compressed TAR stream lazily with decompressed byte metering."""
    if archive_format == "tar":
        max_stream_bytes = max(
            archive_file_size + _TAR_FRAMING_ALLOWANCE_BYTES,
            limits.max_total_uncompressed_bytes + _TAR_FRAMING_ALLOWANCE_BYTES,
        )
        bounded = _BoundedDecompressedStream(raw_handle, max_stream_bytes)
        try:
            return tarfile.open(fileobj=bounded, mode="r:"), None
        except _StreamLimitExceeded:
            raise
        except _TAR_PARSE_ERRORS as exc:
            raise ArchiveError(f"Invalid or corrupt TAR archive: {exc}") from exc

    ratio_budget = (
        int(archive_file_size * limits.max_compression_ratio)
        if archive_file_size > 0
        else limits.max_total_uncompressed_bytes
    )
    max_stream_bytes = min(
        limits.max_total_uncompressed_bytes + _TAR_FRAMING_ALLOWANCE_BYTES,
        ratio_budget + _TAR_FRAMING_ALLOWANCE_BYTES,
    )

    decompressor: BinaryIO
    try:
        if archive_format == "tar.gz":
            decompressor = gzip.GzipFile(fileobj=raw_handle, mode="rb")
        elif archive_format == "tar.bz2":
            decompressor = bz2.BZ2File(raw_handle, mode="rb")
        elif archive_format == "tar.xz":
            decompressor = lzma.LZMAFile(raw_handle, mode="rb")
        else:
            raise ArchiveError(f"Unsupported TAR format: {archive_format}")
    except (EOFError, gzip.BadGzipFile, lzma.LZMAError, zlib.error, ValueError, OSError) as exc:
        raise ArchiveError(f"Invalid or corrupt {archive_format} stream: {exc}") from exc

    bounded = _BoundedDecompressedStream(decompressor, max_stream_bytes)
    try:
        tf = tarfile.open(fileobj=bounded, mode="r:")
    except _StreamLimitExceeded:
        try:
            decompressor.close()
        except (OSError, EOFError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
            pass
        raise
    except _TAR_PARSE_ERRORS as exc:
        try:
            decompressor.close()
        except (OSError, EOFError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
            pass
        raise ArchiveError(f"Invalid or corrupt {archive_format} archive: {exc}") from exc
    except Exception:
        try:
            decompressor.close()
        except (OSError, EOFError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
            pass
        raise
    return tf, decompressor


def _inspect_tar_archive(
    file_path: Path,
    archive_format: str,
    archive_file_size: int,
    limits: ArchiveLimits,
) -> _InspectionTracker:
    tracker = _InspectionTracker(limits)
    decompressor: BinaryIO | None = None
    tf: tarfile.TarFile | None = None
    try:
        with open(file_path, "rb") as raw_handle:
            tf, decompressor = open_tar_stream_bounded(
                raw_handle,
                archive_format,
                archive_file_size,
                limits,
            )
            while True:
                try:
                    tarinfo = tf.next()
                except _StreamLimitExceeded:
                    raise
                except _TAR_PARSE_ERRORS as exc:
                    raise ArchiveError(f"Invalid or corrupt TAR archive {file_path.name!r}: {exc}") from exc
                if tarinfo is None:
                    break

                meta_issues: list[str] = []
                is_dir = tarinfo.isdir()

                if tarinfo.issym():
                    entry_type = "symlink"
                    meta_issues.append("Symlinks inside archives are forbidden.")
                elif tarinfo.islnk():
                    entry_type = "hardlink"
                    meta_issues.append("Hard links inside archives are forbidden.")
                elif tarinfo.ischr() or tarinfo.isblk() or tarinfo.isdev():
                    entry_type = "device"
                    meta_issues.append("Device files inside archives are forbidden.")
                elif tarinfo.isfifo():
                    entry_type = "fifo"
                    meta_issues.append("FIFO special files inside archives are forbidden.")
                elif tarinfo.type not in _ALLOWED_TAR_TYPES:
                    entry_type = "special"
                    meta_issues.append(f"Special TAR entry type {tarinfo.type!r} is forbidden.")
                elif is_dir:
                    entry_type = "dir"
                else:
                    entry_type = "file"

                check = normalize_and_check_entry_name(tarinfo.name, is_dir=is_dir)
                if check.is_root_dot:
                    if is_dir and entry_type == "dir" and not check.issues and not meta_issues:
                        # Benign root '.' / './' directory emitted by `tar -czf ... .`
                        continue
                    meta_issues.append("Root '.' TAR entry must be a directory; non-directory '.' entry is forbidden.")

                tracker.record_entry(
                    raw_name=tarinfo.name,
                    entry_type=entry_type,
                    compressed_size=0,
                    uncompressed_size=tarinfo.size,
                    mode=tarinfo.mode,
                    is_encrypted=False,
                    metadata_issues=meta_issues,
                    check=check,
                    compression_ratio=None,
                )

                if tracker.entry_count > limits.max_entries:
                    break
    except _StreamLimitExceeded as exc:
        tracker.add_limit_violation(str(exc))
    except _TAR_PARSE_ERRORS as exc:
        raise ArchiveError(f"Invalid or corrupt TAR archive {file_path.name!r}: {exc}") from exc
    finally:
        if tf is not None:
            try:
                tf.close()
            except (OSError, tarfile.TarError, EOFError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
                pass
        if decompressor is not None:
            try:
                decompressor.close()
            except (OSError, EOFError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
                pass

    return tracker


def inspect_archive(
    archive_path: str | os.PathLike[str],
    *,
    limits: ArchiveLimits | None = None,
    allowed_root: str | os.PathLike[str] | None = None,
) -> ArchiveInspectionReport:
    """Perform read-only inspection and preflight security/limit analysis of an archive."""
    effective_limits = limits or ArchiveLimits()
    file_path, archive_file_size = verify_archive_file_path(archive_path, allowed_root=allowed_root)
    archive_sha256 = compute_file_sha256(
        file_path,
        chunk_size=effective_limits.chunk_size_bytes,
        allowed_root=allowed_root,
    )
    archive_format, supported = detect_archive_format(file_path)

    if not supported:
        return ArchiveInspectionReport(
            archive_path=str(file_path),
            archive_sha256=archive_sha256,
            archive_format=archive_format,
            supported=False,
            extraction_eligible=False,
            entry_count=0,
            directory_count=0,
            file_count=0,
            total_compressed_bytes=archive_file_size,
            total_uncompressed_bytes=0,
            largest_entry_path="",
            largest_entry_bytes=0,
            overall_compression_ratio=None,
            directory_structure=(),
            entries=(),
            suspicious_reasons=(f"Unsupported archive format: {archive_format}.",),
            limit_violations=(),
        )

    if archive_format == "zip":
        tracker = _inspect_zip_archive(file_path, effective_limits)
        total_compressed = tracker.total_compressed_bytes
        if total_compressed == 0 and tracker.total_uncompressed_bytes > 0:
            overall_ratio: float | None = float("inf")
        elif total_compressed > 0:
            overall_ratio = tracker.total_uncompressed_bytes / total_compressed
        else:
            overall_ratio = 0.0 if tracker.entry_count > 0 else None
    else:
        tracker = _inspect_tar_archive(file_path, archive_format, archive_file_size, effective_limits)
        total_compressed = archive_file_size
        if archive_file_size > 0:
            overall_ratio = tracker.total_uncompressed_bytes / archive_file_size
        elif tracker.total_uncompressed_bytes > 0:
            overall_ratio = float("inf")
        else:
            overall_ratio = None

    if overall_ratio is not None and overall_ratio > effective_limits.max_compression_ratio:
        ratio_desc = "infinite" if overall_ratio == float("inf") else f"{overall_ratio:.2f}:1"
        tracker.add_limit_violation(
            f"Overall archive compression ratio ({ratio_desc}) exceeds "
            f"max_compression_ratio ({effective_limits.max_compression_ratio:.1f}:1)."
        )

    suspicious = tuple(tracker.suspicious_reasons)
    violations = tuple(tracker.limit_violations)
    eligible = supported and not suspicious and not violations

    return ArchiveInspectionReport(
        archive_path=str(file_path),
        archive_sha256=archive_sha256,
        archive_format=archive_format,
        supported=True,
        extraction_eligible=eligible,
        entry_count=tracker.entry_count,
        directory_count=tracker.directory_count,
        file_count=tracker.file_count,
        total_compressed_bytes=total_compressed,
        total_uncompressed_bytes=tracker.total_uncompressed_bytes,
        largest_entry_path=tracker.largest_entry_path,
        largest_entry_bytes=tracker.largest_entry_bytes,
        overall_compression_ratio=overall_ratio,
        directory_structure=tuple(sorted(tracker._dir_paths)),
        entries=tuple(tracker.entries),
        suspicious_reasons=suspicious,
        limit_violations=violations,
    )

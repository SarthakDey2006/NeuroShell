"""Manual, bounded, single-use-approved archive extractor (NO extractall/extract)."""

from __future__ import annotations

import gzip
import lzma
import os
import stat
import struct
import tarfile
import threading
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import BinaryIO

from engineering.path_guard import is_reparse_point
from download_manager.archive_inspector import (
    _StreamLimitExceeded,
    detect_archive_format,
    inspect_archive,
    normalize_and_check_entry_name,
    open_tar_stream_bounded,
    verify_archive_file_path,
)
from download_manager.approval import (
    ApprovalTokenRequest,
    SingleUseApprovalManager,
    TokenApproveFn,
    compute_approval_digest,
)
from download_manager.filename_policy import sanitize_filename
from download_manager.integrity import compute_file_sha256
from download_manager.models import (
    ApprovalAction,
    ApprovalError,
    ArchiveError,
    ArchiveLimits,
    ArchiveSecurityError,
    DownloadError,
    DownloadPathError,
    ExtractionPreview,
    ExtractionResult,
    sanitize_untrusted_text,
)
from download_manager.path_guard import get_dev_ino, validate_destination_dir, verify_parent_chain_safe


_ALLOWED_TAR_TYPES: frozenset[bytes] = frozenset({
    tarfile.REGTYPE,
    tarfile.AREGTYPE,
    tarfile.DIRTYPE,
})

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


class _ExtractionCancelled(Exception):
    """Internal signal raised when cancel_event triggers during extraction."""


def _extraction_params(
    *,
    archive_path: str,
    archive_sha256: str,
    dest_dir: str,
    staging_dir: str,
    entry_count: int,
    total_uncompressed_bytes: int,
) -> dict[str, object]:
    return {
        "archive_path": archive_path,
        "archive_sha256": archive_sha256,
        "dest_dir": dest_dir,
        "staging_dir": staging_dir,
        "entry_count": entry_count,
        "total_uncompressed_bytes": total_uncompressed_bytes,
    }


def _format_preview_text(preview: ExtractionPreview) -> str:
    rep = preview.report
    return (
        f"Archive: {sanitize_untrusted_text(preview.archive_path, 200)}\n"
        f"Format: {rep.archive_format}\n"
        f"Archive SHA-256: {preview.archive_sha256}\n"
        f"Destination: {sanitize_untrusted_text(preview.destination_dir, 200)}\n"
        f"Staging Dir: {sanitize_untrusted_text(preview.staging_dir, 200)}\n"
        f"Entries: {rep.entry_count} (files={rep.file_count}, dirs={rep.directory_count})\n"
        f"Total Uncompressed Bytes: {rep.total_uncompressed_bytes}\n"
        f"Approval Digest: {preview.approval_digest}"
    )


def _allocate_staging_dir(dest_resolved: Path, archive_file: Path) -> Path:
    stem = archive_file.stem
    if stem.casefold().endswith(".tar"):
        stem = stem[:-4]
    safe_stem = sanitize_filename(stem, default="archive").lstrip(".")[:32] or "archive"
    for _ in range(16):
        candidate = dest_resolved / f".extract-{safe_stem}-{uuid.uuid4().hex[:8]}"
        if not candidate.exists() and not is_reparse_point(candidate):
            return candidate
    raise ArchiveError("Unable to allocate a unique staging directory name.")


def preview_extraction(
    archive_path: str | os.PathLike[str],
    dest_dir: str | os.PathLike[str],
    *,
    limits: ArchiveLimits | None = None,
    allowed_root: str | os.PathLike[str] | None = None,
) -> ExtractionPreview:
    """Validate destination & inspect archive read-only, returning an approval-bound preview."""
    effective_limits = limits or ArchiveLimits()
    dest_resolved = validate_destination_dir(dest_dir, allowed_root=allowed_root, must_exist=True)
    report = inspect_archive(archive_path, limits=effective_limits, allowed_root=allowed_root)

    if not report.supported:
        raise ArchiveError(f"Unsupported archive format: {report.archive_format}.")
    if not report.extraction_eligible:
        reasons = report.suspicious_reasons + report.limit_violations
        raise ArchiveSecurityError("; ".join(reasons) or "Archive failed security or resource-limit inspection.")

    staging_path = _allocate_staging_dir(dest_resolved, Path(report.archive_path))
    params = _extraction_params(
        archive_path=report.archive_path,
        archive_sha256=report.archive_sha256,
        dest_dir=str(dest_resolved),
        staging_dir=str(staging_path),
        entry_count=report.entry_count,
        total_uncompressed_bytes=report.total_uncompressed_bytes,
    )
    digest = compute_approval_digest(ApprovalAction.EXTRACT_ARCHIVE, params)

    return ExtractionPreview(
        archive_path=report.archive_path,
        archive_sha256=report.archive_sha256,
        destination_dir=str(dest_resolved),
        staging_dir=str(staging_path),
        report=report,
        approval_digest=digest,
    )


def _ensure_safe_subdir(staging_resolved: Path, segments: tuple[str, ...]) -> Path:
    current = staging_resolved
    for seg in segments:
        current = current / seg
        if is_reparse_point(current):
            raise ArchiveSecurityError(f"Blocked reparse point or symlink in staging path: {current}")
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            try:
                current.mkdir(mode=0o700, exist_ok=False)
            except FileExistsError:
                if is_reparse_point(current) or not current.is_dir():
                    raise ArchiveSecurityError(f"Unexpected non-directory collision at {current}")
        except OSError as exc:
            raise ArchiveError(f"Cannot inspect staging directory {current}: {exc}") from exc
        else:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ArchiveSecurityError(f"File/directory conflict in staging path: {current}")

    try:
        resolved = current.resolve(strict=True)
        resolved.relative_to(staging_resolved)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ArchiveSecurityError(f"Staging subdirectory escaped staging root: {current}") from exc
    return resolved


def _open_exclusive_target(target_path: Path) -> int:
    if is_reparse_point(target_path):
        raise ArchiveSecurityError(f"Target extraction path is a reparse point: {target_path}")
    flags = (
        os.O_CREAT
        | os.O_EXCL
        | os.O_WRONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(target_path, flags, 0o600)
    except FileExistsError as exc:
        raise ArchiveSecurityError(f"Duplicate or colliding target file during extraction: {target_path.name!r}") from exc
    except OSError as exc:
        raise ArchiveError(f"Failed to create extracted file {target_path.name!r}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
            raise ArchiveSecurityError(f"Extracted file failed regular/single-link check: {target_path.name!r}")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise ArchiveError("Short write (0 bytes) while extracting archive entry.")
        view = view[written:]


def _cleanup_owned_staging_dir(staging_path: Path, expected_dev_ino: tuple[int, int]) -> None:
    """Remove ONLY the staging directory created and owned by this extraction."""
    try:
        if is_reparse_point(staging_path):
            return
        st = os.lstat(staging_path)
    except OSError:
        return

    if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != expected_dev_ino:
        return

    for root, dirs, files in os.walk(staging_path, topdown=False, followlinks=False):
        root_path = Path(root)
        for fname in files:
            fpath = root_path / fname
            try:
                if not is_reparse_point(fpath):
                    os.unlink(fpath)
            except OSError:
                pass
        for dname in dirs:
            dpath = root_path / dname
            try:
                if not is_reparse_point(dpath):
                    os.rmdir(dpath)
            except OSError:
                pass
    try:
        os.rmdir(staging_path)
    except OSError:
        pass


def verify_staging_tree_post_extract(
    staging_dir: str | os.PathLike[str],
    dest_dir: str | os.PathLike[str],
    *,
    expected_files: int,
    expected_bytes: int,
) -> None:
    """Verify extracted staging tree containment, zero symlinks/hardlinks, and exact counts."""
    staging_path = Path(staging_dir)
    dest_path = Path(dest_dir)

    if is_reparse_point(dest_path) or is_reparse_point(staging_path):
        raise ArchiveSecurityError("Destination or staging directory is a symlink, junction, or reparse point.")

    try:
        dest_resolved = dest_path.resolve(strict=True)
        staging_resolved = staging_path.resolve(strict=True)
        staging_resolved.relative_to(dest_resolved)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ArchiveSecurityError(f"Staging directory does not resolve safely inside destination: {exc}") from exc

    if not staging_resolved.is_dir():
        raise ArchiveSecurityError("Staging path is not a directory after extraction.")

    observed_files = 0
    observed_bytes = 0

    for root, dirnames, filenames in os.walk(staging_resolved, topdown=True, followlinks=False):
        root_path = Path(root)
        if is_reparse_point(root_path):
            raise ArchiveSecurityError(f"Reparse point detected during post-extraction check: {root_path}")

        for dname in dirnames:
            dpath = root_path / dname
            if is_reparse_point(dpath):
                raise ArchiveSecurityError(f"Symlink/reparse directory detected after extraction: {dpath}")
            try:
                dst = os.lstat(dpath)
                dresolved = dpath.resolve(strict=True)
                dresolved.relative_to(staging_resolved)
                dresolved.relative_to(dest_resolved)
            except (OSError, RuntimeError, ValueError) as exc:
                raise ArchiveSecurityError(f"Extracted directory escaped staging root: {dpath}") from exc
            if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                raise ArchiveSecurityError(f"Unexpected directory type after extraction: {dpath}")

        for fname in filenames:
            fpath = root_path / fname
            if is_reparse_point(fpath):
                raise ArchiveSecurityError(f"Symlink/reparse file detected after extraction: {fpath}")
            try:
                fst = os.lstat(fpath)
                fresolved = fpath.resolve(strict=True)
                fresolved.relative_to(staging_resolved)
                fresolved.relative_to(dest_resolved)
            except (OSError, RuntimeError, ValueError) as exc:
                raise ArchiveSecurityError(f"Extracted file escaped staging root: {fpath}") from exc
            if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                raise ArchiveSecurityError(f"Non-regular file detected after extraction: {fpath}")
            if fst.st_nlink > 1:
                raise ArchiveSecurityError(
                    f"Hard-linked file detected after extraction (st_nlink={fst.st_nlink}): {fpath}"
                )
            observed_files += 1
            observed_bytes += fst.st_size

    if observed_files != expected_files:
        raise ArchiveSecurityError(
            f"Post-extraction file count mismatch: expected {expected_files}, found {observed_files}."
        )
    if observed_bytes != expected_bytes:
        raise ArchiveSecurityError(
            f"Post-extraction byte count mismatch: expected {expected_bytes}, found {observed_bytes}."
        )


def _extract_zip_manual(
    archive_file: Path,
    staging_resolved: Path,
    limits: ArchiveLimits,
    cancel_event: threading.Event | None,
) -> tuple[list[str], int]:
    extracted_files: list[str] = []
    total_bytes_extracted = 0
    entry_count = 0

    try:
        zf = zipfile.ZipFile(archive_file, "r")
    except _ZIP_PARSE_ERRORS as exc:
        raise ArchiveError(f"Corrupt ZIP archive during extraction: {exc}") from exc

    try:
        try:
            infos = zf.infolist()
        except _ZIP_PARSE_ERRORS as exc:
            raise ArchiveError(f"Corrupt ZIP archive metadata during extraction: {exc}") from exc

        for zinfo in infos:
            if cancel_event is not None and cancel_event.is_set():
                raise _ExtractionCancelled("Archive extraction cancelled.")

            entry_count += 1
            if entry_count > limits.max_entries:
                raise ArchiveSecurityError(f"Archive entry count exceeded max_entries ({limits.max_entries}).")

            unix_mode = (zinfo.external_attr >> 16) & 0xFFFF
            if zinfo.flag_bits & 0x1:
                raise ArchiveSecurityError("Encrypted ZIP entries are not permitted.")
            if zinfo.compress_type not in {
                zipfile.ZIP_STORED,
                zipfile.ZIP_DEFLATED,
                zipfile.ZIP_BZIP2,
                zipfile.ZIP_LZMA,
            }:
                raise ArchiveSecurityError(f"Unsupported ZIP compression method ({zinfo.compress_type}).")
            if stat.S_ISLNK(unix_mode):
                raise ArchiveSecurityError("Symlinks inside ZIP archives are forbidden.")
            if (
                stat.S_ISCHR(unix_mode)
                or stat.S_ISBLK(unix_mode)
                or stat.S_ISFIFO(unix_mode)
                or stat.S_ISSOCK(unix_mode)
            ):
                raise ArchiveSecurityError("Special/device files inside ZIP archives are forbidden.")

            is_dir = zinfo.is_dir()
            check = normalize_and_check_entry_name(zinfo.filename, is_dir=is_dir)
            if check.is_root_dot or check.issues or not check.segments:
                raise ArchiveSecurityError(
                    "; ".join(check.issues) or f"Unsafe ZIP entry path: {sanitize_untrusted_text(zinfo.filename, 120)}"
                )
            if len(check.segments) > limits.max_path_depth or len(check.normalized_path) > limits.max_path_length:
                raise ArchiveSecurityError(f"ZIP entry exceeds path depth or length limits: {check.normalized_path!r}")

            if is_dir:
                _ensure_safe_subdir(staging_resolved, check.segments)
                continue

            if zinfo.file_size < 0 or zinfo.compress_size < 0:
                raise ArchiveSecurityError("Negative size in ZIP entry header.")
            if zinfo.file_size > limits.max_file_bytes:
                raise ArchiveSecurityError(
                    f"ZIP entry {check.normalized_path!r} exceeds max_file_bytes ({limits.max_file_bytes})."
                )

            parent_dir = _ensure_safe_subdir(staging_resolved, check.segments[:-1])
            target_path = parent_dir / check.segments[-1]
            fd = _open_exclusive_target(target_path)
            entry_bytes_written = 0
            try:
                try:
                    src = zf.open(zinfo, "r")
                except (_ZIP_PARSE_ERRORS + (NotImplementedError,)) as exc:
                    raise ArchiveError(
                        f"Corrupt ZIP entry {check.normalized_path!r} during extraction: {exc}"
                    ) from exc

                try:
                    while True:
                        if cancel_event is not None and cancel_event.is_set():
                            raise _ExtractionCancelled("Archive extraction cancelled.")
                        try:
                            chunk = src.read(limits.chunk_size_bytes)
                        except _ZIP_PARSE_ERRORS as exc:
                            raise ArchiveError(
                                f"Corrupt ZIP stream for {check.normalized_path!r} during extraction: {exc}"
                            ) from exc
                        if not chunk:
                            break
                        entry_bytes_written += len(chunk)
                        total_bytes_extracted += len(chunk)

                        if entry_bytes_written > limits.max_file_bytes:
                            raise ArchiveSecurityError(
                                f"ZIP entry {check.normalized_path!r} exceeded max_file_bytes ({limits.max_file_bytes}) during streaming."
                            )
                        if entry_bytes_written > max(zinfo.file_size, 0):
                            raise ArchiveSecurityError(
                                f"ZIP entry {check.normalized_path!r} exceeded declared uncompressed size ({zinfo.file_size}); spoofed header aborted."
                            )
                        if total_bytes_extracted > limits.max_total_uncompressed_bytes:
                            raise ArchiveSecurityError(
                                f"Total extracted size exceeded max_total_uncompressed_bytes ({limits.max_total_uncompressed_bytes})."
                            )
                        if zinfo.compress_size == 0 and entry_bytes_written > 0:
                            raise ArchiveSecurityError(
                                f"ZIP entry {check.normalized_path!r} has 0 compressed bytes with non-empty stream (compression bomb aborted)."
                            )
                        if zinfo.compress_size > 0 and (entry_bytes_written / zinfo.compress_size) > limits.max_compression_ratio:
                            raise ArchiveSecurityError(
                                f"ZIP entry {check.normalized_path!r} exceeded max_compression_ratio ({limits.max_compression_ratio}) during streaming."
                            )

                        _write_all(fd, chunk)
                finally:
                    try:
                        src.close()
                    except _ZIP_PARSE_ERRORS:
                        pass

                if entry_bytes_written != zinfo.file_size:
                    raise ArchiveError(
                        f"ZIP entry {check.normalized_path!r} ended prematurely ({entry_bytes_written} of {zinfo.file_size} bytes)."
                    )
                os.fsync(fd)
            finally:
                os.close(fd)

            extracted_files.append(check.normalized_path)
    finally:
        try:
            zf.close()
        except _ZIP_PARSE_ERRORS:
            pass

    return extracted_files, total_bytes_extracted


def _extract_tar_manual(
    archive_file: Path,
    archive_format: str,
    archive_file_size: int,
    staging_resolved: Path,
    limits: ArchiveLimits,
    cancel_event: threading.Event | None,
) -> tuple[list[str], int]:
    extracted_files: list[str] = []
    total_bytes_extracted = 0
    entry_count = 0

    decompressor: BinaryIO | None = None
    tf: tarfile.TarFile | None = None
    try:
        with open(archive_file, "rb") as raw_handle:
            tf, decompressor = open_tar_stream_bounded(
                raw_handle,
                archive_format,
                archive_file_size,
                limits,
            )
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise _ExtractionCancelled("Archive extraction cancelled.")

                try:
                    tarinfo = tf.next()
                except _StreamLimitExceeded:
                    raise
                except _TAR_PARSE_ERRORS as exc:
                    raise ArchiveError(f"Corrupt TAR archive during extraction: {exc}") from exc
                if tarinfo is None:
                    break

                if tarinfo.issym() or tarinfo.islnk():
                    raise ArchiveSecurityError("Symlinks and hard links inside TAR archives are forbidden.")
                if tarinfo.ischr() or tarinfo.isblk() or tarinfo.isdev() or tarinfo.isfifo():
                    raise ArchiveSecurityError("Device files and FIFOs inside TAR archives are forbidden.")
                if tarinfo.type not in _ALLOWED_TAR_TYPES:
                    raise ArchiveSecurityError(f"Special TAR entry type {tarinfo.type!r} is forbidden.")

                is_dir = tarinfo.isdir()
                check = normalize_and_check_entry_name(tarinfo.name, is_dir=is_dir)
                if check.is_root_dot:
                    if is_dir and not check.issues:
                        continue
                    raise ArchiveSecurityError("Root '.' TAR entry must be a directory.")

                if check.issues or not check.segments:
                    raise ArchiveSecurityError(
                        "; ".join(check.issues) or f"Unsafe TAR entry path: {sanitize_untrusted_text(tarinfo.name, 120)}"
                    )

                entry_count += 1
                if entry_count > limits.max_entries:
                    raise ArchiveSecurityError(f"Archive entry count exceeded max_entries ({limits.max_entries}).")
                if len(check.segments) > limits.max_path_depth or len(check.normalized_path) > limits.max_path_length:
                    raise ArchiveSecurityError(f"TAR entry exceeds path depth or length limits: {check.normalized_path!r}")

                if is_dir:
                    _ensure_safe_subdir(staging_resolved, check.segments)
                    continue

                if tarinfo.size < 0:
                    raise ArchiveSecurityError("Negative file size in TAR entry header.")
                if tarinfo.size > limits.max_file_bytes:
                    raise ArchiveSecurityError(
                        f"TAR entry {check.normalized_path!r} exceeds max_file_bytes ({limits.max_file_bytes})."
                    )

                try:
                    src = tf.extractfile(tarinfo)
                except _StreamLimitExceeded:
                    raise
                except _TAR_PARSE_ERRORS as exc:
                    raise ArchiveError(
                        f"Corrupt TAR entry {check.normalized_path!r} during extraction: {exc}"
                    ) from exc
                if src is None:
                    raise ArchiveError(f"Unable to read regular TAR entry stream for {check.normalized_path!r}.")

                parent_dir = _ensure_safe_subdir(staging_resolved, check.segments[:-1])
                target_path = parent_dir / check.segments[-1]
                fd = _open_exclusive_target(target_path)
                entry_bytes_written = 0
                try:
                    try:
                        while True:
                            if cancel_event is not None and cancel_event.is_set():
                                raise _ExtractionCancelled("Archive extraction cancelled.")
                            try:
                                chunk = src.read(limits.chunk_size_bytes)
                            except _StreamLimitExceeded:
                                raise
                            except _TAR_PARSE_ERRORS as exc:
                                raise ArchiveError(
                                    f"Corrupt TAR stream for {check.normalized_path!r} during extraction: {exc}"
                                ) from exc
                            if not chunk:
                                break
                            entry_bytes_written += len(chunk)
                            total_bytes_extracted += len(chunk)

                            if entry_bytes_written > limits.max_file_bytes:
                                raise ArchiveSecurityError(
                                    f"TAR entry {check.normalized_path!r} exceeded max_file_bytes ({limits.max_file_bytes}) during streaming."
                                )
                            if entry_bytes_written > max(tarinfo.size, 0):
                                raise ArchiveSecurityError(
                                    f"TAR entry {check.normalized_path!r} exceeded declared size ({tarinfo.size})."
                                )
                            if total_bytes_extracted > limits.max_total_uncompressed_bytes:
                                raise ArchiveSecurityError(
                                    f"Total extracted size exceeded max_total_uncompressed_bytes ({limits.max_total_uncompressed_bytes})."
                                )
                            if archive_file_size > 0 and (total_bytes_extracted / archive_file_size) > limits.max_compression_ratio:
                                raise ArchiveSecurityError(
                                    f"TAR extraction exceeded max_compression_ratio ({limits.max_compression_ratio}) during streaming."
                                )

                            _write_all(fd, chunk)
                    finally:
                        try:
                            src.close()
                        except _TAR_PARSE_ERRORS:
                            pass

                    if entry_bytes_written != tarinfo.size:
                        raise ArchiveError(
                            f"TAR entry {check.normalized_path!r} ended prematurely ({entry_bytes_written} of {tarinfo.size} bytes)."
                        )
                    os.fsync(fd)
                finally:
                    os.close(fd)

                extracted_files.append(check.normalized_path)
    except _StreamLimitExceeded as exc:
        raise ArchiveSecurityError(str(exc)) from exc
    except _TAR_PARSE_ERRORS as exc:
        raise ArchiveError(f"Corrupt TAR archive during extraction: {exc}") from exc
    finally:
        if tf is not None:
            try:
                tf.close()
            except _TAR_PARSE_ERRORS:
                pass
        if decompressor is not None:
            try:
                decompressor.close()
            except _TAR_PARSE_ERRORS:
                pass

    return extracted_files, total_bytes_extracted


class ArchiveExtractor:
    """Manual bounded archive extractor requiring single-use EXTRACT ARCHIVE approval."""

    def __init__(
        self,
        *,
        approval_manager: SingleUseApprovalManager | None = None,
        limits: ArchiveLimits | None = None,
    ) -> None:
        self._approval_manager = approval_manager or SingleUseApprovalManager()
        self._limits = limits or ArchiveLimits()

    @property
    def approval_manager(self) -> SingleUseApprovalManager:
        return self._approval_manager

    def preview_extraction(
        self,
        archive_path: str | os.PathLike[str],
        dest_dir: str | os.PathLike[str],
        *,
        limits: ArchiveLimits | None = None,
        allowed_root: str | os.PathLike[str] | None = None,
    ) -> ExtractionPreview:
        return preview_extraction(
            archive_path,
            dest_dir,
            limits=limits or self._limits,
            allowed_root=allowed_root,
        )

    def extract_archive(
        self,
        archive_path: str | os.PathLike[str],
        dest_dir: str | os.PathLike[str],
        *,
        limits: ArchiveLimits | None = None,
        allowed_root: str | os.PathLike[str] | None = None,
        approve_token: TokenApproveFn | None = None,
        cancel_event: threading.Event | None = None,
        preview: ExtractionPreview | None = None,
        approval_request: ApprovalTokenRequest | None = None,
    ) -> ExtractionResult:
        effective_limits = limits or self._limits

        if cancel_event is not None and cancel_event.is_set():
            return ExtractionResult(
                ok=False,
                archive_path=str(archive_path),
                destination_dir=str(dest_dir),
                staging_dir="",
                extracted_files=(),
                total_bytes_extracted=0,
                message="Archive extraction cancelled before start.",
                cancelled=True,
                error_code="cancelled",
            )

        if preview is None:
            try:
                preview = preview_extraction(
                    archive_path,
                    dest_dir,
                    limits=effective_limits,
                    allowed_root=allowed_root,
                )
            except ArchiveSecurityError as exc:
                return ExtractionResult(
                    ok=False,
                    archive_path=str(archive_path),
                    destination_dir=str(dest_dir),
                    staging_dir="",
                    extracted_files=(),
                    total_bytes_extracted=0,
                    message=sanitize_untrusted_text(str(exc), max_chars=400),
                    cancelled=False,
                    error_code="archive_security_error",
                )
            except (ArchiveError, DownloadPathError) as exc:
                return ExtractionResult(
                    ok=False,
                    archive_path=str(archive_path),
                    destination_dir=str(dest_dir),
                    staging_dir="",
                    extracted_files=(),
                    total_bytes_extracted=0,
                    message=sanitize_untrusted_text(str(exc), max_chars=400),
                    cancelled=False,
                    error_code="archive_error",
                )

            params = _extraction_params(
                archive_path=preview.archive_path,
                archive_sha256=preview.archive_sha256,
                dest_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                entry_count=preview.report.entry_count,
                total_uncompressed_bytes=preview.report.total_uncompressed_bytes,
            )
        else:
            # Verify passed preview was not tampered with and matches current archive/dest.
            preview_params = _extraction_params(
                archive_path=preview.archive_path,
                archive_sha256=preview.archive_sha256,
                dest_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                entry_count=preview.report.entry_count,
                total_uncompressed_bytes=preview.report.total_uncompressed_bytes,
            )
            if compute_approval_digest(ApprovalAction.EXTRACT_ARCHIVE, preview_params) != preview.approval_digest:
                raise ApprovalError("Extraction preview approval digest does not match preview metadata.")

            try:
                cur_dest = validate_destination_dir(dest_dir, allowed_root=allowed_root, must_exist=True)
                cur_archive, _ = verify_archive_file_path(archive_path, allowed_root=allowed_root)
                cur_sha = compute_file_sha256(
                    cur_archive,
                    chunk_size=effective_limits.chunk_size_bytes,
                    allowed_root=allowed_root,
                )
            except (DownloadError, OSError) as exc:
                raise ApprovalError(f"Extraction target verification failed against preview: {exc}") from exc

            params = _extraction_params(
                archive_path=str(cur_archive),
                archive_sha256=cur_sha,
                dest_dir=str(cur_dest),
                staging_dir=preview.staging_dir,
                entry_count=preview.report.entry_count,
                total_uncompressed_bytes=preview.report.total_uncompressed_bytes,
            )

        req = approval_request or self._approval_manager.create_request(
            ApprovalAction.EXTRACT_ARCHIVE,
            preview.archive_path,
            params,
            _format_preview_text(preview),
        )

        approved = self._approval_manager.authorize(
            req,
            approve_token,
            expected_digest=preview.approval_digest,
            expected_action=ApprovalAction.EXTRACT_ARCHIVE,
            params=params,
        )
        if not approved:
            return ExtractionResult(
                ok=False,
                archive_path=preview.archive_path,
                destination_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                extracted_files=(),
                total_bytes_extracted=0,
                message="Archive extraction cancelled or approval denied.",
                cancelled=True,
                error_code="cancelled",
            )

        if cancel_event is not None and cancel_event.is_set():
            return ExtractionResult(
                ok=False,
                archive_path=preview.archive_path,
                destination_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                extracted_files=(),
                total_bytes_extracted=0,
                message="Archive extraction cancelled.",
                cancelled=True,
                error_code="cancelled",
            )

        # Re-verify archive SHA-256 and destination directory immediately before creating staging_dir.
        staging_path = Path(preview.staging_dir)
        staging_created = False
        staging_dev_ino: tuple[int, int] | None = None

        try:
            dest_resolved = validate_destination_dir(dest_dir, allowed_root=allowed_root, must_exist=True)
            if str(dest_resolved) != preview.destination_dir:
                raise ArchiveSecurityError("Destination directory changed after approval.")

            archive_resolved, archive_file_size = verify_archive_file_path(archive_path, allowed_root=allowed_root)
            if str(archive_resolved) != preview.archive_path:
                raise ArchiveSecurityError("Archive path changed after approval.")

            reverified_sha = compute_file_sha256(
                archive_resolved,
                cancel_event=cancel_event,
                chunk_size=effective_limits.chunk_size_bytes,
                allowed_root=allowed_root,
            )
            if reverified_sha != preview.archive_sha256:
                raise ArchiveSecurityError("Archive SHA-256 changed after approval; aborting extraction.")

            archive_format, supported = detect_archive_format(archive_resolved)
            if not supported:
                raise ArchiveError(f"Unsupported archive format: {archive_format}.")

            verify_parent_chain_safe(staging_path)
            if staging_path.parent != dest_resolved:
                raise ArchiveSecurityError("Staging directory must reside directly inside destination directory.")
            if is_reparse_point(staging_path) or staging_path.exists():
                raise ArchiveSecurityError("Staging directory already exists or is a reparse point.")

            staging_path.mkdir(mode=0o700, exist_ok=False)
            staging_created = True
            staging_dev_ino = get_dev_ino(staging_path)
            staging_resolved = staging_path.resolve(strict=True)

            if archive_format == "zip":
                extracted_files, total_bytes_extracted = _extract_zip_manual(
                    archive_resolved,
                    staging_resolved,
                    effective_limits,
                    cancel_event,
                )
            else:
                extracted_files, total_bytes_extracted = _extract_tar_manual(
                    archive_resolved,
                    archive_format,
                    archive_file_size,
                    staging_resolved,
                    effective_limits,
                    cancel_event,
                )

            verify_staging_tree_post_extract(
                staging_resolved,
                dest_resolved,
                expected_files=len(extracted_files),
                expected_bytes=total_bytes_extracted,
            )

            return ExtractionResult(
                ok=True,
                archive_path=preview.archive_path,
                destination_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                extracted_files=tuple(extracted_files),
                total_bytes_extracted=total_bytes_extracted,
                message=(
                    f"Extracted {len(extracted_files)} file(s) ({total_bytes_extracted} bytes) "
                    f"into staging directory {staging_path.name}."
                ),
                cancelled=False,
                error_code="",
            )
        except _ExtractionCancelled as exc:
            if staging_created and staging_dev_ino is not None:
                _cleanup_owned_staging_dir(staging_path, staging_dev_ino)
            return ExtractionResult(
                ok=False,
                archive_path=preview.archive_path,
                destination_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                extracted_files=(),
                total_bytes_extracted=0,
                message=str(exc),
                cancelled=True,
                error_code="cancelled",
            )
        except ArchiveSecurityError as exc:
            if staging_created and staging_dev_ino is not None:
                _cleanup_owned_staging_dir(staging_path, staging_dev_ino)
            return ExtractionResult(
                ok=False,
                archive_path=preview.archive_path,
                destination_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                extracted_files=(),
                total_bytes_extracted=0,
                message=sanitize_untrusted_text(str(exc), max_chars=400),
                cancelled=False,
                error_code="archive_security_error",
            )
        except (ArchiveError, DownloadPathError, DownloadError, OSError) as exc:
            if staging_created and staging_dev_ino is not None:
                _cleanup_owned_staging_dir(staging_path, staging_dev_ino)
            is_cancelled = cancel_event is not None and cancel_event.is_set()
            return ExtractionResult(
                ok=False,
                archive_path=preview.archive_path,
                destination_dir=preview.destination_dir,
                staging_dir=preview.staging_dir,
                extracted_files=(),
                total_bytes_extracted=0,
                message=sanitize_untrusted_text(str(exc), max_chars=400),
                cancelled=is_cancelled,
                error_code="cancelled" if is_cancelled else "archive_error",
            )
        except BaseException:
            if staging_created and staging_dev_ino is not None:
                _cleanup_owned_staging_dir(staging_path, staging_dev_ino)
            raise


def extract_archive(
    archive_path: str | os.PathLike[str],
    dest_dir: str | os.PathLike[str],
    *,
    limits: ArchiveLimits | None = None,
    allowed_root: str | os.PathLike[str] | None = None,
    approve_token: TokenApproveFn | None = None,
    cancel_event: threading.Event | None = None,
    preview: ExtractionPreview | None = None,
    approval_manager: SingleUseApprovalManager | None = None,
    approval_request: ApprovalTokenRequest | None = None,
) -> ExtractionResult:
    """Convenience wrapper executing ArchiveExtractor.extract_archive."""
    extractor = ArchiveExtractor(approval_manager=approval_manager, limits=limits)
    return extractor.extract_archive(
        archive_path,
        dest_dir,
        limits=limits,
        allowed_root=allowed_root,
        approve_token=approve_token,
        cancel_event=cancel_event,
        preview=preview,
        approval_request=approval_request,
    )

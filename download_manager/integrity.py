"""Incremental SHA-256 calculation and checksum-trust reporting for Phase 8."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import threading
from pathlib import Path

from engineering.path_guard import is_reparse_point
from download_manager.models import (
    ChecksumTrustLevel,
    ChecksumVerification,
    DownloadError,
    DownloadPathError,
)
from download_manager.path_guard import (
    _anchor_uncollapsed_path,
    validate_destination_dir,
    verify_parent_chain_safe,
)


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def normalize_sha256(digest: str) -> str:
    """Validate and lowercase a 64-character hexadecimal SHA-256 digest."""
    if not isinstance(digest, str):
        raise DownloadError("SHA-256 digest must be a 64-character hexadecimal string.")
    cleaned = digest.strip()
    if not _SHA256_RE.fullmatch(cleaned):
        raise DownloadError("SHA-256 digest must be an exact 64-character hexadecimal string.")
    return cleaned.lower()


class StreamingSha256:
    """Incremental SHA-256 wrapper for streaming downloads and file verification."""

    def __init__(self) -> None:
        self._hasher = hashlib.sha256()
        self._bytes_hashed = 0

    @property
    def bytes_hashed(self) -> int:
        return self._bytes_hashed

    def update(self, chunk: bytes | bytearray | memoryview) -> None:
        if not chunk:
            return
        self._hasher.update(chunk)
        self._bytes_hashed += len(chunk)

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


def compute_file_sha256(
    path: str | os.PathLike[str],
    *,
    cancel_event: threading.Event | None = None,
    chunk_size: int = 64 * 1024,
    allowed_root: str | os.PathLike[str] | None = None,
) -> str:
    """Compute SHA-256 of an existing regular file in bounded chunks with reparse checks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive.")
    if not isinstance(path, (str, os.PathLike)):
        raise DownloadPathError("File path must be a string or path-like object.")

    raw_str = os.fspath(path)
    if not isinstance(raw_str, str) or not raw_str.strip():
        raise DownloadPathError("File path must not be empty.")

    if allowed_root is not None:
        root_path = validate_destination_dir(allowed_root, must_exist=True)
        candidate = _anchor_uncollapsed_path(raw_str, base_dir=root_path)
        lexical = Path(os.path.abspath(candidate))
        try:
            lexical.relative_to(root_path)
        except ValueError as exc:
            raise DownloadPathError("File path escapes the authorized root directory.") from exc
        file_path = lexical
    else:
        candidate = _anchor_uncollapsed_path(raw_str)
        file_path = Path(os.path.abspath(candidate))

    verify_parent_chain_safe(candidate)
    if is_reparse_point(file_path):
        raise DownloadPathError(f"Refusing to hash symlink, junction, or reparse point: {file_path}")

    try:
        st = os.lstat(file_path)
    except OSError as exc:
        raise DownloadPathError(f"Cannot stat file for SHA-256 verification: {exc}") from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DownloadPathError(f"Target path is not a regular file: {file_path}")

    hasher = StreamingSha256()
    try:
        with open(file_path, "rb") as handle:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise DownloadError("SHA-256 verification cancelled.")
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError as exc:
        raise DownloadPathError(f"Failed reading file for SHA-256 verification: {exc}") from exc

    if cancel_event is not None and cancel_event.is_set():
        raise DownloadError("SHA-256 verification cancelled.")
    return hasher.hexdigest()


def verify_checksum(
    actual_sha256: str,
    expected_sha256: str | None = None,
) -> ChecksumVerification:
    """Compare calculated SHA-256 against optional expected SHA-256 with honest trust reporting."""
    actual = normalize_sha256(actual_sha256)
    if expected_sha256 is None:
        return ChecksumVerification(
            sha256=actual,
            expected_sha256=None,
            trust_level=ChecksumTrustLevel.CALCULATED_LOCAL_ONLY,
            matched=None,
            note=(
                "SHA-256 calculated locally from downloaded bytes; NOT independently "
                "verified against a trusted publisher checksum or signature."
            ),
        )

    expected = normalize_sha256(expected_sha256)
    if actual == expected:
        return ChecksumVerification(
            sha256=actual,
            expected_sha256=expected,
            trust_level=ChecksumTrustLevel.INDEPENDENT_VERIFIED,
            matched=True,
            note=(
                "Matches user-supplied SHA-256 (checksum match only; not a "
                "cryptographic publisher signature)."
            ),
        )

    return ChecksumVerification(
        sha256=actual,
        expected_sha256=expected,
        trust_level=ChecksumTrustLevel.INDEPENDENT_MISMATCH,
        matched=False,
        note=f"SHA-256 mismatch: expected {expected}, calculated {actual}.",
    )

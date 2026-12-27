"""Bounded, thread-safe, secret-redacted download history store."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from engineering.path_guard import is_reparse_point
from download_manager.models import (
    ChecksumTrustLevel,
    ChecksumVerification,
    DownloadLimits,
    DownloadPathError,
    DownloadRecord,
    DownloadStatus,
    redact_url_for_display,
    sanitize_untrusted_text,
)


def _sanitize_record(entry: DownloadRecord) -> DownloadRecord:
    cv = entry.checksum_verification
    safe_cv = ChecksumVerification(
        sha256=sanitize_untrusted_text(cv.sha256, max_chars=128),
        expected_sha256=(
            sanitize_untrusted_text(cv.expected_sha256, max_chars=128)
            if cv.expected_sha256 is not None
            else None
        ),
        trust_level=cv.trust_level,
        matched=cv.matched,
        note=sanitize_untrusted_text(cv.note, max_chars=240),
    )
    return DownloadRecord(
        download_id=sanitize_untrusted_text(entry.download_id, max_chars=64),
        original_url=redact_url_for_display(entry.original_url),
        final_url=redact_url_for_display(entry.final_url),
        sanitized_filename=sanitize_untrusted_text(entry.sanitized_filename, max_chars=255),
        destination_path=sanitize_untrusted_text(entry.destination_path, max_chars=512),
        bytes_written=max(0, int(entry.bytes_written)),
        sha256=sanitize_untrusted_text(entry.sha256, max_chars=128),
        http_status=int(entry.http_status),
        content_type=sanitize_untrusted_text(entry.content_type, max_chars=128),
        status=entry.status,
        checksum_verification=safe_cv,
        executable_warning=sanitize_untrusted_text(entry.executable_warning, max_chars=240),
        created_at=sanitize_untrusted_text(entry.created_at, max_chars=64),
        error=sanitize_untrusted_text(entry.error, max_chars=240),
    )


def _record_to_dict(entry: DownloadRecord) -> dict[str, Any]:
    return {
        "download_id": entry.download_id,
        "original_url": entry.original_url,
        "final_url": entry.final_url,
        "sanitized_filename": entry.sanitized_filename,
        "destination_path": entry.destination_path,
        "bytes_written": entry.bytes_written,
        "sha256": entry.sha256,
        "http_status": entry.http_status,
        "content_type": entry.content_type,
        "status": entry.status.value,
        "checksum_verification": {
            "sha256": entry.checksum_verification.sha256,
            "expected_sha256": entry.checksum_verification.expected_sha256,
            "trust_level": entry.checksum_verification.trust_level.value,
            "matched": entry.checksum_verification.matched,
            "note": entry.checksum_verification.note,
        },
        "executable_warning": entry.executable_warning,
        "created_at": entry.created_at,
        "error": entry.error,
    }


def _dict_to_record(raw: dict[str, Any]) -> DownloadRecord:
    cv_raw = raw["checksum_verification"]
    cv = ChecksumVerification(
        sha256=str(cv_raw.get("sha256", "")),
        expected_sha256=cv_raw.get("expected_sha256"),
        trust_level=ChecksumTrustLevel(str(cv_raw["trust_level"])),
        matched=cv_raw.get("matched"),
        note=str(cv_raw.get("note", "")),
    )
    record = DownloadRecord(
        download_id=str(raw["download_id"]),
        original_url=str(raw.get("original_url", "")),
        final_url=str(raw.get("final_url", "")),
        sanitized_filename=str(raw.get("sanitized_filename", "")),
        destination_path=str(raw.get("destination_path", "")),
        bytes_written=int(raw.get("bytes_written", 0)),
        sha256=str(raw.get("sha256", "")),
        http_status=int(raw.get("http_status", 0)),
        content_type=str(raw.get("content_type", "")),
        status=DownloadStatus(str(raw["status"])),
        checksum_verification=cv,
        executable_warning=str(raw.get("executable_warning", "")),
        created_at=str(raw.get("created_at", "")),
        error=str(raw.get("error", "")),
    )
    return _sanitize_record(record)


class DownloadStore:
    """Thread-safe bounded store of download metadata (in-memory by default)."""

    def __init__(
        self,
        store_path: str | os.PathLike[str] | None = None,
        *,
        max_entries: int = DownloadLimits.max_history_entries,
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive.")
        self._max_entries = int(max_entries)
        self._lock = threading.RLock()
        self._records: dict[str, DownloadRecord] = {}
        self._store_path: Path | None = Path(store_path) if store_path is not None else None

        if self._store_path is not None:
            self._load_from_disk()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def store_path(self) -> Path | None:
        return self._store_path

    def _load_from_disk(self) -> None:
        if self._store_path is None:
            return
        if is_reparse_point(self._store_path):
            raise DownloadPathError(f"Download store path is a symlink or reparse point: {self._store_path}")
        if not self._store_path.exists():
            return
        try:
            raw_text = self._store_path.read_text(encoding="utf-8")
            payload = json.loads(raw_text)
        except (OSError, ValueError) as exc:
            raise DownloadPathError(f"Failed to load download store {self._store_path}: {exc}") from exc

        entries = payload.get("entries", []) if isinstance(payload, dict) else []
        if not isinstance(entries, list):
            return
        for item in entries[-self._max_entries :]:
            if not isinstance(item, dict):
                continue
            try:
                rec = _dict_to_record(item)
            except (KeyError, TypeError, ValueError):
                continue
            if rec.download_id:
                self._records[rec.download_id] = rec

    def _save_to_disk(self) -> None:
        if self._store_path is None:
            return
        parent = self._store_path.parent
        if is_reparse_point(parent) or is_reparse_point(self._store_path):
            raise DownloadPathError(f"Download store path involves a symlink or reparse point: {self._store_path}")
        parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "max_entries": self._max_entries,
            "entries": [_record_to_dict(r) for r in self._records.values()],
        }
        data = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

        fd, tmp_name = tempfile.mkstemp(prefix=".dl-store-", suffix=".tmp", dir=str(parent))
        tmp_path = Path(tmp_name)
        try:
            try:
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, self._store_path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def record(self, entry: DownloadRecord) -> DownloadRecord:
        """Sanitize, store, and bound a DownloadRecord; return the stored sanitized record."""
        if not isinstance(entry, DownloadRecord):
            raise TypeError("entry must be a DownloadRecord.")
        sanitized = _sanitize_record(entry)
        with self._lock:
            if sanitized.download_id in self._records:
                self._records.pop(sanitized.download_id)
            self._records[sanitized.download_id] = sanitized
            while len(self._records) > self._max_entries:
                oldest_key = next(iter(self._records))
                self._records.pop(oldest_key, None)
            self._save_to_disk()
            return sanitized

    def get(self, download_id: str) -> DownloadRecord | None:
        if not isinstance(download_id, str) or not download_id:
            return None
        with self._lock:
            return self._records.get(download_id)

    def list_recent(self, limit: int = 20) -> list[DownloadRecord]:
        eff_limit = max(0, int(limit))
        if eff_limit == 0:
            return []
        with self._lock:
            items = list(self._records.values())
            return list(reversed(items[-eff_limit:]))

    def count(self) -> int:
        with self._lock:
            return len(self._records)

    def __len__(self) -> int:
        return self.count()

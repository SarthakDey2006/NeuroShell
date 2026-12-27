"""Safe bounded HTTPS download orchestrator integrating validation, pinning, approvals, and atomic writes."""

from __future__ import annotations

import os
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from download_manager.approval import (
    ApprovalTokenRequest,
    SingleUseApprovalManager,
    TokenApproveFn,
    compute_approval_digest,
)
from download_manager.download_store import DownloadStore
from download_manager.filename_policy import (
    choose_safe_filename,
    classify_executable_extension,
    validate_user_filename,
)
from download_manager.integrity import (
    StreamingSha256,
    compute_file_sha256,
    normalize_sha256,
    verify_checksum,
)
from download_manager.models import (
    ApprovalAction,
    ApprovalError,
    ChecksumTrustLevel,
    ChecksumVerification,
    DownloadError,
    DownloadLimits,
    DownloadPathError,
    DownloadPreview,
    DownloadRecord,
    DownloadResult,
    DownloadSizeError,
    DownloadStatus,
    HttpResponseHead,
    ProgressEvent,
    SSRFBlockedError,
    TransportError,
    UrlValidationError,
    redact_url_for_display,
    sanitize_untrusted_text,
    utc_now_iso,
)
from download_manager.network_transport import DownloadCancelledError, PinnedHttpTransport
from download_manager.path_guard import (
    atomic_finalize_temp_file,
    cleanup_owned_temp_file,
    create_controlled_temp_file,
    get_dev_ino,
    get_fd_dev_ino,
    resolve_download_target,
    validate_destination_dir,
)
from download_manager.url_validator import validate_url


ProgressCallback = Callable[[ProgressEvent], None]


def _build_approval_params(
    *,
    normalized_url: str,
    final_url_redacted: str,
    target_path: str,
    sanitized_filename: str,
    expected_sha256: str | None,
    allow_overwrite: bool,
) -> dict[str, Any]:
    return {
        "normalized_url": normalized_url,
        "final_url": final_url_redacted,
        "target_path": target_path,
        "sanitized_filename": sanitized_filename,
        "expected_sha256": expected_sha256,
        "allow_overwrite": bool(allow_overwrite),
    }


def _not_available_verification(expected_sha256: str | None, note: str) -> ChecksumVerification:
    return ChecksumVerification(
        sha256="",
        expected_sha256=expected_sha256,
        trust_level=ChecksumTrustLevel.NOT_AVAILABLE,
        matched=None,
        note=sanitize_untrusted_text(note, max_chars=240),
    )


class DownloadManager:
    """Orchestrates safe read-only preview, approved bounded downloads, verification, and status."""

    def __init__(
        self,
        transport: PinnedHttpTransport | None = None,
        store: DownloadStore | None = None,
        limits: DownloadLimits | None = None,
        approval_manager: SingleUseApprovalManager | None = None,
    ) -> None:
        self.limits = limits if limits is not None else DownloadLimits()
        self.transport = transport if transport is not None else PinnedHttpTransport()
        self.store = store if store is not None else DownloadStore(max_entries=self.limits.max_history_entries)
        self.approval_manager = approval_manager if approval_manager is not None else SingleUseApprovalManager()
        self._semaphore = threading.BoundedSemaphore(self.limits.max_concurrent_downloads)

    @staticmethod
    def format_preview_text(preview: DownloadPreview) -> str:
        size_str = (
            f"{preview.content_length} bytes"
            if preview.content_length is not None
            else "unknown (no Content-Length)"
        )
        lines = [
            f"URL: {preview.original_url}",
            f"Final URL: {preview.final_url}",
            f"Resolved IPs: {', '.join(preview.resolved_ips) if preview.resolved_ips else 'none'}",
            f"Target: {preview.target_path}",
            f"HTTP Status: {preview.http_status}",
            f"Declared Size: {size_str}",
            f"Content-Type: {preview.content_type or 'unknown'}",
            f"Expected SHA-256: {preview.expected_sha256 or 'none (local calculation only)'}",
            f"Approval Digest: {preview.approval_digest}",
        ]
        if preview.executable_warning:
            lines.append(f"Warning: {preview.executable_warning}")
        return "\n".join(lines)

    def preview_download(
        self,
        url: str,
        dest_dir: str | os.PathLike[str],
        *,
        filename: str | None = None,
        expected_sha256: str | None = None,
        allowed_root: str | os.PathLike[str] | None = None,
        allow_overwrite: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> DownloadPreview:
        """Perform read-only URL/DNS/path validation and HEAD preview with zero disk writes."""
        norm_expected = normalize_sha256(expected_sha256) if expected_sha256 is not None else None
        validated_url = validate_url(url, max_url_length=self.limits.max_url_length)
        validated_dest = validate_destination_dir(dest_dir, allowed_root=allowed_root, must_exist=True)
        if filename is not None:
            validate_user_filename(filename)

        head, pinned = self.transport.preview_head(
            validated_url.normalized_url,
            limits=self.limits,
            cancel_event=cancel_event,
        )

        safe_name = choose_safe_filename(
            head.final_url,
            content_disposition=head.content_disposition,
            user_filename=filename,
        )
        target_path = resolve_download_target(
            validated_dest,
            safe_name,
            allow_overwrite=allow_overwrite,
            allowed_root=allowed_root,
        )
        executable_warning = classify_executable_extension(safe_name) or ""
        final_url_redacted = redact_url_for_display(head.final_url)

        approval_params = _build_approval_params(
            normalized_url=validated_url.normalized_url,
            final_url_redacted=final_url_redacted,
            target_path=str(target_path),
            sanitized_filename=safe_name,
            expected_sha256=norm_expected,
            allow_overwrite=allow_overwrite,
        )
        approval_digest = compute_approval_digest(ApprovalAction.DOWNLOAD_FILE, approval_params)

        return DownloadPreview(
            original_url=redact_url_for_display(url),
            final_url=final_url_redacted,
            redirect_chain=tuple(redact_url_for_display(hop) for hop in head.redirect_chain),
            resolved_ips=tuple(addr[4] for addr in pinned.addresses),
            sanitized_filename=safe_name,
            destination_dir=str(validated_dest),
            target_path=str(target_path),
            http_status=head.status_code,
            content_length=head.content_length,
            content_type=sanitize_untrusted_text(head.content_type, max_chars=128),
            expected_sha256=norm_expected,
            executable_warning=executable_warning,
            approval_digest=approval_digest,
        )

    def create_approval_request(
        self,
        url: str,
        preview: DownloadPreview,
        *,
        allow_overwrite: bool = False,
    ) -> ApprovalTokenRequest:
        """Create a single-use approval request bound to an inspected DownloadPreview."""
        validated_url = validate_url(url, max_url_length=self.limits.max_url_length)
        approval_params = _build_approval_params(
            normalized_url=validated_url.normalized_url,
            final_url_redacted=preview.final_url,
            target_path=preview.target_path,
            sanitized_filename=preview.sanitized_filename,
            expected_sha256=preview.expected_sha256,
            allow_overwrite=allow_overwrite,
        )
        return self.approval_manager.create_request(
            ApprovalAction.DOWNLOAD_FILE,
            preview.target_path,
            approval_params,
            self.format_preview_text(preview),
        )

    def download_file(
        self,
        url: str,
        dest_dir: str | os.PathLike[str],
        *,
        filename: str | None = None,
        expected_sha256: str | None = None,
        allowed_root: str | os.PathLike[str] | None = None,
        allow_overwrite: bool = False,
        approve_token: TokenApproveFn | None = None,
        approval_request: ApprovalTokenRequest | None = None,
        preview: DownloadPreview | None = None,
        progress_cb: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> DownloadResult:
        """Validate, obtain single-use approval, stream into owned temp file, verify, and finalize."""
        download_id = uuid.uuid4().hex[:16]
        norm_expected: str | None = None
        safe_url_display = redact_url_for_display(url)
        created_at = utc_now_iso()

        def _record_failure(
            *,
            status: DownloadStatus,
            error_code: str,
            message: str,
            final_url: str = "",
            sanitized_filename: str = "",
            target_path: str = "",
            bytes_written: int = 0,
            http_status: int = 0,
            content_type: str = "",
            executable_warning: str = "",
            verification: ChecksumVerification | None = None,
            cancelled: bool = False,
        ) -> DownloadResult:
            cv = verification if verification is not None else _not_available_verification(norm_expected, message)
            rec = self.store.record(
                DownloadRecord(
                    download_id=download_id,
                    original_url=safe_url_display,
                    final_url=final_url or safe_url_display,
                    sanitized_filename=sanitized_filename,
                    destination_path=target_path,
                    bytes_written=bytes_written,
                    sha256=cv.sha256,
                    http_status=http_status,
                    content_type=content_type,
                    status=status,
                    checksum_verification=cv,
                    executable_warning=executable_warning,
                    created_at=created_at,
                    error=message,
                )
            )
            return DownloadResult(
                ok=False,
                record=rec,
                message=sanitize_untrusted_text(message, max_chars=240),
                cancelled=cancelled,
                error_code=error_code,
            )

        try:
            if expected_sha256 is not None:
                norm_expected = normalize_sha256(expected_sha256)

            validated_url = validate_url(url, max_url_length=self.limits.max_url_length)
            validated_dest = validate_destination_dir(
                dest_dir, allowed_root=allowed_root, must_exist=True
            )
            if filename is not None:
                validate_user_filename(filename)

            if preview is None:
                current_preview = self.preview_download(
                    url,
                    validated_dest,
                    filename=filename,
                    expected_sha256=norm_expected,
                    allowed_root=allowed_root,
                    allow_overwrite=allow_overwrite,
                    cancel_event=cancel_event,
                )
            else:
                # Re-validate destination/target/expected checksum even when caller supplied preview.
                expected_name = filename if filename is not None else preview.sanitized_filename
                validated_target = resolve_download_target(
                    validated_dest,
                    expected_name,
                    allow_overwrite=allow_overwrite,
                    allowed_root=allowed_root,
                )
                recomputed_params = _build_approval_params(
                    normalized_url=validated_url.normalized_url,
                    final_url_redacted=preview.final_url,
                    target_path=str(validated_target),
                    sanitized_filename=validated_target.name,
                    expected_sha256=norm_expected,
                    allow_overwrite=allow_overwrite,
                )
                recomputed_digest = compute_approval_digest(
                    ApprovalAction.DOWNLOAD_FILE, recomputed_params
                )
                if recomputed_digest != preview.approval_digest:
                    raise ApprovalError(
                        "Download parameters changed since preview; approval invalidated."
                    )
                current_preview = preview

        except ApprovalError:
            raise
        except DownloadCancelledError as exc:
            return _record_failure(
                status=DownloadStatus.CANCELLED,
                error_code="cancelled",
                message=str(exc),
                cancelled=True,
            )
        except SSRFBlockedError as exc:
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="ssrf_blocked",
                message=str(exc),
            )
        except UrlValidationError as exc:
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="url_invalid",
                message=str(exc),
            )
        except DownloadSizeError as exc:
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="size_limit_exceeded",
                message=str(exc),
            )
        except DownloadPathError as exc:
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="path_error",
                message=str(exc),
            )
        except TransportError as exc:
            err_code = "http_error" if getattr(exc, "status_code", None) is not None else "transport_error"
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code=err_code,
                message=str(exc),
                http_status=int(getattr(exc, "status_code", 0) or 0),
            )
        except DownloadError as exc:
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="download_error",
                message=str(exc),
            )

        approval_params = _build_approval_params(
            normalized_url=validated_url.normalized_url,
            final_url_redacted=current_preview.final_url,
            target_path=current_preview.target_path,
            sanitized_filename=current_preview.sanitized_filename,
            expected_sha256=norm_expected,
            allow_overwrite=allow_overwrite,
        )
        req = (
            approval_request
            if approval_request is not None
            else self.approval_manager.create_request(
                ApprovalAction.DOWNLOAD_FILE,
                current_preview.target_path,
                approval_params,
                self.format_preview_text(current_preview),
            )
        )

        # Single-use approval verification (ApprovalError propagates on replay/tamper/expiry).
        approved = self.approval_manager.authorize(
            req,
            approve_token,
            expected_digest=current_preview.approval_digest,
            expected_action=ApprovalAction.DOWNLOAD_FILE,
            params=approval_params,
        )
        if not approved:
            return _record_failure(
                status=DownloadStatus.REJECTED,
                error_code="cancelled",
                message="Download rejected or cancelled at approval prompt.",
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                http_status=current_preview.http_status,
                content_type=current_preview.content_type,
                executable_warning=current_preview.executable_warning,
                cancelled=True,
            )

        if not self._semaphore.acquire(blocking=False):
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="concurrency_limit",
                message="Another download is already in progress (max_concurrent_downloads reached).",
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
            )

        current_temp: tuple[Path, int, tuple[int, int]] | None = None
        hasher: StreamingSha256 | None = None
        bytes_written = 0
        declared_total: int | None = current_preview.content_length

        def _cleanup_attempt() -> None:
            nonlocal current_temp
            if current_temp is None:
                return
            t_path, t_fd, t_ino = current_temp
            current_temp = None
            if t_fd >= 0:
                try:
                    os.close(t_fd)
                except OSError:
                    pass
            cleanup_owned_temp_file(t_path, t_ino)

        try:
            if cancel_event is not None and cancel_event.is_set():
                raise DownloadCancelledError("Download cancelled before transfer started.")

            validated_dest = validate_destination_dir(
                dest_dir, allowed_root=allowed_root, must_exist=True
            )
            dest_inode = get_dev_ino(validated_dest)
            approved_target = resolve_download_target(
                validated_dest,
                current_preview.sanitized_filename,
                allow_overwrite=allow_overwrite,
                allowed_root=allowed_root,
            )
            if str(approved_target) != current_preview.target_path:
                raise DownloadPathError(
                    "Destination target path changed after preview; aborting download."
                )

            def _on_attempt_start(_attempt: int, head: HttpResponseHead) -> None:
                nonlocal current_temp, hasher, bytes_written, declared_total
                _cleanup_attempt()
                hasher = StreamingSha256()
                bytes_written = 0
                declared_total = head.content_length
                t_path, t_fd = create_controlled_temp_file(
                    validated_dest,
                    expected_dest_inode=dest_inode,
                )
                t_ino = get_fd_dev_ino(t_fd)
                current_temp = (t_path, t_fd, t_ino)

            def _on_chunk(chunk: bytes) -> None:
                nonlocal bytes_written
                if cancel_event is not None and cancel_event.is_set():
                    raise DownloadCancelledError("Download cancelled during transfer.")
                if current_temp is None or hasher is None:
                    raise DownloadError("Internal state error: temp file not initialized.")
                _t_path, t_fd, _t_ino = current_temp
                try:
                    view = memoryview(chunk)
                    while view:
                        written = os.write(t_fd, view)
                        if written <= 0:
                            raise OSError("Short write of 0 bytes to temporary file.")
                        view = view[written:]
                except OSError as exc:
                    raise DownloadPathError(f"Failed writing downloaded data to disk: {exc}") from exc

                hasher.update(chunk)
                bytes_written += len(chunk)
                if progress_cb is not None:
                    pct = (
                        (bytes_written * 100.0 / declared_total)
                        if (declared_total is not None and declared_total > 0)
                        else None
                    )
                    progress_cb(
                        ProgressEvent(
                            bytes_downloaded=bytes_written,
                            total_bytes=declared_total,
                            percent=pct,
                        )
                    )

            head, _pinned, streamed_bytes = self.transport.stream_download(
                validated_url.normalized_url,
                on_chunk=_on_chunk,
                on_attempt_start=_on_attempt_start,
                limits=self.limits,
                cancel_event=cancel_event,
            )

            if cancel_event is not None and cancel_event.is_set():
                raise DownloadCancelledError("Download cancelled before finalization.")

            if current_temp is None or hasher is None:
                raise TransportError("Download stream completed without receiving response state.")

            actual_sha256 = hasher.hexdigest()
            verification = verify_checksum(actual_sha256, expected_sha256=norm_expected)
            final_url_redacted = redact_url_for_display(head.final_url)
            content_type = sanitize_untrusted_text(head.content_type, max_chars=128)
            executable_warning = classify_executable_extension(current_preview.sanitized_filename) or ""

            if verification.trust_level == ChecksumTrustLevel.INDEPENDENT_MISMATCH:
                _cleanup_attempt()
                return _record_failure(
                    status=DownloadStatus.FAILED,
                    error_code="checksum_mismatch",
                    message=verification.note,
                    final_url=final_url_redacted,
                    sanitized_filename=current_preview.sanitized_filename,
                    target_path=str(approved_target),
                    bytes_written=streamed_bytes,
                    http_status=head.status_code,
                    content_type=content_type,
                    executable_warning=executable_warning,
                    verification=verification,
                )

            t_path, t_fd, t_ino = current_temp
            # atomic_finalize_temp_file fsyncs and closes t_fd in its finally block.
            current_temp = (t_path, -1, t_ino)
            final_path = atomic_finalize_temp_file(
                t_path,
                t_ino,
                approved_target,
                dest_inode,
                allow_overwrite=allow_overwrite,
                fd=t_fd,
            )
            current_temp = None

            rec = self.store.record(
                DownloadRecord(
                    download_id=download_id,
                    original_url=safe_url_display,
                    final_url=final_url_redacted,
                    sanitized_filename=current_preview.sanitized_filename,
                    destination_path=str(final_path),
                    bytes_written=streamed_bytes,
                    sha256=actual_sha256,
                    http_status=head.status_code,
                    content_type=content_type,
                    status=DownloadStatus.COMPLETED,
                    checksum_verification=verification,
                    executable_warning=executable_warning,
                    created_at=created_at,
                    error="",
                )
            )
            return DownloadResult(
                ok=True,
                record=rec,
                message=f"Downloaded {rec.sanitized_filename} ({rec.bytes_written} bytes) to {rec.destination_path}.",
            )

        except DownloadCancelledError as exc:
            _cleanup_attempt()
            return _record_failure(
                status=DownloadStatus.CANCELLED,
                error_code="cancelled",
                message=str(exc),
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
                executable_warning=current_preview.executable_warning,
                cancelled=True,
            )
        except SSRFBlockedError as exc:
            _cleanup_attempt()
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="ssrf_blocked",
                message=str(exc),
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
            )
        except UrlValidationError as exc:
            _cleanup_attempt()
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="url_invalid",
                message=str(exc),
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
            )
        except DownloadSizeError as exc:
            _cleanup_attempt()
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="size_limit_exceeded",
                message=str(exc),
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
            )
        except DownloadPathError as exc:
            _cleanup_attempt()
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="path_error",
                message=str(exc),
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
            )
        except TransportError as exc:
            _cleanup_attempt()
            err_code = "http_error" if getattr(exc, "status_code", None) is not None else "transport_error"
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code=err_code,
                message=str(exc),
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
                http_status=int(getattr(exc, "status_code", 0) or 0),
            )
        except DownloadError as exc:
            _cleanup_attempt()
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="download_error",
                message=str(exc),
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
            )
        except OSError as exc:
            _cleanup_attempt()
            return _record_failure(
                status=DownloadStatus.FAILED,
                error_code="io_error",
                message=f"Filesystem error during download: {exc}",
                final_url=current_preview.final_url,
                sanitized_filename=current_preview.sanitized_filename,
                target_path=current_preview.target_path,
                bytes_written=bytes_written,
            )
        finally:
            _cleanup_attempt()
            self._semaphore.release()

    def verify_file(
        self,
        file_path: str | os.PathLike[str],
        expected_sha256: str | None = None,
        *,
        allowed_root: str | os.PathLike[str] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ChecksumVerification:
        """Compute local SHA-256 of an existing file and optionally compare against expected_sha256."""
        norm_expected = normalize_sha256(expected_sha256) if expected_sha256 is not None else None
        actual = compute_file_sha256(
            file_path,
            cancel_event=cancel_event,
            chunk_size=self.limits.chunk_size_bytes,
            allowed_root=allowed_root,
        )
        return verify_checksum(actual, expected_sha256=norm_expected)

    def get_status(
        self,
        download_id: str | None = None,
        *,
        limit: int = 20,
    ) -> DownloadRecord | list[DownloadRecord] | None:
        """Return a specific DownloadRecord by ID or recent bounded download records."""
        if download_id is not None:
            return self.store.get(download_id)
        return self.store.list_recent(limit=limit)

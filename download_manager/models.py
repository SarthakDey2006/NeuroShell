"""Typed models, limits, exceptions, and untrusted-text sanitizers for Phase 8."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from urllib.parse import parse_qsl, quote_plus, urlsplit, urlunsplit

from agent.project_analyzer import redact_secrets


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class DownloadError(RuntimeError):
    """Base exception for all Phase 8 download, archive, and install errors."""


class UrlValidationError(DownloadError):
    """Raised when a URL fails strict HTTPS syntax, scheme, or authority validation."""


class SSRFBlockedError(UrlValidationError):
    """Raised when a URL host resolves to or targets a non-public / blocked IP."""


class TransportError(DownloadError):
    """Raised on pinned TCP/TLS/HTTP transport failures or redirect exhaustion."""


class DownloadSizeError(DownloadError):
    """Raised when declared or streamed download bytes exceed configured limits."""


class ChecksumMismatchError(DownloadError):
    """Raised when a calculated SHA-256 fails to match an expected SHA-256."""


class DownloadPathError(DownloadError):
    """Raised when a filename, destination directory, or target path fails path guards."""


class ArchiveError(DownloadError):
    """Base exception for archive inspection and extraction errors."""


class ArchiveSecurityError(ArchiveError):
    """Raised when an archive contains unsafe entries, bombs, or path escapes."""


class PackageManagerError(DownloadError):
    """Raised when package-manager validation, lookup, or installation fails."""


class ApprovalError(DownloadError):
    """Raised on approval token replay, expiry, or parameter-binding mismatch."""


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class DownloadStatus(str, Enum):
    PREVIEWED = "previewed"
    DOWNLOADING = "downloading"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REJECTED = "rejected"


class ChecksumTrustLevel(str, Enum):
    CALCULATED_LOCAL_ONLY = "calculated_local_only"
    INDEPENDENT_VERIFIED = "independent_verified"
    INDEPENDENT_MISMATCH = "independent_mismatch"
    NOT_AVAILABLE = "not_available"


class ApprovalAction(str, Enum):
    DOWNLOAD_FILE = "DOWNLOAD FILE"
    EXTRACT_ARCHIVE = "EXTRACT ARCHIVE"
    INSTALL_PACKAGE = "INSTALL PACKAGE"


# ---------------------------------------------------------------------------
# Frozen Limits
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DownloadLimits:
    max_download_bytes: int = 1024 * 1024 * 1024  # 1 GiB
    connect_timeout_seconds: float = 15.0
    read_timeout_seconds: float = 30.0
    max_redirects: int = 5
    max_retries: int = 2
    retry_backoff_seconds: float = 0.5
    max_concurrent_downloads: int = 1
    chunk_size_bytes: int = 64 * 1024
    max_history_entries: int = 100
    max_url_length: int = 2048

    def __post_init__(self) -> None:
        if self.max_download_bytes <= 0:
            raise ValueError("max_download_bytes must be positive.")
        if self.connect_timeout_seconds <= 0 or self.read_timeout_seconds <= 0:
            raise ValueError("Timeouts must be positive.")
        if self.max_redirects < 0 or self.max_retries < 0 or self.retry_backoff_seconds < 0:
            raise ValueError("Redirect/retry limits and backoff must be non-negative.")
        if self.max_concurrent_downloads <= 0:
            raise ValueError("max_concurrent_downloads must be positive.")
        if self.chunk_size_bytes <= 0:
            raise ValueError("chunk_size_bytes must be positive.")
        if self.max_history_entries <= 0:
            raise ValueError("max_history_entries must be positive.")
        if self.max_url_length <= 0:
            raise ValueError("max_url_length must be positive.")


@dataclass(frozen=True)
class ArchiveLimits:
    max_entries: int = 10_000
    max_total_uncompressed_bytes: int = 2 * 1024 * 1024 * 1024  # 2 GiB
    max_file_bytes: int = 512 * 1024 * 1024  # 512 MiB
    max_compression_ratio: float = 100.0
    max_path_depth: int = 20
    max_path_length: int = 260
    chunk_size_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        if self.max_entries <= 0:
            raise ValueError("max_entries must be positive.")
        if self.max_total_uncompressed_bytes <= 0 or self.max_file_bytes <= 0:
            raise ValueError("Archive byte limits must be positive.")
        if self.max_compression_ratio <= 0:
            raise ValueError("max_compression_ratio must be positive.")
        if self.max_path_depth <= 0 or self.max_path_length <= 0:
            raise ValueError("Archive path limits must be positive.")
        if self.chunk_size_bytes <= 0:
            raise ValueError("chunk_size_bytes must be positive.")


# ---------------------------------------------------------------------------
# Frozen Records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ValidatedUrl:
    original_url: str
    normalized_url: str
    scheme: str
    ascii_host: str
    display_host: str
    port: int
    path_and_query: str


@dataclass(frozen=True)
class PinnedResolution:
    hostname: str
    port: int
    addresses: tuple[tuple[int, int, int, tuple[Any, ...], str], ...]


@dataclass(frozen=True)
class HttpResponseHead:
    status_code: int
    final_url: str
    headers: dict[str, str]
    content_length: int | None
    content_type: str
    content_disposition: str
    redirect_chain: tuple[str, ...]


@dataclass(frozen=True)
class ChecksumVerification:
    sha256: str
    expected_sha256: str | None
    trust_level: ChecksumTrustLevel
    matched: bool | None
    note: str


@dataclass(frozen=True)
class DownloadPreview:
    original_url: str
    final_url: str
    redirect_chain: tuple[str, ...]
    resolved_ips: tuple[str, ...]
    sanitized_filename: str
    destination_dir: str
    target_path: str
    http_status: int
    content_length: int | None
    content_type: str
    expected_sha256: str | None
    executable_warning: str
    approval_digest: str


@dataclass(frozen=True)
class ProgressEvent:
    bytes_downloaded: int
    total_bytes: int | None
    percent: float | None


@dataclass(frozen=True)
class DownloadRecord:
    download_id: str
    original_url: str
    final_url: str
    sanitized_filename: str
    destination_path: str
    bytes_written: int
    sha256: str
    http_status: int
    content_type: str
    status: DownloadStatus
    checksum_verification: ChecksumVerification
    executable_warning: str
    created_at: str
    error: str = ""


@dataclass(frozen=True)
class DownloadResult:
    ok: bool
    record: DownloadRecord | None
    message: str
    cancelled: bool = False
    error_code: str = ""


@dataclass(frozen=True)
class ArchiveEntryInfo:
    raw_name: str
    normalized_path: str
    entry_type: str
    compressed_size: int
    uncompressed_size: int
    compression_ratio: float | None
    mode: int
    is_encrypted: bool
    issues: tuple[str, ...]


@dataclass(frozen=True)
class ArchiveInspectionReport:
    archive_path: str
    archive_sha256: str
    archive_format: str
    supported: bool
    extraction_eligible: bool
    entry_count: int
    directory_count: int
    file_count: int
    total_compressed_bytes: int
    total_uncompressed_bytes: int
    largest_entry_path: str
    largest_entry_bytes: int
    overall_compression_ratio: float | None
    directory_structure: tuple[str, ...]
    entries: tuple[ArchiveEntryInfo, ...]
    suspicious_reasons: tuple[str, ...]
    limit_violations: tuple[str, ...]


@dataclass(frozen=True)
class ExtractionPreview:
    archive_path: str
    archive_sha256: str
    destination_dir: str
    staging_dir: str
    report: ArchiveInspectionReport
    approval_digest: str


@dataclass(frozen=True)
class ExtractionResult:
    ok: bool
    archive_path: str
    destination_dir: str
    staging_dir: str
    extracted_files: tuple[str, ...]
    total_bytes_extracted: int
    message: str
    cancelled: bool = False
    error_code: str = ""


# ---------------------------------------------------------------------------
# Untrusted Text & URL Sanitization Helpers
# ---------------------------------------------------------------------------

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_BIDI_CHARS_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")

_SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "key",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "auth",
    "signature",
    "sig",
    "sas",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "private_key",
    "credential",
    "x-amz-credential",
    "x-amz-signature",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-credential",
})

_FALLBACK_CRED_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@#?]+@)"
)
_FALLBACK_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)([?&](?:"
    + "|".join(re.escape(k) for k in sorted(_SENSITIVE_QUERY_KEYS))
    + r")=)([^&#\s]*)"
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sanitize_untrusted_text(value: str, max_chars: int = 240) -> str:
    """Strip ANSI escapes, control/bidi chars, redact secrets, normalize spaces, and bound length."""
    if max_chars <= 0:
        return ""
    text = "" if value is None else str(value)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _BIDI_CHARS_RE.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL_CHARS_RE.sub("", text)
    text = " ".join(text.split())
    redacted, _ = redact_secrets(text)
    if len(redacted) > max_chars:
        if max_chars <= 3:
            return redacted[:max_chars]
        return redacted[: max_chars - 3] + "..."
    return redacted


def _strip_controls_preserve_url(text: str) -> str:
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _BIDI_CHARS_RE.sub("", text)
    return _CONTROL_CHARS_RE.sub("", text).strip()


def redact_url_for_display(url: str) -> str:
    """Strip URL credentials, sensitive query parameters, and fragments for safe display/logging."""
    raw = _strip_controls_preserve_url("" if url is None else str(url))
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme
        netloc = parsed.netloc
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[1]
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_parts: list[str] = []
        for k, v in query_pairs:
            if k.casefold() in _SENSITIVE_QUERY_KEYS:
                redacted_parts.append(f"{quote_plus(k)}=[REDACTED]")
            else:
                redacted_parts.append(f"{quote_plus(k)}={quote_plus(v)}")
        new_query = "&".join(redacted_parts)
        rebuilt = urlunsplit((scheme, netloc, parsed.path, new_query, ""))
    except ValueError:
        rebuilt = _FALLBACK_CRED_RE.sub(r"\1", raw)
        rebuilt = _FALLBACK_SENSITIVE_PARAM_RE.sub(r"\1[REDACTED]", rebuilt)
        rebuilt = rebuilt.split("#", 1)[0]

    redacted, _ = redact_secrets(rebuilt)
    return redacted

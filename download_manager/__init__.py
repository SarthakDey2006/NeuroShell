"""Phase 8 Safe Downloads, Archive Extraction, and Package Manager Integration."""

from __future__ import annotations

from download_manager.approval import (
    ApprovalTokenRequest,
    SingleUseApprovalManager,
    TokenApproveFn,
    compute_approval_digest,
)
from download_manager.archive_extractor import (
    ArchiveExtractor,
    preview_extraction,
    verify_staging_tree_post_extract,
)
from download_manager.archive_inspector import (
    SUPPORTED_ARCHIVE_FORMATS,
    detect_archive_format,
    inspect_archive,
    normalize_and_check_entry_name,
    verify_archive_file_path,
)
from download_manager.download_engine import (
    DownloadManager,
    ProgressCallback,
)
from download_manager.download_store import (
    DownloadStore,
)
from download_manager.filename_policy import (
    EXECUTABLE_EXTENSIONS,
    choose_safe_filename,
    classify_executable_extension,
    extract_content_disposition_filename,
    extract_url_filename,
    sanitize_filename,
    validate_user_filename,
)
from download_manager.installation_models import (
    InstallPreview,
    InstallResult,
    InstallScope,
    PackageInfo,
    PackageLimits,
    PackageManagerName,
    PackageManagerStatus,
    PackageSearchResult,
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
    ArchiveEntryInfo,
    ArchiveError,
    ArchiveInspectionReport,
    ArchiveLimits,
    ArchiveSecurityError,
    ChecksumMismatchError,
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
    ExtractionPreview,
    ExtractionResult,
    HttpResponseHead,
    PackageManagerError,
    PinnedResolution,
    ProgressEvent,
    SSRFBlockedError,
    TransportError,
    UrlValidationError,
    ValidatedUrl,
    redact_url_for_display,
    sanitize_untrusted_text,
    utc_now_iso,
)
from download_manager.network_transport import (
    ConnectionFactory,
    DownloadCancelledError,
    PinnedHTTPSConnection,
    PinnedHttpTransport,
)
from download_manager.package_manager import (
    PackageInstallationManager,
    format_install_preview,
    is_installer_file,
)
from download_manager.path_guard import (
    atomic_finalize_temp_file,
    cleanup_owned_temp_file,
    create_controlled_temp_file,
    get_dev_ino,
    get_fd_dev_ino,
    is_protected_or_credential_path,
    resolve_download_target,
    validate_destination_dir,
    verify_parent_chain_safe,
)
from download_manager.platform_adapters import (
    LinuxPackageManagerAdapter,
    PackageManagerAdapter,
    UnsupportedPackageManagerAdapter,
    WindowsWingetAdapter,
    get_package_adapter,
)
from download_manager.url_validator import (
    ResolverFn,
    resolve_and_validate_host,
    validate_ip_address,
    validate_url,
)

__all__ = [
    # models
    "ApprovalAction",
    "ApprovalError",
    "ArchiveEntryInfo",
    "ArchiveError",
    "ArchiveInspectionReport",
    "ArchiveLimits",
    "ArchiveSecurityError",
    "ChecksumMismatchError",
    "ChecksumTrustLevel",
    "ChecksumVerification",
    "DownloadError",
    "DownloadLimits",
    "DownloadPathError",
    "DownloadPreview",
    "DownloadRecord",
    "DownloadResult",
    "DownloadSizeError",
    "DownloadStatus",
    "ExtractionPreview",
    "ExtractionResult",
    "HttpResponseHead",
    "PackageManagerError",
    "PinnedResolution",
    "ProgressEvent",
    "SSRFBlockedError",
    "TransportError",
    "UrlValidationError",
    "ValidatedUrl",
    "redact_url_for_display",
    "sanitize_untrusted_text",
    "utc_now_iso",
    # filename_policy
    "EXECUTABLE_EXTENSIONS",
    "choose_safe_filename",
    "classify_executable_extension",
    "extract_content_disposition_filename",
    "extract_url_filename",
    "sanitize_filename",
    "validate_user_filename",
    # path_guard
    "atomic_finalize_temp_file",
    "cleanup_owned_temp_file",
    "create_controlled_temp_file",
    "get_dev_ino",
    "get_fd_dev_ino",
    "is_protected_or_credential_path",
    "resolve_download_target",
    "validate_destination_dir",
    "verify_parent_chain_safe",
    # integrity
    "StreamingSha256",
    "compute_file_sha256",
    "normalize_sha256",
    "verify_checksum",
    # approval
    "ApprovalTokenRequest",
    "SingleUseApprovalManager",
    "TokenApproveFn",
    "compute_approval_digest",
    # url_validator
    "ResolverFn",
    "resolve_and_validate_host",
    "validate_ip_address",
    "validate_url",
    # network_transport
    "ConnectionFactory",
    "DownloadCancelledError",
    "PinnedHTTPSConnection",
    "PinnedHttpTransport",
    # download_store
    "DownloadStore",
    # download_engine
    "DownloadManager",
    "ProgressCallback",
    # archive_inspector
    "SUPPORTED_ARCHIVE_FORMATS",
    "detect_archive_format",
    "inspect_archive",
    "normalize_and_check_entry_name",
    "verify_archive_file_path",
    # archive_extractor
    "ArchiveExtractor",
    "preview_extraction",
    "verify_staging_tree_post_extract",
    # installation_models
    "InstallPreview",
    "InstallResult",
    "InstallScope",
    "PackageInfo",
    "PackageLimits",
    "PackageManagerName",
    "PackageManagerStatus",
    "PackageSearchResult",
    # package_manager
    "PackageInstallationManager",
    "format_install_preview",
    "is_installer_file",
    # platform_adapters
    "LinuxPackageManagerAdapter",
    "PackageManagerAdapter",
    "UnsupportedPackageManagerAdapter",
    "WindowsWingetAdapter",
    "get_package_adapter",
]

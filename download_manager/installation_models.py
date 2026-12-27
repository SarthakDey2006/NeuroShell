"""Typed models, limits, and enums for Phase 8 package manager integration."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class PackageManagerName(str, Enum):
    WINGET = "winget"
    APT = "apt"
    DNF = "dnf"
    PACMAN = "pacman"
    FLATPAK = "flatpak"


class InstallScope(str, Enum):
    USER = "user"
    SYSTEM = "system"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class PackageLimits:
    command_timeout_seconds: float = 120.0
    info_timeout_seconds: float = 20.0
    max_output_bytes: int = 1024 * 1024  # 1 MiB
    max_package_id_length: int = 128
    max_search_query_length: int = 128

    def __post_init__(self) -> None:
        if self.command_timeout_seconds <= 0 or self.info_timeout_seconds <= 0:
            raise ValueError("Package manager timeouts must be positive.")
        if self.max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be positive.")
        if self.max_package_id_length <= 0 or self.max_search_query_length <= 0:
            raise ValueError("Package identifier and search query length limits must be positive.")


@dataclass(frozen=True)
class PackageManagerStatus:
    manager: str
    available: bool
    supported_on_os: bool
    executable_path: str | None
    version: str
    sources_summary: str
    has_install_privileges: bool
    scope_note: str
    note: str = ""


@dataclass(frozen=True)
class PackageSearchResult:
    manager: str
    package_id: str
    name: str
    version: str
    source: str
    source_verified: bool
    note: str = ""


@dataclass(frozen=True)
class PackageInfo:
    manager: str
    package_id: str
    name: str
    version: str
    source: str
    source_verified: bool
    version_verified: bool
    publisher: str = ""
    summary: str = ""
    homepage: str = ""
    license_info: str = ""
    note: str = ""
    declared_scope: InstallScope = InstallScope.UNKNOWN
    installer_type: str = ""


@dataclass(frozen=True)
class InstallPreview:
    os_name: str
    manager: str
    package_id: str
    candidate_version: str
    version_verified: bool
    source: str
    source_verified: bool
    executable_path: str
    argv: tuple[str, ...]
    scope: InstallScope
    has_required_privileges: bool
    privileged_escalation_refused: bool
    expected_impact: str
    warnings: tuple[str, ...]
    approval_digest: str
    can_execute: bool
    block_reason: str = ""


@dataclass(frozen=True)
class InstallResult:
    ok: bool
    manager: str
    package_id: str
    argv: tuple[str, ...]
    returncode: int
    scope: InstallScope
    stdout_excerpt: str
    stderr_excerpt: str
    truncated: bool
    message: str
    cancelled: bool = False
    timed_out: bool = False
    error_code: str = ""

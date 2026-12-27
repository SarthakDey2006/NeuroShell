"""Base protocol, shared security validators, env sanitization, and unsupported OS fallback."""

from __future__ import annotations

import os
import platform
import re
import shutil
import threading
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence

from core.process_runner import ProcessResult, resolve_safe_executable, run_process
from download_manager.approval import compute_approval_digest
from download_manager.installation_models import (
    InstallPreview,
    InstallResult,
    InstallScope,
    PackageInfo,
    PackageLimits,
    PackageManagerStatus,
    PackageSearchResult,
)
from download_manager.models import ApprovalAction, PackageManagerError, sanitize_untrusted_text


ResolveFn = Callable[[str], str | None]
WhichFn = Callable[..., str | None]
RunFn = Callable[..., ProcessResult]

INSTALLER_FILE_EXTENSIONS: frozenset[str] = frozenset({
    ".exe",
    ".msi",
    ".msix",
    ".deb",
    ".rpm",
    ".sh",
    ".bat",
    ".cmd",
    ".ps1",
    ".py",
    ".vbs",
    ".appimage",
})

_SAFE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "LANG",
    "LC_ALL",
    "LOCALAPPDATA",
    "APPDATA",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "DBUS_SESSION_BUS_ADDRESS",
    "COMSPEC",
)

_PACKAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_FLATPAK_ID_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,10}$")
_CONTROL_OR_DEL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SHELL_META_RE = re.compile(r"[;&|`$<>()\[\]{}*?!'\"=,\n\r\t]")

DEFAULT_SCRIPT_WARNING = (
    "Package managers can execute vendor installation/maintainer scripts and modify "
    "system or user files, binaries, and configuration."
)


def is_installer_file(path: str | os.PathLike[str]) -> bool:
    """Return True if path has a known executable or installer extension."""
    if not isinstance(path, (str, os.PathLike)):
        return False
    raw = os.fspath(path)
    if not isinstance(raw, str):
        return False
    cleaned = raw.strip().casefold()
    if not cleaned:
        return False
    return any(cleaned.endswith(ext) for ext in sorted(INSTALLER_FILE_EXTENSIONS, key=len, reverse=True))


def validate_package_id(
    package_id: str,
    *,
    manager: str | None = None,
    limits: PackageLimits | None = None,
) -> str:
    """Strictly validate a package identifier and reject installer paths or option injections."""
    cfg = limits or PackageLimits()
    if not isinstance(package_id, str):
        raise PackageManagerError("Package identifier must be a string.")
    if not package_id or package_id != package_id.strip():
        raise PackageManagerError("Package identifier must be non-empty without leading or trailing whitespace.")
    if len(package_id) > cfg.max_package_id_length:
        raise PackageManagerError(
            f"Package identifier exceeds maximum length ({cfg.max_package_id_length} characters)."
        )
    if _CONTROL_OR_DEL_RE.search(package_id):
        raise PackageManagerError("Package identifier contains NUL or control characters.")
    if any(ch.isspace() for ch in package_id):
        raise PackageManagerError("Package identifier must not contain whitespace.")
    if _SHELL_META_RE.search(package_id):
        raise PackageManagerError("Package identifier contains forbidden shell metacharacters or quotes.")
    if "/" in package_id or "\\" in package_id or ":" in package_id or ".." in package_id:
        raise PackageManagerError("Package identifier must not contain path separators, drive syntax, or '..'.")
    if package_id.startswith("-") or "--" in package_id:
        raise PackageManagerError("Package identifier must not start with '-' or contain '--'.")
    if is_installer_file(package_id):
        raise PackageManagerError(
            f"Refusing installer/executable file {package_id!r}: NeuroShell never executes "
            "installer files automatically. Provide a valid package manager identifier."
        )

    mgr = (manager or "").casefold()
    if mgr == "flatpak":
        if not _FLATPAK_ID_RE.fullmatch(package_id):
            raise PackageManagerError(
                f"Invalid Flatpak application identifier {package_id!r}; expected reverse-DNS ID (e.g. org.example.App)."
            )
    else:
        if not _PACKAGE_ID_RE.fullmatch(package_id):
            raise PackageManagerError(
                f"Invalid package identifier {package_id!r}; allowed characters are [A-Za-z0-9._+-]."
            )

    return package_id


def validate_search_query(query: str, *, limits: PackageLimits | None = None) -> str:
    """Strictly validate a package search query (single-line, bounded, no option injection)."""
    cfg = limits or PackageLimits()
    if not isinstance(query, str):
        raise PackageManagerError("Search query must be a string.")
    if _CONTROL_OR_DEL_RE.search(query):
        raise PackageManagerError("Search query must be single-line without NUL or control characters.")
    cleaned = query.strip()
    if not cleaned:
        raise PackageManagerError("Search query must not be empty.")
    if len(cleaned) > cfg.max_search_query_length:
        raise PackageManagerError(
            f"Search query exceeds maximum length ({cfg.max_search_query_length} characters)."
        )
    if cleaned.startswith("-") or "--" in cleaned.split():
        raise PackageManagerError("Search query must not start with '-' or pass CLI flags.")
    if re.search(r"[;&|`$<>\\]", cleaned):
        raise PackageManagerError("Search query contains forbidden shell metacharacters.")
    return cleaned


def sanitized_package_env() -> dict[str, str]:
    """Build a minimal secret-stripped environment for invoking OS package managers."""
    env = {key: os.environ[key] for key in _SAFE_ENV_KEYS if key in os.environ}
    if os.name == "nt":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _cap_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    """Cap text to at most max_bytes UTF-8 bytes without splitting multi-byte sequences."""
    if max_bytes <= 0:
        return "", bool(text)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    if max_bytes <= 3:
        return encoded[:max_bytes].decode("utf-8", errors="ignore"), True
    prefix = encoded[: max_bytes - 3].decode("utf-8", errors="ignore")
    return prefix + "...", True


def bound_and_sanitize_output(raw_text: str, *, max_output_bytes: int) -> tuple[str, bool]:
    """Cap raw output to max_output_bytes UTF-8 bytes and sanitize/redact untrusted text."""
    if not isinstance(raw_text, str) or not raw_text:
        return "", False
    if max_output_bytes <= 0:
        return "", True
    encoded = raw_text.encode("utf-8", errors="replace")
    truncated = len(encoded) > max_output_bytes
    if truncated:
        bounded = encoded[:max_output_bytes].decode("utf-8", errors="ignore")
    else:
        bounded = raw_text

    # Process in bounded chunks (breaking at whitespace when possible) to keep
    # secret-redaction regexes linear-time even on 1 MiB single-token outputs.
    chunk_limit = 4096
    if len(bounded) <= chunk_limit:
        # Leave headroom for secret-redaction expansion, then enforce the UTF-8 byte cap.
        sanitized = sanitize_untrusted_text(
            bounded,
            max_chars=max(max_output_bytes, len(bounded) * 4 + 64),
        )
        capped, post_capped = _cap_utf8_bytes(sanitized, max_output_bytes)
        return capped, truncated or post_capped

    sanitized_parts: list[str] = []
    pos = 0
    total_len = len(bounded)
    while pos < total_len:
        end = min(pos + chunk_limit, total_len)
        if end < total_len:
            split_at = -1
            for sep in ("\n", " ", "\t"):
                idx = bounded.rfind(sep, pos + 2048, end)
                if idx > split_at:
                    split_at = idx
            if split_at > pos:
                end = split_at + 1
        chunk = bounded[pos:end]
        part = sanitize_untrusted_text(
            chunk,
            max_chars=max(max_output_bytes, len(chunk) * 4 + 64),
        )
        if part:
            sanitized_parts.append(part)
        pos = end

    combined = " ".join(sanitized_parts)
    capped, post_capped = _cap_utf8_bytes(combined, max_output_bytes)
    return capped, truncated or post_capped


def resolve_manager_executable(
    exe_name: str,
    *,
    project_root: str | os.PathLike[str] | None = None,
    which_fn: WhichFn | None = None,
    resolve_fn: ResolveFn | None = None,
) -> str | None:
    """Resolve a package manager executable safely without executing cwd/repo binaries."""
    if resolve_fn is not None:
        candidate = resolve_fn(exe_name)
        if not candidate or not isinstance(candidate, str) or "\x00" in candidate:
            return None
        # Even for custom resolvers, refuse Windows script wrappers or in-project binaries if present on disk.
        if is_installer_file(candidate) and candidate.casefold().endswith((".bat", ".cmd", ".ps1", ".vbs", ".py", ".sh")):
            return None
        return candidate

    return resolve_safe_executable(
        exe_name,
        project_root=project_root,
        allow_explicit_path=False,
        which_fn=which_fn or shutil.which,
    )


def compute_install_approval_digest(
    *,
    os_name: str,
    manager: str,
    package_id: str,
    candidate_version: str,
    source: str,
    executable_path: str,
    argv: Sequence[str],
    scope: InstallScope | str,
) -> str:
    """Compute canonical SHA-256 binding digest for INSTALL PACKAGE approval."""
    scope_val = scope.value if isinstance(scope, InstallScope) else str(scope)
    return compute_approval_digest(
        ApprovalAction.INSTALL_PACKAGE,
        {
            "os_name": os_name,
            "manager": manager,
            "package_id": package_id,
            "candidate_version": candidate_version,
            "source": source,
            "executable_path": executable_path,
            "argv": list(argv),
            "scope": scope_val,
        },
    )


def default_run_process(
    argv: Sequence[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
    capture_output: bool = True,
) -> ProcessResult:
    """Run a package manager command with shell=False, bounded timeout, and sanitized env."""
    return run_process(
        argv,
        timeout=timeout,
        cwd=None,
        env=env if env is not None else sanitized_package_env(),
        capture_output=capture_output,
    )


class PackageManagerAdapter(Protocol):
    os_name: str
    manager_name: str

    def get_status(self, *, limits: PackageLimits | None = None) -> PackageManagerStatus: ...

    def search_packages(
        self,
        query: str,
        *,
        limits: PackageLimits | None = None,
    ) -> list[PackageSearchResult]: ...

    def inspect_package(
        self,
        package_id: str,
        *,
        limits: PackageLimits | None = None,
    ) -> PackageInfo: ...

    def build_install_preview(
        self,
        package_id: str,
        *,
        scope: InstallScope = InstallScope.USER,
        limits: PackageLimits | None = None,
    ) -> InstallPreview: ...

    def execute_install(
        self,
        preview: InstallPreview,
        *,
        limits: PackageLimits | None = None,
        cancel_event: threading.Event | None = None,
    ) -> InstallResult: ...


class UnsupportedPackageManagerAdapter:
    """Structured fallback adapter when the OS or requested package manager is unsupported."""

    def __init__(
        self,
        *,
        os_name: str | None = None,
        manager_name: str = "none",
        reason: str = "",
    ) -> None:
        self.os_name = os_name or platform.system() or "unknown"
        self.manager_name = manager_name or "none"
        self._reason = reason or (
            f"Package manager {self.manager_name!r} is not supported on OS {self.os_name!r}."
        )

    def get_status(self, *, limits: PackageLimits | None = None) -> PackageManagerStatus:
        return PackageManagerStatus(
            manager=self.manager_name,
            available=False,
            supported_on_os=False,
            executable_path=None,
            version="",
            sources_summary="Unavailable (unsupported OS or package manager).",
            has_install_privileges=False,
            scope_note="Unsupported.",
            note=self._reason,
        )

    def search_packages(
        self,
        query: str,
        *,
        limits: PackageLimits | None = None,
    ) -> list[PackageSearchResult]:
        validate_search_query(query, limits=limits)
        raise PackageManagerError(self._reason)

    def inspect_package(
        self,
        package_id: str,
        *,
        limits: PackageLimits | None = None,
    ) -> PackageInfo:
        validate_package_id(package_id, limits=limits)
        raise PackageManagerError(self._reason)

    def build_install_preview(
        self,
        package_id: str,
        *,
        scope: InstallScope = InstallScope.USER,
        limits: PackageLimits | None = None,
    ) -> InstallPreview:
        clean_id = validate_package_id(package_id, limits=limits)
        digest = compute_install_approval_digest(
            os_name=self.os_name,
            manager=self.manager_name,
            package_id=clean_id,
            candidate_version="",
            source="",
            executable_path="",
            argv=(),
            scope=scope,
        )
        return InstallPreview(
            os_name=self.os_name,
            manager=self.manager_name,
            package_id=clean_id,
            candidate_version="",
            version_verified=False,
            source="",
            source_verified=False,
            executable_path="",
            argv=(),
            scope=scope,
            has_required_privileges=False,
            privileged_escalation_refused=False,
            expected_impact="No installation will occur (unsupported OS or package manager).",
            warnings=(DEFAULT_SCRIPT_WARNING, self._reason),
            approval_digest=digest,
            can_execute=False,
            block_reason=self._reason,
        )

    def execute_install(
        self,
        preview: InstallPreview,
        *,
        limits: PackageLimits | None = None,
        cancel_event: threading.Event | None = None,
    ) -> InstallResult:
        return InstallResult(
            ok=False,
            manager=self.manager_name,
            package_id=preview.package_id,
            argv=(),
            returncode=-1,
            scope=preview.scope,
            stdout_excerpt="",
            stderr_excerpt="",
            truncated=False,
            message=self._reason,
            error_code="unsupported",
        )

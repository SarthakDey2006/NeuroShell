"""Safe package installation orchestrator enforcing previews, single-use approvals, and no auto-elevation."""

from __future__ import annotations

import os
import threading
from typing import Any, Callable

from download_manager.approval import ApprovalTokenRequest, SingleUseApprovalManager, TokenApproveFn
from download_manager.installation_models import (
    InstallPreview,
    InstallResult,
    InstallScope,
    PackageInfo,
    PackageLimits,
    PackageManagerStatus,
    PackageSearchResult,
)
from download_manager.models import ApprovalAction, ApprovalError, PackageManagerError
from download_manager.platform_adapters import get_package_adapter
from download_manager.platform_adapters.base import (
    PackageManagerAdapter,
    ResolveFn,
    RunFn,
    WhichFn,
    is_installer_file,
    validate_package_id,
    validate_search_query,
)


_FORBIDDEN_WRAPPER_BASENAMES: frozenset[str] = frozenset({
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "bash",
    "sh",
    "zsh",
    "sudo",
    "su",
    "doas",
    "pkexec",
    "runas",
    "runas.exe",
})


def _normalize_scope(scope: InstallScope | str) -> InstallScope:
    if isinstance(scope, InstallScope):
        if scope == InstallScope.UNKNOWN:
            raise PackageManagerError("Install scope must be 'user' or 'system'.")
        return scope
    if isinstance(scope, str):
        cleaned = scope.strip().casefold()
        if cleaned == "user":
            return InstallScope.USER
        if cleaned == "system":
            return InstallScope.SYSTEM
    raise PackageManagerError(f"Unsupported install scope {scope!r}; expected 'user' or 'system'.")


def _preview_binding_params(preview: InstallPreview) -> dict[str, Any]:
    return {
        "os_name": preview.os_name,
        "manager": preview.manager,
        "package_id": preview.package_id,
        "candidate_version": preview.candidate_version,
        "source": preview.source,
        "executable_path": preview.executable_path,
        "argv": list(preview.argv),
        "scope": preview.scope.value,
    }


def format_install_preview(preview: InstallPreview) -> str:
    """Format a complete, transparent human-readable package installation preview."""
    ver_label = preview.candidate_version or "unknown"
    ver_note = "verified" if preview.version_verified else "UNVERIFIED"
    src_label = preview.source or "unknown"
    src_note = "verified" if preview.source_verified else "UNVERIFIED"
    argv_display = " ".join(preview.argv) if preview.argv else "(none)"
    lines = [
        f"OS: {preview.os_name}",
        f"Package Manager: {preview.manager}",
        f"Package ID: {preview.package_id}",
        f"Candidate Version: {ver_label} ({ver_note})",
        f"Source/Remote: {src_label} ({src_note})",
        f"Scope: {preview.scope.value}",
        f"Current Privileges Sufficient: {'yes' if preview.has_required_privileges else 'no'}",
        f"Exact Command Argv: {argv_display}",
        f"Expected Impact: {preview.expected_impact}",
        f"Executable Allowed: {'yes' if preview.can_execute else 'NO'}",
    ]
    if preview.block_reason:
        lines.append(f"Block Reason: {preview.block_reason}")
    if preview.warnings:
        lines.append("Warnings:")
        for warning in preview.warnings:
            lines.append(f"  - {warning}")
    return "\n".join(lines)


class PackageInstallationManager:
    """Orchestrates read-only package queries, previews, and single-use approved installations."""

    def __init__(
        self,
        adapter: PackageManagerAdapter | None = None,
        *,
        os_name: str | None = None,
        manager: str | None = None,
        limits: PackageLimits | None = None,
        approval_manager: SingleUseApprovalManager | None = None,
        project_root: str | os.PathLike[str] | None = None,
        is_admin_fn: Callable[[], bool] | None = None,
        geteuid_fn: Callable[[], int] | None = None,
        which_fn: WhichFn | None = None,
        resolve_fn: ResolveFn | None = None,
        run_fn: RunFn | None = None,
    ) -> None:
        self._explicit_adapter = adapter
        self._os_name = os_name
        self._default_manager = manager
        self.limits = limits or PackageLimits()
        self.approval_manager = approval_manager or SingleUseApprovalManager()
        self._project_root = project_root
        self._is_admin_fn = is_admin_fn
        self._geteuid_fn = geteuid_fn
        self._which_fn = which_fn
        self._resolve_fn = resolve_fn
        self._run_fn = run_fn

    def _adapter_for(self, manager: str | None = None) -> PackageManagerAdapter:
        req = manager.strip().casefold() if isinstance(manager, str) and manager.strip() else None
        if self._explicit_adapter is not None:
            if req is not None and req != self._explicit_adapter.manager_name.casefold():
                raise PackageManagerError(
                    f"Requested package manager {req!r} does not match configured adapter "
                    f"{self._explicit_adapter.manager_name!r}."
                )
            return self._explicit_adapter
        selected_mgr = req if req is not None else self._default_manager
        return get_package_adapter(
            self._os_name,
            manager=selected_mgr,
            project_root=self._project_root,
            is_admin_fn=self._is_admin_fn,
            geteuid_fn=self._geteuid_fn,
            which_fn=self._which_fn,
            resolve_fn=self._resolve_fn,
            run_fn=self._run_fn,
        )

    def get_status(self, *, manager: str | None = None) -> PackageManagerStatus:
        adapter = self._adapter_for(manager)
        return adapter.get_status(limits=self.limits)

    def search_packages(
        self,
        query: str,
        *,
        manager: str | None = None,
    ) -> list[PackageSearchResult]:
        clean_query = validate_search_query(query, limits=self.limits)
        adapter = self._adapter_for(manager)
        return adapter.search_packages(clean_query, limits=self.limits)

    def inspect_package(
        self,
        package_id: str,
        *,
        manager: str | None = None,
    ) -> PackageInfo:
        adapter = self._adapter_for(manager)
        mgr_hint = adapter.manager_name if adapter.manager_name != "none" else manager
        clean_id = validate_package_id(package_id, manager=mgr_hint, limits=self.limits)
        return adapter.inspect_package(clean_id, limits=self.limits)

    def preview_install(
        self,
        package_id: str,
        *,
        manager: str | None = None,
        scope: InstallScope | str = InstallScope.USER,
    ) -> InstallPreview:
        norm_scope = _normalize_scope(scope)
        adapter = self._adapter_for(manager)
        mgr_hint = adapter.manager_name if adapter.manager_name != "none" else manager
        clean_id = validate_package_id(package_id, manager=mgr_hint, limits=self.limits)
        return adapter.build_install_preview(clean_id, scope=norm_scope, limits=self.limits)

    def create_approval_request(self, preview: InstallPreview) -> ApprovalTokenRequest:
        return self.approval_manager.create_request(
            ApprovalAction.INSTALL_PACKAGE,
            f"{preview.manager}:{preview.package_id}",
            _preview_binding_params(preview),
            format_install_preview(preview),
        )

    def install_package(
        self,
        package_id: str,
        *,
        manager: str | None = None,
        scope: InstallScope | str = InstallScope.USER,
        approve_token: TokenApproveFn | None = None,
        preview: InstallPreview | None = None,
        approval_request: ApprovalTokenRequest | None = None,
        cancel_event: threading.Event | None = None,
    ) -> InstallResult:
        norm_scope = _normalize_scope(scope)
        adapter = self._adapter_for(manager)
        mgr_hint = adapter.manager_name if adapter.manager_name != "none" else manager
        clean_id = validate_package_id(package_id, manager=mgr_hint, limits=self.limits)

        if cancel_event is not None and cancel_event.is_set():
            return InstallResult(
                ok=False,
                manager=adapter.manager_name,
                package_id=clean_id,
                argv=(),
                returncode=-1,
                scope=norm_scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message="Package installation cancelled before execution.",
                cancelled=True,
                error_code="cancelled",
            )

        # Revalidate manager, package ID, source, scope, and exact argv immediately before approval/execution.
        fresh_preview = adapter.build_install_preview(clean_id, scope=norm_scope, limits=self.limits)

        if preview is not None:
            if (
                preview.approval_digest != fresh_preview.approval_digest
                or preview.manager != fresh_preview.manager
                or preview.package_id != fresh_preview.package_id
                or preview.source != fresh_preview.source
                or preview.scope != fresh_preview.scope
                or tuple(preview.argv) != tuple(fresh_preview.argv)
            ):
                raise ApprovalError(
                    "Package manager, identifier, source, or exact argv changed since preview; approval invalidated."
                )

        if not fresh_preview.can_execute:
            return InstallResult(
                ok=False,
                manager=fresh_preview.manager,
                package_id=fresh_preview.package_id,
                argv=fresh_preview.argv,
                returncode=-1,
                scope=fresh_preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=fresh_preview.block_reason or "Package installation blocked by security/privilege policy.",
                error_code="privilege_refused" if fresh_preview.privileged_escalation_refused else "blocked",
            )

        if not fresh_preview.argv:
            raise PackageManagerError("Refusing package installation with empty command arguments.")
        for arg in fresh_preview.argv:
            base = os.path.basename(arg).casefold()
            if base in _FORBIDDEN_WRAPPER_BASENAMES:
                raise PackageManagerError(f"Forbidden shell or privilege-escalation wrapper in argv: {arg!r}")

        binding_params = _preview_binding_params(fresh_preview)
        req = approval_request if approval_request is not None else self.create_approval_request(fresh_preview)
        authorized = self.approval_manager.authorize(
            req,
            approve_token,
            expected_digest=fresh_preview.approval_digest,
            expected_action=ApprovalAction.INSTALL_PACKAGE,
            params=binding_params,
        )
        if not authorized:
            return InstallResult(
                ok=False,
                manager=fresh_preview.manager,
                package_id=fresh_preview.package_id,
                argv=fresh_preview.argv,
                returncode=-1,
                scope=fresh_preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message="Package installation cancelled by user (INSTALL PACKAGE approval declined).",
                cancelled=True,
                error_code="cancelled",
            )

        if cancel_event is not None and cancel_event.is_set():
            return InstallResult(
                ok=False,
                manager=fresh_preview.manager,
                package_id=fresh_preview.package_id,
                argv=fresh_preview.argv,
                returncode=-1,
                scope=fresh_preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message="Package installation cancelled before execution.",
                cancelled=True,
                error_code="cancelled",
            )

        return adapter.execute_install(fresh_preview, limits=self.limits, cancel_event=cancel_event)


__all__ = [
    "PackageInstallationManager",
    "format_install_preview",
    "is_installer_file",
]

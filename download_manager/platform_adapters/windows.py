"""Windows winget package manager adapter (read-only metadata + user-scoped preference, zero UAC/runas)."""

from __future__ import annotations

import ctypes
import os
import re
import threading
from typing import Callable

from core.process_runner import ProcessCancelledError, ProcessTimeoutError
from download_manager.installation_models import (
    InstallPreview,
    InstallResult,
    InstallScope,
    PackageInfo,
    PackageLimits,
    PackageManagerStatus,
    PackageSearchResult,
)
from download_manager.models import PackageManagerError, sanitize_untrusted_text
from download_manager.platform_adapters.base import (
    DEFAULT_SCRIPT_WARNING,
    ResolveFn,
    RunFn,
    WhichFn,
    bound_and_sanitize_output,
    compute_install_approval_digest,
    default_run_process,
    resolve_manager_executable,
    sanitized_package_env,
    validate_package_id,
    validate_search_query,
)


_FORBIDDEN_WINGET_FLAGS: frozenset[str] = frozenset({
    "--accept-package-agreements",
    "--accept-source-agreements",
    "--silent",
    "--force",
    "--override",
    "--source",
    "-s",
})
_FOUND_HEADER_RE = re.compile(r"^Found\s+(.+?)\s+\[([^\]]+)\]\s*$")
_MACHINE_INSTALLER_TYPES: frozenset[str] = frozenset({"msi", "wix", "burn"})


def _default_is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _clean_console_lines(raw_text: str) -> list[str]:
    """Normalize console carriage-return spinner frames before parsing winget output."""
    lines: list[str] = []
    for raw_line in raw_text.splitlines():
        segment = raw_line.split("\r")[-1].rstrip()
        if segment.strip():
            lines.append(segment)
    return lines


class WindowsWingetAdapter:
    """Safe Windows adapter for winget with user-scope preference and zero auto-elevation."""

    os_name = "Windows"
    manager_name = "winget"

    def __init__(
        self,
        *,
        project_root: str | os.PathLike[str] | None = None,
        is_admin_fn: Callable[[], bool] | None = None,
        which_fn: WhichFn | None = None,
        resolve_fn: ResolveFn | None = None,
        run_fn: RunFn | None = None,
    ) -> None:
        self._project_root = project_root
        self._is_admin_fn = is_admin_fn or _default_is_admin
        self._which_fn = which_fn
        self._resolve_fn = resolve_fn
        self._run_fn = run_fn or default_run_process

    def _resolve_exe(self) -> str | None:
        return resolve_manager_executable(
            "winget",
            project_root=self._project_root,
            which_fn=self._which_fn,
            resolve_fn=self._resolve_fn,
        )

    def _run_cmd(self, argv: list[str] | tuple[str, ...], *, timeout: float) -> tuple[int, str, str]:
        try:
            res = self._run_fn(
                list(argv),
                timeout=timeout,
                env=sanitized_package_env(),
                capture_output=True,
            )
        except ProcessTimeoutError as exc:
            raise PackageManagerError(f"winget command timed out after {timeout:g}s.") from exc
        except ProcessCancelledError as exc:
            raise PackageManagerError("winget command cancelled by user.") from exc
        except OSError as exc:
            raise PackageManagerError(f"Failed to execute winget: {type(exc).__name__}") from exc
        return res.returncode, res.stdout or "", res.stderr or ""

    def get_status(self, *, limits: PackageLimits | None = None) -> PackageManagerStatus:
        cfg = limits or PackageLimits()
        exe = self._resolve_exe()
        is_admin = bool(self._is_admin_fn())
        scope_note = (
            "User-scoped installs supported without elevation when confirmed by package metadata; "
            "machine-scoped installs require Administrator privileges (never auto-elevated)."
        )
        if not exe:
            return PackageManagerStatus(
                manager=self.manager_name,
                available=False,
                supported_on_os=True,
                executable_path=None,
                version="",
                sources_summary="winget executable not found or blocked by safe executable resolution.",
                has_install_privileges=is_admin,
                scope_note=scope_note,
                note="Install App Installer (winget) from Microsoft Store to enable winget.",
            )

        version = ""
        note_parts: list[str] = []
        try:
            rc, out, err = self._run_cmd([exe, "--version"], timeout=cfg.info_timeout_seconds)
            if rc == 0:
                lines = _clean_console_lines(out)
                if lines:
                    version = sanitize_untrusted_text(lines[0], max_chars=64)
            else:
                note_parts.append(
                    f"Version check failed (exit {rc}): {sanitize_untrusted_text(err or out, max_chars=120)}"
                )
        except PackageManagerError as exc:
            note_parts.append(str(exc))

        sources_summary = "Sources could not be verified."
        try:
            rc, out, _err = self._run_cmd([exe, "source", "list"], timeout=cfg.info_timeout_seconds)
            if rc == 0:
                parsed_sources = self._parse_source_list(out)
                if parsed_sources:
                    sources_summary = ", ".join(parsed_sources)
                else:
                    sources_summary = "No configured sources reported."
            else:
                note_parts.append("Unable to query winget source list.")
        except PackageManagerError as exc:
            note_parts.append(str(exc))

        return PackageManagerStatus(
            manager=self.manager_name,
            available=True,
            supported_on_os=True,
            executable_path=exe,
            version=version,
            sources_summary=sources_summary,
            has_install_privileges=is_admin,
            scope_note=scope_note,
            note=" ".join(note_parts).strip(),
        )

    @staticmethod
    def _parse_source_list(raw_output: str) -> list[str]:
        lines = _clean_console_lines(raw_output)
        sources: list[str] = []
        in_rows = False
        for line in lines:
            stripped = line.strip()
            if set(stripped) <= {"-", " "} and "-" in stripped:
                in_rows = True
                continue
            if not in_rows:
                continue
            parts = stripped.split()
            if parts:
                sources.append(sanitize_untrusted_text(parts[0], max_chars=64))
        return sources

    def search_packages(
        self,
        query: str,
        *,
        limits: PackageLimits | None = None,
    ) -> list[PackageSearchResult]:
        cfg = limits or PackageLimits()
        clean_query = validate_search_query(query, limits=cfg)
        exe = self._resolve_exe()
        if not exe:
            raise PackageManagerError("winget executable is unavailable or failed safe executable resolution.")

        rc, out, err = self._run_cmd(
            [exe, "search", "--query", clean_query, "--disable-interactivity"],
            timeout=cfg.info_timeout_seconds,
        )
        lowered = (out + "\n" + err).casefold()
        if "no package found matching input criteria" in lowered:
            return []
        if rc != 0 and not out.strip():
            raise PackageManagerError(
                f"winget search failed (exit {rc}): {sanitize_untrusted_text(err or out, max_chars=240)}"
            )

        return self._parse_search_output(out)

    @staticmethod
    def _parse_search_output(raw_output: str) -> list[PackageSearchResult]:
        lines = _clean_console_lines(raw_output)
        header_idx = -1
        sep_idx = -1
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if set(stripped) <= {"-", " "} and len(stripped) >= 3 and "-" in stripped:
                sep_idx = idx
                if idx > 0:
                    header_idx = idx - 1
                break

        if sep_idx == -1 or header_idx == -1:
            return []

        header = lines[header_idx]
        col_names = ("Name", "Id", "Version", "Match", "Source")
        col_starts: list[tuple[str, int]] = []
        for col in col_names:
            pos = header.find(col)
            if pos != -1:
                col_starts.append((col, pos))
        col_starts.sort(key=lambda item: item[1])
        is_fixed_width = len(col_starts) >= 2 and bool(re.search(r"\s{2,}", header))

        results: list[PackageSearchResult] = []
        for line in lines[sep_idx + 1 :]:
            if not line.strip():
                continue
            fields: dict[str, str] = {}
            aligned = is_fixed_width and all(
                start == 0 or start >= len(line) or line[start - 1].isspace()
                for _col, start in col_starts
            )
            if aligned:
                for i, (col, start) in enumerate(col_starts):
                    end = col_starts[i + 1][1] if i + 1 < len(col_starts) else len(line)
                    fields[col] = line[start:end].strip() if start < len(line) else ""
                name = fields.get("Name", "")
                pkg_id = fields.get("Id", "")
                version = fields.get("Version", "")
                source = fields.get("Source", "")
            else:
                parts = line.split()
                if len(parts) < 2:
                    continue
                if len(parts) == 2:
                    name, pkg_id = parts
                    version, source = "", ""
                elif len(parts) == 3:
                    name, pkg_id, version = parts
                    source = ""
                else:
                    name = " ".join(parts[:-3])
                    pkg_id, version, source = parts[-3], parts[-2], parts[-1]

            if not pkg_id:
                continue
            clean_source = sanitize_untrusted_text(source, max_chars=64)
            results.append(
                PackageSearchResult(
                    manager="winget",
                    package_id=sanitize_untrusted_text(pkg_id, max_chars=128),
                    name=sanitize_untrusted_text(name, max_chars=160),
                    version=sanitize_untrusted_text(version, max_chars=64),
                    source=clean_source or "unknown",
                    source_verified=bool(clean_source),
                    note="" if clean_source else "Source column not reported by winget search.",
                )
            )
        return results

    def inspect_package(
        self,
        package_id: str,
        *,
        limits: PackageLimits | None = None,
    ) -> PackageInfo:
        cfg = limits or PackageLimits()
        clean_id = validate_package_id(package_id, manager="winget", limits=cfg)
        exe = self._resolve_exe()
        if not exe:
            raise PackageManagerError("winget executable is unavailable or failed safe executable resolution.")

        rc, out, err = self._run_cmd(
            [exe, "show", "--id", clean_id, "--exact", "--disable-interactivity"],
            timeout=cfg.info_timeout_seconds,
        )
        combined_lower = (out + "\n" + err).casefold()
        if "no package found matching input criteria" in combined_lower:
            raise PackageManagerError(f"Package {clean_id!r} was not found in winget sources.")
        if rc != 0 and not out.strip():
            raise PackageManagerError(
                f"winget show failed (exit {rc}): {sanitize_untrusted_text(err or out, max_chars=240)}"
            )

        return self._parse_show_output(clean_id, out)

    @staticmethod
    def _parse_show_output(package_id: str, raw_output: str) -> PackageInfo:
        lines = _clean_console_lines(raw_output)
        name = ""
        parsed_id = package_id
        fields: dict[str, str] = {}

        for line in lines:
            stripped = line.strip()
            found_match = _FOUND_HEADER_RE.match(stripped)
            if found_match and not name:
                name = found_match.group(1).strip()
                parsed_id = found_match.group(2).strip() or package_id
                continue
            if ":" in stripped:
                key, val = stripped.split(":", 1)
                key_norm = key.strip().casefold()
                val_norm = val.strip()
                if key_norm and val_norm and key_norm not in fields:
                    fields[key_norm] = val_norm

        version = sanitize_untrusted_text(fields.get("version", ""), max_chars=64)
        source = sanitize_untrusted_text(fields.get("source", ""), max_chars=64)
        publisher = sanitize_untrusted_text(fields.get("publisher", ""), max_chars=128)
        summary = sanitize_untrusted_text(
            fields.get("description", "") or fields.get("short description", ""),
            max_chars=240,
        )
        homepage = sanitize_untrusted_text(fields.get("homepage", ""), max_chars=200)
        license_info = sanitize_untrusted_text(fields.get("license", ""), max_chars=120)
        installer_type = sanitize_untrusted_text(
            fields.get("installer type", "") or fields.get("type", ""),
            max_chars=64,
        )

        raw_scope = (fields.get("scope", "") or fields.get("installer scope", "")).casefold()
        scope_tokens = {tok.strip() for tok in re.split(r"[,;/\s]+", raw_scope) if tok.strip()}
        installer_type_cf = installer_type.casefold()

        if "user" in scope_tokens:
            declared_scope = InstallScope.USER
        elif "machine" in scope_tokens or "system" in scope_tokens:
            declared_scope = InstallScope.SYSTEM
        elif installer_type_cf in _MACHINE_INSTALLER_TYPES:
            declared_scope = InstallScope.SYSTEM
        else:
            declared_scope = InstallScope.UNKNOWN

        notes: list[str] = []
        if not version:
            notes.append("Candidate version could not be verified from winget show output.")
        if not source:
            notes.append("Package source could not be verified from winget show output.")
        if declared_scope == InstallScope.UNKNOWN:
            notes.append("Installer scope is not declared in winget metadata.")

        return PackageInfo(
            manager="winget",
            package_id=sanitize_untrusted_text(parsed_id, max_chars=128) or package_id,
            name=sanitize_untrusted_text(name or package_id, max_chars=160),
            version=version,
            source=source or "unverified",
            source_verified=bool(source),
            version_verified=bool(version),
            publisher=publisher,
            summary=summary,
            homepage=homepage,
            license_info=license_info,
            note=" ".join(notes),
            declared_scope=declared_scope,
            installer_type=installer_type,
        )

    def build_install_preview(
        self,
        package_id: str,
        *,
        scope: InstallScope = InstallScope.USER,
        limits: PackageLimits | None = None,
    ) -> InstallPreview:
        cfg = limits or PackageLimits()
        clean_id = validate_package_id(package_id, manager="winget", limits=cfg)
        if scope == InstallScope.UNKNOWN:
            raise PackageManagerError("Install scope must be 'user' or 'system'.")

        exe = self._resolve_exe()
        is_admin = bool(self._is_admin_fn())
        if not exe:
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
                has_required_privileges=is_admin,
                privileged_escalation_refused=False,
                expected_impact="No installation can proceed without a safely resolved winget executable.",
                warnings=(DEFAULT_SCRIPT_WARNING,),
                approval_digest=digest,
                can_execute=False,
                block_reason="winget executable not found or rejected by safe executable policy.",
            )

        info = self.inspect_package(clean_id, limits=cfg)
        scope_arg = "machine" if scope == InstallScope.SYSTEM else "user"
        argv = (
            exe,
            "install",
            "--id",
            clean_id,
            "--exact",
            "--scope",
            scope_arg,
            "--disable-interactivity",
            "--no-upgrade",
        )

        warnings: list[str] = [DEFAULT_SCRIPT_WARNING]
        if not info.version_verified:
            warnings.append("Candidate version could not be verified from winget metadata.")
        if not info.source_verified:
            warnings.append("Package source could not be verified from winget metadata.")
        if not info.license_info:
            warnings.append("Package license could not be verified from winget metadata.")

        can_execute = True
        block_reason = ""
        privileged_escalation_refused = False
        has_required_privileges = True

        if scope == InstallScope.SYSTEM:
            warnings.append("System-wide (--scope machine) installation modifies machine-level directories.")
            if not is_admin:
                has_required_privileges = False
                privileged_escalation_refused = True
                can_execute = False
                block_reason = (
                    "System-scoped winget installation requires Administrator privileges; "
                    "NeuroShell never auto-elevates (no runas/UAC)."
                )
        else:
            if info.declared_scope != InstallScope.USER:
                can_execute = False
                if not is_admin:
                    has_required_privileges = False
                    privileged_escalation_refused = True
                    block_reason = (
                        "Cannot deterministically confirm user-scoped installation from winget metadata "
                        f"(declared scope: {info.declared_scope.value}, installer type: "
                        f"{info.installer_type or 'unknown'}) and process is not Administrator; "
                        "refusing automatic execution to avoid unexpected UAC elevation."
                    )
                else:
                    block_reason = (
                        "Cannot deterministically confirm user-scoped installation from winget metadata "
                        f"(declared scope: {info.declared_scope.value}); re-preview with --scope system if intended."
                    )

        if privileged_escalation_refused:
            warnings.append("Automatic privilege escalation (runas/UAC) is disabled.")

        expected_impact = (
            f"Install {clean_id}"
            + (f" ({info.version})" if info.version else "")
            + f" via winget in {scope.value} scope."
        )

        digest = compute_install_approval_digest(
            os_name=self.os_name,
            manager=self.manager_name,
            package_id=clean_id,
            candidate_version=info.version,
            source=info.source,
            executable_path=exe,
            argv=argv,
            scope=scope,
        )

        return InstallPreview(
            os_name=self.os_name,
            manager=self.manager_name,
            package_id=clean_id,
            candidate_version=info.version,
            version_verified=info.version_verified,
            source=info.source,
            source_verified=info.source_verified,
            executable_path=exe,
            argv=argv,
            scope=scope,
            has_required_privileges=has_required_privileges,
            privileged_escalation_refused=privileged_escalation_refused,
            expected_impact=expected_impact,
            warnings=tuple(warnings),
            approval_digest=digest,
            can_execute=can_execute,
            block_reason=block_reason,
        )

    def execute_install(
        self,
        preview: InstallPreview,
        *,
        limits: PackageLimits | None = None,
        cancel_event: threading.Event | None = None,
    ) -> InstallResult:
        cfg = limits or PackageLimits()
        if cancel_event is not None and cancel_event.is_set():
            return InstallResult(
                ok=False,
                manager=self.manager_name,
                package_id=preview.package_id,
                argv=preview.argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message="Package installation cancelled before execution.",
                cancelled=True,
                error_code="cancelled",
            )

        if not preview.can_execute:
            return InstallResult(
                ok=False,
                manager=self.manager_name,
                package_id=preview.package_id,
                argv=preview.argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=preview.block_reason or "Installation blocked by privilege or scope policy.",
                error_code="privilege_refused" if preview.privileged_escalation_refused else "blocked",
            )

        clean_id = validate_package_id(preview.package_id, manager=self.manager_name, limits=cfg)
        exe = self._resolve_exe()
        if not exe:
            return InstallResult(
                ok=False,
                manager=self.manager_name,
                package_id=clean_id,
                argv=preview.argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message="winget executable is unavailable or failed safe executable resolution.",
                error_code="unavailable",
            )

        scope_arg = "machine" if preview.scope == InstallScope.SYSTEM else "user"
        expected_argv = (
            exe,
            "install",
            "--id",
            clean_id,
            "--exact",
            "--scope",
            scope_arg,
            "--disable-interactivity",
            "--no-upgrade",
        )
        if tuple(preview.argv) != expected_argv:
            raise PackageManagerError("winget argv failed exact fixed-argument revalidation before execution.")
        if any(arg.casefold() in _FORBIDDEN_WINGET_FLAGS for arg in expected_argv):
            raise PackageManagerError("Forbidden winget flag detected in command arguments.")

        try:
            res = self._run_fn(
                list(expected_argv),
                timeout=cfg.command_timeout_seconds,
                env=sanitized_package_env(),
                capture_output=True,
            )
        except ProcessTimeoutError:
            return InstallResult(
                ok=False,
                manager=self.manager_name,
                package_id=clean_id,
                argv=expected_argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=f"winget install timed out after {cfg.command_timeout_seconds:g}s.",
                timed_out=True,
                error_code="timeout",
            )
        except ProcessCancelledError:
            return InstallResult(
                ok=False,
                manager=self.manager_name,
                package_id=clean_id,
                argv=expected_argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message="winget install cancelled by user.",
                cancelled=True,
                error_code="cancelled",
            )
        except OSError as exc:
            return InstallResult(
                ok=False,
                manager=self.manager_name,
                package_id=clean_id,
                argv=expected_argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=f"Failed to start winget: {type(exc).__name__}",
                error_code="exec_error",
            )

        stdout_excerpt, out_trunc = bound_and_sanitize_output(
            res.stdout or "", max_output_bytes=cfg.max_output_bytes
        )
        stderr_excerpt, err_trunc = bound_and_sanitize_output(
            res.stderr or "", max_output_bytes=cfg.max_output_bytes
        )
        truncated = out_trunc or err_trunc
        ok = res.returncode == 0
        return InstallResult(
            ok=ok,
            manager=self.manager_name,
            package_id=clean_id,
            argv=expected_argv,
            returncode=res.returncode,
            scope=preview.scope,
            stdout_excerpt=stdout_excerpt,
            stderr_excerpt=stderr_excerpt,
            truncated=truncated,
            message=(
                f"Installed {clean_id} via winget ({preview.scope.value} scope)."
                if ok
                else f"winget install exited with code {res.returncode}."
            ),
            error_code="" if ok else "command_failed",
        )

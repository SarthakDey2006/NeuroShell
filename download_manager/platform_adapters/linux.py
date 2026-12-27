"""Linux package manager adapter supporting apt, dnf, pacman, and flatpak with zero auto-elevation."""

from __future__ import annotations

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


LINUX_MANAGER_ORDER: tuple[str, ...] = ("apt", "dnf", "pacman", "flatpak")
_PRIVILEGE_ESCALATION_TOOLS: frozenset[str] = frozenset({"sudo", "su", "doas", "pkexec"})


def _default_geteuid() -> int:
    fn = getattr(os, "geteuid", None)
    if callable(fn):
        try:
            return int(fn())
        except OSError:
            return -1
    return -1


class LinuxPackageManagerAdapter:
    """Safe Linux adapter for apt, dnf, pacman, and flatpak without sudo/auto-elevation."""

    os_name = "Linux"

    def __init__(
        self,
        *,
        manager: str | None = None,
        project_root: str | os.PathLike[str] | None = None,
        geteuid_fn: Callable[[], int] | None = None,
        which_fn: WhichFn | None = None,
        resolve_fn: ResolveFn | None = None,
        run_fn: RunFn | None = None,
    ) -> None:
        self._requested_manager = manager.casefold() if isinstance(manager, str) and manager.strip() else None
        if self._requested_manager is not None and self._requested_manager not in LINUX_MANAGER_ORDER:
            raise PackageManagerError(
                f"Unsupported Linux package manager {manager!r}; supported: {', '.join(LINUX_MANAGER_ORDER)}."
            )
        self._project_root = project_root
        self._geteuid_fn = geteuid_fn or _default_geteuid
        self._which_fn = which_fn
        self._resolve_fn = resolve_fn
        self._run_fn = run_fn or default_run_process
        self.manager_name = self._detect_manager()

    def _resolve_exe(self, name: str) -> str | None:
        return resolve_manager_executable(
            name,
            project_root=self._project_root,
            which_fn=self._which_fn,
            resolve_fn=self._resolve_fn,
        )

    def _resolve_executables_for(self, manager: str) -> tuple[str | None, str | None]:
        """Return (primary_exe, query_exe) for the given Linux manager."""
        if manager == "apt":
            apt_get = self._resolve_exe("apt-get")
            apt_cache = self._resolve_exe("apt-cache")
            if apt_get and apt_cache:
                return apt_get, apt_cache
            return None, None
        exe = self._resolve_exe(manager)
        return exe, exe

    def _detect_manager(self) -> str:
        if self._requested_manager is not None:
            return self._requested_manager
        for candidate in LINUX_MANAGER_ORDER:
            primary, query_exe = self._resolve_executables_for(candidate)
            if primary and query_exe:
                return candidate
        return "none"

    def _run_cmd(self, argv: list[str] | tuple[str, ...], *, timeout: float) -> tuple[int, str, str]:
        try:
            res = self._run_fn(
                list(argv),
                timeout=timeout,
                env=sanitized_package_env(),
                capture_output=True,
            )
        except ProcessTimeoutError as exc:
            raise PackageManagerError(f"{self.manager_name} command timed out after {timeout:g}s.") from exc
        except ProcessCancelledError as exc:
            raise PackageManagerError(f"{self.manager_name} command cancelled by user.") from exc
        except OSError as exc:
            raise PackageManagerError(f"Failed to execute {self.manager_name}: {type(exc).__name__}") from exc
        return res.returncode, res.stdout or "", res.stderr or ""

    def _is_root(self) -> bool:
        try:
            return int(self._geteuid_fn()) == 0
        except (TypeError, ValueError):
            return False

    def get_status(self, *, limits: PackageLimits | None = None) -> PackageManagerStatus:
        cfg = limits or PackageLimits()
        mgr = self._detect_manager()
        self.manager_name = mgr
        is_root = self._is_root()

        if mgr == "none":
            return PackageManagerStatus(
                manager="none",
                available=False,
                supported_on_os=True,
                executable_path=None,
                version="",
                sources_summary="No supported Linux package manager found (probed: apt, dnf, pacman, flatpak).",
                has_install_privileges=is_root,
                scope_note="System managers (apt/dnf/pacman) require root; flatpak supports --user without root.",
                note="Install apt, dnf, pacman, or flatpak to enable Linux package management.",
            )

        primary_exe, query_exe = self._resolve_executables_for(mgr)
        if not primary_exe or not query_exe:
            return PackageManagerStatus(
                manager=mgr,
                available=False,
                supported_on_os=True,
                executable_path=None,
                version="",
                sources_summary=f"{mgr} executable not found or blocked by safe executable resolution.",
                has_install_privileges=is_root if mgr != "flatpak" else True,
                scope_note=(
                    "User-scoped (--user) installs supported without root; --system requires root."
                    if mgr == "flatpak"
                    else "System package installation requires root (geteuid() == 0); NeuroShell never auto-elevates."
                ),
                note=f"{mgr} is unavailable on this host.",
            )

        version = ""
        note_parts: list[str] = []
        try:
            rc, out, err = self._run_cmd([primary_exe, "--version"], timeout=cfg.info_timeout_seconds)
            if rc == 0 and out.strip():
                first_line = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
                version = sanitize_untrusted_text(first_line, max_chars=80)
            elif rc != 0:
                note_parts.append(f"Version check exited {rc}: {sanitize_untrusted_text(err or out, max_chars=120)}")
        except PackageManagerError as exc:
            note_parts.append(str(exc))

        sources_summary = "System-configured package sources (read-only; refresh not performed)."
        if mgr == "flatpak":
            try:
                rc, out, _ = self._run_cmd(
                    [primary_exe, "remotes", "--columns=name,title,options"],
                    timeout=cfg.info_timeout_seconds,
                )
                if rc == 0 and out.strip():
                    remotes = [ln.split()[0] for ln in out.splitlines() if ln.strip()]
                    if remotes:
                        sources_summary = "Remotes: " + ", ".join(sanitize_untrusted_text(r, max_chars=48) for r in remotes)
            except PackageManagerError:
                pass
        elif mgr == "apt":
            try:
                rc, out, _ = self._run_cmd([query_exe, "policy"], timeout=cfg.info_timeout_seconds)
                if rc == 0 and out.strip():
                    sources_summary = "APT policy available (read-only; apt-get update not run)."
            except PackageManagerError:
                pass

        scope_note = (
            "flatpak defaults to --user scope (no root required); --system requires root."
            if mgr == "flatpak"
            else f"{mgr} performs system-level installations and requires root (geteuid() == 0); never auto-elevates."
        )
        return PackageManagerStatus(
            manager=mgr,
            available=True,
            supported_on_os=True,
            executable_path=primary_exe,
            version=version,
            sources_summary=sources_summary,
            has_install_privileges=True if mgr == "flatpak" else is_root,
            scope_note=scope_note,
            note=" ".join(note_parts).strip(),
        )

    def search_packages(
        self,
        query: str,
        *,
        limits: PackageLimits | None = None,
    ) -> list[PackageSearchResult]:
        cfg = limits or PackageLimits()
        clean_query = validate_search_query(query, limits=cfg)
        mgr = self._detect_manager()
        self.manager_name = mgr
        if mgr == "none":
            raise PackageManagerError("No supported Linux package manager (apt, dnf, pacman, flatpak) is available.")
        primary_exe, query_exe = self._resolve_executables_for(mgr)
        if not primary_exe or not query_exe:
            raise PackageManagerError(f"{mgr} executable is unavailable or failed safe executable resolution.")

        if mgr == "apt":
            argv = [query_exe, "search", "--", clean_query]
        elif mgr == "dnf":
            argv = [query_exe, "-q", "search", clean_query]
        elif mgr == "pacman":
            argv = [query_exe, "-Ss", clean_query]
        else:
            argv = [query_exe, "search", "--columns=application,name,version,remotes", clean_query]

        rc, out, err = self._run_cmd(argv, timeout=cfg.info_timeout_seconds)
        if rc != 0:
            # pacman -Ss returns 1 when no matches are found with empty output.
            if mgr == "pacman" and rc == 1 and not err.strip() and not out.strip():
                return []
            if "no matches found" in (out + "\n" + err).casefold():
                return []
            raise PackageManagerError(
                f"{mgr} search failed (exit {rc}): {sanitize_untrusted_text(err or out, max_chars=240)}"
            )

        if mgr == "apt":
            return self._parse_apt_search(out)
        if mgr == "dnf":
            return self._parse_dnf_search(out)
        if mgr == "pacman":
            return self._parse_pacman_search(out)
        return self._parse_flatpak_search(out)

    @staticmethod
    def _parse_apt_search(raw_output: str) -> list[PackageSearchResult]:
        results: list[PackageSearchResult] = []
        for line in raw_output.splitlines():
            stripped = line.strip()
            if not stripped or " - " not in stripped:
                continue
            pkg_id, summary = stripped.split(" - ", 1)
            pkg_id = pkg_id.strip()
            if not pkg_id:
                continue
            results.append(
                PackageSearchResult(
                    manager="apt",
                    package_id=sanitize_untrusted_text(pkg_id, max_chars=128),
                    name=sanitize_untrusted_text(pkg_id, max_chars=128),
                    version="",
                    source="system apt cache",
                    source_verified=False,
                    note=sanitize_untrusted_text(summary, max_chars=160),
                )
            )
        return results

    @staticmethod
    def _parse_dnf_search(raw_output: str) -> list[PackageSearchResult]:
        results: list[PackageSearchResult] = []
        for line in raw_output.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("=") or " : " not in stripped:
                continue
            left, summary = stripped.split(" : ", 1)
            pkg_token = left.strip().split(".", 1)[0]
            if not pkg_token:
                continue
            results.append(
                PackageSearchResult(
                    manager="dnf",
                    package_id=sanitize_untrusted_text(pkg_token, max_chars=128),
                    name=sanitize_untrusted_text(left.strip(), max_chars=128),
                    version="",
                    source="system dnf repos",
                    source_verified=False,
                    note=sanitize_untrusted_text(summary, max_chars=160),
                )
            )
        return results

    @staticmethod
    def _parse_pacman_search(raw_output: str) -> list[PackageSearchResult]:
        results: list[PackageSearchResult] = []
        lines = raw_output.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            if not line.strip() or line.startswith((" ", "\t")):
                i += 1
                continue
            parts = line.strip().split()
            repo_pkg = parts[0]
            version = parts[1] if len(parts) > 1 else ""
            if "/" in repo_pkg:
                repo, pkg_id = repo_pkg.split("/", 1)
                source_verified = True
            else:
                repo, pkg_id = "unknown", repo_pkg
                source_verified = False
            note = ""
            if i + 1 < len(lines) and lines[i + 1].startswith((" ", "\t")):
                note = sanitize_untrusted_text(lines[i + 1].strip(), max_chars=160)
                i += 1
            results.append(
                PackageSearchResult(
                    manager="pacman",
                    package_id=sanitize_untrusted_text(pkg_id, max_chars=128),
                    name=sanitize_untrusted_text(pkg_id, max_chars=128),
                    version=sanitize_untrusted_text(version, max_chars=64),
                    source=sanitize_untrusted_text(repo, max_chars=64),
                    source_verified=source_verified,
                    note=note,
                )
            )
            i += 1
        return results

    @staticmethod
    def _parse_flatpak_search(raw_output: str) -> list[PackageSearchResult]:
        results: list[PackageSearchResult] = []
        for line in raw_output.splitlines():
            stripped = line.strip()
            if not stripped or stripped.casefold().startswith("application id\t"):
                continue
            if "\t" in line:
                cols = [c.strip() for c in line.split("\t")]
            else:
                cols = stripped.split()
            if not cols or not cols[0] or "." not in cols[0]:
                continue
            app_id = cols[0]
            name = cols[1] if len(cols) > 1 else app_id
            version = cols[2] if len(cols) > 2 else ""
            remotes = cols[3] if len(cols) > 3 else ""
            clean_remote = sanitize_untrusted_text(remotes, max_chars=64)
            results.append(
                PackageSearchResult(
                    manager="flatpak",
                    package_id=sanitize_untrusted_text(app_id, max_chars=128),
                    name=sanitize_untrusted_text(name, max_chars=160),
                    version=sanitize_untrusted_text(version, max_chars=64),
                    source=clean_remote or "unknown",
                    source_verified=bool(clean_remote),
                    note="" if clean_remote else "Remote not reported by flatpak search.",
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
        mgr = self._detect_manager()
        self.manager_name = mgr
        if mgr == "none":
            validate_package_id(package_id, limits=cfg)
            raise PackageManagerError("No supported Linux package manager (apt, dnf, pacman, flatpak) is available.")
        clean_id = validate_package_id(package_id, manager=mgr, limits=cfg)
        primary_exe, query_exe = self._resolve_executables_for(mgr)
        if not primary_exe or not query_exe:
            raise PackageManagerError(f"{mgr} executable is unavailable or failed safe executable resolution.")

        if mgr == "apt":
            argv = [query_exe, "show", "--", clean_id]
        elif mgr == "dnf":
            argv = [query_exe, "-q", "info", clean_id]
        elif mgr == "pacman":
            argv = [query_exe, "-Si", clean_id]
        else:
            argv = [query_exe, "remote-info", "--user", "flathub", clean_id]

        rc, out, err = self._run_cmd(argv, timeout=cfg.info_timeout_seconds)
        if rc != 0 or not out.strip():
            raise PackageManagerError(
                f"{mgr} inspect failed for {clean_id!r} (exit {rc}): "
                f"{sanitize_untrusted_text(err or out or 'package not found', max_chars=240)}"
            )

        if mgr == "apt":
            return self._parse_apt_show(clean_id, out)
        if mgr == "dnf":
            return self._parse_dnf_info(clean_id, out)
        if mgr == "pacman":
            return self._parse_pacman_info(clean_id, out)
        return self._parse_flatpak_info(clean_id, out)

    @staticmethod
    def _parse_kv_colon(raw_output: str) -> dict[str, str]:
        fields: dict[str, str] = {}
        current_key = ""
        for line in raw_output.splitlines():
            if not line.strip():
                if fields:
                    break
                continue
            if line[0].isspace() and current_key:
                continue
            if ":" in line:
                key, val = line.split(":", 1)
                key_norm = key.strip().casefold()
                val_norm = val.strip()
                if key_norm:
                    current_key = key_norm
                    if val_norm and key_norm not in fields:
                        fields[key_norm] = val_norm
        return fields

    def _parse_apt_show(self, package_id: str, raw_output: str) -> PackageInfo:
        fields = self._parse_kv_colon(raw_output)
        version = sanitize_untrusted_text(fields.get("version", ""), max_chars=64)
        source = sanitize_untrusted_text(fields.get("apt-sources", ""), max_chars=120)
        notes: list[str] = []
        if not version:
            notes.append("Candidate version could not be verified from apt-cache show.")
        if not source:
            notes.append("APT source origin is not included in apt-cache show output.")
        return PackageInfo(
            manager="apt",
            package_id=sanitize_untrusted_text(fields.get("package", package_id), max_chars=128) or package_id,
            name=sanitize_untrusted_text(fields.get("package", package_id), max_chars=128) or package_id,
            version=version,
            source=source or "system apt cache (unverified origin)",
            source_verified=bool(source),
            version_verified=bool(version),
            publisher=sanitize_untrusted_text(fields.get("maintainer", ""), max_chars=128),
            summary=sanitize_untrusted_text(fields.get("description", ""), max_chars=240),
            homepage=sanitize_untrusted_text(fields.get("homepage", ""), max_chars=200),
            license_info="",
            note=" ".join(notes),
            declared_scope=InstallScope.SYSTEM,
        )

    def _parse_dnf_info(self, package_id: str, raw_output: str) -> PackageInfo:
        fields = self._parse_kv_colon(raw_output)
        ver = fields.get("version", "")
        rel = fields.get("release", "")
        combined_ver = f"{ver}-{rel}" if ver and rel else ver
        version = sanitize_untrusted_text(combined_ver, max_chars=64)
        repo = sanitize_untrusted_text(fields.get("repository", "") or fields.get("from repo", ""), max_chars=64)
        notes: list[str] = []
        if not version:
            notes.append("Candidate version could not be verified from dnf info.")
        if not repo:
            notes.append("Repository origin could not be verified from dnf info.")
        return PackageInfo(
            manager="dnf",
            package_id=sanitize_untrusted_text(fields.get("name", package_id), max_chars=128) or package_id,
            name=sanitize_untrusted_text(fields.get("name", package_id), max_chars=128) or package_id,
            version=version,
            source=repo or "unverified",
            source_verified=bool(repo),
            version_verified=bool(version),
            publisher=sanitize_untrusted_text(fields.get("packager", ""), max_chars=128),
            summary=sanitize_untrusted_text(fields.get("summary", "") or fields.get("description", ""), max_chars=240),
            homepage=sanitize_untrusted_text(fields.get("url", ""), max_chars=200),
            license_info=sanitize_untrusted_text(fields.get("license", ""), max_chars=120),
            note=" ".join(notes),
            declared_scope=InstallScope.SYSTEM,
        )

    def _parse_pacman_info(self, package_id: str, raw_output: str) -> PackageInfo:
        fields = self._parse_kv_colon(raw_output)
        version = sanitize_untrusted_text(fields.get("version", ""), max_chars=64)
        repo = sanitize_untrusted_text(fields.get("repository", ""), max_chars=64)
        notes: list[str] = []
        if not version:
            notes.append("Candidate version could not be verified from pacman -Si.")
        if not repo:
            notes.append("Repository origin could not be verified from pacman -Si.")
        return PackageInfo(
            manager="pacman",
            package_id=sanitize_untrusted_text(fields.get("name", package_id), max_chars=128) or package_id,
            name=sanitize_untrusted_text(fields.get("name", package_id), max_chars=128) or package_id,
            version=version,
            source=repo or "unverified",
            source_verified=bool(repo),
            version_verified=bool(version),
            publisher=sanitize_untrusted_text(fields.get("packager", ""), max_chars=128),
            summary=sanitize_untrusted_text(fields.get("description", ""), max_chars=240),
            homepage=sanitize_untrusted_text(fields.get("url", ""), max_chars=200),
            license_info=sanitize_untrusted_text(fields.get("licenses", ""), max_chars=120),
            note=" ".join(notes),
            declared_scope=InstallScope.SYSTEM,
        )

    def _parse_flatpak_info(self, package_id: str, raw_output: str) -> PackageInfo:
        fields = self._parse_kv_colon(raw_output)
        first_line = next((ln.strip() for ln in raw_output.splitlines() if ln.strip()), "")
        display_name = package_id
        summary = fields.get("subject", "") or fields.get("description", "")
        if " - " in first_line and ":" not in first_line.split(" - ", 1)[0]:
            left, right = first_line.split(" - ", 1)
            display_name = left.strip() or package_id
            if not summary:
                summary = right.strip()
        version = sanitize_untrusted_text(fields.get("version", ""), max_chars=64)
        origin = sanitize_untrusted_text(
            fields.get("origin", "") or fields.get("remote", "") or "flathub",
            max_chars=64,
        )
        notes: list[str] = []
        if not version:
            notes.append("Candidate version could not be verified from flatpak remote-info.")
        return PackageInfo(
            manager="flatpak",
            package_id=sanitize_untrusted_text(fields.get("id", package_id), max_chars=128) or package_id,
            name=sanitize_untrusted_text(display_name, max_chars=160),
            version=version,
            source=origin,
            source_verified=bool(origin),
            version_verified=bool(version),
            publisher="",
            summary=sanitize_untrusted_text(summary, max_chars=240),
            homepage="",
            license_info=sanitize_untrusted_text(fields.get("license", ""), max_chars=120),
            note=" ".join(notes),
            declared_scope=InstallScope.USER,
        )

    def _build_install_argv(self, mgr: str, exe: str, clean_id: str, scope: InstallScope) -> tuple[str, ...]:
        if mgr == "apt":
            return (exe, "install", "-y", "--no-install-recommends", clean_id)
        if mgr == "dnf":
            return (exe, "install", "-y", clean_id)
        if mgr == "pacman":
            return (exe, "-S", "--noconfirm", clean_id)
        if mgr == "flatpak":
            scope_flag = "--system" if scope == InstallScope.SYSTEM else "--user"
            return (exe, "install", scope_flag, "--noninteractive", "-y", clean_id)
        raise PackageManagerError(f"Unsupported Linux package manager {mgr!r}.")

    def build_install_preview(
        self,
        package_id: str,
        *,
        scope: InstallScope = InstallScope.USER,
        limits: PackageLimits | None = None,
    ) -> InstallPreview:
        cfg = limits or PackageLimits()
        if scope == InstallScope.UNKNOWN:
            raise PackageManagerError("Install scope must be 'user' or 'system'.")

        mgr = self._detect_manager()
        self.manager_name = mgr
        is_root = self._is_root()

        if mgr == "none":
            clean_id = validate_package_id(package_id, limits=cfg)
            digest = compute_install_approval_digest(
                os_name=self.os_name,
                manager="none",
                package_id=clean_id,
                candidate_version="",
                source="",
                executable_path="",
                argv=(),
                scope=scope,
            )
            return InstallPreview(
                os_name=self.os_name,
                manager="none",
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
                expected_impact="No installation will occur (no supported Linux package manager found).",
                warnings=(DEFAULT_SCRIPT_WARNING,),
                approval_digest=digest,
                can_execute=False,
                block_reason="No supported Linux package manager (apt, dnf, pacman, flatpak) is available.",
            )

        clean_id = validate_package_id(package_id, manager=mgr, limits=cfg)
        primary_exe, query_exe = self._resolve_executables_for(mgr)
        effective_scope = scope if mgr == "flatpak" else InstallScope.SYSTEM

        if not primary_exe or not query_exe:
            digest = compute_install_approval_digest(
                os_name=self.os_name,
                manager=mgr,
                package_id=clean_id,
                candidate_version="",
                source="",
                executable_path="",
                argv=(),
                scope=effective_scope,
            )
            return InstallPreview(
                os_name=self.os_name,
                manager=mgr,
                package_id=clean_id,
                candidate_version="",
                version_verified=False,
                source="",
                source_verified=False,
                executable_path="",
                argv=(),
                scope=effective_scope,
                has_required_privileges=is_root if effective_scope == InstallScope.SYSTEM else True,
                privileged_escalation_refused=False,
                expected_impact=f"No installation will occur ({mgr} executable unavailable).",
                warnings=(DEFAULT_SCRIPT_WARNING,),
                approval_digest=digest,
                can_execute=False,
                block_reason=f"{mgr} executable not found or blocked by safe executable policy.",
            )

        info = self.inspect_package(clean_id, limits=cfg)
        argv = self._build_install_argv(mgr, primary_exe, clean_id, effective_scope)

        warnings: list[str] = [DEFAULT_SCRIPT_WARNING]
        if not info.version_verified:
            warnings.append("Candidate version could not be verified from package manager metadata.")
        if not info.source_verified:
            warnings.append("Package source/origin could not be independently verified from package metadata.")
        if not info.license_info:
            warnings.append("Package license information could not be verified from package metadata.")

        requires_root = effective_scope == InstallScope.SYSTEM
        has_required_privileges = is_root if requires_root else True
        privileged_escalation_refused = requires_root and not is_root
        can_execute = has_required_privileges
        block_reason = ""
        if privileged_escalation_refused:
            block_reason = (
                "System package installation requires root privileges (geteuid() == 0); "
                "NeuroShell never auto-elevates (no sudo/su/doas/pkexec)."
            )
            warnings.append("Automatic privilege escalation (sudo/su/doas/pkexec) is disabled.")
        elif requires_root:
            warnings.append("System-wide installation modifies system directories and packages.")

        expected_impact = (
            f"Install {clean_id}"
            + (f" ({info.version})" if info.version else "")
            + f" via {mgr} in {effective_scope.value} scope."
        )

        digest = compute_install_approval_digest(
            os_name=self.os_name,
            manager=mgr,
            package_id=clean_id,
            candidate_version=info.version,
            source=info.source,
            executable_path=primary_exe,
            argv=argv,
            scope=effective_scope,
        )

        return InstallPreview(
            os_name=self.os_name,
            manager=mgr,
            package_id=clean_id,
            candidate_version=info.version,
            version_verified=info.version_verified,
            source=info.source,
            source_verified=info.source_verified,
            executable_path=primary_exe,
            argv=argv,
            scope=effective_scope,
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
        mgr = self._detect_manager()
        if cancel_event is not None and cancel_event.is_set():
            return InstallResult(
                ok=False,
                manager=preview.manager,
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
                manager=preview.manager,
                package_id=preview.package_id,
                argv=preview.argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=preview.block_reason or "Installation blocked by privilege policy.",
                error_code="privilege_refused" if preview.privileged_escalation_refused else "blocked",
            )

        if mgr == "none" or preview.manager != mgr:
            return InstallResult(
                ok=False,
                manager=preview.manager,
                package_id=preview.package_id,
                argv=preview.argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=f"Requested package manager {preview.manager!r} is unavailable.",
                error_code="unavailable",
            )

        clean_id = validate_package_id(preview.package_id, manager=mgr, limits=cfg)
        primary_exe, query_exe = self._resolve_executables_for(mgr)
        if not primary_exe or not query_exe:
            return InstallResult(
                ok=False,
                manager=mgr,
                package_id=clean_id,
                argv=preview.argv,
                returncode=-1,
                scope=preview.scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=f"{mgr} executable is unavailable or failed safe executable resolution.",
                error_code="unavailable",
            )

        effective_scope = preview.scope if mgr == "flatpak" else InstallScope.SYSTEM
        if effective_scope == InstallScope.SYSTEM and not self._is_root():
            return InstallResult(
                ok=False,
                manager=mgr,
                package_id=clean_id,
                argv=preview.argv,
                returncode=-1,
                scope=effective_scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=(
                    "System package installation requires root privileges (geteuid() == 0); "
                    "NeuroShell never auto-elevates (no sudo/su/doas/pkexec)."
                ),
                error_code="privilege_refused",
            )

        expected_argv = self._build_install_argv(mgr, primary_exe, clean_id, effective_scope)
        if tuple(preview.argv) != expected_argv:
            raise PackageManagerError(f"{mgr} argv failed exact fixed-argument revalidation before execution.")
        if any(os.path.basename(arg).casefold() in _PRIVILEGE_ESCALATION_TOOLS for arg in expected_argv):
            raise PackageManagerError("Privilege escalation wrapper forbidden.")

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
                manager=mgr,
                package_id=clean_id,
                argv=expected_argv,
                returncode=-1,
                scope=effective_scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=f"{mgr} install timed out after {cfg.command_timeout_seconds:g}s.",
                timed_out=True,
                error_code="timeout",
            )
        except ProcessCancelledError:
            return InstallResult(
                ok=False,
                manager=mgr,
                package_id=clean_id,
                argv=expected_argv,
                returncode=-1,
                scope=effective_scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=f"{mgr} install cancelled by user.",
                cancelled=True,
                error_code="cancelled",
            )
        except OSError as exc:
            return InstallResult(
                ok=False,
                manager=mgr,
                package_id=clean_id,
                argv=expected_argv,
                returncode=-1,
                scope=effective_scope,
                stdout_excerpt="",
                stderr_excerpt="",
                truncated=False,
                message=f"Failed to start {mgr}: {type(exc).__name__}",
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
            manager=mgr,
            package_id=clean_id,
            argv=expected_argv,
            returncode=res.returncode,
            scope=effective_scope,
            stdout_excerpt=stdout_excerpt,
            stderr_excerpt=stderr_excerpt,
            truncated=truncated,
            message=(
                f"Installed {clean_id} via {mgr} ({effective_scope.value} scope)."
                if ok
                else f"{mgr} install exited with code {res.returncode}."
            ),
            error_code="" if ok else "command_failed",
        )

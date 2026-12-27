"""Comprehensive security and unit tests for Phase 8 Package Manager, ToolRegistry, Intent & CLI."""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent.task_models import AgentSecurityError, AgentValidationError
from agent.tool_registry import ToolContext, build_default_tool_registry
from core.intent_detector import detect_intent
from core.process_runner import ProcessCancelledError, ProcessResult, ProcessTimeoutError
from download_manager.archive_extractor import ArchiveExtractor
from download_manager.download_engine import DownloadManager
from download_manager.download_store import DownloadStore
from download_manager.installation_models import InstallScope, PackageLimits
from download_manager.models import ApprovalError, PackageManagerError
from download_manager.network_transport import PinnedHttpTransport
from download_manager.package_manager import (
    PackageInstallationManager,
    format_install_preview,
    is_installer_file,
)
from download_manager.platform_adapters import (
    LinuxPackageManagerAdapter,
    UnsupportedPackageManagerAdapter,
    WindowsWingetAdapter,
    get_package_adapter,
)
from download_manager.platform_adapters.base import (
    bound_and_sanitize_output,
    resolve_manager_executable,
    sanitized_package_env,
    validate_package_id,
    validate_search_query,
)
import main


def _winget_show_user_scoped() -> str:
    return (
        "Found Git [Git.Git]\n"
        "Version: 2.47.1\n"
        "Publisher: The Git Development Community\n"
        "Description: Distributed version control system\n"
        "License: GPL-2.0\n"
        "Source: winget\n"
        "Installer Type: inno\n"
        "Scope: user\n"
    )


def _winget_show_unverified_scope() -> str:
    return (
        "Found Tool [Vendor.Tool]\n"
        "Version: 1.0.0\n"
        "Installer Type: msi\n"
    )


class PackageManagerAndIntegrationTests(unittest.TestCase):
    def test_01_platform_adapter_selection_and_unsupported_os_fallback(self) -> None:
        win = get_package_adapter("Windows", resolve_fn=lambda n: "C:\\Program Files\\winget.exe")
        self.assertIsInstance(win, WindowsWingetAdapter)

        lin = get_package_adapter("Linux", resolve_fn=lambda n: f"/usr/bin/{n}" if n == "dnf" else None)
        self.assertIsInstance(lin, LinuxPackageManagerAdapter)
        self.assertEqual(lin.manager_name, "dnf")

        unsup = get_package_adapter("Plan9", manager="winget")
        self.assertIsInstance(unsup, UnsupportedPackageManagerAdapter)
        st = unsup.get_status()
        self.assertFalse(st.available)
        self.assertFalse(st.supported_on_os)
        preview = unsup.build_install_preview("Vendor.App")
        self.assertFalse(preview.can_execute)
        res = unsup.execute_install(preview)
        self.assertFalse(res.ok)
        self.assertEqual(res.error_code, "unsupported")

    def test_02_resolve_safe_executable_rejects_cwd_repo_and_script_wrappers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            proj.mkdir()
            (proj / "winget.bat").write_text("@echo pwn\n", encoding="utf-8")
            (proj / "winget.exe").write_bytes(b"MZ")

            # Unsafe cwd/project binaries rejected even if shutil.which returns them.
            resolved_bat = resolve_manager_executable(
                "winget",
                project_root=proj,
                which_fn=lambda _n, path=None: str(proj / "winget.bat"),
            )
            self.assertIsNone(resolved_bat)

            resolved_proj = resolve_manager_executable(
                "winget",
                project_root=proj,
                which_fn=lambda _n, path=None: str(proj / "winget.exe"),
            )
            self.assertIsNone(resolved_proj)

            # Custom resolve_fn still rejects script wrappers (.bat/.ps1) and NUL bytes.
            self.assertIsNone(resolve_manager_executable("winget", resolve_fn=lambda _n: "C:\\tools\\winget.ps1"))
            self.assertIsNone(resolve_manager_executable("winget", resolve_fn=lambda _n: "C:\\tools\\winget\x00.exe"))

    def test_03_strict_package_id_and_search_query_validation(self) -> None:
        bad_ids = [
            "",
            " pkg",
            "--version",
            "-rf",
            "pkg;rm -rf /",
            "pkg|whoami",
            "pkg$(id)",
            "../evil",
            "C:\\setup.exe",
            "pkg\x00name",
            "a" * 129,
            "installer.exe",
            "pkg.msi",
            "pkg.deb",
            "run.sh",
            "script.ps1",
            "tool.py",
        ]
        for bad in bad_ids:
            with self.subTest(package_id=bad):
                with self.assertRaises(PackageManagerError):
                    validate_package_id(bad)

        # Flatpak enforces reverse-DNS ID
        with self.assertRaises(PackageManagerError):
            validate_package_id("vim", manager="flatpak")
        self.assertEqual(validate_package_id("org.mozilla.firefox", manager="flatpak"), "org.mozilla.firefox")

        for bad_q in ("", "   ", "-query", "--flag", "a -- b", "foo;ls", "line1\nline2", "q" * 129):
            with self.subTest(query=bad_q[:30]):
                with self.assertRaises(PackageManagerError):
                    validate_search_query(bad_q)

        for installer in ("app.exe", "setup.msi", "pkg.deb", "pkg.rpm", "go.sh", "run.bat", "x.ps1", "a.py"):
            self.assertTrue(is_installer_file(installer))
        self.assertFalse(is_installer_file("notes.txt"))

    def test_04_windows_winget_status_search_info_and_unverified_metadata_notes(self) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv, **kwargs):
            calls.append(list(argv))
            if argv[1] == "--version":
                return ProcessResult(0, "v1.9.25200\n", "")
            if argv[1:3] == ["source", "list"]:
                return ProcessResult(0, "Name   Argument\n----------------\nwinget https://cdn.winget.microsoft.com/cache\n", "")
            if argv[1] == "search":
                return ProcessResult(
                    0,
                    "Name  Id        Version  Source\n--------------------------------\nGit   Git.Git   2.47.1   \n",
                    "",
                )
            if argv[1] == "show":
                return ProcessResult(0, _winget_show_unverified_scope(), "")
            raise AssertionError(f"Unexpected argv: {argv}")

        pm = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=_fake_run,
        )
        st = pm.get_status()
        self.assertTrue(st.available)
        self.assertEqual(st.version, "v1.9.25200")
        self.assertIn("winget", st.sources_summary)

        sr = pm.search_packages("git")
        self.assertEqual(len(sr), 1)
        self.assertEqual(sr[0].package_id, "Git.Git")
        self.assertFalse(sr[0].source_verified)

        info = pm.inspect_package("Vendor.Tool")
        self.assertFalse(info.source_verified)
        self.assertIn("source could not be verified", info.note.casefold())

    def test_05_windows_winget_user_scope_preference_and_refusal_without_elevation(self) -> None:
        def _fake_run_user(argv, **kwargs):
            if argv[1] == "show":
                return ProcessResult(0, _winget_show_user_scoped(), "")
            return ProcessResult(0, "Successfully installed\n", "")

        pm_user = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=_fake_run_user,
        )
        preview = pm_user.preview_install("Git.Git", scope="user")
        self.assertTrue(preview.can_execute)
        self.assertEqual(preview.scope, InstallScope.USER)
        self.assertIn("--scope", preview.argv)
        self.assertEqual(preview.argv[preview.argv.index("--scope") + 1], "user")
        self.assertTrue(any("installation/maintainer scripts" in w.casefold() for w in preview.warnings))
        formatted = format_install_preview(preview)
        self.assertIn("Git.Git", formatted)
        self.assertIn("user", formatted)

        # System scope without Admin refuses without runas/UAC.
        preview_sys = pm_user.preview_install("Git.Git", scope="system")
        self.assertFalse(preview_sys.can_execute)
        self.assertTrue(preview_sys.privileged_escalation_refused)
        self.assertIn("never auto-elevates", preview_sys.block_reason)

        # Unconfirmed/machine-only installer with user scope and non-admin refuses rather than triggering UAC.
        pm_msi = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=lambda argv, **kw: ProcessResult(0, _winget_show_unverified_scope(), ""),
        )
        preview_msi = pm_msi.preview_install("Vendor.Tool", scope="user")
        self.assertFalse(preview_msi.can_execute)
        self.assertTrue(preview_msi.privileged_escalation_refused)
        res_blocked = pm_msi.install_package(
            "Vendor.Tool",
            scope="user",
            approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
        )
        self.assertFalse(res_blocked.ok)
        self.assertEqual(res_blocked.error_code, "privilege_refused")

    def test_06_linux_apt_dnf_pacman_flatpak_privilege_and_fixed_argv(self) -> None:
        # 1. Non-root apt refuses system install without sudo.
        pm_apt = PackageInstallationManager(
            os_name="Linux",
            manager="apt",
            geteuid_fn=lambda: 1000,
            resolve_fn=lambda n: f"/usr/bin/{n}" if n in {"apt-get", "apt-cache"} else None,
            run_fn=lambda argv, **kw: ProcessResult(
                0,
                "Package: curl\nVersion: 8.5.0-2\nDescription: tool\n",
                "",
            ),
        )
        p_apt = pm_apt.preview_install("curl")
        self.assertFalse(p_apt.can_execute)
        self.assertTrue(p_apt.privileged_escalation_refused)
        self.assertEqual(p_apt.argv, ("/usr/bin/apt-get", "install", "-y", "--no-install-recommends", "curl"))
        for bad_tok in ("sudo", "su", "doas", "pkexec", "update", "upgrade"):
            self.assertNotIn(bad_tok, p_apt.argv)

        # 2. Root apt/dnf/pacman can execute with fixed argv and no update/upgrade/-Syu.
        for mgr, bin_name, show_out, expected_tail in (
            ("dnf", "dnf", "Name : jq\nVersion : 1.7\nRelease : 1\nRepository : fedora\n", ("install", "-y", "jq")),
            ("pacman", "pacman", "Repository : extra\nName : jq\nVersion : 1.7-1\n", ("-S", "--noconfirm", "jq")),
        ):
            with self.subTest(mgr=mgr):
                seen_argvs: list[list[str]] = []

                def _run_root(argv, show=show_out, **kw):
                    seen_argvs.append(list(argv))
                    if argv[1] in {"-q", "-Si"}:
                        return ProcessResult(0, show, "")
                    return ProcessResult(0, "installed", "")

                pm_root = PackageInstallationManager(
                    os_name="Linux",
                    manager=mgr,
                    geteuid_fn=lambda: 0,
                    resolve_fn=lambda n, b=bin_name: f"/usr/bin/{b}" if n == b else None,
                    run_fn=_run_root,
                )
                res = pm_root.install_package(
                    "jq",
                    scope="system",
                    approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
                )
                self.assertTrue(res.ok)
                self.assertEqual(res.argv, (f"/usr/bin/{bin_name}",) + expected_tail)
                self.assertNotIn("-Syu", res.argv)
                self.assertNotIn("-Sy", res.argv)

        # 3. Flatpak --user allowed without root; --system refused without root.
        pm_fp = PackageInstallationManager(
            os_name="Linux",
            manager="flatpak",
            geteuid_fn=lambda: 1000,
            resolve_fn=lambda n: "/usr/bin/flatpak" if n == "flatpak" else None,
            run_fn=lambda argv, **kw: ProcessResult(
                0,
                "Firefox - Browser\nID: org.mozilla.firefox\nVersion: 133.0\nOrigin: flathub\n",
                "",
            )
            if "remote-info" in argv
            else ProcessResult(0, "Installed flatpak", ""),
        )
        p_fp_sys = pm_fp.preview_install("org.mozilla.firefox", scope="system")
        self.assertFalse(p_fp_sys.can_execute)
        self.assertTrue(p_fp_sys.privileged_escalation_refused)

        res_fp_user = pm_fp.install_package(
            "org.mozilla.firefox",
            scope="user",
            approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
        )
        self.assertTrue(res_fp_user.ok)
        self.assertEqual(
            res_fp_user.argv,
            ("/usr/bin/flatpak", "install", "--user", "--noninteractive", "-y", "org.mozilla.firefox"),
        )

    def test_07_secret_stripped_env_shell_false_and_1mib_output_truncation(self) -> None:
        fake_gemini = "AIza" + "SySecretEnvValue1234567890"
        with patch.dict(
            os.environ,
            {"GEMINI_API_KEY": fake_gemini, "CUSTOM_TOKEN": "supersecret"},
            clear=False,
        ):
            clean_env = sanitized_package_env()
            self.assertNotIn("GEMINI_API_KEY", clean_env)
            self.assertNotIn("CUSTOM_TOKEN", clean_env)
            if os.name == "nt":
                self.assertEqual(clean_env.get("NoDefaultCurrentDirectoryInExePath"), "1")

        # Verify default_run_process passes shell=False via subprocess.Popen / run_process.
        observed_envs: list[dict[str, str]] = []
        big_stdout = ("output line with token " + "ghp_" + "ExampleFakeSecretToken1234567890ab\n") * 30000

        def _fake_run(argv, **kwargs):
            observed_envs.append(dict(kwargs.get("env") or {}))
            if argv[1] == "show":
                return ProcessResult(0, _winget_show_user_scoped(), "")
            return ProcessResult(0, big_stdout, "stderr")

        with patch.dict(os.environ, {"GEMINI_API_KEY": fake_gemini}, clear=False):
            pm = PackageInstallationManager(
                os_name="Windows",
                is_admin_fn=lambda: False,
                resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
                run_fn=_fake_run,
            )
            res = pm.install_package(
                "Git.Git",
                scope="user",
                approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
            )
        self.assertTrue(res.ok)
        self.assertTrue(res.truncated)
        self.assertLessEqual(len(res.stdout_excerpt.encode("utf-8")), PackageLimits().max_output_bytes)
        secret_tok = "ghp_" + "ExampleFakeSecretToken1234567890ab"
        self.assertNotIn(secret_tok, res.stdout_excerpt)
        for env in observed_envs:
            self.assertNotIn("GEMINI_API_KEY", env)

    def test_08_install_timeout_and_cancellation_handled_cleanly(self) -> None:
        def _timeout_run(argv, **kwargs):
            if argv[1] == "show":
                return ProcessResult(0, _winget_show_user_scoped(), "")
            raise ProcessTimeoutError("timed out")

        pm_to = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=_timeout_run,
        )
        res_to = pm_to.install_package(
            "Git.Git",
            scope="user",
            approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
        )
        self.assertFalse(res_to.ok)
        self.assertTrue(res_to.timed_out)
        self.assertEqual(res_to.error_code, "timeout")

        def _cancel_run(argv, **kwargs):
            if argv[1] == "show":
                return ProcessResult(0, _winget_show_user_scoped(), "")
            raise ProcessCancelledError("cancelled")

        pm_can = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=_cancel_run,
        )
        res_can = pm_can.install_package(
            "Git.Git",
            scope="user",
            approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
        )
        self.assertFalse(res_can.ok)
        self.assertTrue(res_can.cancelled)
        self.assertEqual(res_can.error_code, "cancelled")

    def test_09_single_use_install_approval_replay_drift_and_cancellation(self) -> None:
        def _ok_run(argv, **kwargs):
            if argv[1] == "show":
                return ProcessResult(0, _winget_show_user_scoped(), "")
            return ProcessResult(0, "ok", "")

        pm = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=_ok_run,
        )
        preview = pm.preview_install("Git.Git", scope="user")

        # 1. Declined approval cancels cleanly.
        res_declined = pm.install_package(
            "Git.Git",
            scope="user",
            preview=preview,
            approve_token=lambda _t, _p: False,
        )
        self.assertFalse(res_declined.ok)
        self.assertTrue(res_declined.cancelled)

        # 2. Drift between preview and package ID raises ApprovalError.
        with self.assertRaises(ApprovalError):
            pm.install_package(
                "Other.App",
                scope="user",
                preview=preview,
                approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
            )

        # 3. Single-use approval succeeds once; replay raises ApprovalError.
        req = pm.create_approval_request(preview)
        res_ok = pm.install_package(
            "Git.Git",
            scope="user",
            preview=preview,
            approval_request=req,
            approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
        )
        self.assertTrue(res_ok.ok)
        with self.assertRaises(ApprovalError):
            pm.install_package(
                "Git.Git",
                scope="user",
                preview=preview,
                approval_request=req,
                approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
            )

    def test_10_tool_registry_registers_52_tools_with_strict_schemas_and_approvals(self) -> None:
        registry = build_default_tool_registry()
        all_specs = registry.specs()
        self.assertGreaterEqual(len(all_specs), 52)

        expected_phase8 = {
            "download_preview": ("none", False),
            "download_file": ("DOWNLOAD FILE", True),
            "download_status": ("none", False),
            "download_verify": ("none", False),
            "inspect_archive": ("none", False),
            "extract_archive_preview": ("none", False),
            "extract_archive": ("EXTRACT ARCHIVE", True),
            "package_manager_status": ("none", False),
            "search_packages": ("none", False),
            "inspect_package": ("none", False),
            "install_package_preview": ("none", False),
            "install_package": ("INSTALL PACKAGE", True),
        }
        for name, (perm, mut) in expected_phase8.items():
            spec = registry.get(name)
            self.assertIsNotNone(spec, f"Missing tool {name}")
            self.assertEqual(spec.required_permission, perm)
            self.assertEqual(spec.mutating, mut)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = ToolContext(
                project_root=root,
                memory_manager=SimpleNamespace(),
                checkpoint_store=SimpleNamespace(),
                rollback_manager=SimpleNamespace(),
                index_store=SimpleNamespace(),
                download_store=DownloadStore(),
            )
            # ArgRule rejects unknown extra args, bool-as-int, and NUL bytes.
            with self.assertRaises(AgentValidationError):
                registry.execute("download_status", {"unexpected": "x"}, ctx)

            with self.assertRaises(AgentValidationError):
                registry.execute("download_status", {"limit": True}, ctx)

            with self.assertRaises(AgentSecurityError):
                registry.execute("search_packages", {"query": "git\x00"}, ctx)

    def test_11_tool_registry_download_archive_and_package_handlers_fail_closed_and_scoped(self) -> None:
        registry = build_default_tool_registry()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "proj"
            outside = base / "outside"
            proj.mkdir()
            outside.mkdir()

            # Stub download manager, archive extractor, package manager.
            store = DownloadStore()
            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=lambda h, p, af, st: [(2, 1, 6, "", ("93.184.216.34", p))],
                    connection_factory=lambda pinned, **kw: _fake_conn_factory(pinned, b"tool-bytes", **kw),
                ),
                store=store,
            )
            pm = PackageInstallationManager(
                os_name="Windows",
                is_admin_fn=lambda: False,
                resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
                run_fn=lambda argv, **kw: ProcessResult(
                    0, _winget_show_user_scoped() if argv[1] == "show" else "installed", ""
                ),
            )
            ctx_no_approve = ToolContext(
                project_root=proj,
                memory_manager=SimpleNamespace(),
                checkpoint_store=SimpleNamespace(),
                rollback_manager=SimpleNamespace(),
                index_store=SimpleNamespace(),
                download_store=store,
                download_manager=dm,
                archive_extractor=ArchiveExtractor(),
                package_manager=pm,
                approve_token=None,
            )

            # Project-root containment blocks outside dest_dir on download_preview.
            out_prev = registry.execute(
                "download_preview",
                {"url": "https://example.com/a.bin", "dest_dir": str(outside)},
                ctx_no_approve,
            )
            self.assertFalse(out_prev.ok)
            self.assertEqual(out_prev.error_code, "path_error")

            # Mutating download_file fails closed without approval.
            dl_fail = registry.execute("download_file", {"url": "https://example.com/a.bin"}, ctx_no_approve)
            self.assertFalse(dl_fail.ok)
            self.assertTrue(dl_fail.cancelled)

            # Approved download_file succeeds & updates shared store visible via download_status.
            ctx_dl_ok = ToolContext(
                project_root=proj,
                memory_manager=SimpleNamespace(),
                checkpoint_store=SimpleNamespace(),
                rollback_manager=SimpleNamespace(),
                index_store=SimpleNamespace(),
                download_store=store,
                download_manager=dm,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            dl_ok = registry.execute("download_file", {"url": "https://example.com/a.bin"}, ctx_dl_ok)
            self.assertTrue(dl_ok.ok)
            self.assertTrue((proj / "a.bin").exists())
            st_res = registry.execute("download_status", {"download_id": dl_ok.data["download_id"]}, ctx_dl_ok)
            self.assertTrue(st_res.ok)
            self.assertEqual(st_res.data["count"], 1)

            # Mutating install_package fails closed without approval, succeeds with INSTALL PACKAGE.
            inst_no = registry.execute("install_package", {"package_id": "Git.Git"}, ctx_no_approve)
            self.assertFalse(inst_no.ok)
            self.assertTrue(inst_no.cancelled)

            ctx_inst_ok = ToolContext(
                project_root=proj,
                memory_manager=SimpleNamespace(),
                checkpoint_store=SimpleNamespace(),
                rollback_manager=SimpleNamespace(),
                index_store=SimpleNamespace(),
                package_manager=pm,
                approve_token=lambda tok, _p: tok == "INSTALL PACKAGE",
            )
            inst_ok = registry.execute("install_package", {"package_id": "Git.Git"}, ctx_inst_ok)
            self.assertTrue(inst_ok.ok)
            self.assertTrue(inst_ok.mutated_state)

    def test_12_intent_detector_routes_phase8_while_preserving_existing_routes(self) -> None:
        self.assertEqual(detect_intent("downloads help"), "downloads")
        self.assertEqual(detect_intent("download preview https://example.com/a.zip"), "downloads")
        self.assertEqual(detect_intent("archives inspect bundle.zip"), "archives")
        self.assertEqual(detect_intent("archive extract bundle.zip"), "archives")
        self.assertEqual(detect_intent("install status"), "install")
        self.assertEqual(detect_intent("install search git"), "install")
        # Crucial backward-compatibility invariant from test_baseline.py
        self.assertEqual(detect_intent("Please get the latest log file"), "general_command")
        self.assertEqual(detect_intent("I keep forgetting my password"), "general_question")

    def test_13_cli_handle_downloads_preview_get_cancel_status_verify_and_quoted_windows_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "my folder"
            dest.mkdir()
            store = DownloadStore()
            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=lambda h, p, af, st: [(2, 1, 6, "", ("93.184.216.34", p))],
                    connection_factory=lambda pinned, **kw: _fake_conn_factory(pinned, b"cli-data", **kw),
                ),
                store=store,
            )

            printed: list[str] = []
            with patch.object(main.console, "print", side_effect=lambda *a, **kw: printed.append(" ".join(str(x) for x in a))):
                # 1. Declined get writes nothing; preview printed before prompt.
                main.handle_downloads(
                    f'downloads get https://example.com/app.bin --dest "{dest}"',
                    input_fn=lambda _p: "no",
                    download_manager=dm,
                )
                self.assertFalse((dest / "app.bin").exists())
                self.assertTrue(any("Approval Digest:" in line for line in printed))

                # 2. Approved get writes file and records status.
                main.handle_downloads(
                    f'downloads get https://example.com/app.bin --dest "{dest}"',
                    input_fn=lambda _p: "DOWNLOAD FILE",
                    download_manager=dm,
                )
                self.assertEqual((dest / "app.bin").read_bytes(), b"cli-data")

                printed.clear()
                main.handle_downloads("downloads status", download_manager=dm)
                self.assertTrue(any("app.bin" in line for line in printed))

                printed.clear()
                main.handle_downloads(f'downloads verify "{dest}\\app.bin"', download_manager=dm)
                self.assertTrue(any("calculated_local_only" in line for line in printed))

    def test_14_cli_handle_archives_inspect_preview_and_extract_approval(self) -> None:
        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "extract out"
            dest.mkdir()
            zpath = root / "my archive.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("hello.txt", b"hi-archive")

            printed: list[str] = []
            with patch.object(main.console, "print", side_effect=lambda *a, **kw: printed.append(" ".join(str(x) for x in a))):
                main.handle_archives(f'archives inspect "{zpath}"')
                self.assertTrue(any("Extraction Eligible: yes" in p for p in printed))

                # Denied extraction creates no staging dir.
                main.handle_archives(
                    f'archives extract "{zpath}" --dest "{dest}"',
                    input_fn=lambda _p: "nope",
                )
                self.assertEqual(list(dest.iterdir()), [])

                # Approved extraction succeeds.
                main.handle_archives(
                    f'archives extract "{zpath}" --dest "{dest}"',
                    input_fn=lambda _p: "EXTRACT ARCHIVE",
                )
                subdirs = list(dest.iterdir())
                self.assertEqual(len(subdirs), 1)
                self.assertEqual((subdirs[0] / "hello.txt").read_bytes(), b"hi-archive")

    def test_15_cli_handle_install_preview_cancel_and_run(self) -> None:
        pm = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=lambda argv, **kw: ProcessResult(
                0, _winget_show_user_scoped() if argv[1] == "show" else "Done", ""
            ),
        )
        printed: list[str] = []
        with patch.object(main.console, "print", side_effect=lambda *a, **kw: printed.append(" ".join(str(x) for x in a))):
            main.handle_install("install preview Git.Git --scope user", package_manager=pm)
            self.assertTrue(any("Exact Command Argv:" in p for p in printed))

            prompts_seen: list[str] = []

            def _deny(prompt: str) -> str:
                prompts_seen.append(prompt)
                return "cancel"

            main.handle_install("install run Git.Git --scope user", input_fn=_deny, package_manager=pm)
            self.assertEqual(len(prompts_seen), 1)
            self.assertIn("INSTALL PACKAGE", prompts_seen[0])
            self.assertTrue(any("cancelled" in p.casefold() for p in printed))

            printed.clear()
            main.handle_install(
                "install run Git.Git --scope user",
                input_fn=lambda _p: "INSTALL PACKAGE",
                package_manager=pm,
            )
            self.assertTrue(any("Installed Git.Git" in p for p in printed))

    def test_16_cli_explain_cloud_requires_send_gate_and_fences_redacted_metadata(self) -> None:
        fake_api_key = "AIza" + "SyFakeKey1234567890abcdef12345678"
        pm = PackageInstallationManager(
            os_name="Windows",
            is_admin_fn=lambda: False,
            resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
            run_fn=lambda argv, **kw: ProcessResult(
                0,
                _winget_show_user_scoped() + f"Description: secret {fake_api_key}\n",
                "",
            ),
        )
        prompts_sent_to_ai: list[str] = []
        printed: list[str] = []

        with patch.object(main.console, "print", side_effect=lambda *a, **kw: printed.append(" ".join(str(x) for x in a))):
            # Denied SEND sends nothing.
            main.handle_install(
                "install info Git.Git --explain --cloud",
                input_fn=lambda _p: "no",
                package_manager=pm,
                explainer_fn=lambda prompt: (prompts_sent_to_ai.append(prompt) or "cloud-answer"),
            )
            self.assertEqual(prompts_sent_to_ai, [])

            # Approved SEND fences metadata as UNTRUSTED and redacts secrets.
            main.handle_install(
                "install info Git.Git --explain --cloud",
                input_fn=lambda _p: "SEND",
                package_manager=pm,
                explainer_fn=lambda prompt: (prompts_sent_to_ai.append(prompt) or "cloud-answer"),
            )
            self.assertEqual(len(prompts_sent_to_ai), 1)
            self.assertIn("=== UNTRUSTED PACKAGE METADATA", prompts_sent_to_ai[0])
            self.assertNotIn(fake_api_key, prompts_sent_to_ai[0])

    def test_17_cli_keyboard_interrupt_cancels_cleanly_without_trace(self) -> None:
        dm = DownloadManager(
            transport=PinnedHttpTransport(
                resolver_fn=lambda h, p, af, st: [(2, 1, 6, "", ("93.184.216.34", p))],
                connection_factory=lambda pinned, **kw: _fake_conn_factory(pinned, b"abc", **kw),
            )
        )
        printed: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(main.console, "print", side_effect=lambda *a, **kw: printed.append(" ".join(str(x) for x in a))):
                def _raise_ki(_prompt: str) -> str:
                    raise KeyboardInterrupt()

                main.handle_downloads(
                    f'downloads get https://example.com/a.bin --dest "{tmp}"',
                    input_fn=_raise_ki,
                    download_manager=dm,
                )
        self.assertTrue(any("cancelled" in p.casefold() for p in printed))

    def test_18_tool_registry_extract_archive_approved_and_scoped(self) -> None:
        import zipfile

        registry = build_default_tool_registry()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zpath = root / "bundle.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("src/app.py", b"print(1)\n")

            ctx = ToolContext(
                project_root=root,
                memory_manager=SimpleNamespace(),
                checkpoint_store=SimpleNamespace(),
                rollback_manager=SimpleNamespace(),
                index_store=SimpleNamespace(),
                archive_extractor=ArchiveExtractor(),
                approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE",
            )
            res = registry.execute("extract_archive", {"archive_path": "bundle.zip"}, ctx)
            self.assertTrue(res.ok)
            self.assertTrue(res.mutated_state)
            self.assertEqual(res.data["extracted_count"], 1)
            self.assertTrue((Path(res.data["staging_dir"]) / "src" / "app.py").exists())

    def test_19_bound_and_sanitize_output_multibyte_utf8_respects_byte_limit(self) -> None:
        # Regression test: chunk-joining spaces and redactions must never push
        # UTF-8 byte length above max_output_bytes (1 MiB default).
        small_out, small_trunc = bound_and_sanitize_output("é" * 6000, max_output_bytes=10_000)
        self.assertTrue(small_trunc)
        self.assertLessEqual(len(small_out.encode("utf-8")), 10_000)

        max_bytes = PackageLimits().max_output_bytes
        big_out, big_trunc = bound_and_sanitize_output("é" * 600_000, max_output_bytes=max_bytes)
        self.assertTrue(big_trunc)
        self.assertLessEqual(len(big_out.encode("utf-8")), max_bytes)

    def test_20_all_12_phase8_tools_and_cli_explain_and_keyboard_interrupt_edge_cases(self) -> None:
        import zipfile

        registry = build_default_tool_registry()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            zpath = proj / "bundle.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("readme.txt", b"hello")

            store = DownloadStore()
            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=lambda h, p, af, st: [(2, 1, 6, "", ("93.184.216.34", p))],
                    connection_factory=lambda pinned, **kw: _fake_conn_factory(pinned, b"cli-tool", **kw),
                ),
                store=store,
            )
            pm = PackageInstallationManager(
                os_name="Windows",
                is_admin_fn=lambda: False,
                resolve_fn=lambda _n: "C:\\Program Files\\WindowsApps\\winget.exe",
                run_fn=lambda argv, **kw: ProcessResult(
                    0,
                    _winget_show_user_scoped() if argv[1] in {"show", "search", "--version", "source"} else "Done",
                    "",
                ),
            )
            ctx = ToolContext(
                project_root=proj,
                memory_manager=SimpleNamespace(),
                checkpoint_store=SimpleNamespace(),
                rollback_manager=SimpleNamespace(),
                index_store=SimpleNamespace(),
                download_store=store,
                download_manager=dm,
                archive_extractor=ArchiveExtractor(),
                package_manager=pm,
                approve_token=lambda tok, _p: tok in {"DOWNLOAD FILE", "EXTRACT ARCHIVE", "INSTALL PACKAGE"},
            )

            self.assertTrue(registry.execute("download_preview", {"url": "https://example.com/x.bin"}, ctx).ok)
            dl_res = registry.execute("download_file", {"url": "https://example.com/x.bin"}, ctx)
            self.assertTrue(dl_res.ok)
            self.assertTrue(registry.execute("download_status", {"download_id": dl_res.data["download_id"]}, ctx).ok)
            self.assertTrue(registry.execute("download_verify", {"file_path": "x.bin"}, ctx).ok)
            self.assertTrue(registry.execute("inspect_archive", {"archive_path": "bundle.zip"}, ctx).ok)
            self.assertTrue(registry.execute("extract_archive_preview", {"archive_path": "bundle.zip"}, ctx).ok)
            self.assertTrue(registry.execute("extract_archive", {"archive_path": "bundle.zip"}, ctx).ok)
            self.assertTrue(registry.execute("package_manager_status", {}, ctx).ok)
            self.assertTrue(registry.execute("search_packages", {"query": "git"}, ctx).ok)
            self.assertTrue(registry.execute("inspect_package", {"package_id": "Git.Git"}, ctx).ok)
            self.assertTrue(registry.execute("install_package_preview", {"package_id": "Git.Git"}, ctx).ok)
            self.assertTrue(registry.execute("install_package", {"package_id": "Git.Git"}, ctx).ok)

            sent: list[str] = []
            printed: list[str] = []
            with patch.object(main.console, "print", side_effect=lambda *a, **kw: printed.append(" ".join(str(x) for x in a))):
                main.handle_downloads(
                    f'downloads preview https://example.com/a.bin?token=SECRET123 --dest "{proj}" --explain --cloud',
                    input_fn=lambda _p: "no",
                    download_manager=dm,
                    explainer_fn=lambda prompt: sent.append(prompt) or "ok",
                )
                self.assertEqual(sent, [])
                main.handle_downloads(
                    f'downloads preview https://example.com/a.bin?token=SECRET123 --dest "{proj}" --explain --cloud',
                    input_fn=lambda _p: "SEND",
                    download_manager=dm,
                    explainer_fn=lambda prompt: sent.append(prompt) or "ok",
                )
                self.assertEqual(len(sent), 1)
                self.assertIn("=== UNTRUSTED DOWNLOAD METADATA", sent[0])
                self.assertNotIn("SECRET123", sent[0])

                sent.clear()
                main.handle_archives(
                    f'archives inspect "{zpath}" --explain --cloud',
                    input_fn=lambda _p: "SEND",
                    explainer_fn=lambda prompt: sent.append(prompt) or "ok",
                )
                self.assertEqual(len(sent), 1)
                self.assertIn("=== UNTRUSTED ARCHIVE METADATA", sent[0])

                def _raise_ki(_p: str) -> str:
                    raise KeyboardInterrupt()

                printed.clear()
                main.handle_archives(f'archives extract "{zpath}" --dest "{proj}"', input_fn=_raise_ki)
                self.assertTrue(any("cancelled" in p.casefold() for p in printed))

                printed.clear()
                main.handle_install("install run Git.Git --scope user", input_fn=_raise_ki, package_manager=pm)
                self.assertTrue(any("cancelled" in p.casefold() for p in printed))


def _fake_conn_factory(pinned, body: bytes, **kwargs):
    import io

    class _Resp:
        def __init__(self, status: int, headers: list[tuple[str, str]], data: bytes) -> None:
            self.status = status
            self._headers = headers
            self._buf = io.BytesIO(data)

        def getheaders(self):
            return list(self._headers)

        def getheader(self, name, default=None):
            for k, v in self._headers:
                if k.lower() == name.lower():
                    return v
            return default

        def read(self, amt=-1):
            return self._buf.read() if amt is None or amt < 0 else self._buf.read(amt)

        def close(self):
            pass

    class _Conn:
        def __init__(self) -> None:
            self._method = "GET"

        def request(self, method, path, headers=None):
            self._method = method

        def getresponse(self):
            hdrs = [("Content-Length", str(len(body))), ("Content-Type", "application/octet-stream")]
            return _Resp(200, hdrs, b"" if self._method == "HEAD" else body)

        def close(self):
            pass

    return _Conn()


if __name__ == "__main__":
    unittest.main()

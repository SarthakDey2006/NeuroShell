"""Final hardening regression tests for Gitleaks, disk scanner, privacy, and dependencies."""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import main
from agent import agent_loop, dependency_agent, git_agent, security_scanner
from agent.disk_scanner import DiskScanReport, scan_disk, scan_disk_detailed
from agent.project_analyzer import collect_project_excerpts, collect_project_files, redact_secrets
from core import ai_engine, config
from core.process_runner import ProcessResult, ProcessTimeoutError, resolve_safe_executable, run_process


def _init_temp_git_repo(git_exe: str, root_path: Path) -> None:
    subprocess.run([git_exe, "init"], cwd=root_path, check=True, capture_output=True)
    subprocess.run([git_exe, "config", "user.email", "test@example.com"], cwd=root_path, check=True)
    subprocess.run([git_exe, "config", "user.name", "Test User"], cwd=root_path, check=True)


class FinalHardeningTests(unittest.TestCase):
    def test_real_temp_git_repo_blocks_commit_when_gitleaks_missing_or_untrusted(self):
        git_exe = resolve_safe_executable("git")
        if git_exe is None:
            self.skipTest("git is not installed on PATH")

        with tempfile.TemporaryDirectory(prefix="neuroshell-git-missing-gl-") as root:
            root_path = Path(root)
            _init_temp_git_repo(git_exe, root_path)
            (root_path / "clean.py").write_text("print('clean')\n", encoding="utf-8")
            (root_path / "gitleaks.bat").write_text("@exit /b 0\n", encoding="utf-8")
            subprocess.run([git_exe, "add", "clean.py"], cwd=root_path, check=True)

            # Missing on PATH and GITLEAKS_PATH pointing inside project root must fail closed.
            test_path = f"{root_path}{os.pathsep}{Path(git_exe).parent}"
            with patch.dict(
                os.environ,
                {"PATH": test_path, "GITLEAKS_PATH": str(root_path / "gitleaks.bat")},
                clear=False,
            ):
                blocked = git_agent.commit_changes("should fail", root_path, approve=lambda _p: True)
                dep_report = dependency_agent.check_dependencies(root_path)

            self.assertIn("Commit blocked", blocked)
            self.assertIn("Gitleaks", dep_report)
            count = subprocess.run(
                [git_exe, "rev-list", "--count", "--all"],
                cwd=root_path,
                capture_output=True,
                text=True,
            )
            self.assertEqual(count.stdout.strip(), "0")

    def test_real_temp_git_repo_blocks_credential_paths_scanner_errors_and_leaks(self):
        git_exe = resolve_safe_executable("git")
        if git_exe is None:
            self.skipTest("git is not installed on PATH")

        fake_aws = "AKIA1234567890ABCDEF"
        with tempfile.TemporaryDirectory(prefix="neuroshell-git-gates-") as root:
            root_path = Path(root)
            _init_temp_git_repo(git_exe, root_path)

            # 1. Protected credential path staged -> blocked before approval.
            (root_path / ".secrets").mkdir()
            (root_path / ".secrets" / "api.txt").write_text("placeholder\n", encoding="utf-8")
            subprocess.run([git_exe, "add", "-f", ".secrets/api.txt"], cwd=root_path, check=True)
            cred_res = git_agent.commit_changes("bad cred", root_path, approve=lambda _p: True)
            self.assertIn("protected credential path", cred_res.casefold())
            subprocess.run([git_exe, "rm", "--cached", "-f", ".secrets/api.txt"], cwd=root_path, check=True, capture_output=True)

            # 2. Scanner error (exit code 2) & secret-redacted finding (exit code 1) block commits without leaking secret.
            (root_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
            subprocess.run([git_exe, "add", "app.py"], cwd=root_path, check=True)

            with patch.object(security_scanner.shutil, "which", return_value="gitleaks"), patch.object(
                security_scanner, "run_process", return_value=ProcessResult(2, fake_aws, "fatal error")
            ):
                err_res = git_agent.commit_changes("err scan", root_path, approve=lambda _p: True)
            self.assertIn("Commit blocked", err_res)
            self.assertNotIn(fake_aws, err_res)

            with patch.object(security_scanner.shutil, "which", return_value="gitleaks"), patch.object(
                security_scanner, "run_process", return_value=ProcessResult(1, f"leaked {fake_aws}", "")
            ):
                leak_res = git_agent.commit_changes("leak scan", root_path, approve=lambda _p: True)
            self.assertIn("Commit blocked", leak_res)
            self.assertNotIn(fake_aws, leak_res)

            with patch.object(security_scanner.shutil, "which", return_value="gitleaks"), patch.object(
                security_scanner, "run_process", side_effect=ProcessTimeoutError("timed out")
            ):
                timeout_res = git_agent.commit_changes("timeout scan", root_path, approve=lambda _p: True)
            self.assertIn("timed out", timeout_res.casefold())

    def test_live_gitleaks_integration_when_installed(self):
        git_exe = resolve_safe_executable("git")
        gitleaks_exe = resolve_safe_executable("gitleaks")
        if git_exe is None or gitleaks_exe is None:
            self.skipTest("Live gitleaks binary is not installed on host PATH")

        synthetic_secrets = {
            "google.txt": "AIzaSyD-ExampleFakeKey1234567890abcdef1\n",
            "aws.txt": "AWS_ACCESS_KEY_ID=AKIAW7Q3E5R2T6Y4U2I3\n",
            "github.txt": "ghp_ExampleFakeToken1234567890abcdef1234\n",
            "generic.py": 'API_KEY = "aB9kL2mP5qR8tV1xZ4cF7hJ0nM3pQ6sW"\n',
            "key.txt": (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBOgIBAAJBALRIz7/2mH8x9kL2mP5qR8tV1xZ4cF7hJ0nM3pQ6sW9aB3dE6gH9\n"
                "jK2mN5pQ8sT1vW4yZ7\n"
                "-----END RSA PRIVATE KEY-----\n"
            ),
        }
        with tempfile.TemporaryDirectory(prefix="neuroshell-live-gitleaks-") as root:
            root_path = Path(root)
            _init_temp_git_repo(git_exe, root_path)

            (root_path / "clean.py").write_text("print('clean')\n", encoding="utf-8")
            subprocess.run([git_exe, "add", "clean.py"], cwd=root_path, check=True)
            clean_scan = security_scanner.scan_for_secrets(root_path)
            self.assertTrue(clean_scan.clean)

            for filename, content in synthetic_secrets.items():
                with self.subTest(fixture=filename):
                    target = root_path / filename
                    target.write_text(content, encoding="utf-8")
                    subprocess.run([git_exe, "add", "-f", filename], cwd=root_path, check=True)
                    result = git_agent.commit_changes(f"test {filename}", root_path, approve=lambda _p: True)
                    self.assertIn("Commit blocked", result)
                    for line in content.strip().splitlines():
                        self.assertNotIn(line, result)
                    subprocess.run([git_exe, "rm", "--cached", "-f", filename], cwd=root_path, check=True, capture_output=True)

    def test_disk_scanner_limits_depth_timeout_and_cancellation(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-disk-limits-") as root:
            root_path = Path(root)
            for idx in range(10):
                (root_path / f"f{idx:02d}.bin").write_bytes(b"x" * (idx + 1))

            nested = root_path / "a" / "b" / "c"
            nested.mkdir(parents=True)
            (nested / "deep_huge.bin").write_bytes(b"z" * 1000)

            # 1. File count limit stops cleanly and reports reason.
            file_limited = scan_disk_detailed(root_path, top_n=3, max_files=4)
            self.assertIsInstance(file_limited, DiskScanReport)
            self.assertEqual(file_limited.files_scanned, 4)
            self.assertTrue(file_limited.limit_reached)
            self.assertIn("max_files", file_limited.limit_reasons)
            self.assertEqual(len(file_limited.largest_files), 3)

            # 2. Exact max_files matching total files does not falsely trigger limit_reached.
            exact_tree = root_path / "exact"
            exact_tree.mkdir()
            (exact_tree / "one.bin").write_bytes(b"1")
            (exact_tree / "two.bin").write_bytes(b"22")
            exact_report = scan_disk_detailed(exact_tree, top_n=5, max_files=2)
            self.assertEqual(exact_report.files_scanned, 2)
            self.assertFalse(exact_report.limit_reached)

            # 3. Depth limit prevents descending into a/b/c.
            depth_limited = scan_disk_detailed(root_path, top_n=5, max_depth=1)
            self.assertTrue(depth_limited.limit_reached)
            self.assertIn("max_depth", depth_limited.limit_reasons)
            self.assertFalse(any("deep_huge.bin" in path for _size, path in depth_limited.largest_files))

            # 4. Cancellation via Event and callback.
            event = threading.Event()
            event.set()
            cancelled_report = scan_disk_detailed(root_path, cancel_event=event)
            self.assertTrue(cancelled_report.cancelled)
            self.assertTrue(cancelled_report.limit_reached)
            self.assertIn("cancelled", cancelled_report.limit_reasons)

            calls = 0

            def cancel_after_two() -> bool:
                nonlocal calls
                calls += 1
                return calls > 2

            partial_report = scan_disk_detailed(root_path, should_cancel=cancel_after_two)
            self.assertTrue(partial_report.cancelled)

            # 5. Timeout behavior.
            with patch("agent.disk_scanner.time.monotonic", side_effect=[0.0, 100.0]):
                timed_out = scan_disk_detailed(root_path, timeout_seconds=1.0)
            self.assertTrue(timed_out.limit_reached)
            self.assertIn("timeout", timed_out.limit_reasons)

    def test_disk_scanner_boundary_links_errors_and_cli_reporting(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-disk-boundary-") as base:
            base_path = Path(base)
            root_path = base_path / "scan_root"
            outside_path = base_path / "outside"
            root_path.mkdir()
            outside_path.mkdir()
            (root_path / "inside.bin").write_bytes(b"12345")
            (outside_path / "secret_huge.bin").write_bytes(b"x" * 9999)

            # Create symlink or junction if supported, and also test mocked junction detection.
            link_target = root_path / "outside_link"
            created_link = False
            try:
                link_target.symlink_to(outside_path, target_is_directory=True)
                created_link = True
            except OSError:
                if os.name == "nt":
                    proc = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(link_target), str(outside_path)],
                        capture_output=True,
                        text=True,
                    )
                    created_link = proc.returncode == 0

            if created_link:
                report = scan_disk_detailed(root_path)
                self.assertEqual(report.files_scanned, 1)
                self.assertGreaterEqual(report.files_skipped, 1)
                self.assertFalse(any("secret_huge.bin" in p for _s, p in report.largest_files))

            # Permission error via os.walk onerror simulation.
            def fake_walk(_path, topdown=True, onerror=None, followlinks=False):
                if onerror is not None:
                    onerror(PermissionError("denied"))
                yield (str(root_path), [], ["inside.bin"])

            with patch("agent.disk_scanner.os.walk", side_effect=fake_walk):
                err_report = scan_disk_detailed(root_path)
            self.assertEqual(err_report.errors_encountered, 1)
            self.assertEqual(err_report.files_scanned, 1)

            # Invalid paths and negative parameters.
            with self.assertRaises(FileNotFoundError):
                scan_disk_detailed(root_path / "missing")
            with self.assertRaises(NotADirectoryError):
                scan_disk_detailed(root_path / "inside.bin")
            with self.assertRaises(ValueError):
                scan_disk_detailed(root_path, max_files=0)
            with self.assertRaises(ValueError):
                scan_disk_detailed(root_path, max_depth=-1)

            # CLI handler outputs summary without crashing on invalid path.
            printed: list[str] = []
            with patch.object(main.console, "print", side_effect=lambda *a, **_k: printed.append(str(a[0]))):
                main.handle_scan_disk(f"scan disk {root_path}")
                main.handle_scan_disk(f"scan disk {root_path / 'missing'}")
            joined = "\n".join(printed)
            self.assertIn("Scan root:", joined)
            self.assertIn("Files scanned: 1", joined)
            self.assertIn("Disk scan failed:", joined)

    def test_project_analysis_privacy_extended_redaction_and_local_ollama_mode(self):
        fake_dict_secret = "custom-dict-secret-998877"
        fake_url_secret = "pgpass123456"
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        fake_high_entropy = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cX0bN"
        fake_hex = "9f86d081884c7d659a2feaa0c55ad015"
        benign_code = 'NAME = "IndependentSecurityAuditTests"\nMSG = "This is a normal diagnostic string"\n'

        sample = (
            f'CFG = {{"api_key": "{fake_dict_secret}"}}\n'
            f'DSN = "postgres://dbuser:{fake_url_secret}@db.example.com/prod"\n'
            f'JWT = "{fake_jwt}"\n'
            f'RAW = "{fake_high_entropy}"\n'
            f'HEX = "{fake_hex}"\n'
            + benign_code
        )
        redacted, count = redact_secrets(sample)
        self.assertGreaterEqual(count, 5)
        for secret in (fake_dict_secret, fake_url_secret, fake_jwt, fake_high_entropy, fake_hex):
            self.assertNotIn(secret, redacted)
        self.assertIn("IndependentSecurityAuditTests", redacted)
        self.assertIn("This is a normal diagnostic string", redacted)

        # Verify local-only mode never initializes or calls Gemini cloud provider.
        with tempfile.TemporaryDirectory(prefix="neuroshell-local-analysis-") as root:
            root_path = Path(root)
            (root_path / "app.py").write_text(f'API_KEY = "{fake_dict_secret}"\nprint("hi")\n', encoding="utf-8")

            prior_cwd = os.getcwd()
            try:
                os.chdir(root_path)
                with patch.object(ai_engine, "_gemini_client", side_effect=AssertionError("Cloud client called!")), patch.object(
                    ai_engine, "cloud_ai", side_effect=AssertionError("Cloud AI called!")
                ), patch.object(ai_engine, "_run_ollama", return_value="local-ollama-report") as ollama_mock:
                    # Explicit local request rejects SEND and succeeds with LOCAL.
                    main.handle_analyze_project("analyze this project locally", input_fn=lambda _p: "SEND")
                    ollama_mock.assert_not_called()

                    printed: list[str] = []
                    with patch.object(main.console, "print", side_effect=lambda *a, **_k: printed.append(str(a[0]))):
                        main.handle_analyze_project("analyze this project locally", input_fn=lambda _p: "LOCAL")
                    ollama_mock.assert_called_once()
                    prompt_sent = ollama_mock.call_args.args[0]
                    self.assertNotIn(fake_dict_secret, prompt_sent)
                    rendered = "\n".join(printed)
                    self.assertIn("app.py", rendered)
                    self.assertIn("Redacted 1 secret-like pattern(s)", rendered)
                    self.assertNotIn(fake_dict_secret, rendered)
            finally:
                os.chdir(prior_cwd)

            # Agent loop LOCAL path also avoids cloud provider.
            responses = iter(
                [
                    '{"thought":"analyze locally","action":"analyze_project","parameter":""}',
                    '{"thought":"done","action":"finish","parameter":""}',
                ]
            )
            with patch.object(ai_engine, "cloud_ai", side_effect=AssertionError("Cloud AI called!")), patch.object(
                ai_engine, "_run_ollama", return_value="agent-local-report"
            ) as ollama_mock:
                agent_loop.run_agent(
                    "analyze locally",
                    root=root_path,
                    reasoner=lambda _p: next(responses),
                    input_fn=lambda _p: "LOCAL",
                )
            ollama_mock.assert_called_once()

    def test_requirements_and_lockfile_pin_consistency(self):
        project_root = Path(__file__).resolve().parents[1]
        direct = {
            line.strip()
            for line in (project_root / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        locked = {
            line.strip()
            for line in (project_root / "requirements-lock.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        self.assertTrue(direct.issubset(locked))

    def test_additional_edge_cases_keyboard_interrupt_redaction_and_invalid_repo_root(self):
        # 1. security_scanner fails closed on nonexistent repo_root.
        missing_scan = security_scanner.scan_for_secrets(Path(tempfile.gettempdir()) / "nonexistent-ns-repo-xyz")
        self.assertFalse(missing_scan.clean)
        self.assertIn("blocked", missing_scan.status.casefold())

        # 2. disk_scanner handles KeyboardInterrupt and top_n=0 cleanly.
        with tempfile.TemporaryDirectory(prefix="neuroshell-disk-int-") as root:
            root_path = Path(root)
            (root_path / "a.bin").write_bytes(b"123")
            (root_path / "b.bin").write_bytes(b"123")
            zero_top = scan_disk_detailed(root_path, top_n=0)
            self.assertEqual(zero_top.largest_files, ())
            self.assertEqual(zero_top.files_scanned, 2)

            with patch("agent.disk_scanner.os.path.getsize", side_effect=KeyboardInterrupt):
                interrupted = scan_disk_detailed(root_path)
            self.assertTrue(interrupted.cancelled)
            self.assertIn("cancelled", interrupted.limit_reasons)

        # 3. project_analyzer catches Bearer, Stripe, base64 PEM, and os.environ assignments.
        fake_bearer = "Bearer eyJhbGciOiJIUzI1NiJ9_extra_token_data"
        fake_stripe = "sk_test_1234567890abcdef123456"
        fake_b64_pem = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ=="
        fake_env = 'os.environ["CLIENT_SECRET"] = "env-secret-value-99"'
        text = "\n".join([fake_bearer, fake_stripe, fake_b64_pem, fake_env])
        redacted, count = redact_secrets(text)
        self.assertGreaterEqual(count, 4)
        for token in ("eyJhbGciOiJIUzI1NiJ9_extra_token_data", fake_stripe, fake_b64_pem, "env-secret-value-99"):
            self.assertNotIn(token, redacted)

    def test_timeout_validation_rejects_nan_and_non_finite_values(self):
        with patch.dict(os.environ, {"DISK_SCAN_TIMEOUT_SECONDS": "nan"}, clear=False):
            self.assertEqual(config.get_timeout_seconds("DISK_SCAN_TIMEOUT_SECONDS", 15.0), 15.0)
        with tempfile.TemporaryDirectory(prefix="neuroshell-nan-timeout-") as root:
            with self.assertRaises(ValueError):
                scan_disk_detailed(root, timeout_seconds=float("nan"))
            with self.assertRaises(ValueError):
                scan_disk_detailed(root, timeout_seconds=float("inf"))
        with self.assertRaises(ValueError):
            run_process(["git", "status"], timeout=float("nan"))

    def test_security_boundaries_app_root_exclusion_file_repo_and_nul_commit_msg(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-sec-bounds-") as base:
            base_path = Path(base)
            file_target = base_path / "not_a_dir.txt"
            file_target.write_text("hi", encoding="utf-8")
            file_scan = security_scanner.scan_for_secrets(file_target)
            self.assertFalse(file_scan.clean)
            self.assertIn("blocked", file_scan.status.casefold())

            # Commit message containing NUL must be rejected cleanly without raising ValueError.
            nul_res = git_agent.commit_changes("bad\x00msg", base_path, approve=lambda _p: True)
            self.assertIn("Commit message", nul_res)

            # Symlink inside project_root pointing outside must be rejected for explicit path.
            outside_exe = base_path / "external_gitleaks.exe"
            outside_exe.write_text("stub", encoding="utf-8")
            proj_dir = base_path / "proj"
            proj_dir.mkdir()
            link_inside = proj_dir / "gitleaks_link.exe"
            try:
                link_inside.symlink_to(outside_exe)
            except OSError:
                pass
            else:
                self.assertIsNone(
                    resolve_safe_executable(
                        str(link_inside),
                        project_root=proj_dir,
                        allow_explicit_path=True,
                    )
                )

            # App root exclusion holds even if cwd and project_root are elsewhere.
            app_root = Path(__file__).resolve().parents[1]
            with patch.dict(os.environ, {"PATH": str(app_root)}, clear=False):
                self.assertIsNone(resolve_safe_executable("python", project_root=proj_dir))

    def test_triple_quoted_truncated_pem_idempotent_redaction_and_cli_parsing(self):
        triple_secret = 'SECRET_KEY = """my-triple-quoted-secret-1234"""'
        triple_dict = "CFG = {'api_key': '''triple-single-secret-999'''}"
        triple_raw = 'RAW = """aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cX0bN"""'
        trunc_pem = 'KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBALRIz"'
        basic_hdr = 'BASIC = "Basic dXNlcjpwYXNzd29yZDEyMzQ1Njc="'
        extra_tokens = "\n".join(
            [
                triple_secret,
                triple_dict,
                triple_raw,
                trunc_pem,
                basic_hdr,
                'GL = "glpat-ExampleFakeToken1234567890"',
                'HF = "hf_ExampleFakeToken1234567890abcde"',
                'PYPI = "pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA"',
                'OAUTH = "GOCSPX-ExampleFakeSecret1234567890ab"',
                'SLACK_HOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"',
            ]
        )
        redacted, count = redact_secrets(extra_tokens)
        self.assertGreaterEqual(count, 10)
        for leak in (
            "my-triple-quoted-secret-1234",
            "triple-single-secret-999",
            "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cX0bN",
            "MIIBOgIBAAJBALRIz",
            "dXNlcjpwYXNzd29yZDEyMzQ1Njc=",
            "glpat-ExampleFakeToken1234567890",
            "hf_ExampleFakeToken1234567890abcde",
            "pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA",
            "GOCSPX-ExampleFakeSecret1234567890ab",
            "XXXXXXXXXXXXXXXXXXXX",
        ):
            self.assertNotIn(leak, redacted)
        self.assertIn("Basic [REDACTED_TOKEN]", redacted)
        redacted_again, second_count = redact_secrets(redacted)
        self.assertEqual(redacted_again, redacted)
        self.assertEqual(second_count, 0)

        # Punctuated local analysis request and quoted disk scan path work cleanly.
        with tempfile.TemporaryDirectory(prefix="neuroshell-cli-parse-") as root:
            root_path = Path(root)
            spaced = root_path / "my folder"
            spaced.mkdir()
            (spaced / "big.bin").write_bytes(b"12345")
            (spaced / "app.py").write_text("print('ok')\n", encoding="utf-8")

            printed: list[str] = []
            with patch.object(main.console, "print", side_effect=lambda *a, **_k: printed.append(str(a[0]))):
                main.handle_scan_disk(f'scan disk "{spaced}"')
            self.assertIn("Files scanned: 2", "\n".join(printed))

            prior_cwd = os.getcwd()
            try:
                os.chdir(spaced)
                with patch.object(ai_engine, "_gemini_client", side_effect=AssertionError("Cloud called")), patch.object(
                    ai_engine, "_run_ollama", return_value="local-ok"
                ) as ollama_mock:
                    main.handle_analyze_project("analyze this project, locally.", input_fn=lambda _p: "LOCAL")
                ollama_mock.assert_called_once()
            finally:
                os.chdir(prior_cwd)

    def test_analyze_external_project_path_and_cwd_preservation(self):
        from core.intent_detector import detect_intent

        self.assertEqual(detect_intent("analyze project C:\\some\\repo"), "analyze_project")
        self.assertEqual(detect_intent("analyze this project C:\\some\\repo locally"), "analyze_project")

        with tempfile.TemporaryDirectory(prefix="neuroshell-ext-proj-") as base:
            base_path = Path(base)
            ext_dir = base_path / "local_app"
            ext_dir.mkdir()
            (ext_dir / "ext.py").write_text("print('external')\n", encoding="utf-8")

            # Folder literally named 'local_app' must NOT force local-only mode unless requested.
            captured_cloud: list[list[tuple[str, str]]] = []
            with patch.object(main, "analyze_project", side_effect=lambda files: captured_cloud.append(files) or "cloud-ok"):
                main.handle_analyze_project(f'analyze project "{ext_dir}"', input_fn=lambda _p: "SEND")
            self.assertEqual(len(captured_cloud), 1)
            self.assertEqual(captured_cloud[0], [("ext.py", "print('external')\n")])

            # Explicit trailing 'locally' runs local-only Ollama on the external folder.
            with patch.object(ai_engine, "_gemini_client", side_effect=AssertionError("Cloud called")), patch.object(
                ai_engine, "_run_ollama", return_value="ext-local-ok"
            ) as ollama_mock:
                main.handle_analyze_project(f'analyze project "{ext_dir}" locally', input_fn=lambda _p: "LOCAL")
            ollama_mock.assert_called_once()
            self.assertIn("ext.py", ollama_mock.call_args.args[0])

            # Missing target path reports cleanly without raising.
            printed: list[str] = []
            with patch.object(main.console, "print", side_effect=lambda *a, **_k: printed.append(str(a[0]))):
                main.handle_analyze_project(f'analyze project "{base_path / "missing"}"')
            self.assertIn("Project analysis failed:", "\n".join(printed))


if __name__ == "__main__":
    unittest.main()

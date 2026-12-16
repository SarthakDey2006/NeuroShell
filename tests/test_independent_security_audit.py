"""Independent security, Git, redaction, and reliability regression tests."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main
from agent import agent_loop, git_agent, security_scanner
from agent.disk_scanner import scan_disk
from agent.project_analyzer import collect_project_files, redact_secrets
from agent.security_scanner import SecretScanResult
from core import ai_engine, memory_engine
from core.command_executor import execute_plan
from core.process_runner import ProcessResult, ProcessTimeoutError, resolve_safe_executable
from core.security_validator import CommandPlan, RiskLevel, analyze_command, is_credential_path, parse_command_plan
from core.shell_adapter import ShellProfile


class IndependentSecurityAuditTests(unittest.TestCase):
    def test_command_plan_parser_rejects_malformed_and_oversized_inputs(self):
        cases = [
            "",
            "git status",
            '{"executable":"git","args":["status"],"extra":1}',
            '{"executable":"git","executable":"ls","args":[]}',
            '{"executable":"../git","args":[]}',
            '{"executable":"git","args":["a\\nb"]}',
            '{"executable":"git","args":[123]}',
            '{"executable":"git","args":' + str(["a"] * 65).replace("'", '"') + "}",
        ]
        for raw in cases:
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(ValueError):
                    parse_command_plan(raw)

    def test_dangerous_git_equals_flags_and_subcommands_are_blocked(self):
        blocked_plans = [
            CommandPlan("git", ("diff", "--output=overwritten.txt")),
            CommandPlan("git", ("log", "--output=overwritten.txt")),
            CommandPlan("git", ("show", "--ext-diff=evil")),
            CommandPlan("git", ("diff", "--no-index", "a", "b")),
            CommandPlan("git", ("status", "--git-dir=/tmp/other")),
            CommandPlan("git", ("add", ".")),
            CommandPlan("git", ("commit", "-m", "hi")),
            CommandPlan("git", ("-c", "core.fsmonitor=evil", "status")),
        ]
        for plan in blocked_plans:
            with self.subTest(plan=plan):
                self.assertEqual(analyze_command(plan).risk, RiskLevel.BLOCKED)

    def test_hostname_whoami_and_uname_restrict_arguments_and_platform(self):
        windows = ShellProfile("windows", "Windows", "Windows executable arguments")
        posix = ShellProfile("posix", "Linux", "POSIX executable arguments")

        self.assertEqual(analyze_command(CommandPlan("hostname", ()), profile=posix).risk, RiskLevel.SAFE)
        self.assertEqual(analyze_command(CommandPlan("hostname", ("attacker-host",)), profile=posix).risk, RiskLevel.BLOCKED)
        self.assertEqual(analyze_command(CommandPlan("whoami", ()), profile=windows).risk, RiskLevel.SAFE)
        self.assertEqual(analyze_command(CommandPlan("whoami", ("/priv",)), profile=windows).risk, RiskLevel.BLOCKED)
        self.assertEqual(analyze_command(CommandPlan("uname", ("-a",)), profile=posix).risk, RiskLevel.SAFE)
        self.assertEqual(analyze_command(CommandPlan("uname", ("-a",)), profile=windows).risk, RiskLevel.BLOCKED)

    def test_credential_paths_block_windows_trailing_space_dot_and_secrets_dir(self):
        for candidate in (
            ".env ",
            ".env.",
            "neuroshell-key.json ",
            "neuroshell-key.json.",
            ".secrets/token.txt",
            "keys/service.secret",
            "id_rsa ",
        ):
            with self.subTest(candidate=candidate):
                self.assertTrue(is_credential_path(candidate))

        with tempfile.TemporaryDirectory(prefix="neuroshell-cred-bypass-") as root:
            (Path(root) / ".env").write_text("SECRET=demo-value", encoding="utf-8")
            self.assertEqual(analyze_command(CommandPlan("cat", (".env ",)), root=root).risk, RiskLevel.BLOCKED)
            self.assertEqual(analyze_command(CommandPlan("cat", (".env.",)), root=root).risk, RiskLevel.BLOCKED)

    def test_resolve_safe_executable_blocks_cwd_and_project_hijacking(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-hijack-") as root:
            root_path = Path(root)
            (root_path / "git.bat").write_text("@echo off\necho hijacked\n", encoding="utf-8")
            (root_path / "git.exe").write_text("not-real-exe", encoding="utf-8")
            (root_path / "gitleaks.bat").write_text("@exit /b 0\n", encoding="utf-8")

            prior_cwd = os.getcwd()
            try:
                os.chdir(root_path)
                resolved_git = resolve_safe_executable("git", project_root=root_path)
                if resolved_git is not None:
                    self.assertNotIn(str(root_path.resolve()).casefold(), resolved_git.casefold())
                    self.assertFalse(resolved_git.casefold().endswith(".bat"))

                with patch.dict(os.environ, {"PATH": str(root_path)}, clear=False):
                    self.assertIsNone(resolve_safe_executable("git", project_root=root_path))
                    self.assertIsNone(resolve_safe_executable("gitleaks", project_root=root_path))
                    with self.assertRaises(FileNotFoundError):
                        execute_plan(CommandPlan("git", ("status",)), root=root_path)
            finally:
                os.chdir(prior_cwd)

    def test_gitleaks_rejects_local_repo_wrapper_and_fails_closed_on_timeout(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-gitleaks-wrap-") as root:
            root_path = Path(root)
            (root_path / "gitleaks.bat").write_text("@exit /b 0\n", encoding="utf-8")
            with patch.dict(os.environ, {"PATH": str(root_path), "GITLEAKS_PATH": ""}, clear=False):
                scan = security_scanner.scan_for_secrets(root_path)
            self.assertFalse(scan.clean)

            with patch.object(security_scanner.shutil, "which", return_value="gitleaks"), patch.object(
                security_scanner, "run_process", side_effect=ProcessTimeoutError("timed out")
            ):
                timed_out = security_scanner.scan_for_secrets(root_path)
            self.assertFalse(timed_out.clean)
            self.assertIn("timed out", timed_out.status.casefold())

    def test_project_analyzer_redacts_synthetic_secrets_before_cloud_send(self):
        fake_google = "AIzaSyD-ExampleFakeKey1234567890abcdef"
        fake_aws = "AKIA1234567890ABCDEF"
        fake_gh = "ghp_ExampleFakeToken1234567890abcdef1234"
        fake_sk = "sk-proj-ExampleFakeKey1234567890abcdef"
        fake_pem = "-----BEGIN RSA PRIVATE KEY-----\nFAKEKEYDATA\n-----END RSA PRIVATE KEY-----"
        fake_assign = 'API_KEY = "super-fake-secret-value"'

        sample = "\n".join([fake_google, fake_aws, fake_gh, fake_sk, fake_pem, fake_assign])
        redacted, count = redact_secrets(sample)
        self.assertGreaterEqual(count, 6)
        for secret in (fake_google, fake_aws, fake_gh, fake_sk, "FAKEKEYDATA", "super-fake-secret-value"):
            self.assertNotIn(secret, redacted)

        with tempfile.TemporaryDirectory(prefix="neuroshell-redact-") as root:
            root_path = Path(root)
            (root_path / ".secrets").mkdir()
            (root_path / ".secrets" / "hidden.py").write_text("x = 1", encoding="utf-8")
            (root_path / "app.py").write_text(f'TOKEN = "{fake_gh}"\nprint("ok")\n', encoding="utf-8")

            files = collect_project_files(root_path)
            self.assertEqual([name for name, _content in files], ["app.py"])
            self.assertNotIn(fake_gh, files[0][1])

            captured_payload: list[list[tuple[str, str]]] = []
            prior_cwd = os.getcwd()
            try:
                os.chdir(root_path)
                with patch.object(main, "analyze_project", side_effect=lambda payload: captured_payload.append(payload) or "ok"):
                    main.handle_analyze_project("analyze this project", input_fn=lambda _p: "SEND")
            finally:
                os.chdir(prior_cwd)
            self.assertEqual(len(captured_payload), 1)
            self.assertNotIn(fake_gh, captured_payload[0][0][1])

    def test_agent_commit_requires_reviewed_commit_token(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-agent-commit-") as root:
            prompts: list[str] = []
            reasoner = lambda _prompt: '{"thought":"commit","action":"commit_code","parameter":"msg"}'
            with patch.object(agent_loop, "commit_changes") as commit_mock:
                def fake_commit(_msg, _root, *, approve):
                    self.assertFalse(approve("preview"))
                    return "Commit cancelled."

                commit_mock.side_effect = fake_commit
                agent_loop.run_agent(
                    "commit staged changes",
                    root=root,
                    reasoner=reasoner,
                    input_fn=lambda prompt: prompts.append(prompt) or "COMMIT",
                )
            self.assertTrue(any("REVIEWED COMMIT" in prompt for prompt in prompts))

    def test_git_commit_aborts_if_staged_tree_changes_during_approval(self):
        git_exe = resolve_safe_executable("git")
        if git_exe is None:
            self.skipTest("git is not installed on PATH")

        with tempfile.TemporaryDirectory(prefix="neuroshell-real-git-") as root:
            root_path = Path(root)
            subprocess.run([git_exe, "init"], cwd=root_path, check=True, capture_output=True)
            subprocess.run([git_exe, "config", "user.email", "test@example.com"], cwd=root_path, check=True)
            subprocess.run([git_exe, "config", "user.name", "Test User"], cwd=root_path, check=True)

            (root_path / "app.py").write_text("print('v1')\n", encoding="utf-8")
            (root_path / "unstaged.py").write_text("print('unstaged')\n", encoding="utf-8")
            subprocess.run([git_exe, "add", "app.py"], cwd=root_path, check=True)

            def mutate_index_during_approval(_preview: str) -> bool:
                (root_path / "injected.py").write_text("print('injected')\n", encoding="utf-8")
                subprocess.run([git_exe, "add", "injected.py"], cwd=root_path, check=True)
                return True

            with patch.object(git_agent, "scan_for_secrets", return_value=SecretScanResult(True, "clean")):
                blocked = git_agent.commit_changes("bad toctou", root_path, approve=mutate_index_during_approval)
            self.assertIn("modified after scan/approval", blocked)
            log_check = subprocess.run([git_exe, "rev-list", "--count", "--all"], cwd=root_path, capture_output=True, text=True)
            self.assertEqual(log_check.stdout.strip(), "0")

            # Now unstage injected.py without mutation and verify unstaged.py remains unstaged after commit.
            subprocess.run([git_exe, "rm", "--cached", "injected.py"], cwd=root_path, check=True, capture_output=True)
            with patch.object(git_agent, "scan_for_secrets", return_value=SecretScanResult(True, "clean")):
                ok = git_agent.commit_changes("clean staged commit", root_path, approve=lambda _p: True)
            self.assertIn("Successfully committed", ok)
            status = subprocess.run([git_exe, "status", "--short"], cwd=root_path, capture_output=True, text=True, check=True)
            self.assertIn("?? unstaged.py", status.stdout)
            self.assertNotIn("app.py", status.stdout)

    def test_hybrid_router_falls_back_and_propagates_cancellation(self):
        with patch.object(ai_engine, "cloud_ai", side_effect=ai_engine.AIConfigurationError("no key")), patch.object(
            ai_engine, "local_ai", return_value='{"executable":"pwd","args":[]}'
        ):
            self.assertEqual(ai_engine.hybrid_ai_router("show dir", "general_command"), '{"executable":"pwd","args":[]}')

        with patch.object(ai_engine, "cloud_ai", side_effect=ai_engine.AIConfigurationError("no key")), patch.object(
            ai_engine, "local_reasoning", side_effect=ai_engine.AIProviderCancelled("cancelled")
        ):
            with self.assertRaises(ai_engine.AIProviderCancelled):
                ai_engine.hybrid_ai_router("why?", "general_question")

    def test_memory_get_command_strips_whitespace(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-mem-strip-") as temp_dir:
            memory_path = Path(temp_dir) / "command_memory.json"
            with patch.object(memory_engine, "MEMORY_FILE", memory_path):
                memory_engine.learn_command("  List files  ", '{"executable":"dir","args":[]}')
                self.assertEqual(memory_engine.get_command("list files"), '{"executable":"dir","args":[]}')
                self.assertEqual(memory_engine.get_command("  LIST FILES "), '{"executable":"dir","args":[]}')

    def test_disk_scanner_skips_links_and_handles_oserror(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-disk-safe-") as temp_dir:
            file_path = Path(temp_dir) / "data.bin"
            file_path.write_bytes(b"abcd")
            with patch("agent.disk_scanner.os.path.getsize", side_effect=OSError("perm")):
                self.assertEqual(scan_disk(temp_dir), [])


if __name__ == "__main__":
    unittest.main()

"""Safe characterization tests for the existing NeuroShell implementation.

These tests avoid external API calls and run destructive cleanup only inside a
temporary directory. They record a small baseline; they do not certify command
generation or command safety.
"""

import builtins
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from unittest.mock import patch

import main
from agent.cleanup_agent import execute_cleanup, plan_cleanup
from agent.disk_scanner import scan_disk
from agent import agent_loop, git_agent, security_scanner
from agent.security_scanner import SecretScanResult
from core import ai_engine, intent_detector, memory_engine
from core.command_executor import execute_plan
from core.process_runner import ProcessCancelledError, ProcessResult, ProcessTimeoutError, run_process
from core.security_validator import (
    CommandPlan,
    RiskLevel,
    analyze_command,
    parse_command_plan,
    parse_legacy_memory_command,
)
from core.shell_adapter import ShellProfile, format_command


class NeuroShellBaselineTests(unittest.TestCase):
    def test_builtin_disk_scan_intent_is_routed(self):
        self.assertEqual(intent_detector.detect_intent("scan disk ."), "scan_disk")

    def test_cloud_response_parser_with_stubbed_client(self):
        class FakeModels:
            @staticmethod
            def generate_content(*, model, contents):
                return type("Response", (), {"text": '{"executable":"git","args":["status"]}'})()

        fake_client = type("FakeClient", (), {"models": FakeModels()})()
        with patch.object(ai_engine, "client", fake_client):
            result = ai_engine.cloud_ai("print hello", intent="general_command")
        self.assertEqual(parse_command_plan(result), CommandPlan("git", ("status",)))

    def test_cloud_errors_do_not_echo_provider_exception_contents(self):
        class FakeModels:
            @staticmethod
            def generate_content(*, model, contents):
                raise RuntimeError("credential=secret-test-value")

        fake_client = type("FakeClient", (), {"models": FakeModels()})()
        with patch.object(ai_engine, "client", fake_client):
            with self.assertRaises(ai_engine.AIProviderError) as raised:
                ai_engine.cloud_ai("question")
        self.assertNotIn("secret-test-value", str(raised.exception))

    def test_command_executor_does_not_run_after_rejection(self):
        executor = Mock()
        raw_plan = '{"executable":"git","args":["status"]}'
        main.execute_system_command(
            raw_plan,
            "audit test",
            input_fn=lambda _prompt: "n",
            executor=executor,
        )
        executor.assert_not_called()

    def test_medium_risk_command_is_not_dispatched(self):
        executor = Mock()
        denied = CommandPlan("rm", ("-rf", "./temporary-target"))
        main.execute_system_command(denied, "audit test", input_fn=lambda _prompt: "y", executor=executor)
        executor.assert_not_called()

    def test_cleanup_acts_only_on_candidates_in_temporary_project(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-test-") as temp_dir:
            prior_directory = os.getcwd()
            try:
                os.chdir(temp_dir)
                for name in ("build", ".pytest_cache", "__pycache__"):
                    os.makedirs(name)

                actions = plan_cleanup()
                self.assertTrue(any(path.endswith("build") for path in actions))
                self.assertTrue(any(path.endswith("__pycache__") for path in actions))

                result = execute_cleanup(actions, temp_dir, approve=lambda proposed: proposed == actions)

                self.assertFalse(os.path.exists("build"))
                self.assertFalse(os.path.exists(".pytest_cache"))
                self.assertFalse(os.path.exists("__pycache__"))
                self.assertEqual(len(result.deleted), 3)
            finally:
                os.chdir(prior_directory)

    def test_cleanup_status_paths_are_ascii_safe(self):
        from agent.cleanup_agent import _ascii_path

        safe_path = _ascii_path("雪/build")
        self.assertTrue(safe_path.isascii())
        self.assertIn("build", safe_path)

    def test_disk_scanner_ranks_files_in_temporary_tree(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-disk-test-") as temp_dir:
            with open(os.path.join(temp_dir, "small.bin"), "wb") as file_handle:
                file_handle.write(b"1")
            with open(os.path.join(temp_dir, "large.bin"), "wb") as file_handle:
                file_handle.write(b"12345")

            results = scan_disk(temp_dir, top_n=2)

        self.assertEqual([size for size, _path in results], [5, 1])

    def test_memory_round_trip_uses_configured_memory_file(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-memory-test-") as temp_dir:
            memory_path = Path(temp_dir) / "command_memory.json"
            with patch.object(memory_engine, "MEMORY_FILE", memory_path):
                memory_engine.learn_command("List files", "dir")
                self.assertEqual(memory_engine.get_command("list files"), "dir")
                self.assertEqual(memory_engine.suggest("list"), ["list files"])

    def test_ignore_file_is_utf8_and_excludes_common_credentials(self):
        content = (Path(__file__).resolve().parents[1] / ".gitignore").read_bytes().decode("utf-8")
        self.assertIn(".env", content)
        self.assertIn(".aws/", content)
        self.assertIn(".ssh/", content)
        self.assertIn("*.pem", content)

    def test_corrupt_memory_is_preserved_and_reported(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-memory-corrupt-") as temp_dir:
            memory_path = Path(temp_dir) / "command_memory.json"
            original = '{"list files": "dir", "list files": "rm -rf"}'
            memory_path.write_text(original, encoding="utf-8")
            with patch.object(memory_engine, "MEMORY_FILE", memory_path):
                with self.assertRaises(memory_engine.MemoryStoreError):
                    memory_engine.learn_command("new query", "dir")
            self.assertEqual(memory_path.read_text(encoding="utf-8"), original)

    def test_raw_shell_syntax_is_rejected(self):
        decision = analyze_command("echo safe && whoami")
        self.assertEqual(decision.risk, RiskLevel.BLOCKED)

    def test_shell_operator_tokens_in_json_plan_are_rejected(self):
        decision = analyze_command(CommandPlan("git", ("status", "&&", "whoami")))
        self.assertEqual(decision.risk, RiskLevel.BLOCKED)

    def test_safe_legacy_memory_entry_is_still_supported(self):
        plan = parse_legacy_memory_command("dir")
        self.assertEqual(analyze_command(plan).risk, RiskLevel.SAFE)

    def test_shell_and_interpreter_plans_are_blocked(self):
        for plan in (
            CommandPlan("bash", ("-c", "echo unsafe")),
            CommandPlan("python", ("-c", "print('unsafe')")),
            CommandPlan("unknown-program", ()),
        ):
            with self.subTest(plan=plan):
                self.assertEqual(analyze_command(plan).risk, RiskLevel.BLOCKED)

    def test_python_verbose_mode_is_not_mistaken_for_version_query(self):
        self.assertEqual(analyze_command(CommandPlan("python", ("-v",))).risk, RiskLevel.BLOCKED)
        self.assertEqual(analyze_command(CommandPlan("python", ("-V",))).risk, RiskLevel.SAFE)

    def test_host_profile_is_applied_when_validating_platform_commands(self):
        windows = ShellProfile("windows", "Windows", "Windows executable arguments")
        posix = ShellProfile("posix", "Linux", "POSIX executable arguments")
        self.assertEqual(analyze_command(CommandPlan("where", ("python",)), profile=windows).risk, RiskLevel.SAFE)
        self.assertEqual(analyze_command(CommandPlan("where", ("python",)), profile=posix).risk, RiskLevel.BLOCKED)

    def test_intent_detector_does_not_match_command_substrings(self):
        self.assertEqual(intent_detector.detect_intent("I keep forgetting my password"), "general_question")
        self.assertEqual(intent_detector.detect_intent("Please get the latest log file"), "general_command")

    def test_project_analyzer_applies_exclusions_and_size_limits(self):
        from agent.project_analyzer import collect_project_files

        with tempfile.TemporaryDirectory(prefix="neuroshell-analysis-bounds-") as root:
            (Path(root) / "src").mkdir()
            (Path(root) / "src" / "small.py").write_text("print('ok')", encoding="utf-8")
            (Path(root) / "src" / "large.py").write_text("x" * 20, encoding="utf-8")
            (Path(root) / ".aws").mkdir()
            (Path(root) / ".aws" / "secret.py").write_text("secret", encoding="utf-8")
            files = collect_project_files(root, max_file_bytes=16, max_total_bytes=16)
        self.assertEqual([name for name, _content in files], ["src/small.py"])

    def test_dependency_check_maps_google_genai_distribution(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-dependencies-") as root:
            (Path(root) / "app.py").write_text("from google import genai\n", encoding="utf-8")
            with patch("agent.dependency_agent._module_exists", return_value=False), patch(
                "agent.dependency_agent.shutil.which", return_value="gitleaks"
            ):
                report = agent_loop.check_dependencies(root)
        self.assertIn("google-genai", report)

    def test_dependency_module_check_does_not_import_package_code(self):
        from agent.dependency_agent import _module_exists

        with tempfile.TemporaryDirectory(prefix="neuroshell-import-probe-") as root:
            package = Path(root) / "probe_pkg"
            package.mkdir()
            marker = Path(root) / "imported.txt"
            (package / "__init__.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n",
                encoding="utf-8",
            )
            with patch.object(sys, "path", [root, *sys.path]):
                self.assertTrue(_module_exists("probe_pkg"))
            self.assertFalse(marker.exists())
            self.assertNotIn("probe_pkg", sys.modules)

    def test_scoped_paths_reject_parent_traversal_and_credentials(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-policy-") as temp_dir:
            root = os.path.join(temp_dir, "project")
            os.makedirs(root)
            with open(os.path.join(root, ".env"), "w", encoding="utf-8") as file_handle:
                file_handle.write("GEMINI_API_KEY=fake-test-value")
            traversal = analyze_command(CommandPlan("dir", ("..",)), root=root)
            credentials = analyze_command(CommandPlan("cat", (".env",)), root=root)
            credentials_json = analyze_command(CommandPlan("cat", ("credentials.json",)), root=root)
        self.assertEqual(traversal.risk, RiskLevel.BLOCKED)
        self.assertEqual(credentials.risk, RiskLevel.BLOCKED)
        self.assertEqual(credentials_json.risk, RiskLevel.BLOCKED)

    def test_windows_command_preview_quotes_arguments(self):
        profile = ShellProfile("windows", "Windows", "Windows executable arguments")
        preview = format_command(["git", "show", "path with spaces.txt"], profile)
        self.assertEqual(preview, 'git show "path with spaces.txt"')

    def test_cross_platform_internal_directory_listing_is_scoped(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-command-dir-") as root:
            (Path(root) / "sample.txt").write_text("safe", encoding="utf-8")
            result = execute_plan(CommandPlan("dir", ()), root=root)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.output, "sample.txt")

    def test_mkdir_requires_typed_approval_and_stays_in_project(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-command-mkdir-") as root:
            plan = '{"executable":"mkdir","args":["new-folder"]}'
            cancelled = main.execute_system_command(
                plan,
                "create new folder",
                root=root,
                input_fn=lambda _prompt: "y",
            )
            self.assertFalse(cancelled)
            self.assertFalse(os.path.exists(os.path.join(root, "new-folder")))

            approved = main.execute_system_command(
                plan,
                "create new folder",
                root=root,
                input_fn=lambda _prompt: "CREATE",
            )
            self.assertTrue(approved)
            self.assertTrue(os.path.isdir(os.path.join(root, "new-folder")))

            nested = main.execute_system_command(
                '{"executable":"mkdir","args":["missing-parent/nested"]}',
                "create nested folder",
                root=root,
                input_fn=lambda _prompt: "CREATE",
            )
            self.assertFalse(nested)
            self.assertFalse(os.path.exists(os.path.join(root, "missing-parent")))

    def test_process_runner_stops_timed_out_child(self):
        with self.assertRaises(ProcessTimeoutError):
            run_process(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                timeout=0.1,
                capture_output=True,
            )

    def test_process_runner_stops_cancelled_child(self):
        child = Mock()
        child.poll.return_value = None
        child.communicate.side_effect = KeyboardInterrupt()
        child.wait.return_value = 0
        with patch("core.process_runner.subprocess.Popen", return_value=child):
            with self.assertRaises(ProcessCancelledError):
                run_process(["git", "status"], timeout=1)
        child.send_signal.assert_called_once()

    def test_agent_cleanup_cancellation_keeps_temporary_candidate(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-agent-cleanup-") as root:
            os.makedirs(os.path.join(root, "build"))
            reasoner = lambda _prompt: '{"thought":"clean caches","action":"cleanup_project","parameter":""}'
            agent_loop.run_agent(
                "clean the project",
                root=root,
                reasoner=reasoner,
                input_fn=lambda _prompt: "CANCEL",
            )
            self.assertTrue(os.path.isdir(os.path.join(root, "build")))

    def test_project_analysis_requires_explicit_share_approval(self):
        excerpts = [("src/app.py", "print('safe')")]
        with patch.object(main, "collect_project_files", return_value=excerpts), patch.object(
            main, "analyze_project"
        ) as analyze:
            main.handle_analyze_project("analyze this project", input_fn=lambda _prompt: "no")
        analyze.assert_not_called()

        prompts: list[str] = []
        with patch.object(main, "collect_project_files", return_value=excerpts), patch.object(
            main, "analyze_project", return_value="stub report"
        ) as analyze:
            main.handle_analyze_project(
                "analyze this project",
                input_fn=lambda prompt: prompts.append(prompt) or "SEND",
            )
        analyze.assert_called_once_with(excerpts)
        self.assertIn("SEND", prompts[0])

    def test_agent_analysis_preview_lists_files_and_requires_approval(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-agent-analysis-") as root:
            (Path(root) / "app.py").write_text("print('safe')", encoding="utf-8")
            reasoner = lambda _prompt: '{"thought":"analyze","action":"analyze_project","parameter":""}'
            prompts: list[str] = []
            rendered: list[str] = []
            with patch.object(agent_loop, "analyze_project") as analyze, patch.object(
                agent_loop.console, "print", side_effect=lambda *args, **_kwargs: rendered.append(str(args[0]))
            ):
                agent_loop.run_agent(
                    "analyze project",
                    root=root,
                    reasoner=reasoner,
                    input_fn=lambda prompt: prompts.append(prompt) or "CANCEL",
                )
            analyze.assert_not_called()
            self.assertIn("app.py", "\n".join(rendered))
            self.assertIn("bytes", "\n".join(rendered))
            self.assertIn("SEND", prompts[0])

    def test_agent_rejects_unknown_action_without_mutation(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-agent-invalid-") as root:
            reasoner = lambda _prompt: '{"thought":"run a command","action":"run_command","parameter":"..."}'
            agent_loop.run_agent("run arbitrary command", root=root, reasoner=reasoner, input_fn=lambda _p: "yes")
            self.assertFalse(os.path.exists(os.path.join(root, ".git")))

    def test_git_initialization_requires_approval(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-git-init-") as root:
            with patch.object(git_agent, "_git") as git:
                result = git_agent.init_git(root)
            self.assertIn("cancelled", result.casefold())
            git.assert_not_called()
            self.assertFalse(os.path.exists(os.path.join(root, ".git")))

    def test_secret_scan_targets_staged_diff_and_redacts_output(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-gitleaks-") as root:
            with patch.object(security_scanner.shutil, "which", return_value="gitleaks"), patch.object(
                security_scanner, "run_process", return_value=ProcessResult(1, "fake-secret-value", "hidden")
            ) as run:
                result = security_scanner.scan_for_secrets(root)
        self.assertFalse(result.clean)
        self.assertNotIn("fake-secret-value", result.status)
        argv = run.call_args.args[0]
        self.assertIn("--staged", argv)
        self.assertIn("--redact", argv)

    def test_commit_is_fail_closed_without_gitleaks(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-no-gitleaks-") as root:
            with patch.object(security_scanner.shutil, "which", return_value=None), patch.object(
                security_scanner, "run_process"
            ) as run:
                result = security_scanner.scan_for_secrets(root)
        self.assertFalse(result.clean)
        self.assertIn("not installed", result.status)
        run.assert_not_called()

    def test_commit_cancellation_never_stages_or_commits(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-commit-cancel-") as root:
            git_responses = [
                ProcessResult(0, "src/file.txt\x00"),
                ProcessResult(0, ""),
                ProcessResult(0, "src/file.txt | 1 +\n 1 file changed"),
                ProcessResult(0, "treehash123"),
            ]
            with patch.object(git_agent, "_git", side_effect=git_responses) as git, patch.object(
                git_agent, "scan_for_secrets", return_value=SecretScanResult(True, "clean")
            ):
                result = git_agent.commit_changes("audit test", root, approve=lambda _preview: False)
        self.assertIn("cancelled", result.casefold())
        self.assertFalse(any(call.args[0][0] in {"add", "commit"} for call in git.call_args_list))

    def test_commit_scans_and_commits_only_pre_staged_changes(self):
        with tempfile.TemporaryDirectory(prefix="neuroshell-commit-approve-") as root:
            git_responses = [
                ProcessResult(0, "src/file.txt\x00"),
                ProcessResult(0, ""),
                ProcessResult(0, "src/file.txt | 1 +\n 1 file changed"),
                ProcessResult(0, "treehash123"),
                ProcessResult(0, "treehash123"),
                ProcessResult(0, ""),
            ]
            previews = []
            with patch.object(git_agent, "_git", side_effect=git_responses) as git, patch.object(
                git_agent, "scan_for_secrets", return_value=SecretScanResult(True, "clean")
            ):
                result = git_agent.commit_changes("audit test", root, approve=lambda preview: previews.append(preview) or True)
        self.assertIn("Successfully committed", result)
        self.assertIn("git diff --cached", previews[0])
        self.assertEqual(git.call_args_list[-1].args[0], ["commit", "-m", "audit test"])
        self.assertFalse(any(call.args[0][0] == "add" for call in git.call_args_list))


if __name__ == "__main__":
    unittest.main()

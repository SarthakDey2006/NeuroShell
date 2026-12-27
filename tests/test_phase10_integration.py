"""Phase 10 cross-subsystem integration, lifecycle, CLI, doctor, and hardening tests."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import math
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import main
from agent import dependency_agent, git_agent
from agent.checkpoint_store import AgentCheckpointStore
from agent.rollback_manager import RollbackManager
from agent.duplicate_finder import (
    delete_duplicate_files,
    find_duplicates,
    plan_duplicate_deletions,
)
from agent.project_analyzer import collect_project_excerpts, redact_secrets
from agent.task_models import AgentLimits, AgentTaskStatus, RiskClass
from agent.task_planner import CallablePlannerProvider
from agent.task_executor import AgentOrchestrator
from agent.tool_registry import ToolContext, build_default_tool_registry
from core import ai_engine
from core.command_executor import CommandExecution
from core.intent_detector import detect_intent
from core.process_runner import ProcessResult, resolve_safe_executable
from core.security_validator import CommandPlan
from download_manager.approval import SingleUseApprovalManager
from download_manager.archive_extractor import ArchiveExtractor, preview_extraction
from download_manager.archive_inspector import inspect_archive
from download_manager.download_engine import DownloadManager
from download_manager.download_store import DownloadStore
from download_manager.installation_models import InstallScope, PackageLimits
from download_manager.models import ChecksumTrustLevel, DownloadLimits
from download_manager.network_transport import PinnedHttpTransport
from download_manager.package_manager import PackageInstallationManager
from download_manager.platform_adapters import LinuxPackageManagerAdapter, WindowsWingetAdapter
from engineering import CallableEngineeringProvider, EngineeringWorkflowOrchestrator
from engineering.models import CodeTaskStatus
from intelligence import (
    EmbeddingError,
    EmbeddingProvider,
    OllamaEmbeddingProvider,
    ProjectIndexStore,
    ProjectIndexer,
    SQLiteVectorStore,
    SemanticSearchService,
    analyze_dependencies,
    answer_project_question,
    build_architecture_summary,
)
from memory import MemoryManager, PersistentMemoryError
from memory.models import SCHEMA_VERSION
from memory.store import DEFAULT_DB_PATH, MemoryStore, _project_id_for_root
from system_intelligence import SystemCollector, format_untrusted_system_context
from system_intelligence.models import CapabilityStatus
from system_intelligence.platform_adapters import LinuxAdapter, WindowsAdapter
from voice_terminal.config import VoiceConfig, VoiceConfigStore
from voice_terminal.models import (
    AudioBuffer,
    AudioDeviceInfo,
    AudioDeviceKind,
    ConsentScope,
    InteractionMode,
    ProviderInfo,
    ProviderKind,
    SpeechRequest,
    SpeechResult,
    TranscriptionResult,
    VoiceConsentError,
    VoicePermissionError,
)
from voice_terminal.platform_adapters.base import UnsupportedAudioPlatformAdapter
from voice_terminal.providers.cloud_tts import CloudTTSProvider
from voice_terminal.voice_commands import _print_help as _print_voice_cli_help
from voice_terminal.voice_controller import VoiceController


def _tok(*parts: str) -> str:
    return "".join(parts)


class _RecordingConsole:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def print(self, *args, **kwargs) -> None:
        _ = kwargs
        self.messages.append(" ".join(str(a) for a in args))

    @property
    def text(self) -> str:
        return "\n".join(self.messages)


class _FakeHttpResponse:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
        self.status = status
        self._headers = list(headers)
        self._stream = io.BytesIO(body)
        self.closed = False

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def getheader(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for k, v in self._headers:
            if k.lower() == target:
                return v
        return default

    def read(self, amt: int | None = None) -> bytes:
        return self._stream.read(amt)

    def close(self) -> None:
        self.closed = True


class _StubAudioAdapter(UnsupportedAudioPlatformAdapter):
    def __init__(self, *, has_input: bool = True, has_output: bool = True) -> None:
        self._has_input = has_input
        self._has_output = has_output
        self.capture_calls = 0
        self.play_calls = 0

    def list_input_devices(self):
        if not self._has_input:
            return []
        return [AudioDeviceInfo("mic-0", "Stub Mic", AudioDeviceKind.INPUT, is_default=True, backend="stub")]

    def list_output_devices(self):
        if not self._has_output:
            return []
        return [AudioDeviceInfo("spk-0", "Stub Speaker", AudioDeviceKind.OUTPUT, is_default=True, backend="stub")]

    def open_input_stream(self, device_id=None, *, sample_rate_hz=16000, channels=1, chunk_frames=1600):
        _ = (device_id, sample_rate_hz, channels, chunk_frames)

        class _Stream:
            def __init__(self):
                self._reads = 0

            def read_chunk(self, timeout_seconds=0.5):
                _ = timeout_seconds
                self._reads += 1
                return b"\x10\x00" * 1600 if self._reads <= 2 else b""

            def close(self):
                pass

        return _Stream()

    def capture_fixed_duration(self, duration_seconds, *, sample_rate_hz, channels, device_id=None, cancel_event=None):
        _ = (duration_seconds, sample_rate_hz, channels, device_id, cancel_event)
        self.capture_calls += 1
        return b"\x10\x00" * 1600

    def play_wav_bytes(self, wav_bytes, *, device_id=None, cancel_event=None):
        _ = (wav_bytes, device_id, cancel_event)
        self.play_calls += 1
        return True


class _StubSTT:
    def __init__(self, text: str, *, available: bool = True, is_cloud: bool = False) -> None:
        self._text = text
        self._available = available
        self._is_cloud = is_cloud
        self.calls = 0

    def is_available(self) -> bool:
        return self._available

    def provider_info(self) -> ProviderInfo:
        return ProviderInfo(
            provider_id="cloud:stt" if self._is_cloud else "local:stt",
            display_name="Stub STT",
            kind=ProviderKind.CLOUD if self._is_cloud else ProviderKind.LOCAL,
            available=self._available,
            reason="available" if self._available else "missing engine",
        )

    def transcribe(self, audio_buffer, *, language=None, timeout_seconds=None, cancel_event=None):
        _ = (audio_buffer, timeout_seconds, cancel_event)
        self.calls += 1
        return TranscriptionResult(
            ok=True,
            raw_text=self._text,
            cleaned_text=self._text,
            language=language or "en",
            detected_language="en",
            provider_id="cloud:stt" if self._is_cloud else "local:stt",
            confidence=0.95,
            duration_seconds=0.2,
            processing_time_ms=1.0,
            is_cloud=self._is_cloud,
        )


class _StubTTS:
    def __init__(self, *, available: bool = True, is_cloud: bool = False) -> None:
        self._available = available
        self._is_cloud = is_cloud
        self.spoken: list[str] = []

    def is_available(self) -> bool:
        return self._available

    def provider_info(self) -> ProviderInfo:
        return ProviderInfo(
            provider_id="cloud:tts" if self._is_cloud else "local:tts",
            display_name="Stub TTS",
            kind=ProviderKind.CLOUD if self._is_cloud else ProviderKind.LOCAL,
            available=self._available,
            reason="available" if self._available else "missing tts",
        )

    def speak(self, request: SpeechRequest, *, cancel_event=None):
        _ = cancel_event
        self.spoken.append(request.text)
        return SpeechResult(
            ok=True,
            provider_id="cloud:tts" if self._is_cloud else "local:tts",
            is_cloud=self._is_cloud,
            spoken_chars=len(request.text),
        )


class _StubEmbedder(EmbeddingProvider):
    provider_name = "stub"
    model_name = "stub-p10"
    model_version = "1"

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for t in texts:
            low = t.casefold()
            out.append([1.0 if "math" in low or "add" in low else 0.1, 1.0 if "util" in low else 0.1, 0.2])
        return out


class Phase10LifecycleAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        main.shutdown_runtime()
        self._root_db_existed = DEFAULT_DB_PATH.exists()

    def tearDown(self) -> None:
        main.shutdown_runtime()
        if not self._root_db_existed and DEFAULT_DB_PATH.exists():
            self.fail(f"Test created unexpected repository-root DB at {DEFAULT_DB_PATH}")

    def test_01_cli_readonly_flags_never_create_db_or_leak_threads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "nested" / "never_created.db"
            rec = _RecordingConsole()
            before_threads = {t.ident for t in threading.enumerate()}
            with patch.dict(os.environ, {"NEUROSHELL_MEMORY_DB": str(db_path)}, clear=False), patch.object(
                main, "console", rec
            ), patch.object(
                socket, "create_connection", side_effect=AssertionError("unexpected network call")
            ):
                for argv, expected_rc in (
                    (["--help"], 0),
                    (["-h"], 0),
                    (["--version"], 0),
                    (["doctor"], 0),
                    (["doctor", "--json"], 0),
                    (["--bogus-flag"], 2),
                    (["unknown-subcmd"], 2),
                ):
                    with self.subTest(argv=argv):
                        rc = main.main(argv=argv)
                        self.assertEqual(rc, expected_rc)
                        self.assertFalse(db_path.exists())
                        self.assertFalse(db_path.parent.exists())

            after_threads = {t.ident for t in threading.enumerate()}
            self.assertEqual(after_threads - before_threads, set())

    def test_02_repeated_init_and_shutdown_runtime_zero_leaked_workers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "lifecycle.db"
            with patch.dict(os.environ, {"NEUROSHELL_MEMORY_DB": str(db_path)}, clear=False):
                before_threads = {t.ident for t in threading.enumerate()}
                for _ in range(3):
                    mm = main._get_memory_manager()
                    sc = main._get_system_collector()
                    ds = main._get_download_store()
                    vc = main._get_voice_controller()
                    self.assertIsNotNone(mm)
                    self.assertIsNotNone(sc)
                    self.assertIsNotNone(ds)
                    self.assertIsNotNone(vc)
                    main.shutdown_runtime()
                    self.assertIsNone(main.MEMORY_MANAGER)
                    self.assertIsNone(main._SYSTEM_COLLECTOR)
                    self.assertIsNone(main.DOWNLOAD_STORE)
                    self.assertIsNone(main.VOICE_CONTROLLER)

                after_threads = {t.ident for t in threading.enumerate()}
                self.assertEqual(after_threads - before_threads, set())

    def test_03_main_module_exit_code_propagation_via_subprocess(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "subproc.db"
            env = os.environ.copy()
            env["NEUROSHELL_MEMORY_DB"] = str(db_path)

            res_help = subprocess.run(
                [sys.executable, "-B", "main.py", "--help"],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_help.returncode, 0)
            self.assertIn("CLI Usage:", res_help.stdout)

            res_doc = subprocess.run(
                [sys.executable, "-B", "main.py", "doctor", "--json"],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_doc.returncode, 0)
            parsed = json.loads(res_doc.stdout)
            self.assertEqual(parsed["schema_version"], SCHEMA_VERSION)

            res_bad = subprocess.run(
                [sys.executable, "-B", "main.py", "--invalid-flag"],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_bad.returncode, 2)
            self.assertFalse(db_path.exists())

    def test_04_main_repl_clean_exits_exit_eof_and_keyboard_interrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "repl.db"
            rec = _RecordingConsole()
            with patch.dict(os.environ, {"NEUROSHELL_MEMORY_DB": str(db_path)}, clear=False), patch.object(
                main, "console", rec
            ), patch.object(main, "suggest", return_value=[]):
                with patch("builtins.input", side_effect=["exit"]):
                    self.assertEqual(main.main(argv=[]), 0)
                    self.assertIsNone(main.MEMORY_MANAGER)

                with patch("builtins.input", side_effect=EOFError()):
                    self.assertEqual(main.main(argv=[]), 0)
                    self.assertIsNone(main.MEMORY_MANAGER)

                with patch("builtins.input", side_effect=KeyboardInterrupt()):
                    self.assertEqual(main.main(argv=[]), 0)
                    self.assertIsNone(main.MEMORY_MANAGER)

    def test_05_doctor_capability_states_and_db_absent_present_corrupted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "doctor_state.db"
            with patch.dict(os.environ, {"NEUROSHELL_MEMORY_DB": str(db_path)}, clear=False):
                # 1. Absent DB
                rep_absent = main.run_doctor()
                self.assertEqual(rep_absent["checks"]["sqlite_memory"]["status"], "NOT_CONFIGURED")
                self.assertFalse(db_path.exists())
                for entry in rep_absent["checks"].values():
                    self.assertIn(entry["status"], main.DOCTOR_STATES)

                # 2. Healthy initialized DB
                MemoryStore(db_path).initialize()
                rep_ok = main.run_doctor()
                self.assertEqual(rep_ok["checks"]["sqlite_memory"]["status"], "AVAILABLE")
                self.assertEqual(rep_ok["checks"]["sqlite_memory"]["details"]["schema_version"], SCHEMA_VERSION)

                # 3. Corrupted DB
                db_path.write_bytes(b"NOT_A_VALID_SQLITE_HEADER_1234567890")
                rep_bad = main.run_doctor()
                self.assertEqual(rep_bad["checks"]["sqlite_memory"]["status"], "ERROR")

    def test_06_doctor_cloud_tts_stub_honesty_and_missing_local_speech_degradation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "voice_doc.db"
            stub_adapter = _StubAudioAdapter(has_input=False, has_output=False)
            with patch.dict(
                os.environ,
                {"NEUROSHELL_MEMORY_DB": str(db_path), "NEUROSHELL_VOICE_ENABLED": "true"},
                clear=False,
            ), patch(
                "voice_terminal.platform_adapters.get_audio_platform_adapter",
                return_value=stub_adapter,
            ), patch(
                "voice_terminal.providers.LocalSTTProvider.provider_info",
                return_value=ProviderInfo("local:stt", "Local STT", ProviderKind.LOCAL, False, reason="missing"),
            ), patch(
                "voice_terminal.providers.LocalTTSProvider.provider_info",
                return_value=ProviderInfo("local:tts", "Local TTS", ProviderKind.LOCAL, False, reason="missing"),
            ):
                rep = main.run_doctor()

            vt = rep["checks"]["voice_terminal"]
            self.assertEqual(vt["status"], "TEXT_ONLY")
            self.assertEqual(vt["details"]["sub_states"]["local_stt"], "UNAVAILABLE")
            self.assertEqual(vt["details"]["sub_states"]["local_tts"], "UNAVAILABLE")
            self.assertEqual(vt["details"]["providers"]["cloud_tts"]["status"], "NOT_CONFIGURED")
            self.assertTrue(vt["details"]["providers"]["cloud_tts"]["stub"])
            self.assertEqual(stub_adapter.capture_calls, 0)

    def test_07_doctor_redacts_secrets_and_reports_permission_denied(self) -> None:
        fake_gem = _tok("AI", "zaSyD_DoctorRedactionTest_1234567890")
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "secret_doc.db"
            rec = _RecordingConsole()
            denied_adapter = _StubAudioAdapter()
            with patch.dict(
                os.environ,
                {"NEUROSHELL_MEMORY_DB": str(db_path), "GEMINI_API_KEY": fake_gem},
                clear=False,
            ), patch.object(main, "console", rec), patch(
                "voice_terminal.platform_adapters.get_audio_platform_adapter",
                return_value=denied_adapter,
            ), patch.object(
                denied_adapter, "list_input_devices", side_effect=PermissionError(f"denied {fake_gem}")
            ), patch.object(
                socket, "create_connection", side_effect=AssertionError("network call forbidden")
            ):
                main.handle_doctor("doctor --json")

            self.assertNotIn(fake_gem, rec.text)
            parsed = json.loads(rec.text)
            self.assertEqual(parsed["checks"]["voice_terminal"]["status"], "PERMISSION_DENIED")
            self.assertEqual(parsed["checks"]["cloud_ai"]["status"], "AVAILABLE")
            self.assertFalse(parsed["checks"]["cloud_ai"]["details"]["network_probed"])

    def test_08_interactive_help_and_doctor_via_detect_intent_and_registry(self) -> None:
        self.assertEqual(detect_intent("help"), "help")
        self.assertEqual(detect_intent("  HELP  "), "help")
        self.assertEqual(detect_intent("doctor"), "doctor")
        self.assertEqual(detect_intent("doctor --json"), "doctor")

        rec = _RecordingConsole()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, {"NEUROSHELL_MEMORY_DB": str(Path(tmp) / "absent.db")}, clear=False
        ), patch.object(main, "console", rec):
            main.COMMAND_REGISTRY["help"]("help")
            self.assertIn("CLI Usage:", rec.text)
            rec.messages.clear()
            main.COMMAND_REGISTRY["doctor"]("doctor --json")
            data = json.loads(rec.text)
            self.assertIn("tool_registry", data["checks"])

    def test_09_handle_run_agent_tab_whitespace_and_agent_code_propose_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "mod.py").write_text("def val():\n    return 1\n", encoding="utf-8")
            mm = MemoryManager(root / "eng.db")
            rec = _RecordingConsole()
            orig_cwd = os.getcwd()
            os.chdir(root)
            try:
                with patch.object(main, "console", rec):
                    main.handle_run_agent("agent\tcode\thelp", memory_manager=mm)
                    self.assertIn("agent code propose <task_id>", rec.text)
                    self.assertIn("agent code reconcile <task_id>", rec.text)

                    rec.messages.clear()
                    plan_json = json.dumps(
                        {
                            "objective": "Add helper",
                            "affected_files": ["mod.py"],
                            "steps": [
                                {
                                    "step_id": "s1",
                                    "kind": "patch",
                                    "description": "Update mod.py",
                                    "dependencies": [],
                                }
                            ],
                            "risks": [],
                            "required_tests": ["unittest"],
                        }
                    )
                    sha_before = hashlib.sha256((root / "mod.py").read_bytes()).hexdigest()
                    patch_json = json.dumps(
                        {
                            "description": "Return 2",
                            "rationale": "Update return",
                            "operations": [
                                {
                                    "op": "modify_file",
                                    "path": "mod.py",
                                    "description": "Change 1 to 2",
                                    "expected_sha256": sha_before,
                                    "content": "def val():\n    return 2\n",
                                }
                            ],
                            "related_tests": [],
                        }
                    )
                    provider = _ScriptedEngProvider([plan_json, patch_json])
                    main.handle_run_agent(
                        "agent\tcode plan update val",
                        memory_manager=mm,
                        code_provider=provider,
                    )
                    tasks = EngineeringWorkflowOrchestrator(mm).eng_store.list_tasks()
                    self.assertEqual(len(tasks), 1)
                    tid = tasks[0].id

                    main.handle_run_agent(
                        f"agent code propose {tid}",
                        memory_manager=mm,
                        code_provider=provider,
                    )
                    self.assertIn(f"Proposed patch", rec.text)

                    rec.messages.clear()
                    main.handle_run_agent(
                        f"agent code reconcile {tid}",
                        memory_manager=mm,
                        code_provider=provider,
                    )
                    self.assertIn("Reconciliation for task", rec.text)
            finally:
                os.chdir(orig_cwd)

    def test_10_handle_find_duplicates_missing_flag_values_explicit_error(self) -> None:
        rec = _RecordingConsole()
        with patch.object(main, "console", rec):
            for cmd in (
                "duplicates scan --min-size",
                "duplicates scan --limit",
                "duplicates clean --keep",
            ):
                rec.messages.clear()
                main.handle_find_duplicates(cmd)
                self.assertIn("Missing value after", rec.text)
                self.assertNotIn("Unknown option", rec.text)

    def test_11_voice_help_documents_speak_cloud_flag(self) -> None:
        rec = _RecordingConsole()
        with patch.object(main, "console", rec):
            main._print_voice_help()
        self.assertIn("voice speak <text> [--cloud]", rec.text)

        cli_lines: list[str] = []
        _print_voice_cli_help(cli_lines.append)
        self.assertIn("voice speak <text> [--cloud]", "\n".join(cli_lines))

    def test_12_voice_config_defaults_precedence_and_fail_closed_store_audio(self) -> None:
        defaults = VoiceConfig.from_core_defaults()
        self.assertFalse(defaults.enabled)
        self.assertEqual(defaults.interaction_mode, InteractionMode.PUSH_TO_TALK)
        self.assertFalse(defaults.store_audio)
        self.assertFalse(defaults.store_transcriptions)
        self.assertFalse(defaults.allow_cloud_audio)
        self.assertFalse(defaults.allow_cloud_text)
        self.assertTrue(defaults.require_transcription_confirmation)

        with tempfile.TemporaryDirectory() as tmp:
            mm = MemoryManager(Path(tmp) / "voice_cfg.db")
            mm.set_preference("voice.enabled", True)
            mm.set_preference("voice.language", "fr")
            mm.set_preference("voice.store_audio", True)

            store = VoiceConfigStore(
                memory_manager=mm,
                env={
                    "NEUROSHELL_VOICE_LANGUAGE": "de",
                    "NEUROSHELL_VOICE_STORE_AUDIO": "true",
                },
            )
            loaded = store.load()
            self.assertTrue(loaded.enabled)  # from MemoryManager
            self.assertEqual(loaded.language, "de")  # env overrides MemoryManager
            self.assertFalse(loaded.store_audio)  # fail-closed always

            # In-memory cache < env override when memory_manager is None
            memless = VoiceConfigStore(memory_manager=None, env={"NEUROSHELL_VOICE_LANGUAGE": "es"})
            memless.save(VoiceConfig(language="it", store_audio=False))
            self.assertEqual(memless.load().language, "es")

    def test_13_format_user_error_normal_vs_debug_and_control_char_stripping(self) -> None:
        fake_sk = _tok("sk", "-proj-", "AbCdEfGhIjKlMnOpQrStUvWx123456")
        try:
            raise RuntimeError(f"bad\x1b[31m fail\nkey={fake_sk}")
        except RuntimeError as exc:
            with patch.dict(os.environ, {"NEUROSHELL_DEBUG": ""}, clear=False):
                normal = main._format_user_error(exc, context="Op")
            self.assertTrue(normal.startswith("Op: "))
            self.assertNotIn(fake_sk, normal)
            self.assertNotIn("\x1b", normal)
            self.assertNotIn("\n", normal)
            self.assertNotIn("[debug", normal)

            with patch.dict(os.environ, {"NEUROSHELL_DEBUG": "1"}, clear=False):
                dbg = main._format_user_error(exc, context="Op")
            self.assertIn("[debug RuntimeError]", dbg)
            self.assertNotIn(fake_sk, dbg)
            self.assertNotIn("\x1b", dbg)

    def test_14_execute_system_command_redacts_cat_output_and_redact_secrets_precision(self) -> None:
        fake_gh = _tok("gh", "p_", "AbCdEf1234567890GhIjKl1234567890MnOp")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "notes.txt").write_text(f"GEMINI_API_KEY={fake_gh}\n", encoding="utf-8")
            rec = _RecordingConsole()
            with patch.object(main, "console", rec):
                ok = main.execute_system_command(
                    CommandPlan("cat", ("notes.txt",)),
                    "cat notes.txt",
                    from_memory=True,
                    root=root,
                    input_fn=lambda _p: "y",
                )
            self.assertTrue(ok)
            self.assertNotIn(fake_gh, rec.text)
            self.assertIn("[REDACTED", rec.text)

        # Positive .env and HTTP-header detection
        env_sample = "GEMINI_API_KEY=plainSecretToken99\nX-Api-Key: headerSecret99\nAuthorization: Bearer myLongTokenValue_123456"
        red, count = redact_secrets(env_sample)
        self.assertGreaterEqual(count, 3)
        self.assertNotIn("plainSecretToken99", red)
        self.assertNotIn("headerSecret99", red)
        self.assertNotIn("myLongTokenValue_123456", red)

        # Zero false positives on ordinary Python code
        py_code = "API_KEY = None\nTIMEOUT = 30\nPASSWORD=False\nresult = func(api_key=cfg.value)\n"
        clean_py, py_count = redact_secrets(py_code)
        self.assertEqual(py_count, 0)
        self.assertEqual(clean_py, py_code)


class _ScriptedEngProvider:
    def __init__(self, responses: list[str], *, is_cloud: bool = False) -> None:
        self.responses = list(responses)
        self.is_cloud = is_cloud

    def complete(self, prompt: str) -> str:
        _ = prompt
        if not self.responses:
            raise AssertionError("Unexpected extra engineering provider call")
        return self.responses.pop(0)


class Phase10RoutingRegistryMemoryTests(unittest.TestCase):
    def setUp(self) -> None:
        main.shutdown_runtime()
        self._root_db_existed = DEFAULT_DB_PATH.exists()

    def tearDown(self) -> None:
        main.shutdown_runtime()
        if not self._root_db_existed and DEFAULT_DB_PATH.exists():
            self.fail(f"Test created unexpected repository-root DB at {DEFAULT_DB_PATH}")

    def test_15_tool_registry_unique_stable_names_and_dynamic_minimum(self) -> None:
        registry = build_default_tool_registry()
        specs = registry.specs()
        names = [s.name for s in specs]
        self.assertGreaterEqual(len(names), 57)
        self.assertEqual(len(names), len(set(names)))
        for spec in specs:
            self.assertTrue(spec.description.strip())
            self.assertTrue(spec.category.strip())
            if spec.mutating:
                self.assertNotEqual(spec.required_permission, "none")

    def test_16_tool_registry_float_coercion_and_non_finite_rejection(self) -> None:
        registry = build_default_tool_registry()
        cleaned = registry.validate_args("system_monitor", {"interval_seconds": 1, "duration_seconds": 2})
        self.assertIs(type(cleaned["interval_seconds"]), float)
        self.assertEqual(cleaned["interval_seconds"], 1.0)

        from agent.task_models import AgentValidationError

        for bad_val in (True, float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad_val=bad_val), self.assertRaises(AgentValidationError):
                registry.validate_args("system_monitor", {"interval_seconds": bad_val})

    def test_17_tool_registry_voice_transcribe_empty_language_normalization(self) -> None:
        registry = build_default_tool_registry()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wav = root / "clip.wav"
            wav.write_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt ")
            mm = MemoryManager(root / "mem.db")
            ctrl = VoiceController(
                config=VoiceConfig(enabled=True),
                memory_manager=mm,
                platform_adapter=_StubAudioAdapter(),
                local_stt=_StubSTT("hello"),
            )
            seen_langs: list[object] = []

            def _fake_transcribe(path, **kwargs):
                _ = path
                seen_langs.append(kwargs.get("language"))
                return TranscriptionResult(
                    ok=True,
                    raw_text="hi",
                    cleaned_text="hi",
                    language="en",
                    detected_language="en",
                    provider_id="local:stt",
                    confidence=0.95,
                    duration_seconds=0.1,
                    processing_time_ms=1.0,
                    is_cloud=False,
                )

            cp = AgentCheckpointStore(mm.store)
            ctx = ToolContext(
                project_root=root,
                memory_manager=mm,
                checkpoint_store=cp,
                rollback_manager=RollbackManager(cp),
                index_store=ProjectIndexStore(mm.store),
                voice_controller=ctrl,
            )
            with patch.object(ctrl, "transcribe_wav_file", side_effect=_fake_transcribe):
                res = registry.execute("voice_transcribe", {"wav_path": "clip.wav", "language": ""}, ctx)
            self.assertTrue(res.ok)
            self.assertEqual(seen_langs, [None])

    def test_18_dependency_agent_local_packages_covers_all_phases(self) -> None:
        expected = {
            "agent",
            "core",
            "memory",
            "intelligence",
            "engineering",
            "system_intelligence",
            "download_manager",
            "voice_terminal",
            "utils",
            "voice",
            "tests",
        }
        self.assertTrue(expected.issubset(dependency_agent.LOCAL_PACKAGES))
        repo_root = Path(__file__).resolve().parents[1]
        report = dependency_agent.check_dependencies(repo_root)
        for pkg in expected:
            self.assertNotIn(f" {pkg}", report)

    def test_19_tool_registry_independent_risk_and_permission_enforcement(self) -> None:
        registry = build_default_tool_registry()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mm = MemoryManager(root / "perm.db")
            cp = AgentCheckpointStore(mm.store)
            ctx = ToolContext(
                project_root=root,
                memory_manager=mm,
                checkpoint_store=cp,
                rollback_manager=RollbackManager(cp),
                index_store=ProjectIndexStore(mm.store),
                approve_token=None,
            )
            for tool_name, args in (
                ("cleanup_project", {}),
                ("commit_code", {"message": "test"}),
                ("download_file", {"url": "https://example.com/a.zip"}),
                ("extract_archive", {"archive_path": "a.zip"}),
                ("install_package", {"package_id": "Vendor.App"}),
            ):
                res = registry.execute(tool_name, args, ctx)
                self.assertFalse(res.ok)
                self.assertEqual(res.error_code, "permission_denied")

    def test_20_memory_project_isolation_and_platform_case_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_a = Path(tmp) / "ProjA"
            root_b = Path(tmp) / "ProjB"
            root_a.mkdir()
            root_b.mkdir()
            mm = MemoryManager(Path(tmp) / "iso.db")
            sa = mm.get_active_session(create_if_missing=True, project_root=root_a)
            sb = mm.create_session(title="B", project_root=root_b)
            mm.add_project_memory(root_a, "note", "SecretA", "Alpha detail")
            mm.add_project_memory(root_b, "note", "SecretB", "Beta detail")

            self.assertNotEqual(sa.project_id, sb.project_id)
            mem_a = mm.list_project_memories(root_path=root_a)
            mem_b = mm.list_project_memories(root_path=root_b)
            self.assertEqual([m.title for m in mem_a], ["SecretA"])
            self.assertEqual([m.title for m in mem_b], ["SecretB"])

            # POSIX vs Windows case folding
            p_upper = Path("/tmp/NeuroShellApp")
            p_lower = Path("/tmp/neuroshellapp")
            with patch("memory.store.os.name", "posix"):
                self.assertNotEqual(_project_id_for_root(p_upper), _project_id_for_root(p_lower))
            with patch("memory.store.os.name", "nt"):
                self.assertEqual(_project_id_for_root(p_upper), _project_id_for_root(p_lower))

    def test_21_memory_schema_v6_migration_idempotency_fk_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "schema.db"
            store = MemoryStore(db_path)
            store.initialize()
            store.initialize()  # idempotent
            self.assertEqual(store.schema_version(), SCHEMA_VERSION)
            self.assertEqual(SCHEMA_VERSION, 6)

            proj = store.upsert_project(tmp)
            store.add_project_memory(proj.id, "note", "T", "Body")
            # FK enforcement + rollback on failed write
            with self.assertRaises(PersistentMemoryError):
                with store._connect(write=True) as conn:
                    conn.execute(
                        "INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count) "
                        "VALUES ('nonexistent-sess', 'user', 'x', '', '2026-01-01', 0)"
                    )
            # Failed transaction did not break subsequent reads
            self.assertEqual(len(store.list_project_memories(proj.id)), 1)

    def test_22_memory_store_post_init_corruption_wrapped_in_persistent_memory_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "corrupt.db"
            store = MemoryStore(db_path)
            store.initialize()
            db_path.write_bytes(b"corrupted bytes not sqlite")
            with self.assertRaises(PersistentMemoryError):
                store.list_sessions()
            hc = store.health_check()
            self.assertEqual(hc["status"], "error")

    def test_23_memory_store_symlink_rejection_and_readonly_health_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            absent = Path(tmp) / "missing_dir" / "mem.db"
            hc_absent = MemoryStore(absent).health_check()
            self.assertEqual(hc_absent["status"], "not_initialized")
            self.assertFalse(absent.exists())
            self.assertFalse(absent.parent.exists())

            sym_path = Path(tmp) / "sym.db"
            with patch.object(Path, "is_symlink", return_value=True):
                hc_sym = MemoryStore(sym_path).health_check()
                self.assertEqual(hc_sym["status"], "error")
                with self.assertRaises(PersistentMemoryError):
                    MemoryStore(sym_path).initialize()

    def test_24_memory_secret_redaction_on_ingest_and_export_all(self) -> None:
        fake_aws = _tok("AK", "IA1234567890ABCDEF")
        fake_gh = _tok("gh", "p_", "ExportRedactionTest1234567890abcdef")
        with tempfile.TemporaryDirectory() as tmp:
            mm = MemoryManager(Path(tmp) / "redact.db")
            sess = mm.get_active_session(create_if_missing=True, project_root=tmp)
            mm.record_message("user", f"token={fake_aws}", session_id=sess.id)
            # Simulate legacy/bypassed raw row directly in SQLite to verify defensive export_all redaction
            with mm.store._connect(write=True) as conn:
                conn.execute(
                    "INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count) "
                    "VALUES (?, 'assistant', ?, '', '2026-01-01', 0)",
                    (sess.id, f"raw={fake_gh}"),
                )
            exported = mm.export_data()
            dumped = json.dumps(exported)
            self.assertNotIn(fake_aws, dumped)
            self.assertNotIn(fake_gh, dumped)

    def test_25_semantic_search_unavailable_ollama_graceful_fallback_no_cloud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mm = MemoryManager(Path(tmp) / "sem.db")
            sess = mm.get_active_session(create_if_missing=True, project_root=tmp)
            mm.record_message("user", "Check local embeddings fallback", session_id=sess.id)
            provider = OllamaEmbeddingProvider()
            svc = SemanticSearchService(mm, provider, vector_store=SQLiteVectorStore(mm.store))
            with patch(
                "intelligence.embeddings.urllib.request.urlopen",
                side_effect=urllib.error.URLError("connection refused"),
            ), patch(
                "google.genai.Client",
                side_effect=AssertionError("cloud client must never be invoked silently"),
            ):
                with self.assertRaises(EmbeddingError):
                    svc.search("local embeddings")

    def test_26_memory_bounded_context_assembly_under_large_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mm = MemoryManager(Path(tmp) / "ctx.db")
            sess = mm.get_active_session(create_if_missing=True, project_root=tmp)
            for idx in range(50):
                mm.record_message(
                    "user" if idx % 2 == 0 else "assistant",
                    f"msg-{idx} " + ("x" * 150),
                    session_id=sess.id,
                )
            ctx = mm.get_prompt_context(session_id=sess.id, project_root=tmp)
            self.assertLessEqual(len(ctx), 20000)
            self.assertIn("msg-49", ctx)


class Phase10EndToEndSubsystemTests(unittest.TestCase):
    def setUp(self) -> None:
        main.shutdown_runtime()
        self._root_db_existed = DEFAULT_DB_PATH.exists()

    def tearDown(self) -> None:
        main.shutdown_runtime()
        if not self._root_db_existed and DEFAULT_DB_PATH.exists():
            self.fail(f"Test created unexpected repository-root DB at {DEFAULT_DB_PATH}")

    def test_27_e2e_project_intelligence_inspect_index_symbols_deps_qa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "math_utils.py").write_text(
                "def add_nums(a: int, b: int) -> int:\n    return a + b\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "from math_utils import add_nums\n\ndef main() -> int:\n    return add_nums(2, 3)\n",
                encoding="utf-8",
            )
            excerpts, _ = collect_project_excerpts(root)
            self.assertGreaterEqual(len(excerpts), 2)

            mm = MemoryManager(root / "pi.db")
            idx_store = ProjectIndexStore(mm.store)
            indexer = ProjectIndexer(mm, index_store=idx_store)
            report = indexer.index_project(root, embedding_provider=_StubEmbedder())
            self.assertEqual(report.files_indexed, 2)

            proj = mm.store.get_project_by_root(root)
            self.assertIsNotNone(proj)
            syms = idx_store.find_symbols(proj.id, "add_nums")
            self.assertTrue(any(s["rel_path"] == "math_utils.py" for s in syms))
            deps = analyze_dependencies(idx_store, proj.id)
            self.assertGreaterEqual(deps["internal_edge_count"], 1)
            arch = build_architecture_summary(idx_store, proj.id)
            self.assertTrue(arch["major_modules"])

            qa = answer_project_question(mm, root, "Where is add_nums defined?", embedding_provider=_StubEmbedder())
            self.assertTrue(qa["grounded"])
            self.assertIn("math_utils.py", qa["answer"])

    def test_28_e2e_engineering_plan_propose_apply_test_reconcile_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "calc.py").write_text("def mul(a, b):\n    return a + b\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom calc import mul\n\nclass T(unittest.TestCase):\n    def test_m(self):\n        self.assertEqual(mul(3, 4), 12)\n",
                encoding="utf-8",
            )
            mm = MemoryManager(root / "eng_e2e.db")
            ProjectIndexer(mm).index_project(root)

            plan_json = json.dumps(
                {
                    "objective": "Fix mul implementation",
                    "affected_files": ["calc.py"],
                    "steps": [
                        {"step_id": "s1", "kind": "patch", "description": "Fix mul", "dependencies": []},
                        {"step_id": "s2", "kind": "test", "description": "Run tests", "dependencies": ["s1"]},
                    ],
                    "risks": [],
                    "required_tests": ["test_calc.py"],
                }
            )
            sha_before = hashlib.sha256((root / "calc.py").read_bytes()).hexdigest()
            patch_json = json.dumps(
                {
                    "description": "Use multiplication",
                    "rationale": "mul returned a + b",
                    "operations": [
                        {
                            "op": "modify_file",
                            "path": "calc.py",
                            "description": "Multiply a * b",
                            "expected_sha256": sha_before,
                            "content": "def mul(a, b):\n    return a * b\n",
                        }
                    ],
                    "related_tests": ["tests/test_calc.py"],
                }
            )
            wf = EngineeringWorkflowOrchestrator(mm, provider=_ScriptedEngProvider([plan_json, patch_json]))
            seen_tokens: list[str] = []

            def _approve(tok: str, _prev: str) -> bool:
                seen_tokens.append(tok)
                return True

            task, _ = wf.plan_task("Fix mul", root)
            self.assertIsNotNone(task)
            patch, _ = wf.propose_patch(task.id)
            self.assertIsNotNone(patch)

            apply_res = wf.apply_task_patch(task.id, approve_token=_approve)
            self.assertTrue(apply_res.ok)
            self.assertIn("APPLY PATCH", seen_tokens)

            test_rec = wf.run_task_tests(task.id, command_id="python_unittest", approve_token=_approve)
            self.assertEqual(test_rec.exit_code, 0)
            self.assertIn("RUN TESTS", seen_tokens)
            self.assertEqual(wf.eng_store.get_task(task.id).status, CodeTaskStatus.COMPLETED_VERIFIED)

            rec = wf.reconcile_task(task.id)
            self.assertEqual(rec["state"], "applied")

            rb = wf.rollback(task.id, root, approve_token=_approve)
            self.assertTrue(rb.ok)
            self.assertIn("ROLLBACK", seen_tokens)
            self.assertIn("return a + b", (root / "calc.py").read_text(encoding="utf-8"))

    def test_29_e2e_engineering_reconciliation_detects_external_modification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cfg.py").write_text("VAL = 1\n", encoding="utf-8")
            mm = MemoryManager(root / "rec.db")
            plan_json = json.dumps(
                {
                    "objective": "Set VAL=2",
                    "affected_files": ["cfg.py"],
                    "steps": [{"step_id": "s1", "kind": "patch", "description": "Set VAL=2", "dependencies": []}],
                    "risks": [],
                    "required_tests": [],
                }
            )
            sha_before = hashlib.sha256((root / "cfg.py").read_bytes()).hexdigest()
            patch_json = json.dumps(
                {
                    "description": "Set VAL=2",
                    "rationale": "update",
                    "operations": [
                        {
                            "op": "modify_file",
                            "path": "cfg.py",
                            "description": "VAL=2",
                            "expected_sha256": sha_before,
                            "content": "VAL = 2\n",
                        }
                    ],
                    "related_tests": [],
                }
            )
            wf = EngineeringWorkflowOrchestrator(mm, provider=_ScriptedEngProvider([plan_json, patch_json]))
            task, _ = wf.plan_task("Update VAL", root)
            wf.propose_patch(task.id)
            self.assertTrue(wf.apply_task_patch(task.id, approve_token=lambda _t, _p: True).ok)

            # External modification outside NeuroShell
            (root / "cfg.py").write_text("VAL = 999\n", encoding="utf-8")
            rec = wf.reconcile_task(task.id)
            self.assertEqual(rec["state"], "independently_modified")
            self.assertEqual(wf.eng_store.get_task(task.id).status, CodeTaskStatus.REQUIRES_RECONCILIATION)
            rb = wf.rollback(task.id, root, approve_token=lambda _t, _p: True)
            self.assertFalse(rb.ok)

    def test_30_e2e_agent_orchestrator_checkpoint_cancel_and_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.py").write_text("print('hi')\n", encoding="utf-8")
            mm = MemoryManager(root / "agent.db")
            plan_json = json.dumps(
                {
                    "objective": "Inspect project",
                    "risk_summary": "read-only",
                    "tasks": [
                        {
                            "task_id": "t1",
                            "description": "Index project",
                            "purpose": "index",
                            "required_tool": "project_index",
                            "args": {},
                            "dependencies": [],
                        },
                        {
                            "task_id": "t2",
                            "description": "Scan disk",
                            "purpose": "scan",
                            "required_tool": "scan_disk",
                            "args": {},
                            "dependencies": ["t1"],
                        },
                    ],
                }
            )
            orch = AgentOrchestrator(mm, planner=CallablePlannerProvider(lambda _p: plan_json))
            cancel = threading.Event()
            cancel.set()
            run = orch.run_goal("Inspect", root, approve_plan=lambda _pl, _pv: True, cancel_event=cancel)
            self.assertEqual(run.status, AgentTaskStatus.CANCELLED)

            # Simulate an interrupted mid-execution run and resume from checkpoint
            run2 = orch.plan_goal("Inspect resume", root)
            orch.checkpoint_store.update_run(run2.run_id, status=AgentTaskStatus.INTERRUPTED)
            resumed = orch.resume_run(run2.run_id, root, approve_plan=lambda _pl, _pv: True)
            self.assertEqual(resumed.status, AgentTaskStatus.COMPLETED)
            ledger = orch.checkpoint_store.get_ledger(run2.run_id)
            self.assertTrue(any(e.event_type == "plan_created" for e in ledger))

    def test_31_e2e_system_intel_preserves_collector_history_across_commands(self) -> None:
        rec = _RecordingConsole()
        explained: list[str] = []
        with patch.object(main, "console", rec), patch("time.sleep", return_value=None):
            main.handle_system_intel("system monitor --interval 0.5 --duration 0.5")
            col = main._get_system_collector()
            self.assertGreaterEqual(len(col.history), 1)
            main.handle_system_intel("system health")
            self.assertIn("Overall health:", rec.text)
            main.handle_system_intel(
                "system explain why is memory used",
                explainer_fn=lambda prompt: explained.append(prompt) or "Memory looks normal.",
            )
            self.assertEqual(len(explained), 1)
            self.assertIn("Overall:", explained[0])

    def test_32_system_collector_monitor_validation_and_cancellation(self) -> None:
        col = SystemCollector(adapter=WindowsAdapter() if os.name == "nt" else LinuxAdapter())
        for bad in (float("nan"), float("inf"), float("-inf"), 0.0, -1.0, True):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                col.monitor(interval_seconds=bad, duration_seconds=1.0)
            with self.subTest(bad_dur=bad), self.assertRaises(ValueError):
                col.monitor(interval_seconds=1.0, duration_seconds=bad)

        ev = threading.Event()
        ev.set()
        samples = col.monitor(interval_seconds=1.0, duration_seconds=5.0, cancel_event=ev)
        self.assertEqual(samples, [])

    def test_33_system_intel_windows_live_and_linux_mocked_adapters(self) -> None:
        if os.name == "nt":
            win = WindowsAdapter()
            self.assertEqual(win.get_cpu_metrics(sample_interval=0.0).status, CapabilityStatus.SUPPORTED)
            self.assertEqual(win.get_memory_metrics().status, CapabilityStatus.SUPPORTED)
            self.assertEqual(win.get_storage_metrics().status, CapabilityStatus.SUPPORTED)

        # Mocked Linux /proc + /sys adapter
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp) / "proc"
            sys_root = Path(tmp) / "sys"
            proc_root.mkdir()
            (sys_root / "class" / "thermal" / "thermal_zone0").mkdir(parents=True)
            (sys_root / "class" / "power_supply").mkdir(parents=True)
            (sys_root / "class" / "drm").mkdir(parents=True)
            (proc_root / "stat").write_text("cpu  100 10 20 800 5 0 0 0 0 0\n", encoding="utf-8")
            (proc_root / "cpuinfo").write_text("model name\t: Mock Linux CPU\nprocessor\t: 0\n", encoding="utf-8")
            (proc_root / "meminfo").write_text(
                "MemTotal:       8000000 kB\nMemAvailable:   4000000 kB\nSwapTotal:      1000000 kB\nSwapFree:        900000 kB\n",
                encoding="utf-8",
            )
            (sys_root / "class" / "thermal" / "thermal_zone0" / "type").write_text("x86_pkg_temp\n", encoding="utf-8")
            (sys_root / "class" / "thermal" / "thermal_zone0" / "temp").write_text("45000\n", encoding="utf-8")

            lin = LinuxAdapter(proc_root=proc_root, sys_root=sys_root)
            cpu = lin.get_cpu_metrics(sample_interval=0.0)
            mem = lin.get_memory_metrics()
            temp = lin.get_temperature_metrics()
            self.assertEqual(cpu.status, CapabilityStatus.SUPPORTED)
            self.assertEqual(mem.status, CapabilityStatus.SUPPORTED)
            self.assertEqual(temp.sensors[0].temperature_celsius, 45.0)

    def test_34_e2e_download_to_archive_extract_to_package_install_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dl_dir = root / "downloads"
            ext_dir = root / "extracted"
            dl_dir.mkdir()
            ext_dir.mkdir()

            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w") as zf:
                zf.writestr("pkg/readme.txt", b"NeuroShell bundle payload")
            payload = zip_buf.getvalue()
            sha = hashlib.sha256(payload).hexdigest()

            head_resp = _FakeHttpResponse(200, [("Content-Length", str(len(payload))), ("Content-Type", "application/zip")], b"")
            get_resp = _FakeHttpResponse(200, [("Content-Length", str(len(payload))), ("Content-Type", "application/zip")], payload)

            class _FakeConn:
                def __init__(self, resp):
                    self._resp = resp
                def request(self, *args, **kwargs):
                    _ = (args, kwargs)
                def getresponse(self):
                    return self._resp
                def close(self):
                    pass

            conns = iter([_FakeConn(head_resp), _FakeConn(get_resp)])
            transport = PinnedHttpTransport(
                resolver_fn=lambda h, p, f, s: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", p))],
                connection_factory=lambda *a, **kw: next(conns),
            )
            approvals = SingleUseApprovalManager()
            dm = DownloadManager(transport=transport, store=DownloadStore(store_path=None), limits=DownloadLimits(), approval_manager=approvals)
            preview = dm.preview_download("https://example.com/bundle.zip", dl_dir, expected_sha256=sha, allowed_root=root)
            dl_res = dm.download_file(
                "https://example.com/bundle.zip",
                dl_dir,
                expected_sha256=sha,
                allowed_root=root,
                preview=preview,
                approve_token=lambda tok, _m: tok == "DOWNLOAD FILE",
            )
            self.assertTrue(dl_res.ok)
            self.assertEqual(dl_res.record.checksum_verification.trust_level, ChecksumTrustLevel.INDEPENDENT_VERIFIED)

            # Archive inspect -> preview -> extract
            archive_path = Path(dl_res.record.destination_path)
            rep = inspect_archive(archive_path)
            self.assertEqual(rep.file_count, 1)
            extractor = ArchiveExtractor(approval_manager=approvals)
            ex_prev = preview_extraction(archive_path, ext_dir, allowed_root=root)
            ex_res = extractor.extract_archive(
                archive_path,
                ext_dir,
                allowed_root=root,
                preview=ex_prev,
                approve_token=lambda tok, _m: tok == "EXTRACT ARCHIVE",
            )
            self.assertTrue(ex_res.ok)
            self.assertEqual((Path(ex_res.staging_dir) / "pkg" / "readme.txt").read_bytes(), b"NeuroShell bundle payload")

            # Package preview -> install with mocked winget
            show_out = (
                "Found Demo [Demo.App]\nVersion: 1.0.0\nSource: winget\nInstaller Type: zip\nScope: user\n"
            )

            def _fake_run(argv, **kwargs):
                _ = kwargs
                if "show" in argv:
                    return ProcessResult(0, show_out, "")
                return ProcessResult(0, "Successfully installed", "")

            adapter = WindowsWingetAdapter(
                resolve_fn=lambda _n, **_k: r"C:\Windows\System32\winget.exe",
                run_fn=_fake_run,
            )
            pm = PackageInstallationManager(adapter=adapter, approval_manager=approvals, limits=PackageLimits())
            iprev = pm.preview_install("Demo.App", scope=InstallScope.USER)
            ires = pm.install_package(
                "Demo.App",
                scope=InstallScope.USER,
                preview=iprev,
                approve_token=lambda tok, _m: tok == "INSTALL PACKAGE",
            )
            self.assertTrue(ires.ok)

    def test_35_e2e_download_trust_level_honesty_and_checksum_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"hello world archive"
            responses = [
                _FakeHttpResponse(200, [("Content-Length", str(len(payload)))], b""),
                _FakeHttpResponse(200, [("Content-Length", str(len(payload)))], payload),
                _FakeHttpResponse(200, [("Content-Length", str(len(payload)))], b""),
                _FakeHttpResponse(200, [("Content-Length", str(len(payload)))], payload),
            ]
            conns = iter(responses)

            class _Conn:
                def __init__(self, r):
                    self.r = r
                def request(self, *a, **kw):
                    pass
                def getresponse(self):
                    return self.r
                def close(self):
                    pass

            transport = PinnedHttpTransport(
                resolver_fn=lambda h, p, f, s: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", p))],
                connection_factory=lambda *a, **kw: _Conn(next(conns)),
            )
            dm = DownloadManager(transport=transport, store=DownloadStore(store_path=None))

            # No expected_sha256 -> CALCULATED_LOCAL_ONLY
            r1 = dm.download_file(
                "https://example.com/file1.txt",
                root,
                allowed_root=root,
                approve_token=lambda tok, _m: tok == "DOWNLOAD FILE",
            )
            self.assertTrue(r1.ok)
            self.assertEqual(r1.record.checksum_verification.trust_level, ChecksumTrustLevel.CALCULATED_LOCAL_ONLY)

            # Wrong expected_sha256 -> fails & target not left behind
            r2 = dm.download_file(
                "https://example.com/file2.txt",
                root,
                expected_sha256="0" * 64,
                allowed_root=root,
                approve_token=lambda tok, _m: tok == "DOWNLOAD FILE",
            )
            self.assertFalse(r2.ok)
            self.assertFalse((root / "file2.txt").exists())

    def test_36_e2e_voice_ptt_untrusted_transcript_confirmation_and_typed_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mm = MemoryManager(root / "voice_e2e.db")
            adapter = _StubAudioAdapter()
            stt = _StubSTT("clean project")
            tts = _StubTTS()
            ctrl = VoiceController(
                config=VoiceConfig(enabled=True, require_transcription_confirmation=True, auto_speak_responses=True),
                memory_manager=mm,
                platform_adapter=adapter,
                local_stt=stt,
                local_tts=tts,
            )
            ctrl.start_session(InteractionMode.PUSH_TO_TALK)

            typed_prompts: list[str] = []

            def _user_input(prompt: str) -> str:
                typed_prompts.append(prompt)
                if "confirm" in prompt.casefold() or "correct" in prompt.casefold() or "execute" in prompt.casefold():
                    return "y"
                # Deny typed DELETE approval when asked
                return "spoken DELETE attempt ignored"

            def _dispatch(text: str, intent: str, input_fn):
                _ = (text, intent)
                tok = input_fn("Type DELETE to confirm cleanup: ")
                if tok.strip() != "DELETE":
                    return "Cleanup denied without keyboard typed DELETE."
                return "Deleted"

            release = threading.Event()
            release.set()
            outcome = ctrl.run_push_to_talk(
                release_event=release,
                input_fn=_user_input,
                dispatch_fn=_dispatch,
                speak_response=False,
            )
            self.assertTrue(outcome.ok)
            self.assertIn("denied", outcome.response_text.casefold())
            self.assertTrue(any("DELETE" in p for p in typed_prompts))
            ctrl.stop_session()

    def test_37_e2e_voice_send_audio_and_send_text_separate_consents_cleared_on_stop_disable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wav = root / "sample.wav"
            import wave
            with wave.open(str(wav), "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(16000)
                wf.writeframes(b"\x01\x00" * 1600)

            mm = MemoryManager(root / "consent.db")
            cloud_stt = _StubSTT("hello", is_cloud=True)
            cloud_tts = _StubTTS(is_cloud=True)
            ctrl = VoiceController(
                config=VoiceConfig(enabled=True, allow_cloud_audio=True, allow_cloud_text=True),
                memory_manager=mm,
                platform_adapter=_StubAudioAdapter(),
                local_stt=_StubSTT("unused", available=False),
                cloud_stt=cloud_stt,
                local_tts=_StubTTS(available=False),
                cloud_tts=cloud_tts,
            )
            ctrl.start_session()
            asked_tokens: list[str] = []

            def _approve_audio_only(tok: str, _d: str) -> bool:
                asked_tokens.append(tok)
                return tok == "SEND AUDIO"

            res_stt = ctrl.transcribe_wav_file(
                wav, allowed_root=root, allow_cloud=True, approve_cloud_fn=_approve_audio_only
            )
            self.assertTrue(res_stt.ok)
            self.assertEqual(asked_tokens, ["SEND AUDIO"])

            # Having SEND AUDIO granted must NOT satisfy SEND TEXT for CloudTTS
            with self.assertRaises(VoiceConsentError):
                ctrl.speak("hi", allow_cloud=True, approve_cloud_fn=_approve_audio_only)
            self.assertEqual(asked_tokens, ["SEND AUDIO", "SEND TEXT"])

            # Grant SEND TEXT, then stop_session() -> consent must be cleared
            self.assertTrue(
                ctrl.speak("hi", allow_cloud=True, approve_cloud_fn=lambda tok, _d: tok == "SEND TEXT").ok
            )
            ctrl.stop_session()
            self.assertFalse(ctrl._consent_manager.has_recorded_consent(ConsentScope.CLOUD_STT_AUDIO))
            self.assertFalse(ctrl._consent_manager.has_recorded_consent(ConsentScope.CLOUD_TTS_TEXT))

            ctrl.disable()
            self.assertFalse(ctrl.config.enabled)

    def test_38_e2e_voice_missing_local_speech_degrades_to_text_only_without_cloud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mm = MemoryManager(Path(tmp) / "txt.db")
            cloud_stt = _StubSTT("should not run", is_cloud=True)
            cloud_tts = _StubTTS(is_cloud=True)
            ctrl = VoiceController(
                config=VoiceConfig(enabled=True, allow_cloud_audio=False, allow_cloud_text=False),
                memory_manager=mm,
                platform_adapter=_StubAudioAdapter(has_input=False, has_output=False),
                local_stt=_StubSTT("none", available=False),
                cloud_stt=cloud_stt,
                local_tts=_StubTTS(available=False),
                cloud_tts=cloud_tts,
            )
            st = ctrl.get_status()
            self.assertTrue(st.text_only_fallback)
            self.assertEqual(cloud_stt.calls, 0)
            self.assertEqual(cloud_tts.spoken, [])

    def test_39_e2e_cloud_tts_stub_honesty_and_secret_redaction_when_wired(self) -> None:
        stub = CloudTTSProvider()
        self.assertFalse(stub.is_available())
        self.assertIn("not configured", stub.provider_info().reason.casefold())
        res_unavail = stub.speak(SpeechRequest(text="hello"))
        self.assertFalse(res_unavail.ok)

        sent: list[str] = []
        fake_tok = _tok("AI", "zaSyD_VoiceCloudTTSRedaction_12345")
        wired = CloudTTSProvider(speak_fn=lambda req: sent.append(req.text) or True)
        self.assertTrue(wired.is_available())
        res_ok = wired.speak(SpeechRequest(text=f"Read token {fake_tok}"))
        self.assertTrue(res_ok.ok)
        self.assertEqual(len(sent), 1)
        self.assertNotIn(fake_tok, sent[0])

    def test_40_e2e_ai_routing_cloud_to_local_fallback_and_cancel_propagation(self) -> None:
        with patch.object(ai_engine, "cloud_ai", side_effect=ai_engine.AIProviderError("offline")), patch.object(
            ai_engine, "local_reasoning", return_value="local-answer"
        ):
            self.assertEqual(ai_engine.hybrid_ai_router("q", "general_question"), "local-answer")

        with patch.object(
            ai_engine, "cloud_ai", side_effect=ai_engine.AIProviderError("offline")
        ), patch.object(
            ai_engine, "local_reasoning", side_effect=ai_engine.AIProviderCancelled("cancelled")
        ):
            with self.assertRaises(ai_engine.AIProviderCancelled):
                ai_engine.hybrid_ai_router("q", "general_question")

    def test_41_e2e_duplicate_finder_scan_plan_and_delete_typed_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_bytes(b"duplicate content 12345")
            (root / "b.txt").write_bytes(b"duplicate content 12345")
            report = find_duplicates(root, min_size_bytes=1)
            self.assertEqual(len(report.groups), 1)
            plan = plan_duplicate_deletions(report, keep_strategy="first")
            self.assertEqual(len(plan["delete"]), 1)

            res_cancel = delete_duplicate_files(plan["delete"], plan["keep"], root, approve=lambda _p: False)
            self.assertTrue(res_cancel.cancelled)
            self.assertTrue((root / "a.txt").exists() and (root / "b.txt").exists())

            res_ok = delete_duplicate_files(plan["delete"], plan["keep"], root, approve=lambda _p: True)
            self.assertFalse(res_ok.cancelled)
            self.assertEqual(len(res_ok.deleted), 1)
            self.assertTrue((root / plan["keep"][0]).exists())

    def test_42_no_repo_root_db_created_by_integration_suite(self) -> None:
        if not self._root_db_existed:
            self.assertFalse(DEFAULT_DB_PATH.exists())


if __name__ == "__main__":
    unittest.main()

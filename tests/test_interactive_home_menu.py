"""Comprehensive tests for NeuroShell's unified interactive Home Menu, NL routing & voice bridge."""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import main
from agent.tool_registry import ToolRegistry, build_default_tool_registry
from memory import MemoryManager
from navigation import (
    HOME_CATEGORY_ORDER,
    ActionKind,
    CapabilityStatus,
    NavigationRouter,
    build_capability_registry,
    build_menu_tree,
    get_home_categories,
    get_represented_tool_names,
    interpret_input,
    probe_capability_statuses,
    render_category_menu,
    render_home_menu,
    run_terminal_voice_turn,
    verify_tool_registry_coverage,
)
from voice_terminal.config import VoiceConfig
from voice_terminal.models import (
    ProviderSelection,
    STTMode,
    TranscriptionResult,
    VoiceCommandOutcome,
    VoicePermissionError,
    VoiceSessionState,
)


class _RecordingConsole:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def print(self, *args, **kwargs) -> None:
        _ = kwargs
        self.messages.append(" ".join(str(a) for a in args))

    @property
    def text(self) -> str:
        return "\n".join(self.messages)


class _FakeVoiceController:
    def __init__(
        self,
        *,
        stt_mode: str = "local",
        cloud_enabled: bool = True,
        cloud_privacy_ack: bool = False,
        ready: bool = True,
        is_cloud: bool = False,
        transcript: str = "show gpu usage",
        reason: str = "",
        dispatch_times: int = 1,
    ) -> None:
        self.config = VoiceConfig(
            enabled=False,
            stt_mode=stt_mode,
            cloud_stt_enabled=cloud_enabled,
            cloud_privacy_acknowledged=cloud_privacy_ack,
        )
        self._ready = ready
        self._is_cloud = is_cloud
        self._transcript = transcript
        self._reason = reason
        self._dispatch_times = dispatch_times
        self.auth_calls: list[tuple[str, str, bool]] = []
        self.turn_calls: list[dict] = []
        self.privacy_acked = cloud_privacy_ack
        self.cloud_enabled_history: list[bool] = []
        self.gemini_called = False

    def get_next_provider(self, *, probe_network: bool = False) -> ProviderSelection:
        _ = probe_network
        mode = STTMode(self.config.stt_mode)
        if mode == STTMode.LOCAL or (mode == STTMode.AUTO and not self.config.cloud_stt_enabled):
            return ProviderSelection(
                mode=mode,
                provider_id="local:faster_whisper",
                display_name="Faster-Whisper Local (small, CPU INT8)",
                is_cloud=False,
                ready=self._ready,
                reason=self._reason,
            )
        return ProviderSelection(
            mode=mode,
            provider_id="cloud:gemini_stt" if self._is_cloud else "local:faster_whisper",
            display_name="Gemini Cloud" if self._is_cloud else "Faster-Whisper Local (small, CPU INT8)",
            is_cloud=self._is_cloud,
            ready=self._ready,
            reason=self._reason,
        )

    def acknowledge_cloud_privacy(self, *, initiated_by_user: bool = True) -> VoiceConfig:
        assert initiated_by_user
        self.privacy_acked = True
        self.config = VoiceConfig(
            enabled=self.config.enabled,
            stt_mode=self.config.stt_mode,
            cloud_stt_enabled=self.config.cloud_stt_enabled,
            cloud_privacy_acknowledged=True,
        )
        return self.config

    def set_cloud_stt_enabled(self, enabled: bool, *, initiated_by_user: bool = True) -> VoiceConfig:
        assert initiated_by_user
        self.cloud_enabled_history.append(enabled)
        self.config = VoiceConfig(
            enabled=self.config.enabled,
            stt_mode=self.config.stt_mode,
            cloud_stt_enabled=enabled,
            cloud_privacy_acknowledged=self.config.cloud_privacy_acknowledged,
        )
        return self.config

    def begin_ui_recording_authorization(
        self, recording_id: str, provider_id: str, *, initiated_by_user: bool = True
    ):
        self.auth_calls.append((recording_id, provider_id, initiated_by_user))
        return {"recording_id": recording_id, "provider_id": provider_id}

    def run_one_click_turn(
        self,
        *,
        stop_event,
        cancel_event=None,
        recording_id="",
        cloud_auth=None,
        ui_state_cb=None,
        progress_cb=None,
        notify_cb=None,
        input_fn=None,
        dispatch_fn=None,
        initiated_by_user=True,
    ) -> VoiceCommandOutcome:
        _ = (progress_cb, notify_cb)
        self.turn_calls.append(
            {
                "recording_id": recording_id,
                "cloud_auth": cloud_auth,
                "initiated_by_user": initiated_by_user,
                "stop_is_set": stop_event.is_set(),
            }
        )
        if cloud_auth is not None:
            self.gemini_called = True
        if cancel_event is not None and cancel_event.is_set():
            return VoiceCommandOutcome(
                ok=False,
                cancelled=True,
                state=VoiceSessionState.READY,
                transcription=None,
                submitted_text="",
                intent="",
                response_text="",
                error="cancelled",
            )
        resp = ""
        if dispatch_fn is not None:
            for _ in range(self._dispatch_times):
                resp = dispatch_fn(self._transcript, "general_question", input_fn or input)
        tr = TranscriptionResult(
            raw_text=self._transcript,
            cleaned_text=self._transcript,
            language="en",
            detected_language="en",
            provider_id="cloud:gemini_stt" if cloud_auth else "local:faster_whisper",
            confidence=0.95,
            duration_seconds=1.2,
            processing_time_ms=100.0,
            is_cloud=bool(cloud_auth),
            ok=True,
        )
        return VoiceCommandOutcome(
            ok=True,
            cancelled=False,
            state=VoiceSessionState.READY,
            transcription=tr,
            submitted_text=self._transcript,
            intent="general_question",
            response_text=resp,
            speech_result=None,
        )


def _make_router(
    *,
    inputs: list[str] | None = None,
    voice_ctrl: _FakeVoiceController | None = None,
    statuses: dict[str, CapabilityStatus] | None = None,
    db_path: Path | None = None,
) -> tuple[NavigationRouter, _RecordingConsole, list[str], list[tuple[str, str]], list[str]]:
    rec = _RecordingConsole()
    handled_commands: list[str] = []
    general_calls: list[tuple[str, str]] = []
    tool_calls: list[str] = []
    input_iter = iter(inputs or [])

    def _input_fn(_prompt: str) -> str:
        return next(input_iter)

    def _make_cmd(name: str):
        def _handler(user_input: str, **_kwargs) -> None:
            handled_commands.append(f"{name}:{user_input}")

        return _handler

    cmd_registry = {
        key: _make_cmd(key)
        for key in (
            "help",
            "doctor",
            "analyze_project",
            "scan_disk",
            "organize_project",
            "clean_project",
            "optimize_project",
            "run_agent",
            "memory",
            "project_intel",
            "system_intel",
            "find_duplicates",
            "downloads",
            "archives",
            "install",
            "voice",
        )
    }

    def _general_ai(user_input: str, intent: str, **_kwargs) -> None:
        general_calls.append((user_input, intent))

    class _FakeToolRegistry(ToolRegistry):
        def execute(self, tool_name, args, ctx):
            from agent.task_models import ToolResult

            tool_calls.append(tool_name)
            return ToolResult(True, f"Tool {tool_name} executed.")

    mm_holder: dict[str, MemoryManager] = {}

    def _get_mm():
        if "mm" not in mm_holder:
            target = db_path or Path(tempfile.mkdtemp(prefix="ns-nav-")) / "mem.db"
            mm_holder["mm"] = MemoryManager(target)
        return mm_holder["mm"]

    ctrl = voice_ctrl or _FakeVoiceController()

    router = NavigationRouter(
        console=rec,
        command_registry=cmd_registry,
        general_ai_handler=_general_ai,
        memory_manager_getter=_get_mm,
        voice_controller_getter=lambda: ctrl,
        doctor_fn=lambda: {"checks": {}},
        tool_registry=_FakeToolRegistry(),
        input_fn=_input_fn,
        suggest_fn=lambda _q: [],
        statuses=statuses,
    )
    return router, rec, handled_commands, general_calls, tool_calls


class TestFeatureDiscovery(unittest.TestCase):
    """A. Feature discovery & catalog integrity tests."""

    def test_all_57_registered_tools_are_represented_without_phantoms(self) -> None:
        coverage = verify_tool_registry_coverage()
        self.assertEqual(coverage["missing_from_menu"], ())
        self.assertEqual(coverage["unknown_in_menu"], ())
        self.assertEqual(coverage["registered_count"], coverage["represented_count"])
        self.assertEqual(coverage["registered_count"], 57)

    def test_all_command_registry_handlers_are_reachable_from_menu(self) -> None:
        tree = build_menu_tree()
        all_targets = " ".join(
            item.target
            for cat in tree.values()
            for item in cat.items
            if item.kind in {ActionKind.COMMAND, ActionKind.PROMPT_COMMAND}
        )
        for prefix in (
            "analyze project",
            "scan disk",
            "organize project",
            "clean project",
            "optimize project",
            "agent ",
            "agent code ",
            "memory ",
            "project ",
            "system ",
            "duplicates ",
            "downloads ",
            "archives ",
            "install ",
            "voice ",
            "doctor",
            "help",
        ):
            self.assertIn(prefix, all_targets)

    def test_home_categories_are_unique_numbered_and_complete(self) -> None:
        cats = get_home_categories()
        self.assertEqual(len(cats), len(HOME_CATEGORY_ORDER))
        numbers = [c.number for c in cats]
        self.assertEqual(numbers, [str(i) for i in range(1, len(cats) + 1)])
        ids = [c.category_id for c in cats]
        self.assertEqual(len(ids), len(set(ids)))

    def test_capability_registry_has_no_duplicate_ids(self) -> None:
        entries = build_capability_registry()
        ids = [e.capability_id for e in entries]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(entries), 60)

    def test_probe_capability_statuses_reflects_unavailable_and_disabled(self) -> None:
        fake_report = {
            "checks": {
                "voice_terminal": {"status": "DISABLED", "summary": "Voice off"},
                "cloud_ai": {"status": "NOT_CONFIGURED", "summary": "No key"},
                "gitleaks": {"status": "UNAVAILABLE", "summary": "Missing"},
            }
        }
        statuses = probe_capability_statuses(fake_report)
        self.assertEqual(statuses["voice_terminal"].status, "DISABLED")
        self.assertEqual(statuses["cloud_ai"].status, "NOT_CONFIGURED")
        self.assertEqual(statuses["gitleaks"].status, "UNAVAILABLE")


class TestMenuRendering(unittest.TestCase):
    """B. Menu rendering & input edge-case tests."""

    def test_home_menu_renders_all_categories_controls_and_examples(self) -> None:
        rec = _RecordingConsole()
        statuses = {"voice_terminal": CapabilityStatus("voice_terminal", "DISABLED")}
        rendered = render_home_menu(rec, statuses=statuses, include_welcome=True)
        self.assertIn("NEUROSHELL", rendered)
        self.assertIn("Welcome to NeuroShell!", rendered)
        self.assertIn("AI Assistant", rendered)
        self.assertIn("System Intelligence", rendered)
        self.assertIn("Project Intelligence", rendered)
        self.assertIn("Software Engineering", rendered)
        self.assertIn("Agentic AI & Workflows", rendered)
        self.assertIn("File Management & Utilities", rendered)
        self.assertIn("Downloads & Installation", rendered)
        self.assertIn("Voice Assistant [disabled]", rendered)
        self.assertIn("Memory & History", rendered)
        self.assertIn("Git & Development Tools", rendered)
        self.assertIn("Additional Features", rendered)
        self.assertIn("Settings & Diagnostics", rendered)
        self.assertIn("[M] Speak using microphone", rendered)
        self.assertIn("[H] Home", rendered)
        self.assertIn("[0] Exit", rendered)

    def test_submenu_does_not_repeat_welcome_message(self) -> None:
        rec = _RecordingConsole()
        tree = build_menu_tree()
        rendered = render_category_menu(rec, tree["project"])
        self.assertIn("PROJECT INTELLIGENCE", rendered)
        self.assertNotIn("Welcome to NeuroShell!", rendered)
        self.assertIn("[B] Back", rendered)
        self.assertIn("[H] Home", rendered)
        self.assertIn("[0] Exit", rendered)

    def test_empty_and_invalid_numeric_input_handled_safely(self) -> None:
        router, rec, cmds, gen, tools = _make_router()
        self.assertEqual(router.handle_input("   ").action_type, "empty")
        res = router.handle_input("99")
        self.assertEqual(res.action_type, "invalid_number")
        self.assertIn("Invalid selection '99'", rec.text)
        self.assertEqual(cmds, [])
        self.assertEqual(gen, [])
        self.assertEqual(tools, [])

    def test_prompt_cancellation_aborts_operation_cleanly(self) -> None:
        router, rec, cmds, _gen, _tools = _make_router(inputs=["cancel"])
        router.handle_input("3")  # Project Intelligence
        router.handle_input("10")  # Search Code Symbols (required prompt)
        self.assertTrue(router.state.cancelled)
        self.assertIn("Action cancelled.", rec.text)
        self.assertEqual(cmds, [])


class TestHierarchicalNavigation(unittest.TestCase):
    """C. Hierarchical navigation, nested submenus & state isolation tests."""

    def test_home_to_category_operation_back_home_exit(self) -> None:
        router, rec, cmds, _gen, _tools = _make_router()
        router.handle_input("2")  # System Intelligence
        self.assertEqual(router.state.current_menu, "system")
        router.handle_input("2")  # CPU Info & Usage
        self.assertIn("system_intel:system cpu", cmds)
        router.handle_input("1")  # Back to System Intelligence menu from post-action bar
        self.assertEqual(router.state.current_menu, "system")
        router.handle_input("B")
        self.assertEqual(router.state.current_menu, "home")
        router.handle_input("7")  # Downloads & Installation
        self.assertEqual(router.state.current_menu, "downloads")
        router.handle_input("2")  # Nested: Archive Inspector & Extractor
        self.assertEqual(router.state.current_menu, "downloads_archives")
        router.handle_input("B")  # Back -> Downloads parent
        self.assertEqual(router.state.current_menu, "downloads")
        router.handle_input("H")  # Home directly
        self.assertEqual(router.state.current_menu, "home")
        router.handle_input("0")  # Exit
        self.assertFalse(router.state.running)
        self.assertIn("Exiting NeuroShell...", rec.text)

    def test_nested_submenu_home_jumps_directly_clearing_stack(self) -> None:
        router, _rec, _cmds, _gen, _tools = _make_router()
        router.handle_input("9")  # Memory
        router.handle_input("5")  # Semantic Search submenu
        self.assertEqual(router.state.current_menu, "memory_semantic")
        router.handle_input("H")
        self.assertEqual(router.state.current_menu, "home")
        self.assertEqual(router.state.menu_stack, [])

    def test_post_action_1_on_home_opens_ai_assistant(self) -> None:
        router, _rec, cmds, _gen, _tools = _make_router()
        router.handle_input("Show my GPU usage")
        self.assertEqual(cmds, ["system_intel:system gpu"])
        # Because post-action bar on Home does NOT show '[1] Back to ...', '1' selects AI Assistant!
        router.handle_input("1")
        self.assertEqual(router.state.current_menu, "ai")

    def test_navigation_state_does_not_write_to_memory_db(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ns-nav-mem-") as tmp:
            db_path = Path(tmp) / "mem.db"
            router, _rec, _cmds, _gen, _tools = _make_router(db_path=db_path)
            router.handle_input("2")
            router.handle_input("B")
            router.handle_input("7")
            router.handle_input("3")
            router.handle_input("H")
            # Navigation alone should never even create the DB file.
            self.assertFalse(db_path.exists())

    def test_dynamic_tool_browser_lists_all_57_tools(self) -> None:
        router, rec, _cmds, _gen, _tools = _make_router()
        router.handle_input("11")  # Additional Features
        router.handle_input("1")  # Browse All Registered Tools
        self.assertIn("57 unique tools", rec.text)
        self.assertIn("project_circular_deps", rec.text)
        self.assertIn("download_file", rec.text)
        self.assertIn("voice_status", rec.text)


class TestNaturalLanguageRouting(unittest.TestCase):
    """D. Natural-language interpretation & routing tests."""

    def test_prompt_examples_route_accurately(self) -> None:
        cases = [
            ("Analyze my NeuroShell project.", "command", "analyze project"),
            ("Analyze my project locally", "command", "analyze project local"),
            ("Show my GPU usage.", "command", "system gpu"),
            ("Show CPU usage", "command", "system cpu"),
            ("Show CPU and GPU usage", "commands", ""),
            ("Check my system health.", "command", "system health"),
            ("Find duplicate files.", "command", "duplicates scan"),
            ("Delete these duplicate files.", "command", "duplicates clean"),
            ("Search my previous conversations for auth", "command", "memory search auth"),
            ("Download a file.", "submenu", "downloads_files"),
            ("Downloads & Installation", "submenu", "downloads"),
            ("Install a package", "submenu", "downloads_packages"),
            ("System Intelligence", "submenu", "system"),
            ("Project Intelligence", "submenu", "project"),
            ("Memory and History", "submenu", "memory"),
            ("Open voice assistant.", "submenu", "voice"),
            ("voice assistant", "submenu", "voice"),
            ("Open settings", "submenu", "settings"),
            ("Show me other available tools.", "submenu", "additional"),
            ("Help me understand this code.", "command", "project architecture"),
            ("Go back.", "nav_back", ""),
            ("Return to home.", "nav_home", ""),
            ("Exit NeuroShell.", "nav_exit", ""),
            ("Check git status", "tool", "check_git_status"),
        ]
        for phrase, expected_type, expected_target in cases:
            with self.subTest(phrase=phrase):
                res = interpret_input(phrase, current_menu="home")
                self.assertEqual(res.action_type, expected_type)
                if expected_type == "command":
                    self.assertEqual(res.command_text, expected_target)
                elif expected_type == "submenu":
                    self.assertEqual(res.category_id, expected_target)
                elif expected_type == "tool":
                    self.assertEqual(res.tool_name, expected_target)
                elif expected_type == "commands":
                    self.assertEqual(res.command_sequence, ("system cpu", "system gpu"))

    def test_ambiguous_request_asks_for_clarification(self) -> None:
        res = interpret_input("clean", current_menu="home")
        self.assertEqual(res.action_type, "ambiguous")
        self.assertIn("Did you mean", res.clarification_message)

    def test_unknown_question_passes_through_to_existing_ai_handler(self) -> None:
        router, _rec, cmds, gen, _tools = _make_router()
        router.handle_input("What is the capital of Japan?")
        self.assertEqual(cmds, [])
        self.assertEqual(gen, [("What is the capital of Japan?", "general_question")])

    def test_natural_language_routes_execute_real_handlers_without_restarting(self) -> None:
        router, _rec, cmds, _gen, tools = _make_router()
        router.handle_input("Show my GPU usage")
        router.handle_input("Find duplicate files")
        router.handle_input("Check git status")
        router.handle_input("Open voice assistant")
        self.assertEqual(router.state.current_menu, "voice")
        router.handle_input("Return to home")
        self.assertEqual(router.state.current_menu, "home")
        self.assertEqual(cmds, ["system_intel:system gpu", "find_duplicates:duplicates scan"])
        self.assertEqual(tools, ["check_git_status"])


class TestVoiceIntegration(unittest.TestCase):
    """E. Voice bridge privacy, mode selection, auto-submit & zero-TTS tests."""

    def test_local_mode_never_calls_gemini_and_auto_submits_without_send_audio(self) -> None:
        ctrl = _FakeVoiceController(stt_mode="local", is_cloud=False, transcript="Show my GPU usage")
        router, rec, cmds, _gen, _tools = _make_router(voice_ctrl=ctrl)
        outcome = router.activate_microphone(stop_event=threading.Event(), probe_network=False)
        self.assertIsNotNone(outcome)
        self.assertTrue(outcome.ok)
        self.assertIsNone(outcome.speech_result)  # Zero TTS
        self.assertFalse(ctrl.gemini_called)
        self.assertEqual(ctrl.auth_calls, [])
        self.assertEqual(cmds, ["system_intel:system gpu"])
        self.assertNotIn("SEND AUDIO", rec.text)

    def test_cloud_mode_preserves_first_use_disclosure_and_cancels_on_decline(self) -> None:
        ctrl = _FakeVoiceController(
            stt_mode="cloud",
            cloud_enabled=True,
            cloud_privacy_ack=False,
            is_cloud=True,
            transcript="Show CPU usage",
        )
        router, rec, cmds, _gen, _tools = _make_router(inputs=["no"], voice_ctrl=ctrl)
        outcome = router.activate_microphone(stop_event=threading.Event(), probe_network=False)
        self.assertIsNone(outcome)
        self.assertFalse(ctrl.gemini_called)
        self.assertEqual(ctrl.auth_calls, [])
        self.assertIn("Privacy Disclosure", rec.text)
        self.assertEqual(cmds, [])

    def test_cloud_mode_acknowledges_once_and_runs_without_send_audio(self) -> None:
        ctrl = _FakeVoiceController(
            stt_mode="cloud",
            cloud_enabled=True,
            cloud_privacy_ack=False,
            is_cloud=True,
            transcript="Show CPU usage",
        )
        router, rec, cmds, _gen, _tools = _make_router(inputs=["ENABLE"], voice_ctrl=ctrl)
        outcome = router.activate_microphone(stop_event=threading.Event(), probe_network=False)
        self.assertIsNotNone(outcome)
        self.assertTrue(outcome.ok)
        self.assertTrue(ctrl.privacy_acked)
        self.assertEqual(len(ctrl.auth_calls), 1)
        self.assertTrue(ctrl.gemini_called)
        self.assertEqual(cmds, ["system_intel:system cpu"])
        self.assertNotIn("SEND AUDIO", rec.text)

    def test_cloud_disclosure_local_option_disables_cloud(self) -> None:
        ctrl = _FakeVoiceController(
            stt_mode="auto",
            cloud_enabled=True,
            cloud_privacy_ack=False,
            is_cloud=True,
            transcript="Show CPU usage",
        )
        router, _rec, cmds, _gen, _tools = _make_router(inputs=["LOCAL"], voice_ctrl=ctrl)
        outcome = router.activate_microphone(stop_event=threading.Event(), probe_network=False)
        self.assertIsNotNone(outcome)
        self.assertTrue(outcome.ok)
        self.assertIn(False, ctrl.cloud_enabled_history)
        self.assertFalse(ctrl.gemini_called)
        self.assertEqual(cmds, ["system_intel:system cpu"])

    def test_no_duplicate_command_submission(self) -> None:
        ctrl = _FakeVoiceController(
            stt_mode="local",
            is_cloud=False,
            transcript="Show my GPU usage",
            dispatch_times=2,  # Simulate accidental double dispatch attempt
        )
        router, _rec, cmds, _gen, _tools = _make_router(voice_ctrl=ctrl)
        router.activate_microphone(stop_event=threading.Event(), probe_network=False)
        self.assertEqual(len(cmds), 1)

    def test_voice_activation_requires_explicit_user_flag(self) -> None:
        ctrl = _FakeVoiceController(stt_mode="local")
        with self.assertRaises(PermissionError):
            run_terminal_voice_turn(
                ctrl,
                dispatch_fn=lambda t, i, fn: "",
                initiated_by_user=False,
            )
        self.assertEqual(ctrl.turn_calls, [])

    def test_voice_navigation_works_without_restarting(self) -> None:
        ctrl = _FakeVoiceController(stt_mode="local", transcript="open system intelligence")
        router, _rec, _cmds, _gen, _tools = _make_router(voice_ctrl=ctrl)
        router.activate_microphone(stop_event=threading.Event(), probe_network=False)
        self.assertEqual(router.state.current_menu, "system")


class TestSecurityPreservation(unittest.TestCase):
    """F. Security invariants across menu, NL routing, and voice transcripts."""

    def test_spoken_exit_and_voice_commands_are_blocked(self) -> None:
        router, _rec, cmds, _gen, _tools = _make_router()
        for phrase in ("exit", "Exit NeuroShell", "voice disable", "voice mode cloud"):
            with self.subTest(phrase=phrase):
                with self.assertRaises(VoicePermissionError):
                    router.dispatch_voice_transcript(phrase, "general_question", lambda _p: "")
        self.assertEqual(cmds, [])

    def test_spoken_destructive_duplicate_delete_still_requires_typed_delete(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ns-voice-dup-") as tmp:
            root = Path(tmp)
            f1 = root / "a.txt"
            f2 = root / "b.txt"
            f1.write_text("identical duplicate payload", encoding="utf-8")
            f2.write_text("identical duplicate payload", encoding="utf-8")

            orig_cwd = os.getcwd()
            os.chdir(root)
            try:
                rec = _RecordingConsole()
                router = NavigationRouter(
                    console=rec,
                    command_registry=main.COMMAND_REGISTRY,
                    general_ai_handler=main.handle_general_ai,
                    memory_manager_getter=main._get_memory_manager,
                    voice_controller_getter=main._get_voice_controller,
                    suggest_fn=lambda _q: [],
                )
                # Spoken command says "DELETE" — keyboard replies "no" -> files MUST remain!
                prompts: list[str] = []
                with patch.object(main, "console", rec):
                    router.dispatch_voice_transcript(
                        "delete these duplicate files DELETE",
                        "general_command",
                        lambda p: (prompts.append(p) or "no"),
                    )
                self.assertTrue(f1.exists())
                self.assertTrue(f2.exists())
                self.assertTrue(any("DELETE" in p for p in prompts))
            finally:
                os.chdir(orig_cwd)

    def test_main_voice_dispatch_blocks_spoken_exit_and_routes_nl_safely(self) -> None:
        with self.assertRaises(VoicePermissionError):
            main._voice_dispatch("exit neuroshell", "general_question", lambda _p: "")
        called: list[str] = []
        with patch.dict(
            main.COMMAND_REGISTRY,
            {"system_intel": lambda txt, input_fn=None: called.append(txt)},
        ):
            res = main._voice_dispatch("Show my GPU usage", "general_question", lambda _p: "")
        self.assertEqual(called, ["system gpu"])
        self.assertIn("system gpu", res)


class TestMainIntegrationAndCompatibility(unittest.TestCase):
    """G. End-to-end main.main() interactive Home Menu & CLI backward compatibility."""

    def test_main_interactive_displays_home_menu_and_exits_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ns-main-menu-") as tmp:
            db_path = Path(tmp) / "menu.db"
            rec = _RecordingConsole()
            with patch.dict(os.environ, {"NEUROSHELL_MEMORY_DB": str(db_path)}, clear=False), patch.object(
                main, "console", rec
            ), patch.object(main, "suggest", return_value=[]):
                with patch("builtins.input", side_effect=["2", "H", "0"]):
                    rc = main.main(argv=[])
            self.assertEqual(rc, 0)
            self.assertIsNone(main.MEMORY_MANAGER)
            self.assertIn("NEUROSHELL", rec.text)
            self.assertIn("SYSTEM INTELLIGENCE", rec.text)
            self.assertIn("Exiting NeuroShell...", rec.text)

    def test_main_cli_flags_unchanged(self) -> None:
        rec = _RecordingConsole()
        with patch.object(main, "console", rec):
            self.assertEqual(main.main(argv=["--help"]), 0)
            self.assertEqual(main.main(argv=["--version"]), 0)
            self.assertEqual(main.main(argv=["--unknown-flag"]), 2)
        self.assertIn("Home Menu", rec.text)
        self.assertIn(main.NEUROSHELL_VERSION, rec.text)


class TestReviewRegressionFixes(unittest.TestCase):
    """Regression tests covering bugs found during independent review."""

    def test_voice_bridge_never_presets_stop_event_with_injected_input_fn(self) -> None:
        ctrl = _FakeVoiceController(stt_mode="local", transcript="Show my GPU usage")
        router, _rec, cmds, _gen, _tools = _make_router(voice_ctrl=ctrl)
        # No explicit stop_event passed, and _make_router injects input_fn:
        outcome = router.activate_microphone(probe_network=False)
        self.assertIsNotNone(outcome)
        self.assertTrue(outcome.ok)
        self.assertEqual(len(ctrl.turn_calls), 1)
        self.assertFalse(ctrl.turn_calls[0]["stop_is_set"])
        self.assertEqual(cmds, ["system_intel:system gpu"])

    def test_voice_submenu_number_cannot_bypass_spoken_voice_block(self) -> None:
        router, _rec, cmds, _gen, _tools = _make_router()
        router.handle_input("8")  # Voice Assistant submenu
        self.assertEqual(router.state.current_menu, "voice")
        for num in ("5", "14", "15", "17"):
            with self.subTest(menu="voice", num=num):
                with self.assertRaises(VoicePermissionError):
                    router.dispatch_voice_transcript(num, "general_question", lambda _p: "")
        router.handle_input("H")
        router.handle_input("12")  # Settings & Diagnostics submenu
        self.assertEqual(router.state.current_menu, "settings")
        with self.assertRaises(VoicePermissionError):
            router.dispatch_voice_transcript("4", "general_question", lambda _p: "")
        self.assertEqual(cmds, [])

    def test_voice_submenu_keyword_cannot_bypass_spoken_voice_block(self) -> None:
        router, _rec, cmds, _gen, _tools = _make_router()
        router.handle_input("8")  # Voice Assistant submenu
        with self.assertRaises(VoicePermissionError):
            router.dispatch_voice_transcript("disable voice", "general_question", lambda _p: "")
        with self.assertRaises(VoicePermissionError):
            router.dispatch_voice_transcript("clear voice history", "general_question", lambda _p: "")
        self.assertEqual(cmds, [])

    def test_nl_rules_beat_fuzzy_submenu_keywords(self) -> None:
        res_del = interpret_input("delete these duplicate files", current_menu="files")
        self.assertEqual(res_del.action_type, "command")
        self.assertEqual(res_del.command_text, "duplicates clean")

        res_combo = interpret_input("show cpu and gpu usage", current_menu="system")
        self.assertEqual(res_combo.action_type, "commands")
        self.assertEqual(res_combo.command_sequence, ("system cpu", "system gpu"))

        res_py_deps = interpret_input("check python dependencies", current_menu="home")
        self.assertEqual(res_py_deps.action_type, "tool")
        self.assertEqual(res_py_deps.tool_name, "check_dependencies")

        res_diff = interpret_input("check staged diff", current_menu="home")
        self.assertEqual(res_diff.action_type, "tool")
        self.assertEqual(res_diff.tool_name, "git_staged_diff")

        res_vs = interpret_input("show voice status", current_menu="home")
        self.assertEqual(res_vs.action_type, "command")
        self.assertEqual(res_vs.command_text, "voice status")

        res_va = interpret_input("open voice assistant", current_menu="voice")
        self.assertEqual(res_va.action_type, "submenu")
        self.assertEqual(res_va.category_id, "voice")

    def test_voice_optional_prompt_command_runs_with_defaults_inside_submenu(self) -> None:
        router, _rec, cmds, _gen, _tools = _make_router()
        router.handle_input("6")  # Files submenu
        router.dispatch_voice_transcript("find duplicate files", "general_question", lambda _p: "no")
        self.assertEqual(cmds, ["find_duplicates:duplicates scan"])

    def test_voice_menu_item_uses_approval_input_fn(self) -> None:
        router, _rec, _cmds, gen, _tools = _make_router(inputs=["WRONG_INPUT"])
        router.handle_input("1")  # AI Assistant submenu
        router.dispatch_voice_transcript(
            "1",
            "general_question",
            lambda _p: "hello from keyboard",
        )
        self.assertEqual(gen, [("hello from keyboard", "general_question")])

    def test_voice_navigation_does_not_emit_stale_post_action_bar(self) -> None:
        ctrl = _FakeVoiceController(stt_mode="local", transcript="open system intelligence")
        router, rec, cmds, _gen, _tools = _make_router(inputs=[""], voice_ctrl=ctrl)
        router.handle_input("6")  # Files
        router.handle_input("1")  # Find Duplicate Files (sets _last_action_category_id="files")
        self.assertEqual(cmds, ["find_duplicates:duplicates scan"])
        router.handle_input("H")
        rec.messages.clear()
        router.handle_input("M")  # Voice navigates to System Intelligence
        self.assertEqual(router.state.current_menu, "system")
        self.assertNotIn("Back to File Management", rec.text)
        router.handle_input("1")  # Must execute System Overview, NOT jump back to Files!
        self.assertEqual(router.state.current_menu, "system")
        self.assertIn("system_intel:system overview", cmds)

    def test_main_voice_dispatch_handles_scan_secrets_and_blocks_voice_tools(self) -> None:
        from agent.security_scanner import SecretScanResult

        fake_scan = SecretScanResult(clean=True, status="No secrets detected.")
        with patch("agent.security_scanner.scan_for_secrets", return_value=fake_scan) as mock_scan:
            res = main._voice_dispatch("scan secrets", "general_question", lambda _p: "")
        mock_scan.assert_called_once()
        self.assertIn("No secrets detected", res)

    def test_main_voice_dispatch_required_prompt_does_not_call_general_ai(self) -> None:
        with patch.object(main, "handle_general_ai") as mock_ai:
            res = main._voice_dispatch(
                "search my previous conversations",
                "general_question",
                lambda _p: "",
            )
        mock_ai.assert_not_called()
        self.assertIn("use the keyboard", res.casefold())
        self.assertIn("Search Conversations & Memory", res)

    def test_main_voice_dispatch_blocks_voice_control_menu_item_numbers(self) -> None:
        from navigation.models import InterpretationResult

        fake_interp = InterpretationResult(
            action_type="menu_item",
            raw_input="voice status",
            category_id="voice",
            item_id="voice.session_status",
        )
        with patch("navigation.interpreter.interpret_input", return_value=fake_interp):
            with self.assertRaises(VoicePermissionError):
                main._voice_dispatch("check session", "general_question", lambda _p: "")

    def test_voice_bridge_enter_watcher_exits_cleanly_without_orphaning(self) -> None:
        ctrl = _FakeVoiceController(stt_mode="local", transcript="Show my GPU usage")
        dispatched: list[str] = []
        before_threads = {t.name for t in threading.enumerate()}
        outcome = run_terminal_voice_turn(
            ctrl,
            dispatch_fn=lambda text, _intent, _fn: (dispatched.append(text) or "ok"),
            input_fn=lambda _p: "",
            print_fn=lambda _m: None,
            wait_for_enter=True,
            initiated_by_user=True,
            probe_network=False,
        )
        after_threads = {t.name for t in threading.enumerate()}
        new_mic_threads = [n for n in (after_threads - before_threads) if n.startswith("menu-mic-stop-")]
        self.assertIsNotNone(outcome)
        self.assertTrue(outcome.ok)
        self.assertEqual(dispatched, ["Show my GPU usage"])
        self.assertEqual(new_mic_threads, [])

    def test_voice_cli_token_parser_preserves_windows_backslashes(self) -> None:
        from voice_terminal.voice_commands import _parse_cli_tokens

        raw = r"voice prepare-local C:\AI-Models\faster-whisper\small"
        self.assertEqual(
            _parse_cli_tokens(raw),
            ["prepare-local", r"C:\AI-Models\faster-whisper\small"],
        )

    def test_main_passes_direct_input_builtin_to_router(self) -> None:
        captured_input_fn = []

        def _fake_run_loop(self):
            captured_input_fn.append(self._input_fn)
            return 0

        with tempfile.TemporaryDirectory(prefix="ns-main-inp-") as tmp:
            db_path = Path(tmp) / "menu.db"
            with patch.dict(os.environ, {"NEUROSHELL_MEMORY_DB": str(db_path)}, clear=False), patch.object(
                NavigationRouter, "run_loop", _fake_run_loop
            ):
                rc = main.main(argv=[])
        self.assertEqual(rc, 0)
        self.assertEqual(captured_input_fn, [input])

    def test_duplicates_explicit_cli_preserves_flags_and_read_only_scan(self) -> None:
        res_clean = interpret_input(r"duplicates clean C:\temp --keep newest --min-size 1024")
        self.assertEqual(res_clean.action_type, "command")
        self.assertEqual(res_clean.command_text, r"duplicates clean C:\temp --keep newest --min-size 1024")

        res_scan_clean = interpret_input(r"duplicates scan C:\temp\clean")
        self.assertEqual(res_scan_clean.action_type, "command")
        self.assertEqual(res_scan_clean.command_text, r"duplicates scan C:\temp\clean")

        res_scan_del = interpret_input(r"duplicates scan C:\delete\me")
        self.assertEqual(res_scan_del.action_type, "command")
        self.assertEqual(res_scan_del.command_text, r"duplicates scan C:\delete\me")

    def test_router_voice_dispatch_reports_required_keyboard_input_honestly(self) -> None:
        router, rec, cmds, _gen, _tools = _make_router()
        msg = router.dispatch_voice_transcript(
            "search my previous conversations",
            "general_question",
            lambda _p: "",
        )
        self.assertEqual(cmds, [])
        self.assertNotIn("Executed", msg)
        self.assertIn("use the keyboard", msg.casefold())
        self.assertIn("Search Conversations & Memory", msg)
        self.assertIn("use the keyboard", rec.text.casefold())

    def test_voice_command_sequence_blocks_entire_sequence_before_execution(self) -> None:
        from navigation.models import InterpretationResult

        mixed_interp = InterpretationResult(
            action_type="commands",
            raw_input="cpu and voice status",
            command_sequence=("system cpu", "voice status"),
        )
        router, _rec, cmds, _gen, _tools = _make_router()
        with patch("navigation.router.interpret_input", return_value=mixed_interp):
            with self.assertRaises(VoicePermissionError):
                router.dispatch_voice_transcript("cpu and voice status", "general_question", lambda _p: "")
        self.assertEqual(cmds, [])

        called: list[str] = []
        with (
            patch("navigation.interpreter.interpret_input", return_value=mixed_interp),
            patch.dict(main.COMMAND_REGISTRY, {"system_intel": lambda t, **_kw: called.append(t)}),
        ):
            with self.assertRaises(VoicePermissionError):
                main._voice_dispatch("cpu and voice status", "general_question", lambda _p: "")
        self.assertEqual(called, [])

    def test_post_action_1_on_home_menu_selects_category_1(self) -> None:
        router, _rec, _cmds, _gen, _tools = _make_router()
        # Simulate having just executed an action from the home menu (not in self.tree)
        router._awaiting_post_action = True
        router._last_action_category_id = "home"
        router.state.current_menu = "home"
        res = router.handle_input("1")
        self.assertEqual(res.action_type, "submenu")
        self.assertEqual(router.state.current_menu, "ai")

    def test_main_voice_dispatch_handles_legacy_mem_and_mic_without_general_ai(self) -> None:
        from navigation.models import InterpretationResult

        legacy_interp = InterpretationResult(
            action_type="menu_item",
            raw_input="legacy memory",
            category_id="additional",
            item_id="extra.legacy_mem",
        )
        with tempfile.TemporaryDirectory(prefix="ns-leg-mem-") as tmp:
            fake_mem = Path(tmp) / "command_memory.json"
            fake_mem.write_text('{"a": 1, "b": 2}', encoding="utf-8")
            with (
                patch("navigation.interpreter.interpret_input", return_value=legacy_interp),
                patch("core.memory_engine.MEMORY_FILE", fake_mem),
                patch.object(main, "handle_general_ai") as mock_ai,
            ):
                res = main._voice_dispatch("legacy memory", "general_question", lambda _p: "")
            mock_ai.assert_not_called()
            self.assertIn("2 entry/entries", res)

        ask_ai_interp = InterpretationResult(
            action_type="menu_item",
            raw_input="ask ai",
            category_id="ai",
            item_id="ai.ask",
        )
        with (
            patch("navigation.interpreter.interpret_input", return_value=ask_ai_interp),
            patch.object(main, "handle_general_ai") as mock_ai,
        ):
            res = main._voice_dispatch("ask ai", "general_question", lambda _p: "")
        mock_ai.assert_not_called()
        self.assertIn("use the keyboard", res.casefold())


if __name__ == "__main__":
    unittest.main()

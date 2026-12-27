"""Unified navigation router and interactive Home Menu loop (zero circular imports with main.py)."""

from __future__ import annotations

import json
import os
import platform
import re
from pathlib import Path
from typing import Any, Callable

from agent.checkpoint_store import AgentCheckpointStore
from agent.project_analyzer import redact_secrets
from agent.rollback_manager import RollbackManager
from agent.security_scanner import scan_for_secrets
from agent.tool_registry import ToolContext, ToolRegistry, build_default_tool_registry
from core.config import (
    get_cloud_embed_model,
    get_cloud_model,
    get_local_embed_model,
    get_local_model,
)
from core.intent_detector import detect_intent
from core.memory_engine import MEMORY_FILE, MemoryStoreError, suggest
from intelligence.project_index import ProjectIndexStore
from navigation.catalog import (
    build_menu_tree,
    list_registered_tool_specs_by_category,
    probe_capability_statuses,
)
from navigation.interpreter import (
    format_command_from_inputs,
    format_tool_args_from_inputs,
    interpret_input,
)
from navigation.models import (
    ActionKind,
    CapabilityStatus,
    InterpretationResult,
    MenuCategory,
    MenuItem,
    NavigationState,
)
from navigation.renderer import (
    render_category_menu,
    render_home_menu,
    render_post_action_bar,
)
from navigation.voice_bridge import run_terminal_voice_turn


InputFn = Callable[[str], str]
CommandHandler = Callable[..., Any]
GeneralAIHandler = Callable[..., Any]
ErrorFormatter = Callable[..., str]


_INPUT_FN_INTENTS = frozenset(
    {
        "analyze_project",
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
    }
)


class NavigationRouter:
    """Routes keyboard numbers, natural-language text, and voice transcripts to existing NeuroShell handlers."""

    def __init__(
        self,
        *,
        console: Any,
        command_registry: dict[str, CommandHandler],
        general_ai_handler: GeneralAIHandler,
        memory_manager_getter: Callable[[], Any],
        voice_controller_getter: Callable[[], Any],
        error_formatter: ErrorFormatter | None = None,
        doctor_fn: Callable[[], dict[str, Any]] | None = None,
        version: str = "0.10.0",
        schema_version: int = 6,
        tool_registry: ToolRegistry | None = None,
        input_fn: InputFn | None = None,
        suggest_fn: Callable[[str], list[str]] | None = None,
        statuses: dict[str, CapabilityStatus] | None = None,
        tree: dict[str, MenuCategory] | None = None,
    ) -> None:
        self.console = console
        self.command_registry = command_registry
        self.general_ai_handler = general_ai_handler
        self._get_memory_manager = memory_manager_getter
        self._get_voice_controller = voice_controller_getter
        self._format_error = error_formatter or (lambda exc, context="": f"{context}: {exc}" if context else str(exc))
        self._doctor_fn = doctor_fn
        self.version = version
        self.schema_version = schema_version
        self._tool_registry = tool_registry
        self._input_fn: InputFn = input_fn if input_fn is not None else input
        self._suggest_fn = suggest_fn if suggest_fn is not None else suggest
        self.tree: dict[str, MenuCategory] = tree if tree is not None else build_menu_tree()
        self.state = NavigationState()
        self._statuses: dict[str, CapabilityStatus] = dict(statuses) if statuses is not None else {}
        self._awaiting_post_action = False
        self._last_action_category_id: str | None = None

    def _print(self, text: str, *, style: str = "") -> None:
        if hasattr(self.console, "print"):
            if style:
                self.console.print(text, markup=False, style=style)
            else:
                self.console.print(text, markup=False)
        else:
            print(text)

    def _get_tool_registry(self) -> ToolRegistry:
        if self._tool_registry is None:
            self._tool_registry = build_default_tool_registry()
        return self._tool_registry

    def refresh_statuses(self) -> dict[str, CapabilityStatus]:
        if self._doctor_fn is None:
            return self._statuses
        try:
            report = self._doctor_fn()
            self._statuses = probe_capability_statuses(report)
        except Exception:
            pass
        return self._statuses

    def find_item(self, category_id: str, item_id: str) -> MenuItem | None:
        cat = self.tree.get(category_id)
        if cat is None:
            return None
        for item in cat.items:
            if item.item_id == item_id:
                return item
        return None

    def _render_current_menu(self, *, include_welcome: bool = False) -> None:
        if self.state.current_menu == "home":
            render_home_menu(
                self.console,
                tree=self.tree,
                statuses=self._statuses,
                include_welcome=include_welcome,
            )
            self.state.shown_home_once = True
            return
        cat = self.tree.get(self.state.current_menu)
        if cat is None:
            self.state.go_home()
            render_home_menu(
                self.console,
                tree=self.tree,
                statuses=self._statuses,
                include_welcome=False,
            )
            return
        render_category_menu(self.console, cat, statuses=self._statuses)

    def _execute_command_text(
        self,
        command_text: str,
        *,
        approval_input_fn: InputFn | None = None,
        allow_suggest: bool = False,
    ) -> bool:
        text = command_text.strip()
        if not text:
            return True

        eff_input = approval_input_fn if approval_input_fn is not None else self._input_fn

        if allow_suggest:
            try:
                suggestions = self._suggest_fn(text)
            except (OSError, ValueError, MemoryStoreError) as exc:
                self._print(self._format_error(exc, context="Command memory unavailable"), style="yellow")
                suggestions = []
            if suggestions:
                best = suggestions[0]
                if text.casefold() != best and len(text) < len(best):
                    self._print(f"Did you mean -> {best}? (y/n)", style="dim")
                    if eff_input("").strip().casefold() == "y":
                        text = best

        intent = detect_intent(text)
        if intent == "exit":
            self._print("Exiting NeuroShell...", style="bold red")
            self.state.running = False
            return True

        self.state.last_operation = text
        handler = self.command_registry.get(intent)
        try:
            if handler is not None:
                if intent in _INPUT_FN_INTENTS:
                    handler(text, input_fn=eff_input)
                else:
                    handler(text)
            else:
                self.general_ai_handler(text, intent, input_fn=eff_input)
            self.state.last_execution_ok = True
            return True
        except Exception as exc:
            self._print(self._format_error(exc, context="Unexpected error"), style="red")
            self.state.last_execution_ok = False
            return False

    def _execute_tool(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        approval_input_fn: InputFn | None = None,
    ) -> bool:
        eff_input = approval_input_fn if approval_input_fn is not None else self._input_fn
        registry = self._get_tool_registry()
        mm = self._get_memory_manager()

        def _approve_token(token: str, preview: str) -> bool:
            self._print(preview, style="yellow")
            return eff_input(f"Type {token} to approve, or anything else to cancel: ").strip() == token

        cp_store = AgentCheckpointStore(mm.store)
        ctx = ToolContext(
            project_root=Path.cwd(),
            memory_manager=mm,
            checkpoint_store=cp_store,
            rollback_manager=RollbackManager(cp_store),
            index_store=ProjectIndexStore(mm.store),
            approve_token=_approve_token,
        )
        self.state.last_operation = f"tool:{tool_name}"
        try:
            result = registry.execute(tool_name, args, ctx)
            style = "green" if result.ok else ("yellow" if result.cancelled else "red")
            self._print(result.summary, style=style)
            self.state.last_execution_ok = result.ok
            return result.ok
        except Exception as exc:
            self._print(self._format_error(exc, context=f"Tool '{tool_name}' error"), style="red")
            self.state.last_execution_ok = False
            return False

    def _prompt_fields(self, item: MenuItem) -> dict[str, str] | None:
        values: dict[str, str] = {}
        self.state.pending_prompt = item.label
        try:
            for field_spec in item.prompts:
                hint = f" [{field_spec.default}]" if field_spec.default else ""
                prompt_str = f"{field_spec.prompt}{hint} (type 'cancel' to abort): "
                answer = self._input_fn(prompt_str).strip()
                if answer.casefold() in {"cancel", "abort"}:
                    self._print("Action cancelled.", style="yellow")
                    self.state.cancelled = True
                    return None
                if not answer and field_spec.default:
                    answer = field_spec.default
                if not answer and field_spec.required:
                    self._print("Required input was blank. Action cancelled.", style="yellow")
                    self.state.cancelled = True
                    return None
                values[field_spec.name] = answer
            return values
        finally:
            self.state.pending_prompt = ""

    def _show_all_tools(self) -> None:
        grouped = list_registered_tool_specs_by_category()
        total = sum(len(items) for items in grouped.values())
        lines = [f"Registered ToolRegistry Tools ({total} unique tools across {len(grouped)} categories):"]
        for category, specs in grouped.items():
            lines.append(f"\n[{category}] ({len(specs)})")
            for spec in specs:
                mut = "mutating" if spec.mutating else "read-only"
                perm = f", approval={spec.required_permission}" if spec.required_permission != "none" else ""
                lines.append(f"  - {spec.name} ({mut}, risk={spec.risk_class.value}{perm})")
                lines.append(f"      {spec.description}")
        self._print("\n".join(lines), style="cyan")

    def _show_ai_info(self) -> None:
        gemini_configured = bool(os.getenv("GEMINI_API_KEY", "").strip())
        lines = [
            "AI & Model Configuration (secrets never displayed):",
            f"  Cloud Model (Gemini): {get_cloud_model()} | API key configured: {'yes' if gemini_configured else 'no'}",
            f"  Cloud Embed Model:    {get_cloud_embed_model()}",
            f"  Local Model (Ollama): {get_local_model()}",
            f"  Local Embed Model:    {get_local_embed_model()}",
            "  Routing: Hybrid (cloud first, local Ollama fallback when available).",
            "  Cloud project sharing always requires explicit typed SEND approval.",
        ]
        self._print("\n".join(lines), style="cyan")

    def _show_legacy_memory_summary(self) -> None:
        path = Path(MEMORY_FILE)
        if not path.exists():
            self._print(f"Legacy command memory file not found ({path}).", style="yellow")
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            count = len(raw) if isinstance(raw, dict) else 0
            self._print(
                f"Legacy command memory ({path.name}): {count} entry/entries stored (read-only view).",
                style="green",
            )
        except (OSError, ValueError) as exc:
            self._print(self._format_error(exc, context="Could not read command_memory.json"), style="red")

    def _show_version(self) -> None:
        self._print(
            f"NeuroShell {self.version} | Python {platform.python_version()} | "
            f"OS {platform.system()} {platform.release()} | SQLite schema v{self.schema_version}",
            style="green",
        )

    def _execute_menu_item(
        self,
        item: MenuItem,
        *,
        interactive_prompts: bool = True,
        approval_input_fn: InputFn | None = None,
    ) -> bool:
        self.state.cancelled = False
        kind = item.kind
        eff_input = approval_input_fn if approval_input_fn is not None else self._input_fn

        if kind == ActionKind.SUBMENU:
            self.state.navigate_to(item.target)
            self._awaiting_post_action = False
            return True

        if kind == ActionKind.MIC:
            self.activate_microphone()
            return bool(self.state.last_execution_ok)

        if kind == ActionKind.COMMAND:
            return self._execute_command_text(item.target, approval_input_fn=eff_input)

        if kind == ActionKind.PROMPT_COMMAND:
            if not interactive_prompts:
                if any(f.required for f in item.prompts):
                    self._print(f"Please use the keyboard to provide inputs for '{item.label}'.", style="yellow")
                    return False
                values = {f.name: f.default for f in item.prompts}
            else:
                values = self._prompt_fields(item)
                if values is None:
                    return False
            cmd = format_command_from_inputs(item, values)
            return self._execute_command_text(cmd, approval_input_fn=eff_input)

        if kind == ActionKind.TOOL:
            args: dict[str, Any] = {}
            if item.prompts:
                if not interactive_prompts:
                    if any(f.required for f in item.prompts):
                        self._print(f"Please use the keyboard to provide inputs for '{item.label}'.", style="yellow")
                        return False
                    values = {f.name: f.default for f in item.prompts}
                else:
                    values = self._prompt_fields(item)
                    if values is None:
                        return False
                try:
                    args = format_tool_args_from_inputs(item, values)
                except ValueError as exc:
                    self._print(self._format_error(exc, context="Invalid argument"), style="red")
                    return False
            return self._execute_tool(item.target, args, approval_input_fn=eff_input)

        if kind == ActionKind.SHOW_TOOLS:
            self._show_all_tools()
            return True

        if kind == ActionKind.SHOW_AI_INFO:
            self._show_ai_info()
            return True

        if kind == ActionKind.SHOW_LEGACY_MEM:
            self._show_legacy_memory_summary()
            return True

        if kind == ActionKind.SHOW_VERSION:
            self._show_version()
            return True

        if kind == ActionKind.SCAN_SECRETS:
            res = scan_for_secrets(Path.cwd())
            safe_status, _ = redact_secrets(res.status)
            self._print(safe_status, style="green" if res.clean else "yellow")
            return res.clean

        if kind == ActionKind.RAW_COMMAND:
            cmd = eff_input("Enter NeuroShell CLI command (or 'cancel'): ").strip()
            if not cmd or cmd.casefold() == "cancel":
                self._print("Cancelled.", style="yellow")
                return False
            return self._execute_command_text(cmd, approval_input_fn=eff_input, allow_suggest=True)

        if kind == ActionKind.ASK_AI:
            question = eff_input("Ask NeuroShell AI (or 'cancel'): ").strip()
            if not question or question.casefold() == "cancel":
                self._print("Cancelled.", style="yellow")
                return False
            self.state.last_operation = question
            try:
                self.general_ai_handler(question, "general_question", input_fn=eff_input)
                self.state.last_execution_ok = True
                return True
            except Exception as exc:
                self._print(self._format_error(exc, context="AI request failed"), style="red")
                self.state.last_execution_ok = False
                return False

        if kind == ActionKind.ASK_OS_COMMAND:
            request = eff_input("Describe the OS command to propose (or 'cancel'): ").strip()
            if not request or request.casefold() == "cancel":
                self._print("Cancelled.", style="yellow")
                return False
            self.state.last_operation = request
            try:
                self.general_ai_handler(request, "general_command", input_fn=eff_input)
                self.state.last_execution_ok = True
                return True
            except Exception as exc:
                self._print(self._format_error(exc, context="Command proposal failed"), style="red")
                self.state.last_execution_ok = False
                return False

        return False

    def dispatch_voice_transcript(
        self,
        text: str,
        intent: str,
        approval_input_fn: InputFn,
    ) -> str:
        """Route a voice transcript through the exact same interpreter & security pipeline as typed input.

        Blocks spoken 'exit' and 'voice ...' commands for safety (parity with main._voice_dispatch)
        and always passes approval_input_fn (bound to keyboard) for destructive confirmations.
        """
        from voice_terminal.models import VoicePermissionError

        norm_intent = (intent or "").strip().casefold()
        if norm_intent in {"voice", "exit"} or re.match(r"^voice(?:\b|$)", text.strip(), re.IGNORECASE):
            raise VoicePermissionError(
                f"Spoken intent '{norm_intent or 'voice'}' is blocked for safety. "
                "Type voice or exit commands directly on the keyboard."
            )

        res = interpret_input(text, current_menu=self.state.current_menu, tree=self.tree)
        if res.action_type == "nav_exit":
            raise VoicePermissionError(
                "Spoken exit commands are blocked for safety. Type '0' or 'exit' on the keyboard."
            )
        if res.action_type == "mic":
            return "Microphone is already completing the current turn."
        if res.action_type == "nav_home":
            self.state.go_home()
            self._awaiting_post_action = False
            self._render_current_menu(include_welcome=False)
            return "Returned to Home Menu."
        if res.action_type == "nav_back":
            dest = self.state.go_back()
            self._awaiting_post_action = False
            self._render_current_menu(include_welcome=False)
            return f"Returned to {dest} menu."
        if res.action_type == "submenu":
            self.state.navigate_to(res.category_id)
            self._awaiting_post_action = False
            self._render_current_menu(include_welcome=False)
            cat = self.tree.get(res.category_id)
            return f"Opened {cat.title if cat else res.category_id}."
        if res.action_type == "ambiguous":
            self._print(res.clarification_message, style="yellow")
            return res.clarification_message
        if res.action_type == "invalid_number":
            self._print(res.reason, style="yellow")
            return res.reason
        if res.action_type == "empty":
            return "No spoken command detected."
        if res.action_type == "menu_item":
            item = self.find_item(res.category_id, res.item_id)
            if item is not None:
                # Never allow spoken words to start another mic turn, exit, or invoke voice
                # control commands (even when selected by menu number inside Voice/Settings).
                if item.kind == ActionKind.MIC:
                    return "Microphone is already completing the current turn."
                if item.kind == ActionKind.NAV_EXIT:
                    raise VoicePermissionError(
                        "Spoken exit commands are blocked for safety. Type '0' or 'exit' on the keyboard."
                    )
                if item.kind in {ActionKind.COMMAND, ActionKind.PROMPT_COMMAND}:
                    target_intent = detect_intent(item.target)
                    if target_intent in {"voice", "exit"}:
                        raise VoicePermissionError(
                            f"Spoken '{target_intent}' commands are blocked for safety. "
                            "Type voice or exit commands directly on the keyboard."
                        )
                if item.kind == ActionKind.TOOL and item.target.startswith("voice_"):
                    raise VoicePermissionError(
                        "Spoken voice-control tool actions are blocked for safety. "
                        "Use the keyboard for voice session or settings changes."
                    )
                was_submenu = item.kind == ActionKind.SUBMENU
                ok = self._execute_menu_item(
                    item,
                    interactive_prompts=False,
                    approval_input_fn=approval_input_fn,
                )
                if was_submenu:
                    self._awaiting_post_action = False
                    self._render_current_menu(include_welcome=False)
                    return f"Opened '{item.label}'."
                self._last_action_category_id = res.category_id if res.category_id != "home" else None
                self._awaiting_post_action = True
                if not ok and item.kind in {ActionKind.PROMPT_COMMAND, ActionKind.TOOL} and any(
                    f.required for f in item.prompts
                ):
                    return f"Please use the keyboard to provide inputs for '{item.label}'."
                if not ok:
                    return f"Action '{item.label}' was cancelled or did not complete."
                return f"Executed '{item.label}'."
        if res.action_type == "commands":
            # Validate every command in the sequence before executing any of them.
            for cmd in res.command_sequence:
                if detect_intent(cmd) in {"voice", "exit"}:
                    raise VoicePermissionError("Spoken voice/exit commands are blocked for safety.")
            for cmd in res.command_sequence:
                self._execute_command_text(cmd, approval_input_fn=approval_input_fn)
            self._last_action_category_id = (
                self.state.current_menu if self.state.current_menu != "home" else None
            )
            self._awaiting_post_action = True
            return f"Executed: {', '.join(res.command_sequence)}."
        if res.action_type == "tool":
            if res.tool_name.startswith("voice_"):
                raise VoicePermissionError("Spoken voice-control tools are blocked for safety.")
            self._execute_tool(res.tool_name, dict(res.tool_args), approval_input_fn=approval_input_fn)
            self._last_action_category_id = (
                self.state.current_menu if self.state.current_menu != "home" else None
            )
            self._awaiting_post_action = True
            return f"Executed tool '{res.tool_name}'."
        if res.action_type in {"command", "passthrough"}:
            cmd = res.command_text or text
            if detect_intent(cmd) in {"voice", "exit"}:
                raise VoicePermissionError("Spoken voice/exit commands are blocked for safety.")
            self._execute_command_text(cmd, approval_input_fn=approval_input_fn)
            self._last_action_category_id = (
                self.state.current_menu if self.state.current_menu != "home" else None
            )
            self._awaiting_post_action = True
            return f"Executed '{cmd}'."
        return "Request did not match a valid action."

    def activate_microphone(self, *, stop_event: Any = None, cancel_event: Any = None, probe_network: bool = True) -> Any:
        """Deliberately activate one voice recording turn via the existing VoiceController."""
        if self.state.voice_active:
            self._print("A voice recording is already in progress.", style="yellow")
            return None
        self.state.voice_active = True
        try:
            controller = self._get_voice_controller()
            outcome = run_terminal_voice_turn(
                controller,
                dispatch_fn=self.dispatch_voice_transcript,
                input_fn=self._input_fn,
                print_fn=lambda msg: self._print(msg),
                stop_event=stop_event,
                cancel_event=cancel_event,
                initiated_by_user=True,
                probe_network=probe_network,
            )
            self.state.last_execution_ok = bool(outcome is not None and outcome.ok)
            return outcome
        except Exception as exc:
            self._print(self._format_error(exc, context="Voice error"), style="red")
            self.state.last_execution_ok = False
            return None
        finally:
            self.state.voice_active = False

    def handle_input(self, raw_input: str) -> InterpretationResult:
        """Process one line of user input and update navigation state accordingly."""
        raw = (raw_input or "").strip()

        # In post-action compact bar, '[1]' returns cleanly to the active/last category menu
        # ONLY when the bar actually displayed '[1] Back to <Category> Menu'.
        if self._awaiting_post_action and raw == "1" and self._last_action_category_id in self.tree:
            self._awaiting_post_action = False
            target_cat = self._last_action_category_id
            self.state.current_menu = target_cat
            self._render_current_menu(include_welcome=False)
            return InterpretationResult(action_type="nav_back", raw_input=raw, category_id=self.state.current_menu)

        res = interpret_input(raw, current_menu=self.state.current_menu, tree=self.tree)

        if res.action_type == "empty":
            return res

        if res.action_type == "nav_exit":
            self._print("Exiting NeuroShell...", style="bold red")
            self.state.running = False
            return res

        if res.action_type == "nav_home":
            self.state.go_home()
            self._awaiting_post_action = False
            self._render_current_menu(include_welcome=False)
            return res

        if res.action_type == "nav_back":
            self.state.go_back()
            self._awaiting_post_action = False
            self._render_current_menu(include_welcome=False)
            return res

        if res.action_type == "mic":
            self._awaiting_post_action = False
            self.activate_microphone()
            if self.state.running and self._awaiting_post_action:
                render_post_action_bar(self.console, self.tree.get(self._last_action_category_id or ""))
            return res

        if res.action_type == "invalid_number":
            self._print(res.reason, style="yellow")
            return res

        if res.action_type == "ambiguous":
            self._print(res.clarification_message, style="yellow")
            return res

        if res.action_type == "submenu":
            self.state.navigate_to(res.category_id)
            self._awaiting_post_action = False
            self._render_current_menu(include_welcome=False)
            return res

        if res.action_type == "menu_item":
            item = self.find_item(res.category_id, res.item_id)
            if item is None:
                self._print(f"Menu item '{res.item_id}' is unavailable.", style="yellow")
                return res
            was_submenu = item.kind == ActionKind.SUBMENU
            self._execute_menu_item(item)
            if was_submenu:
                self._render_current_menu(include_welcome=False)
            elif self.state.running:
                self._last_action_category_id = res.category_id
                self._awaiting_post_action = True
                render_post_action_bar(self.console, self.tree.get(res.category_id))
            return res

        if res.action_type == "commands":
            for cmd in res.command_sequence:
                self._execute_command_text(cmd)
                if not self.state.running:
                    break
            if self.state.running:
                self._last_action_category_id = (
                    self.state.current_menu if self.state.current_menu != "home" else None
                )
                self._awaiting_post_action = True
                render_post_action_bar(self.console, self.tree.get(self._last_action_category_id or ""))
            return res

        if res.action_type == "tool":
            self._execute_tool(res.tool_name, dict(res.tool_args))
            if self.state.running:
                self._last_action_category_id = (
                    self.state.current_menu if self.state.current_menu != "home" else None
                )
                self._awaiting_post_action = True
                render_post_action_bar(self.console, self.tree.get(self._last_action_category_id or ""))
            return res

        if res.action_type in {"command", "passthrough"}:
            self._execute_command_text(
                res.command_text,
                allow_suggest=(res.action_type == "passthrough"),
            )
            if self.state.running:
                self._last_action_category_id = (
                    self.state.current_menu if self.state.current_menu != "home" else None
                )
                self._awaiting_post_action = True
                render_post_action_bar(self.console, self.tree.get(self._last_action_category_id or ""))
            return res

        return res

    def _prompt_label(self) -> str:
        if self.state.current_menu == "home":
            return "Your choice: "
        cat = self.tree.get(self.state.current_menu)
        if cat is not None:
            return f"NeuroShell ({cat.title}) > "
        return "Your choice: "

    def run_loop(self) -> int:
        """Run the unified interactive Home Menu loop until exit, EOF, or Ctrl+C."""
        self.refresh_statuses()
        render_home_menu(
            self.console,
            tree=self.tree,
            statuses=self._statuses,
            include_welcome=True,
        )
        self.state.shown_home_once = True

        try:
            while self.state.running:
                try:
                    raw = self._input_fn(self._prompt_label())
                except KeyboardInterrupt:
                    if self.state.current_menu != "home":
                        self._print("\nCancelled. Returning to Home Menu.", style="yellow")
                        self.state.go_home()
                        self._awaiting_post_action = False
                        self._render_current_menu(include_welcome=False)
                        continue
                    self._print("\nCancelled. Exiting NeuroShell.", style="yellow")
                    return 0
                except EOFError:
                    self._print("Input closed. Exiting NeuroShell.", style="yellow")
                    return 0

                self.handle_input(raw)
            return 0
        except EOFError:
            self._print("Input closed. Exiting NeuroShell.", style="yellow")
            return 0
        except KeyboardInterrupt:
            self._print("\nCancelled. Exiting NeuroShell.", style="yellow")
            return 0

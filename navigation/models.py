"""Data models for NeuroShell's unified interactive Home Menu and navigation layer."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ActionKind(str, Enum):
    """Supported menu item action types routed through existing subsystems."""

    COMMAND = "command"                # Fixed CLI command routed via detect_intent / COMMAND_REGISTRY
    PROMPT_COMMAND = "prompt_command"  # Prompts user for parameters, formats CLI command
    TOOL = "tool"                      # Executes registered ToolRegistry tool directly
    SUBMENU = "submenu"                # Navigates into a child submenu
    MIC = "mic"                        # Deliberate single-turn microphone capture -> auto-submit
    SHOW_TOOLS = "show_tools"          # Dynamic listing of all registered ToolRegistry tools
    SHOW_AI_INFO = "show_ai_info"      # Secret-free AI/model configuration overview
    SHOW_LEGACY_MEM = "show_legacy_mem"  # Read-only legacy command_memory.json summary
    SHOW_VERSION = "show_version"      # Runtime/version info
    SCAN_SECRETS = "scan_secrets"      # Read-only staged Gitleaks scan via agent.security_scanner
    RAW_COMMAND = "raw_command"        # Prompts for any raw existing CLI command
    ASK_AI = "ask_ai"                  # Prompts for general AI question/prompt
    ASK_OS_COMMAND = "ask_os_command"  # Prompts for NL OS command proposal (default-deny JSON plan)
    NAV_HOME = "nav_home"
    NAV_BACK = "nav_back"
    NAV_EXIT = "nav_exit"


@dataclass(frozen=True)
class InputField:
    """Interactive parameter prompt specification for PROMPT_COMMAND / TOOL items."""

    name: str
    prompt: str
    required: bool = True
    default: str = ""
    flag_prefix: str = ""  # Optional CLI flag e.g. "--dest "
    quote: bool = False    # Quote value if it contains whitespace
    as_type: str = "str"   # "str" | "int" | "float" | "bool"


@dataclass(frozen=True)
class MenuItem:
    """Single numbered entry within a category or submenu."""

    key: str
    item_id: str
    label: str
    description: str
    kind: ActionKind
    target: str
    prompts: tuple[InputField, ...] = ()
    tool_names: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    approval_note: str = ""
    status_key: str = ""  # Links to runtime availability check key (e.g. "cloud_ai", "local_ai", "git", "gitleaks", "voice_terminal")
    optional_note: str = ""


@dataclass(frozen=True)
class MenuCategory:
    """Top-level Home Menu category or nested submenu."""

    category_id: str
    title: str
    description: str
    items: tuple[MenuItem, ...]
    number: str = ""
    parent_id: str = "home"
    keywords: tuple[str, ...] = ()
    status_key: str = ""


@dataclass(frozen=True)
class CapabilityStatus:
    """Read-only availability badge information discovered without side effects."""

    key: str
    status: str  # AVAILABLE | UNAVAILABLE | NOT_CONFIGURED | DISABLED | TEXT_ONLY | ERROR | ...
    summary: str = ""


@dataclass
class NavigationState:
    """Pure navigation state isolated from conversation memory and project memory."""

    current_menu: str = "home"
    menu_stack: list[str] = field(default_factory=list)
    last_operation: str = ""
    last_category: str = "home"
    voice_active: bool = False
    pending_prompt: str = ""
    cancelled: bool = False
    running: bool = True
    shown_home_once: bool = False
    last_execution_ok: bool | None = None

    def navigate_to(self, menu_id: str) -> None:
        if menu_id == "home":
            self.current_menu = "home"
            self.menu_stack.clear()
            self.last_category = "home"
            return
        if menu_id == self.current_menu:
            return
        self.menu_stack.append(self.current_menu)
        self.current_menu = menu_id
        self.last_category = menu_id

    def go_back(self) -> str:
        if self.menu_stack:
            self.current_menu = self.menu_stack.pop()
        else:
            self.current_menu = "home"
        self.last_category = self.current_menu
        return self.current_menu

    def go_home(self) -> str:
        self.current_menu = "home"
        self.menu_stack.clear()
        self.last_category = "home"
        return self.current_menu


@dataclass(frozen=True)
class InterpretationResult:
    """Structured outcome of interpreting keyboard, text, or voice input."""

    action_type: str  # empty | number | invalid_number | nav_home | nav_back | nav_exit | mic | menu_item | submenu | command | commands | tool | ambiguous | passthrough
    raw_input: str
    category_id: str = ""
    item_id: str = ""
    command_text: str = ""
    command_sequence: tuple[str, ...] = ()
    tool_name: str = ""
    tool_args: dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    clarification_message: str = ""
    candidates: tuple[tuple[str, str], ...] = ()  # (label, command_or_menu_id)
    reason: str = ""

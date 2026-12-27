"""Unified interactive Home Menu, capability registry, NL interpreter & voice bridge."""

from navigation.catalog import (
    HOME_CATEGORY_ORDER,
    CapabilityEntry,
    build_capability_registry,
    build_menu_tree,
    get_home_categories,
    get_represented_tool_names,
    list_registered_tool_specs_by_category,
    probe_capability_statuses,
    verify_tool_registry_coverage,
)
from navigation.interpreter import (
    format_command_from_inputs,
    format_tool_args_from_inputs,
    interpret_input,
)
from navigation.models import (
    ActionKind,
    CapabilityStatus,
    InputField,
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
from navigation.router import NavigationRouter
from navigation.voice_bridge import run_terminal_voice_turn

__all__ = [
    "ActionKind",
    "CapabilityEntry",
    "CapabilityStatus",
    "HOME_CATEGORY_ORDER",
    "InputField",
    "InterpretationResult",
    "MenuCategory",
    "MenuItem",
    "NavigationRouter",
    "NavigationState",
    "build_capability_registry",
    "build_menu_tree",
    "format_command_from_inputs",
    "format_tool_args_from_inputs",
    "get_home_categories",
    "get_represented_tool_names",
    "interpret_input",
    "list_registered_tool_specs_by_category",
    "probe_capability_statuses",
    "render_category_menu",
    "render_home_menu",
    "render_post_action_bar",
    "run_terminal_voice_turn",
    "verify_tool_registry_coverage",
]

"""Clean terminal menu renderer for NeuroShell's unified interactive Home Menu."""

from __future__ import annotations

import re
from typing import Any

from navigation.catalog import get_home_categories
from navigation.models import CapabilityStatus, MenuCategory


_BAR = "=" * 57
_SEP = "-" * 57


def _format_display_title(title: str) -> str:
    pretty = title.title()
    for acronym in ("AI", "OS", "CLI", "UI", "STT", "TTS", "GPU", "CPU", "RAM"):
        pretty = re.sub(rf"\b{acronym.title()}\b", acronym, pretty)
    return pretty


def _format_status_badge(status_key: str, statuses: dict[str, CapabilityStatus] | None) -> str:
    if not status_key or not statuses:
        return ""
    entry = statuses.get(status_key)
    if entry is None:
        return ""
    if entry.status == "AVAILABLE":
        return ""
    label = entry.status.lower().replace("_", " ")
    return f" [{label}]"


def _emit(console: Any, text: str, *, style: str = "") -> None:
    if hasattr(console, "print"):
        if style:
            console.print(text, markup=False, style=style)
        else:
            console.print(text, markup=False)
    else:
        print(text)


def render_home_menu(
    console: Any,
    *,
    tree: dict[str, MenuCategory] | None = None,
    statuses: dict[str, CapabilityStatus] | None = None,
    include_welcome: bool = True,
) -> str:
    """Render the main NeuroShell Home Menu and return the rendered text."""
    categories = get_home_categories(tree)
    lines: list[str] = [
        _BAR,
        "NEUROSHELL".center(57),
        "Your AI-Powered Terminal".center(57),
        _BAR,
        "",
    ]
    if include_welcome:
        lines.append("Welcome to NeuroShell!")
        lines.append("")
    lines.append("What would you like to do today?")
    lines.append("")
    for cat in categories:
        badge = _format_status_badge(cat.status_key, statuses)
        display_name = _format_display_title(cat.title)
        lines.append(f"  [{cat.number:>2}] {display_name}{badge}")
    lines.extend(
        [
            "",
            _SEP,
            "  Enter a number or describe what you want to do.",
            "",
            "  Examples:",
            "  - Analyze my project",
            "  - Show CPU and GPU usage",
            "  - Find duplicate files",
            "  - Search my conversation history",
            "  - Open voice assistant",
            "",
            "  [M] Speak using microphone | [H] Home | [0] Exit",
            _BAR,
        ]
    )
    rendered = "\n".join(lines)
    _emit(console, rendered, style="cyan")
    return rendered


def render_category_menu(
    console: Any,
    category: MenuCategory,
    *,
    statuses: dict[str, CapabilityStatus] | None = None,
) -> str:
    """Render a category or nested submenu without repeating the Home welcome banner."""
    lines: list[str] = [
        _BAR,
        category.title.center(57),
        _BAR,
    ]
    if category.description:
        lines.append(category.description)
        lines.append("")
    for item in category.items:
        badge = _format_status_badge(item.status_key, statuses)
        notes: list[str] = []
        if item.approval_note:
            notes.append(item.approval_note)
        if item.optional_note:
            notes.append(item.optional_note)
        note_str = f" ({'; '.join(notes)})" if notes else ""
        lines.append(f"  [{item.key:>2}] {item.label}{badge}{note_str}")
        if item.description:
            lines.append(f"       {item.description}")
    lines.extend(
        [
            "",
            _SEP,
            "  Enter a number or type what you want to do.",
            "  [M] Speak using microphone | [B] Back | [H] Home | [0] Exit",
            _BAR,
        ]
    )
    rendered = "\n".join(lines)
    _emit(console, rendered, style="cyan")
    return rendered


def render_post_action_bar(
    console: Any,
    category: MenuCategory | None,
) -> str:
    """Render compact navigation options after an operation completes."""
    if category is not None:
        cat_label = _format_display_title(category.title)
        lines = [
            "",
            _SEP,
            f"  [1] Back to {cat_label} Menu  |  [M] Speak  |  [H] Home  |  [0] Exit",
            "  (Or type another command / natural-language request directly.)",
            _SEP,
        ]
    else:
        lines = [
            "",
            _SEP,
            "  [M] Speak  |  [H] Home Menu  |  [0] Exit",
            "  (Or enter a menu number / natural-language request.)",
            _SEP,
        ]
    rendered = "\n".join(lines)
    _emit(console, rendered, style="dim")
    return rendered

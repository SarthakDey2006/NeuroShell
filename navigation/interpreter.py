"""Input interpreter uniting numbered menu selection, navigation shortcuts, CLI commands & NL routing."""

from __future__ import annotations

import re
from typing import Any

from core.intent_detector import detect_intent
from navigation.catalog import HOME_CATEGORY_ORDER, build_menu_tree
from navigation.models import InterpretationResult, MenuCategory, MenuItem


_EXIT_PHRASES = frozenset(
    {
        "0",
        "exit",
        "quit",
        "exit neuroshell",
        "quit neuroshell",
        "close neuroshell",
        "goodbye",
        "bye",
    }
)

_HOME_PHRASES = frozenset(
    {
        "h",
        "home",
        "home menu",
        "main menu",
        "return home",
        "return to home",
        "return to home menu",
        "go home",
        "go to home",
        "go to home menu",
        "back to home",
        "back to home menu",
        "show home",
        "show home menu",
    }
)

_BACK_PHRASES = frozenset(
    {
        "b",
        "back",
        "go back",
        "previous",
        "previous menu",
        "return back",
        "return to previous menu",
        "go to previous menu",
    }
)

_MIC_PHRASES = frozenset(
    {
        "m",
        "mic",
        "microphone",
        "speak",
        "listen",
        "voice input",
        "speak command",
        "speak using microphone",
        "activate microphone",
        "use microphone",
        "start microphone",
        "turn on microphone",
        "open microphone",
    }
)

# Built-in intents handled directly by main.COMMAND_REGISTRY (exact CLI syntax).
_EXPLICIT_CLI_INTENTS = frozenset(
    {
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
    }
)

# Phrases that are too vague on their own and should prompt clarification instead of guessing.
_AMBIGUOUS_SINGLE_WORDS: dict[str, tuple[tuple[str, str], ...]] = {
    "analyze": (
        ("Analyze Project (AI Report)", "project"),
        ("Project Architecture Summary", "project architecture"),
        ("System Health Analysis", "system health"),
    ),
    "check": (
        ("Check System Health", "system health"),
        ("Check Git Status", "git"),
        ("Run Diagnostics (doctor)", "doctor"),
    ),
    "clean": (
        ("Clean Disposable Project Folders (typed DELETE)", "clean project"),
        ("Clean Duplicate Files (typed DELETE)", "duplicates clean"),
        ("Preview Cleanup Candidates (read-only)", "files"),
    ),
    "cleanup": (
        ("Preview Cleanup Candidates (read-only)", "files"),
        ("Clean Disposable Project Folders (typed DELETE)", "clean project"),
        ("Clean Duplicate Files (typed DELETE)", "duplicates clean"),
    ),
    "search": (
        ("Search Conversation & Memory History", "memory"),
        ("Semantic Code Search", "project"),
        ("Search OS Packages", "downloads_packages"),
    ),
    "status": (
        ("System Health Overview", "system overview"),
        ("Git Working Tree Status", "git"),
        ("Run Diagnostics (doctor)", "doctor"),
    ),
    "show": (
        ("System Overview", "system overview"),
        ("Browse All Registered Tools", "additional"),
        ("Memory Status", "memory status"),
    ),
    "open": (
        ("Voice Assistant", "voice"),
        ("Settings & Diagnostics", "settings"),
        ("Additional Features", "additional"),
    ),
}

# Explicit high-precision natural-language rules evaluated in order.
# Each entry: (compiled_regex, action_type, target_value, reason)
_NL_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    # Compound system queries
    (
        re.compile(r"\bcpu\b.*\bgpu\b|\bgpu\b.*\bcpu\b"),
        "commands",
        "system cpu||system gpu",
        "Show CPU and GPU usage",
    ),
    (
        re.compile(r"\bcpu\b.*\b(?:ram|memory)\b|\b(?:ram|memory)\b.*\bcpu\b"),
        "commands",
        "system cpu||system memory",
        "Show CPU and RAM usage",
    ),
    # Voice / Assistant navigation
    (
        re.compile(r"\b(?:open|launch|show|go to)\s+(?:the\s+)?voice\s+(?:panel|ui|interface)\b"),
        "command",
        "voice ui",
        "Launch desktop Voice Panel",
    ),
    (
        re.compile(r"\b(?:open|show|go to)\s+(?:the\s+)?voice\s+assistant\b|^voice\s+assistant$"),
        "submenu",
        "voice",
        "Open Voice Assistant menu",
    ),
    (
        re.compile(r"\b(?:show|check|view|display)\b.*\bvoice\s+status\b|^voice\s+status$"),
        "command",
        "voice status",
        "Show voice assistant status",
    ),
    (
        re.compile(r"\b(?:switch|set|change)\s+(?:stt|voice|speech)\s+mode\s+(?:to\s+)?(auto|cloud|local)\b"),
        "dynamic_voice_mode",
        "",
        "Switch voice STT mode",
    ),
    # Destructive duplicate deletion MUST route to existing preview + typed DELETE handler
    (
        re.compile(r"\b(?:delete|remove|clean(?:\s+up)?)\b.*\bduplicate\s*(?:files?)?\b"),
        "command",
        "duplicates clean",
        "Duplicate cleanup preview (requires typed DELETE)",
    ),
    # Read-only duplicate detection
    (
        re.compile(r"\b(?:find|scan|detect|check|list|show)\b.*\bduplicate\s*(?:files?)?\b|^duplicate\s+files?$"),
        "command",
        "duplicates scan",
        "Find duplicate files",
    ),
    # Project analysis (always goes through existing SEND/LOCAL approval handler)
    (
        re.compile(r"\banalyze\s+(?:my\s+|the\s+|this\s+)?(?:[a-z0-9_.-]+\s+)?project\b.*\b(?:local|locally|offline|ollama)\b"),
        "command",
        "analyze project local",
        "Analyze project locally with Ollama (requires typed LOCAL)",
    ),
    (
        re.compile(r"\banalyze\s+(?:my\s+|the\s+|this\s+)?(?:[a-z0-9_.-]+\s+)?(?:project|codebase|repo|repository)\b"),
        "command",
        "analyze project",
        "Analyze project (requires typed SEND or LOCAL)",
    ),
    # Project intelligence read-only queries
    (
        re.compile(r"\b(?:understand|explain|show|explore)\b.*\b(?:architecture|this\s+code|code\s+structure|project\s+structure)\b"),
        "command",
        "project architecture",
        "Explore project architecture",
    ),
    (
        re.compile(r"\b(?:find|show|check|detect)\b.*\bcircular\s+(?:dependencies|imports)\b"),
        "tool",
        "project_circular_deps",
        "Detect circular dependencies",
    ),
    (
        re.compile(r"\b(?:check|verify)\b.*\bpython\s+dependencies\b"),
        "tool",
        "check_dependencies",
        "Check Python imports and Gitleaks",
    ),
    (
        re.compile(r"\b(?:explore|show|check|list|analyze|search)\b.*\bdependencies\b"),
        "command",
        "project dependencies",
        "Explore project dependencies",
    ),
    (
        re.compile(r"\b(?:find|show|detect|check)\b.*\b(?:unused\s+code|dead\s+code|duplicate\s+code)\b"),
        "command",
        "project find unused",
        "Find candidate unused/duplicate code",
    ),
    (
        re.compile(r"\b(?:index|build\s+index|update\s+index)\b.*\bproject\b"),
        "command",
        "project index",
        "Build/update project index",
    ),
    (
        re.compile(r"\b(?:show|view|see)\b.*\bimport\s+graph\b"),
        "command",
        "project graph",
        "Show module import graph",
    ),
    # System intelligence read-only queries
    (
        re.compile(r"\b(?:check|show|display|what(?:'s| is))\b.*\bgpu\b|^gpu(?:\s+(?:usage|info|stats|status))?$"),
        "command",
        "system gpu",
        "Show GPU info and usage",
    ),
    (
        re.compile(r"\b(?:check|show|display|what(?:'s| is))\b.*\bcpu\b|^cpu(?:\s+(?:usage|info|stats|status))?$"),
        "command",
        "system cpu",
        "Show CPU info and usage",
    ),
    (
        re.compile(r"\b(?:check|show|display|what(?:'s| is))\b.*\b(?:ram|memory\s+usage)\b|^ram(?:\s+(?:usage|info|status))?$"),
        "command",
        "system memory",
        "Show RAM usage",
    ),
    (
        re.compile(r"\b(?:check|show|display|what(?:'s| is))\b.*\bbattery\b|^battery(?:\s+(?:info|status|level|health))?$"),
        "command",
        "system battery",
        "Show battery information",
    ),
    (
        re.compile(r"\b(?:check|show|display|what(?:'s| is))\b.*\b(?:storage|disk\s+space|free\s+space|partitions?)\b|^storage$"),
        "command",
        "system storage",
        "Show storage partitions",
    ),
    (
        re.compile(r"\b(?:check|show|display|what(?:'s| is))\b.*\b(?:temperature|thermals?|cpu\s+temp)\b|^temperatures?$"),
        "command",
        "system temperature",
        "Show temperature sensors",
    ),
    (
        re.compile(r"\b(?:show|list|check|view)\b.*\b(?:running\s+)?processes\b|^processes$"),
        "command",
        "system processes",
        "List running processes",
    ),
    (
        re.compile(r"\b(?:show|list|check|view)\b.*\b(?:os\s+|running\s+)?services\b|^services$"),
        "command",
        "system services",
        "List OS services",
    ),
    (
        re.compile(r"\b(?:show|check|display|view)\b.*\bnetwork(?:\s+(?:info|status|usage|interfaces?))?\b|^network$"),
        "command",
        "system network",
        "Show network interfaces and counters",
    ),
    (
        re.compile(r"\b(?:check|show|display)\b.*\bsystem\s+health\b|^system\s+health$"),
        "command",
        "system health",
        "Run system health analysis",
    ),
    (
        re.compile(r"\b(?:check|show|inspect)\b.*\bmy\s+system\b|^system\s+overview$"),
        "command",
        "system overview",
        "Show system overview",
    ),
    (
        re.compile(r"\b(?:detailed|full)\s+system\s+report\b"),
        "command",
        "system report --detailed",
        "Show detailed system report",
    ),
    # Memory & conversation history
    (
        re.compile(r"\bsearch\b.*\b(?:previous|past|my)?\s*(?:conversations?|conversation\s+history|chat\s+history|memory|memories)\b(?:\s+(?:for|about)\s+(.+))?"),
        "dynamic_memory_search",
        "",
        "Search conversation history and memory",
    ),
    (
        re.compile(r"\b(?:show|view|list)\b.*\b(?:previous|past|my)?\s*(?:conversations?|conversation\s+history|sessions?)\b"),
        "command",
        "memory sessions",
        "List conversation sessions",
    ),
    (
        re.compile(r"\bsemantic\s+search\b"),
        "submenu",
        "memory_semantic",
        "Open Semantic Search & Embeddings menu",
    ),
    # File operations & cleanup
    (
        re.compile(r"\b(?:scan|check|find)\b.*\blargest\s+files\b"),
        "command",
        "scan disk .",
        "Scan disk for largest files",
    ),
    (
        re.compile(r"\b(?:clean|cleanup)\s+(?:my\s+|the\s+|this\s+)?project\b"),
        "command",
        "clean project",
        "Clean disposable folders (requires typed DELETE)",
    ),
    (
        re.compile(r"\borganize\s+(?:my\s+|the\s+|this\s+)?project\b"),
        "command",
        "organize project",
        "Show project organization suggestions",
    ),
    (
        re.compile(r"\boptimize\s+(?:my\s+|the\s+|this\s+)?project\b"),
        "command",
        "optimize project",
        "Run optimization plan preview",
    ),
    # Downloads, archives, packages
    (
        re.compile(r"\bdownload\s+a?\s*file\b|\bopen\s+downloads?\b"),
        "submenu",
        "downloads_files",
        "Open Safe HTTPS Downloads menu",
    ),
    (
        re.compile(r"\b(?:inspect|extract|open)\s+(?:an?\s+)?archive\b"),
        "submenu",
        "downloads_archives",
        "Open Archive Inspector & Extractor menu",
    ),
    (
        re.compile(r"\binstall\s+a?\s*package\b|\bopen\s+package\s+manager\b"),
        "submenu",
        "downloads_packages",
        "Open OS Package Manager menu",
    ),
    # Git & developer tools
    (
        re.compile(r"\b(?:check|show|view)\b.*\bgit\s+status\b|^git\s+status$"),
        "tool",
        "check_git_status",
        "Check Git working tree status",
    ),
    (
        re.compile(r"\b(?:check|show|view|inspect)\b.*\bstaged\s+diff\b"),
        "tool",
        "git_staged_diff",
        "Inspect staged Git diff summary",
    ),
    (
        re.compile(r"\b(?:scan|check)\b.*\bsecrets?\b|\brun\s+gitleaks\b"),
        "menu_item",
        "git:git.gitleaks",
        "Scan staged Git changes for secrets (Gitleaks)",
    ),
    (
        re.compile(r"\b(?:detect|list|show)\b.*\b(?:validation|test)\s+tools?\b"),
        "tool",
        "code_detect_tests",
        "Detect supported validation/test tools",
    ),
    # Settings, diagnostics, additional tools
    (
        re.compile(r"\b(?:run|open|show)\s+(?:system\s+)?diagnostics\b"),
        "command",
        "doctor",
        "Run offline diagnostics (doctor)",
    ),
    (
        re.compile(r"\b(?:open|show|go to)\s+(?:the\s+)?settings(?:\s+(?:and|&)\s+diagnostics)?\b|^settings$|^diagnostics$"),
        "submenu",
        "settings",
        "Open Settings & Diagnostics menu",
    ),
    (
        re.compile(r"\b(?:show|view|open|list)\b.*\b(?:other\s+(?:available\s+)?tools|more\s+tools|additional\s+features|all\s+(?:registered\s+)?tools)\b|^more\s+tools$|^additional\s+features$"),
        "submenu",
        "additional",
        "Open Additional Features menu",
    ),
    # Category navigation phrases
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?ai\s+assistant$"),
        "submenu",
        "ai",
        "Open AI Assistant menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?system\s+intelligence$"),
        "submenu",
        "system",
        "Open System Intelligence menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?project\s+intelligence$"),
        "submenu",
        "project",
        "Open Project Intelligence menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?software\s+engineering$"),
        "submenu",
        "engineering",
        "Open Software Engineering menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?agentic\s+ai(?:\s*(?:&|and)\s*workflows)?$|^workflows$"),
        "submenu",
        "agent",
        "Open Agentic AI & Workflows menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?file\s+management(?:\s*(?:&|and)\s*utilities)?$"),
        "submenu",
        "files",
        "Open File Management & Utilities menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?downloads(?:\s*(?:&|and)\s*installation)?$"),
        "submenu",
        "downloads",
        "Open Downloads & Installation menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?memory(?:\s*(?:&|and)\s*history)?$"),
        "submenu",
        "memory",
        "Open Memory & History menu",
    ),
    (
        re.compile(r"^(?:open\s+|show\s+|go\s+to\s+)?(?:the\s+)?git(?:\s*(?:&|and)\s*development)?\s+tools?$|^git\s+tools$"),
        "submenu",
        "git",
        "Open Git & Development Tools menu",
    ),
)


def _normalize(text: str) -> str:
    cleaned = re.sub(r"[\r\n\t]+", " ", text or "").strip()
    cleaned = re.sub(r"[.!?,;:]+$", "", cleaned).strip()
    return re.sub(r"\s+", " ", cleaned.casefold())


def _lookup_numbered_option(
    num_str: str,
    current_menu: str,
    tree: dict[str, MenuCategory],
) -> InterpretationResult:
    if current_menu == "home":
        for cid in HOME_CATEGORY_ORDER:
            cat = tree.get(cid)
            if cat and cat.number == num_str:
                return InterpretationResult(
                    action_type="submenu",
                    raw_input=num_str,
                    category_id=cid,
                    reason=f"Open {cat.title}",
                )
        max_num = len(HOME_CATEGORY_ORDER)
        return InterpretationResult(
            action_type="invalid_number",
            raw_input=num_str,
            reason=f"Invalid selection '{num_str}'. Enter 1-{max_num}, M for microphone, or 0 to exit.",
        )

    cat = tree.get(current_menu)
    if cat is None:
        return InterpretationResult(
            action_type="invalid_number",
            raw_input=num_str,
            reason=f"Unknown menu '{current_menu}'. Returning Home.",
        )
    for item in cat.items:
        if item.key == num_str:
            return InterpretationResult(
                action_type="menu_item",
                raw_input=num_str,
                category_id=cat.category_id,
                item_id=item.item_id,
                reason=item.label,
            )
    return InterpretationResult(
        action_type="invalid_number",
        raw_input=num_str,
        category_id=current_menu,
        reason=(
            f"Invalid selection '{num_str}' for {cat.title}. "
            f"Enter 1-{len(cat.items)}, B to go back, H for Home, M for microphone, or 0 to exit."
        ),
    )


def _match_submenu_keywords(norm: str, cat: MenuCategory) -> MenuItem | None:
    """Match an exact or high-specificity item keyword inside the active submenu."""
    matches: list[tuple[int, MenuItem]] = []
    for item in cat.items:
        for kw in item.keywords:
            kw_norm = _normalize(kw)
            if not kw_norm:
                continue
            if norm == kw_norm:
                return item
            if len(kw_norm) >= 6 and kw_norm in norm:
                matches.append((len(kw_norm), item))
    if not matches:
        return None
    matches.sort(key=lambda pair: pair[0], reverse=True)
    # Only return unambiguously longest match.
    if len(matches) == 1 or matches[0][0] > matches[1][0]:
        return matches[0][1]
    return None


def interpret_input(
    raw_input: str,
    *,
    current_menu: str = "home",
    tree: dict[str, MenuCategory] | None = None,
) -> InterpretationResult:
    """Interpret keyboard, CLI, natural-language, or voice transcript input safely."""
    menu_tree = tree if tree is not None else build_menu_tree()
    original = (raw_input or "").strip()
    if not original:
        return InterpretationResult(action_type="empty", raw_input=original)

    norm = _normalize(original)
    if not norm:
        return InterpretationResult(action_type="empty", raw_input=original)

    # 1. Explicit navigation & exit commands (keyboard shortcuts and natural language)
    if norm in _EXIT_PHRASES:
        return InterpretationResult(action_type="nav_exit", raw_input=original, reason="Exit NeuroShell")
    if norm in _HOME_PHRASES:
        return InterpretationResult(action_type="nav_home", raw_input=original, reason="Return to Home Menu")
    if norm in _BACK_PHRASES:
        return InterpretationResult(action_type="nav_back", raw_input=original, reason="Return to previous menu")
    if norm in _MIC_PHRASES:
        return InterpretationResult(action_type="mic", raw_input=original, reason="Activate microphone")

    # 2. Pure integer menu selection
    if re.fullmatch(r"\d+", original):
        return _lookup_numbered_option(str(int(original)), current_menu, menu_tree)

    # 3. Direct existing NeuroShell CLI commands (preserve 100% backward compatibility)
    # Check before NL rules so e.g. `system gpu`, `memory search foo`, `doctor --json`, `voice status`
    # go straight to the existing handler verbatim with all user flags intact.
    direct_intent = detect_intent(original)
    if direct_intent in _EXPLICIT_CLI_INTENTS:
        # Handle natural-language phrasings that overlap detect_intent() regexes so they
        # don't treat English words ("files.", "a file.") as paths or fall into help text.
        if direct_intent == "find_duplicates":
            # Preserve explicit CLI commands ('duplicates scan ...', 'duplicates clean ...')
            # verbatim so target paths and flags (--keep, --min-size, etc.) are never stripped
            # or accidentally turned into deletion commands (e.g. path containing 'clean').
            if re.match(r"^duplicates?\s+(?:scan|clean)\b", norm):
                return InterpretationResult(
                    action_type="command",
                    raw_input=original,
                    command_text=original,
                    reason="Route to existing 'find_duplicates' command handler",
                )
            if re.fullmatch(
                r"(?:delete|remove|clean(?:\s+up)?)\s+(?:my\s+|the\s+|these\s+)?duplicate(?:\s+files?)?",
                norm,
            ):
                return InterpretationResult(
                    action_type="command",
                    raw_input=original,
                    command_text="duplicates clean",
                    reason="Duplicate cleanup preview (requires typed DELETE)",
                )
            if re.fullmatch(
                r"(?:find|scan|detect|check|list|show)\s+(?:my\s+|the\s+)?duplicate\s+files?",
                norm,
            ) or norm in {
                "duplicate files",
                "duplicates",
                "duplicate",
            }:
                return InterpretationResult(
                    action_type="command",
                    raw_input=original,
                    command_text="duplicates scan",
                    reason="Find duplicate files",
                )
        if direct_intent == "downloads" and re.fullmatch(r"downloads?(?:\s+a?\s*file|\s+(?:and|&)\s+installation)?", norm):
            target = "downloads" if "installation" in norm or norm in {"downloads", "download"} else "downloads_files"
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id=target,
                reason="Open Downloads menu",
            )
        if direct_intent == "archives" and re.fullmatch(r"archives?", norm):
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id="downloads_archives",
                reason="Open Archive Inspector & Extractor menu",
            )
        if direct_intent == "install" and re.fullmatch(r"install\s+a?\s*package", norm):
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id="downloads_packages",
                reason="Open OS Package Manager menu",
            )
        if direct_intent == "voice" and re.fullmatch(r"voice\s+assistant", norm):
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id="voice",
                reason="Open Voice Assistant menu",
            )
        if direct_intent == "system_intel" and re.fullmatch(r"system\s+intelligence", norm):
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id="system",
                reason="Open System Intelligence menu",
            )
        if direct_intent == "project_intel" and re.fullmatch(r"project\s+intelligence", norm):
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id="project",
                reason="Open Project Intelligence menu",
            )
        if direct_intent == "memory" and re.fullmatch(r"memory\s+(?:and|&)\s+history", norm):
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id="memory",
                reason="Open Memory & History menu",
            )
        return InterpretationResult(
            action_type="command",
            raw_input=original,
            command_text=original,
            reason=f"Route to existing '{direct_intent}' command handler",
        )

    # 4. Ambiguous single-word requests ask for clarification instead of guessing
    if norm in _AMBIGUOUS_SINGLE_WORDS:
        cands = _AMBIGUOUS_SINGLE_WORDS[norm]
        lines = [f"Your request '{original}' could mean several things. Did you mean:"]
        for idx, (label, _target) in enumerate(cands, start=1):
            lines.append(f"  [{idx}] {label}")
        lines.append("Please type a more specific request or choose a menu option.")
        return InterpretationResult(
            action_type="ambiguous",
            raw_input=original,
            confidence=0.3,
            clarification_message="\n".join(lines),
            candidates=cands,
            reason="Ambiguous request requires clarification",
        )

    # 5. High-precision natural-language rules (evaluated BEFORE fuzzy submenu keyword
    # matching so e.g. "delete these duplicate files" inside Files routes to duplicates clean
    # and "show cpu and gpu usage" inside System runs BOTH cpu and gpu).
    for pattern, kind, target, reason in _NL_RULES:
        m = pattern.search(norm)
        if not m:
            continue
        if kind == "dynamic_voice_mode":
            mode = m.group(1).casefold()
            return InterpretationResult(
                action_type="command",
                raw_input=original,
                command_text=f"voice mode {mode}",
                reason=f"Switch voice STT mode to {mode.upper()}",
            )
        if kind == "dynamic_memory_search":
            query = (m.group(1) or "").strip() if m.lastindex else ""
            if query:
                return InterpretationResult(
                    action_type="command",
                    raw_input=original,
                    command_text=f"memory search {query}",
                    reason=f"Search memory for '{query}'",
                )
            return InterpretationResult(
                action_type="menu_item",
                raw_input=original,
                category_id="memory",
                item_id="mem.search",
                reason="Search conversations and memory",
            )
        if kind == "commands":
            seq = tuple(part.strip() for part in target.split("||") if part.strip())
            return InterpretationResult(
                action_type="commands",
                raw_input=original,
                command_sequence=seq,
                reason=reason,
            )
        if kind == "command":
            return InterpretationResult(
                action_type="command",
                raw_input=original,
                command_text=target,
                reason=reason,
            )
        if kind == "tool":
            return InterpretationResult(
                action_type="tool",
                raw_input=original,
                tool_name=target,
                reason=reason,
            )
        if kind == "submenu":
            return InterpretationResult(
                action_type="submenu",
                raw_input=original,
                category_id=target,
                reason=reason,
            )
        if kind == "menu_item":
            cat_id, item_id = target.split(":", 1)
            return InterpretationResult(
                action_type="menu_item",
                raw_input=original,
                category_id=cat_id,
                item_id=item_id,
                reason=reason,
            )

    # 6. Active submenu keyword match (exact/unambiguous fallback)
    if current_menu != "home" and current_menu in menu_tree:
        sub_match = _match_submenu_keywords(norm, menu_tree[current_menu])
        if sub_match is not None:
            return InterpretationResult(
                action_type="menu_item",
                raw_input=original,
                category_id=current_menu,
                item_id=sub_match.item_id,
                reason=sub_match.label,
            )

    # 7. Fall through to NeuroShell's existing AI router / command proposal pipeline
    return InterpretationResult(
        action_type="passthrough",
        raw_input=original,
        command_text=original,
        reason="Pass through to existing intent/AI handler",
    )


def format_tool_args_from_inputs(item: MenuItem, values: dict[str, Any]) -> dict[str, Any]:
    """Convert prompted string values into typed ToolRegistry argument dict."""
    args: dict[str, Any] = {}
    for field_spec in item.prompts:
        raw = str(values.get(field_spec.name, "")).strip()
        if not raw:
            continue
        if field_spec.as_type == "int":
            args[field_spec.name] = int(raw)
        elif field_spec.as_type == "float":
            args[field_spec.name] = float(raw)
        elif field_spec.as_type == "bool":
            args[field_spec.name] = raw.casefold() in {"1", "true", "yes", "on"}
        else:
            args[field_spec.name] = raw
    return args


def format_command_from_inputs(item: MenuItem, values: dict[str, str]) -> str:
    """Format a MenuItem command template cleanly without leaving stray whitespace."""
    rendered_tokens: dict[str, str] = {}
    for field_spec in item.prompts:
        raw = (values.get(field_spec.name, "") or "").strip()
        if not raw and field_spec.default:
            raw = field_spec.default
        if not raw:
            rendered_tokens[field_spec.name] = ""
            continue
        if field_spec.quote and any(ch.isspace() for ch in raw) and not (
            len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {'"', "'"}
        ):
            raw_fmt = f'"{raw}"'
        else:
            raw_fmt = raw
        rendered_tokens[field_spec.name] = f"{field_spec.flag_prefix}{raw_fmt}"

    command = item.target.format(**rendered_tokens)
    return re.sub(r"\s+", " ", command).strip()

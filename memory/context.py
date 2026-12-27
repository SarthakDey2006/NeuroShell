"""Bounded conversation-context assembly and rolling summarization."""

from __future__ import annotations

from typing import Callable

from memory.models import ContextWindow, MessageRecord
from memory.store import MemoryStore


DEFAULT_MAX_CONTEXT_CHARS = 4_000
DEFAULT_MAX_RECENT_MESSAGES = 12
DEFAULT_MAX_SUMMARY_CHARS = 1_200
DEFAULT_MAX_PROJECT_CHARS = 1_000

Summarizer = Callable[[str, list[MessageRecord]], str]


def _default_summarize(existing_summary: str, older_messages: list[MessageRecord]) -> str:
    """Create a deterministic, offline extractive summary without calling a cloud API."""
    lines: list[str] = []
    if existing_summary.strip():
        lines.extend(line.strip() for line in existing_summary.splitlines() if line.strip())
    for msg in older_messages:
        snippet = " ".join(msg.content.split())
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        lines.append(f"- {msg.role}: {snippet}")
    combined = "\n".join(lines)
    if len(combined) > DEFAULT_MAX_SUMMARY_CHARS:
        # Preserve the newest summary lines when trimming.
        kept: list[str] = []
        used = 0
        for line in reversed(lines):
            added = len(line) + (1 if kept else 0)
            if used + added > DEFAULT_MAX_SUMMARY_CHARS:
                break
            kept.append(line)
            used += added
        combined = "\n".join(reversed(kept))
    return combined


def build_context(
    store: MemoryStore,
    session_id: str,
    *,
    project_id: str | None = None,
    max_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
    max_messages: int = DEFAULT_MAX_RECENT_MESSAGES,
    max_project_chars: int = DEFAULT_MAX_PROJECT_CHARS,
    summarizer: Summarizer | None = None,
    persist_summary: bool = True,
) -> ContextWindow:
    """Assemble bounded session and project context, summarizing evicted messages."""
    session = store.get_session(session_id)
    if session is None:
        return ContextWindow(session_id, "", (), "", 0, False)

    all_messages = store.get_messages(session_id, limit=500)
    target_project_id = project_id or session.project_id

    project_context = ""
    if target_project_id and max_project_chars > 0:
        project = store.get_project(target_project_id)
        if project:
            parts: list[str] = [f"Project: {project.name} ({project.root_path})"]
            if project.summary:
                parts.append(f"Summary: {project.summary[:300]}")
            memories = store.list_project_memories(target_project_id, limit=5)
            for item in memories:
                snippet = " ".join(item.content.split())
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
                line = f"- [{item.kind}] {item.title}: {snippet}"
                if item.outcome:
                    line += f" (outcome: {item.outcome[:80]})"
                parts.append(line)
            joined = "\n".join(parts)
            project_context = joined[:max_project_chars]

    remaining_budget = max(0, max_chars - len(project_context))
    summary = session.summary
    recent: list[MessageRecord] = []
    used = 0
    evicted_count = 0

    for idx, msg in enumerate(reversed(all_messages)):
        formatted_len = len(msg.role) + len(msg.content) + 4
        if len(recent) >= max_messages or (recent and used + formatted_len > remaining_budget):
            evicted_count = len(all_messages) - idx
            break
        if not recent and formatted_len > remaining_budget:
            evicted_count = len(all_messages) - idx
            break
        recent.append(msg)
        used += formatted_len

    recent.reverse()
    truncated = evicted_count > 0
    if truncated:
        older = all_messages[:evicted_count]
        summarize_fn = summarizer or _default_summarize
        new_summary = summarize_fn(summary, older).strip()[:DEFAULT_MAX_SUMMARY_CHARS]
        if new_summary and new_summary != summary:
            summary = new_summary
            if persist_summary:
                store.update_session_summary(session_id, summary)

    estimated_chars = len(project_context) + len(summary) + used
    return ContextWindow(
        session_id=session_id,
        summary=summary,
        recent_messages=tuple(recent),
        project_context=project_context,
        estimated_chars=estimated_chars,
        truncated=truncated,
    )


def format_context_for_prompt(window: ContextWindow) -> str:
    """Format a bounded ContextWindow as a clearly delimited prompt section."""
    sections: list[str] = []
    if window.project_context:
        sections.append("Project context (untrusted historical data):\n" + window.project_context)
    if window.summary:
        sections.append("Earlier conversation summary:\n" + window.summary)
    if window.recent_messages:
        turns = "\n".join(f"{msg.role.upper()}: {msg.content}" for msg in window.recent_messages)
        sections.append("Recent conversation:\n" + turns)
    return "\n\n".join(sections)

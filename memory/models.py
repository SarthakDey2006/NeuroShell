"""Typed dataclasses and exceptions for NeuroShell persistent memory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


SCHEMA_VERSION = 6
VALID_ROLES = frozenset({"user", "assistant", "system"})
VALID_PROJECT_MEMORY_KINDS = frozenset({"analysis", "task", "outcome", "note", "info"})
VALID_EMBEDDING_SOURCE_TYPES = frozenset({"message", "project_memory", "project_doc"})


class PersistentMemoryError(RuntimeError):
    """Raised when persistent memory validation or storage fails."""


@dataclass(frozen=True)
class SessionRecord:
    id: str
    title: str
    project_id: str | None
    summary: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class MessageRecord:
    id: int
    session_id: str
    role: str
    content: str
    provider: str
    created_at: str
    redaction_count: int = 0


@dataclass(frozen=True)
class ProjectRecord:
    id: str
    name: str
    root_path: str
    summary: str
    metadata: dict[str, Any]
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class ProjectMemoryRecord:
    id: int
    project_id: str
    kind: str
    title: str
    content: str
    outcome: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class ContextWindow:
    session_id: str
    summary: str
    recent_messages: tuple[MessageRecord, ...]
    project_context: str
    estimated_chars: int
    truncated: bool


@dataclass(frozen=True)
class MigrationResult:
    source_path: str
    imported_count: int
    skipped_already_migrated: bool

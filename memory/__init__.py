"""NeuroShell persistent memory, conversation history, and project context."""

from memory.context import (
    DEFAULT_MAX_CONTEXT_CHARS,
    DEFAULT_MAX_RECENT_MESSAGES,
    build_context,
    format_context_for_prompt,
)
from memory.manager import MemoryManager
from memory.models import (
    ContextWindow,
    MessageRecord,
    MigrationResult,
    PersistentMemoryError,
    ProjectMemoryRecord,
    ProjectRecord,
    SCHEMA_VERSION,
    SessionRecord,
)
from memory.store import DEFAULT_DB_PATH, MemoryStore

__all__ = [
    "ContextWindow",
    "DEFAULT_DB_PATH",
    "DEFAULT_MAX_CONTEXT_CHARS",
    "DEFAULT_MAX_RECENT_MESSAGES",
    "MemoryManager",
    "MemoryStore",
    "MessageRecord",
    "MigrationResult",
    "PersistentMemoryError",
    "ProjectMemoryRecord",
    "ProjectRecord",
    "SCHEMA_VERSION",
    "SessionRecord",
    "build_context",
    "format_context_for_prompt",
]

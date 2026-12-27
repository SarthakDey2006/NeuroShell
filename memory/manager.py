"""High-level facade for persistent memory, migration, export, and controls."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from core.memory_engine import MEMORY_FILE as LEGACY_MEMORY_FILE
from core.security_validator import is_credential_path
from memory.context import (
    DEFAULT_MAX_CONTEXT_CHARS,
    DEFAULT_MAX_RECENT_MESSAGES,
    Summarizer,
    build_context,
    format_context_for_prompt,
)
from memory.models import (
    ContextWindow,
    MessageRecord,
    MigrationResult,
    PersistentMemoryError,
    ProjectMemoryRecord,
    ProjectRecord,
    SessionRecord,
)
from memory.store import DEFAULT_DB_PATH, MemoryStore


_PREF_ENABLED = "memory_enabled"
_PREF_ACTIVE_SESSION = "active_session_id"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate keys")
        result[key] = value
    return result


class MemoryManager:
    """Coordinates persistent sessions, project memories, preferences, and legacy migration."""

    def __init__(self, db_path: str | os.PathLike[str] = DEFAULT_DB_PATH) -> None:
        self.store = MemoryStore(db_path)

    # --- Enable/Disable ---

    def is_enabled(self) -> bool:
        value = self.store.get_preference(_PREF_ENABLED, True)
        return bool(value)

    def set_enabled(self, enabled: bool) -> None:
        self.store.set_preference(_PREF_ENABLED, bool(enabled))

    # --- Sessions & Conversations ---

    def create_session(
        self,
        title: str = "New Session",
        *,
        project_root: str | os.PathLike[str] | None = None,
        activate: bool = True,
    ) -> SessionRecord:
        project_id: str | None = None
        if project_root is not None:
            project_id = self.store.upsert_project(project_root).id
        session = self.store.create_session(title, project_id=project_id)
        if activate:
            self.store.set_preference(_PREF_ACTIVE_SESSION, session.id)
        return session

    def get_active_session(
        self,
        *,
        create_if_missing: bool = True,
        project_root: str | os.PathLike[str] | None = None,
    ) -> SessionRecord | None:
        active_id = self.store.get_preference(_PREF_ACTIVE_SESSION)
        if isinstance(active_id, str) and active_id:
            existing = self.store.get_session(active_id)
            if existing is not None:
                return existing
        sessions = self.store.list_sessions(limit=1)
        if sessions:
            self.store.set_preference(_PREF_ACTIVE_SESSION, sessions[0].id)
            return sessions[0]
        if not create_if_missing:
            return None
        return self.create_session("Default Session", project_root=project_root, activate=True)

    def use_session(self, session_id: str) -> SessionRecord:
        session = self.store.get_session(session_id)
        if session is None:
            raise PersistentMemoryError(f"Session {session_id!r} was not found.")
        self.store.set_preference(_PREF_ACTIVE_SESSION, session.id)
        return session

    def list_sessions(self, *, project_root: str | os.PathLike[str] | None = None, limit: int = 50) -> list[SessionRecord]:
        project_id: str | None = None
        if project_root is not None:
            project = self.store.get_project_by_root(project_root)
            if project is None:
                return []
            project_id = project.id
        return self.store.list_sessions(project_id=project_id, limit=limit)

    def record_message(
        self,
        role: str,
        content: str,
        *,
        session_id: str | None = None,
        provider: str = "",
        project_root: str | os.PathLike[str] | None = None,
    ) -> MessageRecord | None:
        if not self.is_enabled():
            return None
        if session_id is None:
            session = self.get_active_session(create_if_missing=True, project_root=project_root)
            assert session is not None
            target_id = session.id
        else:
            target_id = session_id
        return self.store.add_message(target_id, role, content, provider=provider)

    def get_history(self, session_id: str | None = None, *, limit: int = 50) -> list[MessageRecord]:
        if session_id is None:
            session = self.get_active_session(create_if_missing=False)
            if session is None:
                return []
            session_id = session.id
        return self.store.get_messages(session_id, limit=limit)

    def delete_message(self, message_id: int) -> bool:
        return self.store.delete_message(message_id)

    def delete_session(self, session_id: str) -> bool:
        deleted = self.store.delete_session(session_id)
        if deleted and self.store.get_preference(_PREF_ACTIVE_SESSION) == session_id:
            self.store.delete_preference(_PREF_ACTIVE_SESSION)
        return deleted

    def clear_session(self, session_id: str | None = None) -> int:
        if session_id is None:
            session = self.get_active_session(create_if_missing=False)
            if session is None:
                return 0
            session_id = session.id
        return self.store.clear_session_messages(session_id)

    def clear_all_conversations(self) -> int:
        count = self.store.clear_all_conversations()
        self.store.delete_preference(_PREF_ACTIVE_SESSION)
        return count

    # --- Context ---

    def get_context_window(
        self,
        *,
        session_id: str | None = None,
        project_root: str | os.PathLike[str] | None = None,
        max_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        max_messages: int = DEFAULT_MAX_RECENT_MESSAGES,
        summarizer: Summarizer | None = None,
    ) -> ContextWindow | None:
        if not self.is_enabled():
            return None
        if session_id is None:
            session = self.get_active_session(create_if_missing=False)
            if session is None:
                return None
            session_id = session.id
        project_id: str | None = None
        if project_root is not None:
            project = self.store.get_project_by_root(project_root)
            if project is not None:
                project_id = project.id
        return build_context(
            self.store,
            session_id,
            project_id=project_id,
            max_chars=max_chars,
            max_messages=max_messages,
            summarizer=summarizer,
        )

    def get_prompt_context(
        self,
        *,
        session_id: str | None = None,
        project_root: str | os.PathLike[str] | None = None,
        max_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        max_messages: int = DEFAULT_MAX_RECENT_MESSAGES,
        summarizer: Summarizer | None = None,
    ) -> str:
        window = self.get_context_window(
            session_id=session_id,
            project_root=project_root,
            max_chars=max_chars,
            max_messages=max_messages,
            summarizer=summarizer,
        )
        if window is None:
            return ""
        return format_context_for_prompt(window)

    # --- Project Memory ---

    def register_project(
        self,
        root_path: str | os.PathLike[str],
        *,
        name: str | None = None,
        summary: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ProjectRecord:
        return self.store.upsert_project(root_path, name=name, summary=summary, metadata=metadata)

    def list_projects(self, *, limit: int = 50) -> list[ProjectRecord]:
        return self.store.list_projects(limit=limit)

    def add_project_memory(
        self,
        root_path: str | os.PathLike[str],
        kind: str,
        title: str,
        content: str,
        *,
        outcome: str = "",
    ) -> ProjectMemoryRecord | None:
        if not self.is_enabled():
            return None
        project = self.store.upsert_project(root_path)
        return self.store.add_project_memory(project.id, kind, title, content, outcome=outcome)

    def list_project_memories(
        self,
        *,
        project_id: str | None = None,
        root_path: str | os.PathLike[str] | None = None,
        kind: str | None = None,
        limit: int = 50,
    ) -> list[ProjectMemoryRecord]:
        target_id = project_id
        if target_id is None and root_path is not None:
            project = self.store.get_project_by_root(root_path)
            if project is None:
                return []
            target_id = project.id
        if target_id is None:
            return []
        return self.store.list_project_memories(target_id, kind=kind, limit=limit)

    def edit_project_memory(
        self,
        memory_id: int,
        *,
        title: str | None = None,
        content: str | None = None,
        outcome: str | None = None,
    ) -> ProjectMemoryRecord | None:
        return self.store.update_project_memory(memory_id, title=title, content=content, outcome=outcome)

    def delete_project_memory(self, memory_id: int) -> bool:
        return self.store.delete_project_memory(memory_id)

    # --- Search ---

    def search_all(
        self,
        query: str,
        *,
        session_id: str | None = None,
        project_id: str | None = None,
        limit: int = 20,
    ) -> dict[str, list[Any]]:
        return {
            "messages": self.store.search_messages(query, session_id=session_id, limit=limit),
            "project_memories": self.store.search_project_memories(query, project_id=project_id, limit=limit),
        }

    # --- Preferences ---

    def set_preference(self, key: str, value: Any) -> None:
        self.store.set_preference(key, value)

    def get_preference(self, key: str, default: Any = None) -> Any:
        return self.store.get_preference(key, default)

    def list_preferences(self) -> dict[str, Any]:
        return self.store.list_preferences()

    def delete_preference(self, key: str) -> bool:
        return self.store.delete_preference(key)

    # --- Legacy command_memory.json Migration (Read-Only on Source) ---

    def migrate_legacy_command_memory(
        self,
        source_path: str | os.PathLike[str] = LEGACY_MEMORY_FILE,
    ) -> MigrationResult:
        """Import a read-only snapshot of command_memory.json without modifying or deleting it."""
        path = Path(source_path)
        if not path.exists():
            return MigrationResult(str(path), 0, False)
        try:
            raw_bytes = path.read_bytes()
            data = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_unique_object)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise PersistentMemoryError(
                f"Legacy command memory at {path} is invalid or unreadable; source file was left untouched."
            ) from exc
        if not isinstance(data, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in data.items()
        ):
            raise PersistentMemoryError("Legacy command memory must map strings to strings.")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        imported = self.store.record_legacy_import(digest, str(path.resolve()), data)
        return MigrationResult(str(path), len(data) if imported else 0, not imported)

    # --- Export ---

    def export_data(self) -> dict[str, Any]:
        return self.store.export_all()

    def export_to_file(
        self,
        destination: str | os.PathLike[str],
        *,
        allowed_root: str | os.PathLike[str] | None = None,
    ) -> Path:
        """Atomically export memory data to a JSON file, blocking credential paths."""
        dest = Path(destination)
        if is_credential_path(dest):
            raise PersistentMemoryError("Refusing to export memory to a credential-like path.")
        if allowed_root is not None:
            root = Path(allowed_root).resolve(strict=True)
            resolved = (dest if dest.is_absolute() else root / dest).resolve(strict=False)
            try:
                resolved.relative_to(root)
            except ValueError as exc:
                raise PersistentMemoryError("Export path must stay inside the current directory.") from exc
            dest = resolved
        else:
            dest = dest.resolve(strict=False)

        payload = json.dumps(self.export_data(), indent=2, ensure_ascii=False) + "\n"
        tmp_path: Path | None = None
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="\n",
                prefix=f".{dest.name}.",
                suffix=".tmp",
                dir=dest.parent,
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, dest)
        except OSError as exc:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise PersistentMemoryError("Memory export could not be written atomically.") from exc
        return dest

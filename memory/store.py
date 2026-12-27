"""Versioned, transactional SQLite store for NeuroShell persistent memory."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from agent.project_analyzer import redact_secrets
from memory.models import (
    MessageRecord,
    PersistentMemoryError,
    ProjectMemoryRecord,
    ProjectRecord,
    SCHEMA_VERSION,
    SessionRecord,
    VALID_PROJECT_MEMORY_KINDS,
    VALID_ROLES,
)


DEFAULT_DB_PATH: Path = Path(__file__).resolve().parents[1] / "neuroshell_memory.db"
MAX_TEXT_BYTES = 128 * 1024
MAX_TITLE_LENGTH = 200
MAX_PREF_KEY_LENGTH = 128
MAX_PREF_VALUE_BYTES = 16 * 1024
MAX_LIST_LIMIT = 500
MAX_SEARCH_RESULTS = 100

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|credential|private[_-]?key|auth[_-]?header)"
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _project_id_for_root(root_path: Path) -> str:
    resolved = str(root_path.resolve())
    normalized = resolved.casefold() if os.name == "nt" else resolved
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _sanitize_text(text: str, *, max_bytes: int = MAX_TEXT_BYTES) -> tuple[str, int]:
    if not isinstance(text, str):
        raise PersistentMemoryError("Memory text must be a string.")
    if "\x00" in text:
        raise PersistentMemoryError("Memory text must not contain NUL bytes.")
    redacted, count = redact_secrets(text)
    encoded = redacted.encode("utf-8")
    if len(encoded) > max_bytes:
        truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
        return truncated + "\n[TRUNCATED]", count
    return redacted, count


def _sanitize_preference_value(value: Any) -> tuple[Any, int]:
    if isinstance(value, str):
        return _sanitize_text(value, max_bytes=MAX_PREF_VALUE_BYTES)
    if isinstance(value, list):
        total = 0
        out = []
        for item in value:
            cleaned, count = _sanitize_preference_value(item)
            out.append(cleaned)
            total += count
        return out, total
    if isinstance(value, dict):
        total = 0
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str) or _SENSITIVE_KEY_RE.search(k):
                raise PersistentMemoryError("Preference keys must not store sensitive credential names.")
            cleaned, count = _sanitize_preference_value(v)
            out_dict[k] = cleaned
            total += count
        return out_dict, total
    if isinstance(value, (bool, int, float)) or value is None:
        return value, 0
    raise PersistentMemoryError("Preference values must be JSON-compatible primitives, lists, or dicts.")


def _escape_like(query: str) -> str:
    return query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    root_path TEXT NOT NULL UNIQUE,
    summary TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
    summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('user', 'assistant', 'system')),
    content TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    redaction_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS project_memories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('analysis', 'task', 'outcome', 'note', 'info')),
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    outcome TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS preferences (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS legacy_command_imports (
    source_hash TEXT PRIMARY KEY,
    source_path TEXT NOT NULL,
    entry_count INTEGER NOT NULL,
    imported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS legacy_command_entries (
    query TEXT PRIMARY KEY,
    plan TEXT NOT NULL,
    imported_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, id);
CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at);
CREATE INDEX IF NOT EXISTS idx_project_memories_project ON project_memories(project_id, kind, updated_at);
"""

_SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS embeddings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_type TEXT NOT NULL CHECK(source_type IN ('message', 'project_memory', 'project_doc')),
    source_id TEXT NOT NULL,
    project_id TEXT,
    session_id TEXT,
    provider TEXT NOT NULL,
    model_name TEXT NOT NULL,
    model_version TEXT NOT NULL,
    dimension INTEGER NOT NULL CHECK(dimension > 0),
    content_hash TEXT NOT NULL,
    text_preview TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    vector BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(source_type, source_id, model_name, model_version)
);

CREATE INDEX IF NOT EXISTS idx_embeddings_source ON embeddings(source_type, source_id);
CREATE INDEX IF NOT EXISTS idx_embeddings_model ON embeddings(model_name, model_version);
CREATE INDEX IF NOT EXISTS idx_embeddings_project ON embeddings(project_id, source_type);
CREATE INDEX IF NOT EXISTS idx_embeddings_session ON embeddings(session_id, source_type);
"""

_SCHEMA_V3 = """
CREATE TABLE IF NOT EXISTS code_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    language TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    line_count INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    analysis_mode TEXT NOT NULL,
    parse_error TEXT NOT NULL DEFAULT '',
    indexed_at TEXT NOT NULL,
    UNIQUE(project_id, rel_path)
);

CREATE TABLE IF NOT EXISTS code_symbols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES code_files(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    name TEXT NOT NULL,
    symbol_type TEXT NOT NULL,
    parent_symbol TEXT NOT NULL DEFAULT '',
    language TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    signature TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS code_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES code_files(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    language TEXT NOT NULL,
    raw_target TEXT NOT NULL,
    resolved_rel_path TEXT NOT NULL DEFAULT '',
    line_number INTEGER NOT NULL,
    import_kind TEXT NOT NULL,
    confidence TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS code_relations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES code_files(id) ON DELETE CASCADE,
    source_symbol TEXT NOT NULL,
    target_name TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    confidence TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS code_manifests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    manifest_type TEXT NOT NULL,
    dependencies_json TEXT NOT NULL DEFAULT '[]',
    indexed_at TEXT NOT NULL,
    UNIQUE(project_id, rel_path)
);

CREATE TABLE IF NOT EXISTS code_index_meta (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    parser_version TEXT NOT NULL,
    last_indexed_at TEXT NOT NULL,
    files_indexed INTEGER NOT NULL,
    files_skipped INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    limit_reached INTEGER NOT NULL DEFAULT 0,
    limit_reasons_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_code_files_project ON code_files(project_id, language);
CREATE INDEX IF NOT EXISTS idx_code_symbols_project_name ON code_symbols(project_id, name);
CREATE INDEX IF NOT EXISTS idx_code_symbols_file ON code_symbols(file_id);
CREATE INDEX IF NOT EXISTS idx_code_imports_project ON code_imports(project_id, rel_path);
CREATE INDEX IF NOT EXISTS idx_code_relations_project ON code_relations(project_id, relation_type, target_name);
"""

_SCHEMA_V4 = """
CREATE TABLE IF NOT EXISTS agent_runs (
    run_id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
    project_root TEXT NOT NULL,
    status TEXT NOT NULL,
    current_step INTEGER NOT NULL DEFAULT 0,
    current_task_id TEXT NOT NULL DEFAULT '',
    plan_json TEXT NOT NULL,
    approval_state_json TEXT NOT NULL DEFAULT '{}',
    planning_iterations INTEGER NOT NULL DEFAULT 1,
    tool_calls INTEGER NOT NULL DEFAULT 0,
    elapsed_ms REAL NOT NULL DEFAULT 0.0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_task_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES agent_runs(run_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    status TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    result_summary TEXT NOT NULL DEFAULT '',
    error_summary TEXT NOT NULL DEFAULT '',
    mutated_state INTEGER NOT NULL DEFAULT 0,
    rollback_id TEXT NOT NULL DEFAULT '',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL,
    UNIQUE(run_id, task_id)
);

CREATE TABLE IF NOT EXISTS agent_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES agent_runs(run_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    tool_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_rollbacks (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES agent_runs(run_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_paths_json TEXT NOT NULL DEFAULT '[]',
    snapshot_dir TEXT NOT NULL DEFAULT '',
    before_state_json TEXT NOT NULL DEFAULT '{}',
    after_state_json TEXT NOT NULL DEFAULT '{}',
    reversible INTEGER NOT NULL DEFAULT 0,
    limitation_note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'available',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_runs_project ON agent_runs(project_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_agent_runs_status ON agent_runs(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_agent_ledger_run ON agent_ledger(run_id, id);
CREATE INDEX IF NOT EXISTS idx_agent_rollbacks_run ON agent_rollbacks(run_id, status);
"""

_SCHEMA_V5 = """
CREATE TABLE IF NOT EXISTS code_tasks (
    id TEXT PRIMARY KEY,
    run_id TEXT REFERENCES agent_runs(run_id) ON DELETE SET NULL,
    project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
    project_root TEXT NOT NULL,
    goal TEXT NOT NULL,
    status TEXT NOT NULL,
    plan_json TEXT NOT NULL DEFAULT '{}',
    context_summary TEXT NOT NULL DEFAULT '',
    debug_iterations INTEGER NOT NULL DEFAULT 0,
    max_debug_iterations INTEGER NOT NULL DEFAULT 3,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS code_patches (
    patch_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES code_tasks(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    description TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    patch_json TEXT NOT NULL,
    diff_text TEXT NOT NULL DEFAULT '',
    before_hashes_json TEXT NOT NULL DEFAULT '{}',
    after_hashes_json TEXT NOT NULL DEFAULT '{}',
    snapshot_dir TEXT NOT NULL DEFAULT '',
    approval_digest TEXT NOT NULL,
    approval_used INTEGER NOT NULL DEFAULT 0,
    rollback_status TEXT NOT NULL DEFAULT 'none',
    staged_warning INTEGER NOT NULL DEFAULT 0,
    reversible INTEGER NOT NULL DEFAULT 1,
    limitation_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS code_test_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES code_tasks(id) ON DELETE CASCADE,
    patch_id TEXT NOT NULL DEFAULT '',
    command_id TEXT NOT NULL,
    project_root TEXT NOT NULL,
    argv_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    exit_code INTEGER NOT NULL,
    passed_count INTEGER,
    failed_count INTEGER,
    skipped_count INTEGER,
    timed_out INTEGER NOT NULL DEFAULT 0,
    cancelled INTEGER NOT NULL DEFAULT 0,
    output_summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_code_tasks_project ON code_tasks(project_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_code_patches_task ON code_patches(task_id, revision);
CREATE INDEX IF NOT EXISTS idx_code_test_runs_task ON code_test_runs(task_id, id);
"""

_SCHEMA_V6 = """
CREATE TABLE IF NOT EXISTS code_patch_operations (
    op_id TEXT PRIMARY KEY,
    patch_id TEXT NOT NULL REFERENCES code_patches(patch_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES code_tasks(id) ON DELETE CASCADE,
    op_index INTEGER NOT NULL,
    op_type TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    before_hash TEXT NOT NULL,
    expected_after_hash TEXT NOT NULL,
    actual_after_hash TEXT NOT NULL DEFAULT '',
    encoding TEXT NOT NULL DEFAULT '',
    line_ending TEXT NOT NULL DEFAULT '',
    snapshot_ref TEXT NOT NULL DEFAULT '',
    op_state TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(patch_id, op_index)
);

CREATE INDEX IF NOT EXISTS idx_code_patch_ops_patch ON code_patch_operations(patch_id, op_index);
"""


class MemoryStore:
    """Thread-safe, versioned SQLite persistence for conversations, projects, and preferences."""

    def __init__(self, db_path: str | os.PathLike[str] = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._initialized = False

    @contextmanager
    def _connect(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        if self.db_path.is_symlink():
            raise PersistentMemoryError("Memory database path must not be a symlink or reparse point.")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            if write:
                conn.execute("BEGIN IMMEDIATE;")
            yield conn
            if write:
                conn.commit()
        except sqlite3.Error as exc:
            if write and conn is not None:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise PersistentMemoryError(f"Memory database error: {type(exc).__name__}") from exc
        except Exception:
            if write and conn is not None:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise
        finally:
            if conn is not None:
                conn.close()

    def initialize(self) -> None:
        with self._lock:
            if self._initialized and self.db_path.exists():
                return
            try:
                with self._connect(write=False) as conn:
                    conn.executescript(_SCHEMA_V1)
                    conn.execute("BEGIN IMMEDIATE;")
                    row = conn.execute(
                        "SELECT MAX(version) AS v FROM schema_migrations"
                    ).fetchone()
                    current = int(row["v"]) if row and row["v"] is not None else 0
                    if current > SCHEMA_VERSION:
                        conn.rollback()
                        raise PersistentMemoryError(
                            f"Memory database schema version {current} is newer than supported version {SCHEMA_VERSION}."
                        )
                    if current < 1:
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                            (1, _utc_now()),
                        )
                    if current < 2:
                        conn.executescript(_SCHEMA_V2)
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                            (2, _utc_now()),
                        )
                    if current < 3:
                        conn.executescript(_SCHEMA_V3)
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                            (3, _utc_now()),
                        )
                    if current < 4:
                        conn.executescript(_SCHEMA_V4)
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                            (4, _utc_now()),
                        )
                    if current < 5:
                        conn.executescript(_SCHEMA_V5)
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                            (5, _utc_now()),
                        )
                    if current < 6:
                        conn.executescript(_SCHEMA_V6)
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                            (6, _utc_now()),
                        )
                    conn.commit()
            except sqlite3.Error as exc:
                raise PersistentMemoryError(f"Failed to initialize memory database: {type(exc).__name__}") from exc
            self._initialized = True

    def schema_version(self) -> int:
        self.initialize()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            return int(row["v"]) if row and row["v"] is not None else 0

    def health_check(self) -> dict[str, Any]:
        """Run a read-only integrity check without creating directories or database files."""
        with self._lock:
            if self.db_path.is_symlink():
                return {
                    "exists": True,
                    "status": "error",
                    "schema_version": None,
                    "db_path": str(self.db_path),
                    "error": "Memory database path must not be a symlink or reparse point.",
                }
            if not self.db_path.exists():
                return {
                    "exists": False,
                    "status": "not_initialized",
                    "schema_version": None,
                    "db_path": str(self.db_path),
                }
            if not self.db_path.is_file():
                return {
                    "exists": True,
                    "status": "error",
                    "schema_version": None,
                    "db_path": str(self.db_path),
                    "error": "Memory database path is not a regular file.",
                }
            uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(uri, uri=True, timeout=5.0)
                conn.row_factory = sqlite3.Row
                qc_row = conn.execute("PRAGMA quick_check;").fetchone()
                qc_val = str(qc_row[0]) if qc_row else ""
                if qc_val.casefold() != "ok":
                    return {
                        "exists": True,
                        "status": "error",
                        "schema_version": None,
                        "db_path": str(self.db_path),
                        "error": f"quick_check failed: {qc_val}",
                    }
                has_mig = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
                ).fetchone()
                schema_ver: int | None = None
                if has_mig is not None:
                    ver_row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
                    if ver_row and ver_row["v"] is not None:
                        schema_ver = int(ver_row["v"])
                return {
                    "exists": True,
                    "status": "ok",
                    "schema_version": schema_ver,
                    "db_path": str(self.db_path),
                }
            except sqlite3.Error as exc:
                return {
                    "exists": True,
                    "status": "error",
                    "schema_version": None,
                    "db_path": str(self.db_path),
                    "error": f"Memory database error: {type(exc).__name__}",
                }
            finally:
                if conn is not None:
                    conn.close()

    # --- Projects ---

    def upsert_project(
        self,
        root_path: str | os.PathLike[str],
        *,
        name: str | None = None,
        summary: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ProjectRecord:
        self.initialize()
        resolved = Path(root_path).resolve()
        project_id = _project_id_for_root(resolved)
        display_name, _ = _sanitize_text((name or resolved.name or str(resolved)).strip()[:MAX_TITLE_LENGTH], max_bytes=1024)
        clean_summary, _ = _sanitize_text(summary or "", max_bytes=MAX_TEXT_BYTES) if summary is not None else (None, 0)
        clean_meta: dict[str, Any] | None = None
        if metadata is not None:
            meta_val, _ = _sanitize_preference_value(metadata)
            if not isinstance(meta_val, dict):
                raise PersistentMemoryError("Project metadata must be a dictionary.")
            clean_meta = meta_val
        now = _utc_now()
        with self._lock, self._connect(write=True) as conn:
            existing = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO projects (id, name, root_path, summary, metadata_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        project_id,
                        display_name,
                        str(resolved),
                        clean_summary or "",
                        json.dumps(clean_meta or {}, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE projects
                    SET name = ?, summary = ?, metadata_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        display_name if name else existing["name"],
                        clean_summary if clean_summary is not None else existing["summary"],
                        json.dumps(clean_meta, ensure_ascii=False)
                        if clean_meta is not None
                        else existing["metadata_json"],
                        now,
                        project_id,
                    ),
                )
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return self._row_to_project(row)

    def get_project(self, project_id: str) -> ProjectRecord | None:
        self.initialize()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return self._row_to_project(row) if row else None

    def get_project_by_root(self, root_path: str | os.PathLike[str]) -> ProjectRecord | None:
        resolved = Path(root_path).resolve()
        return self.get_project(_project_id_for_root(resolved))

    def list_projects(self, *, limit: int = 50) -> list[ProjectRecord]:
        self.initialize()
        bounded = max(1, min(limit, MAX_LIST_LIMIT))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM projects ORDER BY updated_at DESC, name ASC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [self._row_to_project(row) for row in rows]

    def add_project_memory(
        self,
        project_id: str,
        kind: str,
        title: str,
        content: str,
        *,
        outcome: str = "",
    ) -> ProjectMemoryRecord:
        self.initialize()
        folded_kind = kind.strip().casefold()
        if folded_kind not in VALID_PROJECT_MEMORY_KINDS:
            raise PersistentMemoryError(
                f"Invalid project memory kind {kind!r}; expected one of {sorted(VALID_PROJECT_MEMORY_KINDS)}."
            )
        clean_title, _ = _sanitize_text(title.strip()[:MAX_TITLE_LENGTH], max_bytes=1024)
        if not clean_title:
            raise PersistentMemoryError("Project memory title must not be empty.")
        clean_content, _ = _sanitize_text(content)
        clean_outcome, _ = _sanitize_text(outcome, max_bytes=16 * 1024)
        now = _utc_now()
        with self._lock, self._connect(write=True) as conn:
            if conn.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is None:
                raise PersistentMemoryError("Referenced project does not exist.")
            cursor = conn.execute(
                """
                INSERT INTO project_memories (project_id, kind, title, content, outcome, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (project_id, folded_kind, clean_title, clean_content, clean_outcome, now, now),
            )
            conn.execute("UPDATE projects SET updated_at = ? WHERE id = ?", (now, project_id))
            row = conn.execute("SELECT * FROM project_memories WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return self._row_to_project_memory(row)

    def list_project_memories(
        self,
        project_id: str,
        *,
        kind: str | None = None,
        limit: int = 50,
    ) -> list[ProjectMemoryRecord]:
        self.initialize()
        bounded = max(1, min(limit, MAX_LIST_LIMIT))
        with self._lock, self._connect() as conn:
            if kind:
                rows = conn.execute(
                    """
                    SELECT * FROM project_memories
                    WHERE project_id = ? AND kind = ?
                    ORDER BY updated_at DESC, id DESC LIMIT ?
                    """,
                    (project_id, kind.strip().casefold(), bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM project_memories
                    WHERE project_id = ?
                    ORDER BY updated_at DESC, id DESC LIMIT ?
                    """,
                    (project_id, bounded),
                ).fetchall()
        return [self._row_to_project_memory(row) for row in rows]

    def update_project_memory(
        self,
        memory_id: int,
        *,
        title: str | None = None,
        content: str | None = None,
        outcome: str | None = None,
    ) -> ProjectMemoryRecord | None:
        self.initialize()
        now = _utc_now()
        with self._lock, self._connect(write=True) as conn:
            existing = conn.execute("SELECT * FROM project_memories WHERE id = ?", (memory_id,)).fetchone()
            if existing is None:
                return None
            new_title = (
                _sanitize_text(title.strip()[:MAX_TITLE_LENGTH], max_bytes=1024)[0]
                if title is not None
                else existing["title"]
            )
            new_content = _sanitize_text(content)[0] if content is not None else existing["content"]
            new_outcome = (
                _sanitize_text(outcome, max_bytes=16 * 1024)[0] if outcome is not None else existing["outcome"]
            )
            if not new_title:
                raise PersistentMemoryError("Project memory title must not be empty.")
            conn.execute(
                """
                UPDATE project_memories
                SET title = ?, content = ?, outcome = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_title, new_content, new_outcome, now, memory_id),
            )
            row = conn.execute("SELECT * FROM project_memories WHERE id = ?", (memory_id,)).fetchone()
        return self._row_to_project_memory(row)

    def delete_project_memory(self, memory_id: int) -> bool:
        self.initialize()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "DELETE FROM embeddings WHERE source_type = 'project_memory' AND source_id = ?",
                (str(memory_id),),
            )
            cursor = conn.execute("DELETE FROM project_memories WHERE id = ?", (memory_id,))
            return cursor.rowcount > 0

    def search_project_memories(
        self,
        query: str,
        *,
        project_id: str | None = None,
        limit: int = 20,
    ) -> list[ProjectMemoryRecord]:
        self.initialize()
        term = query.strip()
        if not term:
            return []
        pattern = f"%{_escape_like(term)}%"
        bounded = max(1, min(limit, MAX_SEARCH_RESULTS))
        with self._lock, self._connect() as conn:
            if project_id:
                rows = conn.execute(
                    """
                    SELECT * FROM project_memories
                    WHERE project_id = ?
                      AND (title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\' OR outcome LIKE ? ESCAPE '\\')
                    ORDER BY updated_at DESC, id DESC LIMIT ?
                    """,
                    (project_id, pattern, pattern, pattern, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM project_memories
                    WHERE title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\' OR outcome LIKE ? ESCAPE '\\'
                    ORDER BY updated_at DESC, id DESC LIMIT ?
                    """,
                    (pattern, pattern, pattern, bounded),
                ).fetchall()
        return [self._row_to_project_memory(row) for row in rows]

    # --- Sessions & Messages ---

    def create_session(
        self,
        title: str = "New Session",
        *,
        project_id: str | None = None,
        session_id: str | None = None,
    ) -> SessionRecord:
        self.initialize()
        sid = session_id or uuid.uuid4().hex[:12]
        clean_title, _ = _sanitize_text((title or "New Session").strip()[:MAX_TITLE_LENGTH], max_bytes=1024)
        now = _utc_now()
        with self._lock, self._connect(write=True) as conn:
            if project_id is not None and conn.execute(
                "SELECT 1 FROM projects WHERE id = ?", (project_id,)
            ).fetchone() is None:
                raise PersistentMemoryError("Referenced project does not exist.")
            conn.execute(
                """
                INSERT INTO sessions (id, title, project_id, summary, created_at, updated_at)
                VALUES (?, ?, ?, '', ?, ?)
                """,
                (sid, clean_title or "New Session", project_id, now, now),
            )
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
        return self._row_to_session(row)

    def get_session(self, session_id: str) -> SessionRecord | None:
        self.initialize()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        return self._row_to_session(row) if row else None

    def list_sessions(self, *, project_id: str | None = None, limit: int = 50) -> list[SessionRecord]:
        self.initialize()
        bounded = max(1, min(limit, MAX_LIST_LIMIT))
        with self._lock, self._connect() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM sessions WHERE project_id = ? ORDER BY updated_at DESC, rowid DESC LIMIT ?",
                    (project_id, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM sessions ORDER BY updated_at DESC, rowid DESC LIMIT ?",
                    (bounded,),
                ).fetchall()
        return [self._row_to_session(row) for row in rows]

    def update_session_summary(self, session_id: str, summary: str) -> None:
        self.initialize()
        clean_summary, _ = _sanitize_text(summary, max_bytes=32 * 1024)
        now = _utc_now()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "UPDATE sessions SET summary = ?, updated_at = ? WHERE id = ?",
                (clean_summary, now, session_id),
            )

    def delete_session(self, session_id: str) -> bool:
        self.initialize()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "DELETE FROM embeddings WHERE source_type = 'message' AND session_id = ?",
                (session_id,),
            )
            cursor = conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
            return cursor.rowcount > 0

    def add_message(
        self,
        session_id: str,
        role: str,
        content: str,
        *,
        provider: str = "",
    ) -> MessageRecord:
        self.initialize()
        clean_role = role.strip().casefold()
        if clean_role not in VALID_ROLES:
            raise PersistentMemoryError(f"Invalid message role {role!r}.")
        clean_content, redactions = _sanitize_text(content)
        clean_provider = provider.strip()[:64]
        now = _utc_now()
        with self._lock, self._connect(write=True) as conn:
            if conn.execute("SELECT 1 FROM sessions WHERE id = ?", (session_id,)).fetchone() is None:
                raise PersistentMemoryError(f"Session {session_id!r} does not exist.")
            cursor = conn.execute(
                """
                INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (session_id, clean_role, clean_content, clean_provider, now, redactions),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return self._row_to_message(row)

    def get_messages(self, session_id: str, *, limit: int = 200) -> list[MessageRecord]:
        self.initialize()
        bounded = max(1, min(limit, MAX_LIST_LIMIT))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM (
                    SELECT * FROM messages WHERE session_id = ? ORDER BY id DESC LIMIT ?
                ) ORDER BY id ASC
                """,
                (session_id, bounded),
            ).fetchall()
        return [self._row_to_message(row) for row in rows]

    def delete_message(self, message_id: int) -> bool:
        self.initialize()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "DELETE FROM embeddings WHERE source_type = 'message' AND source_id = ?",
                (str(message_id),),
            )
            cursor = conn.execute("DELETE FROM messages WHERE id = ?", (message_id,))
            return cursor.rowcount > 0

    def clear_session_messages(self, session_id: str) -> int:
        self.initialize()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "DELETE FROM embeddings WHERE source_type = 'message' AND session_id = ?",
                (session_id,),
            )
            cursor = conn.execute("DELETE FROM messages WHERE session_id = ?", (session_id,))
            conn.execute("UPDATE sessions SET summary = '', updated_at = ? WHERE id = ?", (_utc_now(), session_id))
            return cursor.rowcount

    def clear_all_conversations(self) -> int:
        self.initialize()
        with self._lock, self._connect(write=True) as conn:
            conn.execute("DELETE FROM embeddings WHERE source_type = 'message'")
            cursor = conn.execute("DELETE FROM sessions")
            return cursor.rowcount

    def search_messages(
        self,
        query: str,
        *,
        session_id: str | None = None,
        limit: int = 20,
    ) -> list[MessageRecord]:
        self.initialize()
        term = query.strip()
        if not term:
            return []
        pattern = f"%{_escape_like(term)}%"
        bounded = max(1, min(limit, MAX_SEARCH_RESULTS))
        with self._lock, self._connect() as conn:
            if session_id:
                rows = conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE session_id = ? AND content LIKE ? ESCAPE '\\'
                    ORDER BY id DESC LIMIT ?
                    """,
                    (session_id, pattern, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE content LIKE ? ESCAPE '\\'
                    ORDER BY id DESC LIMIT ?
                    """,
                    (pattern, bounded),
                ).fetchall()
        return [self._row_to_message(row) for row in rows]

    # --- Preferences ---

    def set_preference(self, key: str, value: Any) -> None:
        self.initialize()
        clean_key = key.strip().casefold()
        if not clean_key or len(clean_key) > MAX_PREF_KEY_LENGTH or not re.fullmatch(r"[a-z0-9_.-]+", clean_key):
            raise PersistentMemoryError("Preference key must use alphanumeric characters, '_', '.', or '-'.")
        if _SENSITIVE_KEY_RE.search(clean_key):
            raise PersistentMemoryError("Credentials and secret-like keys cannot be stored as preferences.")
        clean_value, _ = _sanitize_preference_value(value)
        encoded = json.dumps(clean_value, ensure_ascii=False)
        if len(encoded.encode("utf-8")) > MAX_PREF_VALUE_BYTES:
            raise PersistentMemoryError("Preference value exceeds maximum allowed size.")
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO preferences (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                """,
                (clean_key, encoded, _utc_now()),
            )

    def get_preference(self, key: str, default: Any = None) -> Any:
        self.initialize()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value_json FROM preferences WHERE key = ?", (key.strip().casefold(),)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value_json"])
        except json.JSONDecodeError:
            return default

    def list_preferences(self) -> dict[str, Any]:
        self.initialize()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value_json FROM preferences ORDER BY key ASC").fetchall()
        result: dict[str, Any] = {}
        for row in rows:
            try:
                result[row["key"]] = json.loads(row["value_json"])
            except json.JSONDecodeError:
                continue
        return result

    def delete_preference(self, key: str) -> bool:
        self.initialize()
        with self._lock, self._connect(write=True) as conn:
            cursor = conn.execute("DELETE FROM preferences WHERE key = ?", (key.strip().casefold(),))
            return cursor.rowcount > 0

    # --- Legacy Command Memory Snapshot Mirror (read-only on source) ---

    def record_legacy_import(self, source_hash: str, source_path: str, entries: dict[str, str]) -> bool:
        self.initialize()
        now = _utc_now()
        with self._lock, self._connect(write=True) as conn:
            if conn.execute(
                "SELECT 1 FROM legacy_command_imports WHERE source_hash = ?", (source_hash,)
            ).fetchone() is not None:
                return False
            for query, plan in entries.items():
                clean_query, _ = _sanitize_text(query, max_bytes=4096)
                clean_plan, _ = _sanitize_text(plan, max_bytes=4096)
                conn.execute(
                    """
                    INSERT INTO legacy_command_entries (query, plan, imported_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(query) DO UPDATE SET plan = excluded.plan, imported_at = excluded.imported_at
                    """,
                    (clean_query, clean_plan, now),
                )
            conn.execute(
                """
                INSERT INTO legacy_command_imports (source_hash, source_path, entry_count, imported_at)
                VALUES (?, ?, ?, ?)
                """,
                (source_hash, source_path, len(entries), now),
            )
            return True

    def list_legacy_command_entries(self) -> dict[str, str]:
        self.initialize()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT query, plan FROM legacy_command_entries ORDER BY query ASC").fetchall()
        return {row["query"]: row["plan"] for row in rows}

    # --- Export ---

    @classmethod
    def _redact_export_value(cls, value: Any) -> Any:
        if isinstance(value, str):
            return redact_secrets(value)[0]
        if isinstance(value, list):
            return [cls._redact_export_value(item) for item in value]
        if isinstance(value, dict):
            return {
                (redact_secrets(k)[0] if isinstance(k, str) else k): cls._redact_export_value(v)
                for k, v in value.items()
            }
        return value

    def export_all(self) -> dict[str, Any]:
        self.initialize()
        with self._lock, self._connect() as conn:
            projects = []
            for r in conn.execute("SELECT * FROM projects ORDER BY id").fetchall():
                rec = self._row_to_project(r).__dict__
                rec["name"] = redact_secrets(rec["name"])[0]
                rec["root_path"] = redact_secrets(rec["root_path"])[0]
                rec["summary"] = redact_secrets(rec["summary"])[0]
                rec["metadata"] = self._redact_export_value(rec["metadata"])
                projects.append(rec)

            project_memories = []
            for r in conn.execute("SELECT * FROM project_memories ORDER BY id").fetchall():
                rec = self._row_to_project_memory(r).__dict__
                rec["title"] = redact_secrets(rec["title"])[0]
                rec["content"] = redact_secrets(rec["content"])[0]
                rec["outcome"] = redact_secrets(rec["outcome"])[0]
                project_memories.append(rec)

            sessions = []
            for r in conn.execute("SELECT * FROM sessions ORDER BY created_at").fetchall():
                rec = self._row_to_session(r).__dict__
                rec["title"] = redact_secrets(rec["title"])[0]
                rec["summary"] = redact_secrets(rec["summary"])[0]
                sessions.append(rec)

            messages = []
            for r in conn.execute("SELECT * FROM messages ORDER BY id").fetchall():
                rec = self._row_to_message(r).__dict__
                rec["content"] = redact_secrets(rec["content"])[0]
                rec["provider"] = redact_secrets(rec["provider"])[0]
                messages.append(rec)

            legacy_entries = {
                redact_secrets(r["query"])[0]: redact_secrets(r["plan"])[0]
                for r in conn.execute("SELECT query, plan FROM legacy_command_entries ORDER BY query").fetchall()
            }
        return {
            "schema_version": self.schema_version(),
            "exported_at": _utc_now(),
            "projects": projects,
            "project_memories": project_memories,
            "sessions": sessions,
            "messages": messages,
            "preferences": self._redact_export_value(self.list_preferences()),
            "legacy_command_entries": legacy_entries,
        }

    # --- Row mappers ---

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> SessionRecord:
        return SessionRecord(
            id=row["id"],
            title=row["title"],
            project_id=row["project_id"],
            summary=row["summary"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> MessageRecord:
        return MessageRecord(
            id=int(row["id"]),
            session_id=row["session_id"],
            role=row["role"],
            content=row["content"],
            provider=row["provider"],
            created_at=row["created_at"],
            redaction_count=int(row["redaction_count"]),
        )

    @staticmethod
    def _row_to_project(row: sqlite3.Row) -> ProjectRecord:
        try:
            meta = json.loads(row["metadata_json"])
            if not isinstance(meta, dict):
                meta = {}
        except json.JSONDecodeError:
            meta = {}
        return ProjectRecord(
            id=row["id"],
            name=row["name"],
            root_path=row["root_path"],
            summary=row["summary"],
            metadata=meta,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_project_memory(row: sqlite3.Row) -> ProjectMemoryRecord:
        return ProjectMemoryRecord(
            id=int(row["id"]),
            project_id=row["project_id"],
            kind=row["kind"],
            title=row["title"],
            content=row["content"],
            outcome=row["outcome"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

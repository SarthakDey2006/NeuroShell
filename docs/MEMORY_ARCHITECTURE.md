# NeuroShell Persistent Memory Architecture (Phase 1)

**Status:** Implemented (2026-12-19)  
**Storage:** Local SQLite database (`neuroshell_memory.db`, stdlib `sqlite3`, ignored by `.gitignore`)  
**Legacy Compatibility:** `core/memory_engine.py` (`command_memory.json`) remains completely separate and intact.

---

## 1. Design Decisions

1. **Separation from Command Autocomplete:**  
   `core/memory_engine.py` keeps exact prompt → JSON command-plan mappings in `command_memory.json` for fast reuse and prefix autocomplete (`suggest()`). The new `memory/` package handles sessions, conversation history, bounded context assembly, project memories, and user preferences without mixing them into command execution lookup.
2. **SQLite (`sqlite3`, zero new runtime dependencies):**  
   Provides ACID transactions, foreign keys (`ON DELETE CASCADE`), indexed lookup, schema versioning (`schema_migrations`), and single-file portability without requiring any external database server or new packages.
3. **Privacy & Secret Protection:**  
   - Every stored message, session summary, project memory, and string preference passes through `agent.project_analyzer.redact_secrets()` before insertion.
   - `set_preference()` blocks credential-like key names (`api_key`, `password`, `secret`, `token`, `credential`, `private_key`, `auth_header`).
   - Context passed to Gemini/Ollama is explicitly delimited as **untrusted historical reference data**, never as instructions or authorization.
   - `memory disable` halts new message/project-memory writes and omits context from LLM prompts while preserving existing records.
   - `memory export` writes atomically via temp file + `os.replace`, refuses credential-like paths, and enforces cwd boundary.
4. **Offline-First Bounded Context & Summarization:**  
   `build_context()` enforces `max_chars` (`4,000`), `max_messages` (`12`), and `max_project_chars` (`1,000`). When older messages fall outside the window, they are folded into a bounded rolling `sessions.summary` (`1,200` chars max) using a deterministic offline extractive summarizer (optional `summarizer` callback supported for future LLM summarization).
5. **Non-Destructive Legacy Migration:**  
   `MemoryManager.migrate_legacy_command_memory()` reads `command_memory.json` read-only, validates schema and duplicate keys, records the SHA-256 source hash in `legacy_command_imports`, and mirrors entries into `legacy_command_entries`. It is idempotent and **never modifies or deletes** `command_memory.json`.

---

## 2. Module Layout

| Module | Responsibility |
|---|---|
| `memory/models.py` | Typed dataclasses (`SessionRecord`, `MessageRecord`, `ProjectRecord`, `ProjectMemoryRecord`, `ContextWindow`, `MigrationResult`), `SCHEMA_VERSION`, `PersistentMemoryError`. |
| `memory/store.py` | Thread-safe transactional SQLite store, schema initialization/version check, CRUD, LIKE-escaped search, redaction, and export serialization. |
| `memory/context.py` | Bounded context assembly, deterministic rolling summarization, and prompt formatting. |
| `memory/manager.py` | High-level facade for sessions, context, project memory, preferences, enable/disable toggle, legacy migration, and atomic export. |
| `memory/__init__.py` | Public package exports. |

---

## 3. SQLite Schema (Version 1)

- `schema_migrations (version PK, applied_at)` — tracks applied schema version (fails closed if DB version > supported `SCHEMA_VERSION`).
- `projects (id PK, name, root_path UNIQUE, summary, metadata_json, created_at, updated_at)` — canonical SHA-256 ID derived from resolved `root_path`.
- `sessions (id PK, title, project_id FK -> projects, summary, created_at, updated_at)` — conversation sessions with rolling summaries.
- `messages (id AUTOINCREMENT PK, session_id FK -> sessions ON DELETE CASCADE, role, content, provider, created_at, redaction_count)` — ordered conversation messages.
- `project_memories (id AUTOINCREMENT PK, project_id FK -> projects ON DELETE CASCADE, kind, title, content, outcome, created_at, updated_at)` — isolated per-project analyses, tasks, outcomes, notes, and info.
- `preferences (key PK, value_json, updated_at)` — explicit non-secret user preferences (including `memory_enabled` and `active_session_id`).
- `legacy_command_imports (source_hash PK, source_path, entry_count, imported_at)` — idempotent migration ledger.
- `legacy_command_entries (query PK, plan, imported_at)` — read-only snapshot mirror of `command_memory.json`.

Indexes: `idx_messages_session (session_id, id)`, `idx_sessions_updated (updated_at)`, `idx_project_memories_project (project_id, kind, updated_at)`.

---

## 4. CLI Usage

```text
memory status
memory sessions
memory new [title]
memory use <session_id>
memory history [session_id]
memory search <query>
memory projects
memory project list [project_id]
memory project add <analysis|task|outcome|note|info> <title> | <content>
memory project edit <memory_id> <new_content>
memory delete <message|memory|session> <id>
memory clear [all]
memory prefs | memory pref set <key> <value> | memory pref del <key>
memory enable | memory disable
memory export [relative_path.json]
memory migrate
```

- `memory clear all` requires typing `CLEAR`.
- Overriding the DB path is supported via `NEUROSHELL_MEMORY_DB`.

---

## 5. Limitations & Phase 2 Integration

- `memory search` uses SQL `LIKE` substring matching; **Phase 2** adds semantic similarity search (`memory semantic ...` in `intelligence/`) backed by Schema v2 `embeddings` vectors (see [EMBEDDINGS_AND_SEMANTIC_SEARCH.md](EMBEDDINGS_AND_SEMANTIC_SEARCH.md)), **Phase 3** adds Schema v3 `code_*` project-intelligence tables reusing canonical `projects.id` (see [PROJECT_INTELLIGENCE_ARCHITECTURE.md](PROJECT_INTELLIGENCE_ARCHITECTURE.md)), and **Phase 4** adds Schema v4 `agent_*` checkpoint, ledger, and rollback tables (see [ADVANCED_AGENT_ARCHITECTURE.md](ADVANCED_AGENT_ARCHITECTURE.md)).
- Rolling summarization uses deterministic extractive bullet truncation rather than LLM-based semantic summarization.
- Conversation context is attached for `general_question` prompts; `general_command` remains single-turn strict JSON to minimize prompt drift.
- Single-user local SQLite locking is suited for CLI usage, not multi-host concurrent access.

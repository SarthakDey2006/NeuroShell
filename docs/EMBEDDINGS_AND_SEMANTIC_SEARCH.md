# NeuroShell Embeddings and Semantic Search (Phase 2)

**Status:** Implemented (2026-12-19)  
**Storage:** SQLite `float32` BLOB table (`embeddings`) inside `neuroshell_memory.db` (Schema Version `2`)  
**Default Provider:** Local Ollama (`nomic-embed-text` at loopback `http://127.0.0.1:11434/api/embed`)  
**Optional Cloud Provider:** Google Gemini (`gemini-embedding-001` via `google-genai`, explicit `--cloud` + `SEND` approval required)

---

## 1. Architecture & Design Decisions

1. **Provider Independence (`intelligence/embeddings.py`):**  
   Defines the `EmbeddingProvider` protocol (`provider_name`, `model_name`, `model_version`, `embed_texts`). Concrete implementations:
   - `OllamaEmbeddingProvider` (local-first default): validates loopback-only URL (`127.0.0.1`, `localhost`, `::1`), enforces finite timeout and response size limits, rejects empty/non-finite vectors.
   - `GeminiEmbeddingProvider` (optional cloud): reuses `core.ai_engine._gemini_client()` and `embed_content()`. Never invoked automatically unless the user opts in with `--cloud` and types `SEND`.
2. **Zero-Dependency Vector Storage (`intelligence/vector_store.py`):**  
   Stores packed little-endian `float32` vectors directly inside NeuroShell's existing SQLite database (`memory/store.py` Schema v2) instead of adding ChromaDB, FAISS, or NumPy. Keeps `.venv` lightweight (`~63 MB`) and enables atomic deletion alongside Phase 1 `messages` and `project_memories`.
3. **Model-Version Tracking & Incremental Updates (`intelligence/semantic_search.py`):**  
   Each vector stores `(provider, model_name, model_version, dimension, content_hash)`. Incremental indexing skips records whose SHA-256 `content_hash` already matches the active `(model_name, model_version)`. `reindex(..., clear_other_models=True)` re-embeds and prunes vectors from superseded model versions.
4. **Privacy & Safety:**  
   - All text passes through `agent.project_analyzer.redact_secrets()` **before** embedding generation and before storing `text_preview`.
   - Project document indexing (`index_project_documents`) reuses `collect_project_excerpts()`, preserving `.secrets`/credential exclusions, symlink/junction checks, and byte/file caps.
   - Cloud embedding commands (`--cloud`) require explicit typed `SEND` confirmation.
   - Command autocomplete (`core/memory_engine.py` / `command_memory.json`) remains completely separate and unaffected.

---

## 2. Schema v1 → v2 Migration

`MemoryStore.initialize()` upgrades existing v1 databases transactionally without losing any `projects`, `sessions`, `messages`, `project_memories`, `preferences`, or `legacy_command_entries` rows, adding:

- `embeddings (id PK, source_type, source_id, project_id, session_id, provider, model_name, model_version, dimension, content_hash, text_preview, metadata_json, vector BLOB, created_at, updated_at, UNIQUE(source_type, source_id, model_name, model_version))`
- Indexes on `(source_type, source_id)`, `(model_name, model_version)`, `(project_id, source_type)`, and `(session_id, source_type)`.
- Transactional cleanup deletes matching `embeddings` rows whenever a message, session, or project memory is deleted or cleared.

---

## 3. CLI Usage

```text
memory semantic status
memory semantic index [--docs] [--cloud]
memory semantic reindex [--docs] [--prune] [--cloud]
memory semantic search [--cloud] <query>
memory semantic tasks [--cloud] <query>
memory semantic clear
```

Environment overrides (`core/config.py`): `OLLAMA_EMBED_MODEL` (default `nomic-embed-text`), `OLLAMA_EMBED_URL` (default `http://127.0.0.1:11434/api/embed`), `OLLAMA_EMBED_TIMEOUT_SECONDS` (default `30`), `GEMINI_EMBED_MODEL` (default `gemini-embedding-001`).

---

## 4. Limitations

- The local Ollama installation on this host currently has `llama3:latest` only — running live local semantic search requires pulling an embedding model first (e.g., `ollama pull nomic-embed-text`), or opting into `--cloud` Gemini embeddings with `SEND`.
- Exact brute-force cosine similarity in Python is fast for local CLI corpora (hundreds to a few thousand records); very large multi-million-chunk corpora would warrant an approximate nearest-neighbor index in a later phase.
- Automated tests verify semantic ranking with a deterministic stub embedder plus mocked Ollama/Gemini HTTP & SDK responses (no live embedding model pulled or project text transmitted during tests).
- **Phase 3 Integration:** `intelligence/project_index.py` reuses `EmbeddingProvider` and `SQLiteVectorStore` (`source_type='project_doc'`, strictly isolated by `project_id`) with batched `embed_texts()` calls (`EMBED_BATCH_SIZE=32`). `SQLiteVectorStore.delete_other_models()` now accepts optional `source_types` and `project_id` filters so `project index --prune` only removes superseded model vectors for that project's `project_doc` rows without erasing conversation or other-project embeddings. See [PROJECT_INTELLIGENCE_ARCHITECTURE.md](PROJECT_INTELLIGENCE_ARCHITECTURE.md).

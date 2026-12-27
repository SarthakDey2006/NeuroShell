# NeuroShell Project Intelligence Architecture (Phase 3)

**Status:** Implemented (2026-12-19)  
**Storage:** SQLite `code_*` tables inside `neuroshell_memory.db` (Schema Version `3`, stdlib `sqlite3`)  
**Parser Version:** `1.0`  
**Execution Model:** Strictly local and read-only by default (no code execution, no dependency installs, no automatic edits)

---

## 1. Design Principles & Reuse

1. **Zero New Runtime Dependencies:**  
   Phase 3 uses Python's standard library (`ast`, `re`, `json`, `tomllib`, `xml.etree.ElementTree`, `sqlite3`, `hashlib`, `os`, `threading`, `time`). The `.venv` footprint remains compact (`~63 MB`).
2. **Reuse of Phase 1 & Phase 2 Infrastructure:**  
   - Reuses `MemoryStore` and `MemoryManager` canonical SHA-256 project IDs (`_project_id_for_root`), thread-safe locking, and transactional migrations.
   - Reuses `EmbeddingProvider`, `OllamaEmbeddingProvider`, `GeminiEmbeddingProvider`, and `SQLiteVectorStore` for semantic code retrieval (`source_type='project_doc'`), strictly isolated by `project_id`.
   - Does **not** mix project-source embeddings with conversation `message` or `project_memory` records.
   - Does **not** alter `core/memory_engine.py` or `command_memory.json`.
3. **Honest Static-Analysis Confidence:**  
   Every parsed file records its `analysis_mode` (`"ast"` for Python via `ast.parse`; `"structural_heuristic"` for comment-aware structural parsers on C, C++, Java, JavaScript, TypeScript, HTML, CSS, and SQL) plus explicit `unsupported_notes`. Imports and relationships carry `"exact"` or `"heuristic"` confidence.
4. **Local & Read-Only Safety:**  
   Project discovery and parsing never execute project code or build scripts, never install dependencies, never follow symlinks or NTFS junctions outside the project root, skip credential paths (`is_credential_path`), respect `.gitignore` and `IGNORE_DIRS`, and redact secrets via `agent.project_analyzer.redact_secrets()` before storing or embedding any code chunk.

---

## 2. Module Layout

| Module | Responsibility |
|---|---|
| `intelligence/discovery.py` | Safe, bounded file & manifest discovery (`DEFAULT_INDEX_MAX_FILES=2_000`, `DEFAULT_INDEX_MAX_FILE_BYTES=512 KiB`, `DEFAULT_INDEX_MAX_TOTAL_BYTES=20 MiB`, `DEFAULT_INDEX_TIMEOUT_SECONDS=30.0`), `.gitignore` rules, `IGNORE_DIRS`, credential-path exclusion, binary NUL detection, symlink/junction & root-boundary protection, cancellation, `detect_language()`, `detect_manifest()`. |
| `intelligence/parsers.py` | Extensible `LanguageParser` protocol, `ParserRegistry`, comment-preserving line-preserving strippers, brace-matching end-line finder, `PythonAstParser`, `CLikeParser`, `JavaParser`, `JsTsParser`, `HtmlParser`, `CssParser`, `SqlParser`, and `parse_manifest()`. |
| `intelligence/project_index.py` | `ProjectIndexStore` (CRUD for `code_*` tables), `ProjectIndexer` (incremental SHA-256 content hashing, parser-version invalidation, deleted-file cleanup, stale embedding cleanup, batched Phase 2 embedding integration with scoped `--prune`, cancellation, timing), `_resolve_internal_import()`, and `semantic_search()`. |
| `intelligence/analysis.py` | `find_circular_dependencies()` (DFS with canonical cycle rotation and line numbers), `analyze_dependencies()` (manifests, internal/external edges, cycles, potentially undeclared Python imports), `analyze_unused_code()` (candidate unused functions/classes/imports, unreferenced modules, duplicate names with disclaimer), `build_architecture_summary()`, and `answer_project_question()` (grounded `file:line` citations + optional semantic hits). |
| `intelligence/__init__.py` | Unified public exports for Phase 2 and Phase 3. |

---

## 3. Supported Languages & Manifests

| Language / Manifest | Extensions / Files | Analysis Mode | Extracted Elements |
|---|---|---|---|
| Python | `.py`, `.pyi` | `ast` (exact) | Classes, functions, async functions, methods, module variables, imports (`import`/`from`), inheritance, calls, references, syntax errors |
| C | `.c`, `.h` | `structural_heuristic` | Functions, structs, `#include` directives, line ranges (comment-stripped) |
| C++ | `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx` | `structural_heuristic` | Namespaces, classes, structs, functions, inheritance (`: public ...`), `#include` |
| Java | `.java` | `structural_heuristic` | Packages, imports, classes, interfaces, enums, methods (with parent class/interface), extends/implements |
| JavaScript | `.js`, `.mjs`, `.cjs`, `.jsx` | `structural_heuristic` | `import`/`require`, classes, inheritance, functions, arrow functions, JSX components |
| TypeScript | `.ts`, `.mts`, `.cts`, `.tsx` | `structural_heuristic` | Same as JS plus `interface` and `type` declarations and TSX components |
| HTML | `.html`, `.htm` | `structural_heuristic` | `<script src>`, `<link href>`, element `#id` symbols |
| CSS | `.css`, `.scss` | `structural_heuristic` | `@import`, selectors with block end lines |
| SQL | `.sql` | `structural_heuristic` | `CREATE TABLE/VIEW/INDEX/FUNCTION/PROCEDURE`, `FROM/JOIN/INTO/UPDATE` table refs |
| Manifests | `requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `CMakeLists.txt` | Structured stdlib/regex | Declared dependency names (parsed statically; never installed or executed) |

Additional languages can be added by implementing `LanguageParser` and registering it on `ParserRegistry`.

---

## 4. Database Schema (Version 3 Migration)

`MemoryStore.initialize()` migrates v1/v2 databases to v3 transactionally (`if current < 3:`), preserving all Phase 1 (`projects`, `sessions`, `messages`, `project_memories`, `preferences`, `legacy_command_*`) and Phase 2 (`embeddings`) rows.

New tables:

- `code_files (id PK, project_id FK -> projects, rel_path, language, size_bytes, line_count, content_hash, analysis_mode, parse_error, indexed_at, UNIQUE(project_id, rel_path))`
- `code_symbols (id PK, project_id FK, file_id FK -> code_files ON DELETE CASCADE, rel_path, name, symbol_type, parent_symbol, language, start_line, end_line, signature)`
- `code_imports (id PK, project_id FK, file_id FK -> code_files ON DELETE CASCADE, rel_path, language, raw_target, resolved_rel_path, line_number, import_kind, confidence)`
- `code_relations (id PK, project_id FK, file_id FK -> code_files ON DELETE CASCADE, source_symbol, target_name, relation_type, rel_path, line_number, confidence)`
- `code_manifests (id PK, project_id FK, rel_path, manifest_type, dependencies_json, indexed_at, UNIQUE(project_id, rel_path))`
- `code_index_meta (project_id PK FK, parser_version, last_indexed_at, files_indexed, files_skipped, duration_ms, limit_reached, limit_reasons_json)`

Indexes cover `(project_id, name)` on `code_symbols`, `(project_id, rel_path)` on `code_symbols`, `(project_id, resolved_rel_path)` on `code_imports`, `(project_id, target_name)` on `code_relations`, and `(project_id, language)` on `code_files`.

---

## 5. Incremental Indexing & Semantic Integration

1. **Discovery** walks `project_root` deterministically (`followlinks=False`), skipping ignored dirs, `.gitignore` rules, credential files, symlinks/junctions escaping `root`, binary files, and files exceeding limits.
2. **Incremental hashing** compares each file's SHA-256 content hash against `code_files.content_hash`. Unchanged files skip re-parsing and re-embedding (unless `force=True`, `PARSER_VERSION` changed, or embeddings are requested for a file not yet embedded under the active `(model_name, model_version)`).
3. **Deleted-file cleanup** runs when discovery completes without cancellation or hitting resource limits, removing stale `code_files` rows (cascading to symbols/imports/relations) and matching `project_doc` rows in `embeddings`.
4. **Batched Phase 2 embeddings** redact each symbol chunk (`MAX_CHUNK_CHARS=2_000`, `MAX_CHUNKS_PER_FILE=25`) and call `embedding_provider.embed_texts(...)` in batches of `EMBED_BATCH_SIZE=32`, storing vectors in `SQLiteVectorStore` with `source_type='project_doc'` and `project_id`.
5. **Scoped pruning** (`--prune`): calls `SQLiteVectorStore.delete_other_models(..., source_types=("project_doc",), project_id=project.id)`, ensuring conversation embeddings and other projects' embeddings are never wiped.
6. **Semantic search**: `ProjectIndexer.semantic_search()` redacts the query and filters strictly to `source_types=("project_doc",)` and `project_id=project.id`.

---

## 6. CLI Commands

Routed via `core/intent_detector.py` (`intent = "project_intel"`) so `project ...` never collides with `memory project ...`:

```text
project index [path] [--embed] [--cloud]
project index status [path]
project reindex [path] [--embed] [--prune] [--cloud]
project search <query> [--cloud]
project symbols <name>
project dependencies [path]
project graph [path]
project architecture [path]
project find unused [path]
project ask <question> [--cloud]
```

- `--cloud` always requires explicit typed `SEND` confirmation before initializing `GeminiEmbeddingProvider` or transmitting redacted code chunks/queries. Cancelling `SEND` returns immediately without contacting any cloud API.

---

## 7. Known Limitations

- Non-Python languages use comment-aware structural regex parsers (`structural_heuristic`), not full compiler ASTs (macros, templates, generics, overload resolution, and dynamic JS barrel re-exports are not evaluated).
- Call graphs and unused-code findings are static heuristic candidates only; dynamic imports, decorators, reflection, and framework entry points can cause false positives. Never delete code automatically.
- `ProjectIndexStore.replace_file_entry()` opens one transactional write connection per changed file (safe and simple, but ~3 s for 100 fresh files on Windows NTFS; incremental re-runs drop to ~162 ms for 100 unchanged files).
- Live local semantic indexing/search requires pulling an Ollama embedding model (e.g., `ollama pull nomic-embed-text`), as the host currently only has `llama3:latest`.
- `project ask` uses deterministic grounded index lookups plus optional Phase 2 semantic retrieval; it does not yet invoke an LLM synthesis agent or modify files (deferred to Phases 4–5).

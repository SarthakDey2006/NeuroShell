"""Incremental, SQLite-backed multi-language project indexer integrated with Phase 2 embeddings."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from agent.project_analyzer import redact_secrets
from intelligence.discovery import (
    DEFAULT_INDEX_MAX_FILES,
    DEFAULT_INDEX_MAX_FILE_BYTES,
    DEFAULT_INDEX_MAX_TOTAL_BYTES,
    DEFAULT_INDEX_TIMEOUT_SECONDS,
    CancelCallback,
    discover_project_files,
)
from intelligence.embeddings import EmbeddingProvider
from intelligence.parsers import PARSER_VERSION, ParsedFile, ParserRegistry, parse_manifest
from intelligence.vector_store import SQLiteVectorStore, SearchResult
from memory.manager import MemoryManager
from memory.store import MemoryStore


MAX_CHUNK_CHARS = 2_000
MAX_CHUNKS_PER_FILE = 25
EMBED_BATCH_SIZE = 32


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _resolve_internal_import(raw_target: str, source_rel: str, language: str, known_files: set[str]) -> str:
    """Resolve an import/include path to a known project-relative file when determinable."""
    src_dir = Path(source_rel).parent
    if language == "python":
        if raw_target.startswith("."):
            dots = len(raw_target) - len(raw_target.lstrip("."))
            base = src_dir
            for _ in range(max(0, dots - 1)):
                base = base.parent
            tail = raw_target.lstrip(".")
            parts = tail.split(".") if tail else []
            prefix = base.joinpath(*parts) if parts else base
        else:
            prefix = Path(*raw_target.split("."))
        for candidate in (f"{prefix.as_posix()}.py", f"{prefix.as_posix()}/__init__.py"):
            normalized = candidate.removeprefix("./")
            if normalized in known_files:
                return normalized
        return ""

    if language in {"c", "cpp"}:
        rel_candidate = (src_dir / raw_target).as_posix()
        for candidate in (rel_candidate, raw_target):
            norm = os.path.normpath(candidate).replace("\\", "/")
            if norm in known_files:
                return norm
        return ""

    if language in {"javascript", "typescript"} and raw_target.startswith("."):
        base = os.path.normpath((src_dir / raw_target).as_posix()).replace("\\", "/")
        for ext in ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"):
            candidate = base + ext
            if candidate in known_files:
                return candidate
        return ""

    if language == "java" and not raw_target.endswith(".*"):
        suffix = raw_target.replace(".", "/") + ".java"
        for known in known_files:
            if known.endswith(suffix):
                return known
        return ""

    return ""


@dataclass(frozen=True)
class IndexReport:
    project_id: str
    root_path: str
    files_discovered: int
    files_indexed: int
    files_unchanged: int
    files_deleted: int
    files_skipped: int
    symbols_extracted: int
    imports_extracted: int
    relations_extracted: int
    manifests_indexed: int
    chunks_embedded: int
    duration_ms: float
    limit_reached: bool
    limit_reasons: tuple[str, ...]
    cancelled: bool = False


class ProjectIndexStore:
    """SQLite query/write layer for Phase 3 code_* tables."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def get_file_hashes(self, project_id: str) -> dict[str, tuple[int, str]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT id, rel_path, content_hash FROM code_files WHERE project_id = ?",
                (project_id,),
            ).fetchall()
        return {row["rel_path"]: (int(row["id"]), str(row["content_hash"])) for row in rows}

    def get_meta(self, project_id: str) -> dict[str, Any] | None:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute("SELECT * FROM code_index_meta WHERE project_id = ?", (project_id,)).fetchone()
        if row is None:
            return None
        try:
            reasons = json.loads(row["limit_reasons_json"])
        except json.JSONDecodeError:
            reasons = []
        return {
            "project_id": row["project_id"],
            "parser_version": row["parser_version"],
            "last_indexed_at": row["last_indexed_at"],
            "files_indexed": int(row["files_indexed"]),
            "files_skipped": int(row["files_skipped"]),
            "duration_ms": float(row["duration_ms"]),
            "limit_reached": bool(row["limit_reached"]),
            "limit_reasons": reasons,
        }

    def replace_file_entry(
        self,
        *,
        project_id: str,
        rel_path: str,
        size_bytes: int,
        content_hash: str,
        parsed: ParsedFile,
        resolved_imports: list[str],
    ) -> int:
        self.store.initialize()
        now = _utc_now()
        with self.store._lock, self.store._connect(write=True) as conn:
            existing = conn.execute(
                "SELECT id FROM code_files WHERE project_id = ? AND rel_path = ?",
                (project_id, rel_path),
            ).fetchone()
            if existing is not None:
                conn.execute("DELETE FROM code_files WHERE id = ?", (existing["id"],))
            cursor = conn.execute(
                """
                INSERT INTO code_files (
                    project_id, rel_path, language, size_bytes, line_count,
                    content_hash, analysis_mode, parse_error, indexed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    rel_path,
                    parsed.language,
                    size_bytes,
                    parsed.line_count,
                    content_hash,
                    parsed.analysis_mode,
                    parsed.parse_error,
                    now,
                ),
            )
            file_id = int(cursor.lastrowid)
            if parsed.symbols:
                conn.executemany(
                    """
                    INSERT INTO code_symbols (
                        project_id, file_id, rel_path, name, symbol_type,
                        parent_symbol, language, start_line, end_line, signature
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            project_id,
                            file_id,
                            rel_path,
                            sym.name,
                            sym.symbol_type,
                            sym.parent_symbol,
                            parsed.language,
                            sym.start_line,
                            sym.end_line,
                            sym.signature,
                        )
                        for sym in parsed.symbols
                    ],
                )
            if parsed.imports:
                conn.executemany(
                    """
                    INSERT INTO code_imports (
                        project_id, file_id, rel_path, language, raw_target,
                        resolved_rel_path, line_number, import_kind, confidence
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            project_id,
                            file_id,
                            rel_path,
                            parsed.language,
                            imp.raw_target,
                            resolved_imports[idx],
                            imp.line_number,
                            imp.import_kind,
                            imp.confidence,
                        )
                        for idx, imp in enumerate(parsed.imports)
                    ],
                )
            if parsed.relations:
                conn.executemany(
                    """
                    INSERT INTO code_relations (
                        project_id, file_id, source_symbol, target_name,
                        relation_type, rel_path, line_number, confidence
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            project_id,
                            file_id,
                            rel.source_symbol,
                            rel.target_name,
                            rel.relation_type,
                            rel_path,
                            rel.line_number,
                            rel.confidence,
                        )
                        for rel in parsed.relations
                    ],
                )
            return file_id

    def has_file_embedding(self, project_id: str, rel_path: str, model_name: str, model_version: str) -> bool:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM embeddings
                WHERE source_type = 'project_doc' AND project_id = ?
                  AND model_name = ? AND model_version = ?
                  AND (source_id = ? OR source_id LIKE ?)
                LIMIT 1
                """,
                (project_id, model_name, model_version, f"{project_id}:{rel_path}", f"{project_id}:{rel_path}::%"),
            ).fetchone()
        return row is not None

    def delete_file_entries(self, project_id: str, rel_paths: list[str]) -> int:
        if not rel_paths:
            return 0
        self.store.initialize()
        with self.store._lock, self.store._connect(write=True) as conn:
            removed = 0
            for rel_path in rel_paths:
                cursor = conn.execute(
                    "DELETE FROM code_files WHERE project_id = ? AND rel_path = ?",
                    (project_id, rel_path),
                )
                removed += cursor.rowcount
                conn.execute(
                    "DELETE FROM embeddings WHERE source_type = 'project_doc' AND project_id = ? AND (source_id = ? OR source_id LIKE ?)",
                    (project_id, f"{project_id}:{rel_path}", f"{project_id}:{rel_path}::%"),
                )
            return removed

    def replace_manifest(self, project_id: str, rel_path: str, manifest_type: str, deps: list[str]) -> None:
        self.store.initialize()
        now = _utc_now()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO code_manifests (project_id, rel_path, manifest_type, dependencies_json, indexed_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_id, rel_path) DO UPDATE SET
                    manifest_type = excluded.manifest_type,
                    dependencies_json = excluded.dependencies_json,
                    indexed_at = excluded.indexed_at
                """,
                (project_id, rel_path, manifest_type, json.dumps(deps, ensure_ascii=False), now),
            )

    def delete_stale_manifests(self, project_id: str, keep_paths: set[str]) -> None:
        self.store.initialize()
        with self.store._lock, self.store._connect(write=True) as conn:
            rows = conn.execute(
                "SELECT rel_path FROM code_manifests WHERE project_id = ?", (project_id,)
            ).fetchall()
            for row in rows:
                if row["rel_path"] not in keep_paths:
                    conn.execute(
                        "DELETE FROM code_manifests WHERE project_id = ? AND rel_path = ?",
                        (project_id, row["rel_path"]),
                    )

    def save_meta(
        self,
        *,
        project_id: str,
        files_indexed: int,
        files_skipped: int,
        duration_ms: float,
        limit_reached: bool,
        limit_reasons: tuple[str, ...],
    ) -> None:
        self.store.initialize()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO code_index_meta (
                    project_id, parser_version, last_indexed_at,
                    files_indexed, files_skipped, duration_ms,
                    limit_reached, limit_reasons_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    parser_version = excluded.parser_version,
                    last_indexed_at = excluded.last_indexed_at,
                    files_indexed = excluded.files_indexed,
                    files_skipped = excluded.files_skipped,
                    duration_ms = excluded.duration_ms,
                    limit_reached = excluded.limit_reached,
                    limit_reasons_json = excluded.limit_reasons_json
                """,
                (
                    project_id,
                    PARSER_VERSION,
                    _utc_now(),
                    files_indexed,
                    files_skipped,
                    round(duration_ms, 2),
                    1 if limit_reached else 0,
                    json.dumps(list(limit_reasons)),
                ),
            )

    def list_files(self, project_id: str) -> list[dict[str, Any]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_files WHERE project_id = ? ORDER BY rel_path",
                (project_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def find_symbols(self, project_id: str, name_query: str = "", *, limit: int = 100) -> list[dict[str, Any]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            if name_query.strip():
                pattern = f"%{name_query.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')}%"
                rows = conn.execute(
                    """
                    SELECT * FROM code_symbols
                    WHERE project_id = ? AND name LIKE ? ESCAPE '\\'
                    ORDER BY rel_path, start_line LIMIT ?
                    """,
                    (project_id, pattern, max(1, min(limit, 500))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM code_symbols WHERE project_id = ? ORDER BY rel_path, start_line LIMIT ?",
                    (project_id, max(1, min(limit, 500))),
                ).fetchall()
        return [dict(row) for row in rows]

    def list_all_symbols(self, project_id: str) -> list[dict[str, Any]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_symbols WHERE project_id = ? ORDER BY rel_path, start_line",
                (project_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_imports(self, project_id: str) -> list[dict[str, Any]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_imports WHERE project_id = ? ORDER BY rel_path, line_number",
                (project_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_relations(self, project_id: str) -> list[dict[str, Any]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_relations WHERE project_id = ? ORDER BY rel_path, line_number",
                (project_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_manifests(self, project_id: str) -> list[dict[str, Any]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_manifests WHERE project_id = ? ORDER BY rel_path",
                (project_id,),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["dependencies"] = json.loads(item.pop("dependencies_json", "[]"))
            except json.JSONDecodeError:
                item["dependencies"] = []
            result.append(item)
        return result

    def status_summary(self, project_id: str) -> dict[str, Any]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            lang_rows = conn.execute(
                "SELECT language, COUNT(*) AS c FROM code_files WHERE project_id = ? GROUP BY language ORDER BY c DESC",
                (project_id,),
            ).fetchall()
            sym_count = conn.execute(
                "SELECT COUNT(*) AS c FROM code_symbols WHERE project_id = ?", (project_id,)
            ).fetchone()["c"]
            imp_count = conn.execute(
                "SELECT COUNT(*) AS c FROM code_imports WHERE project_id = ?", (project_id,)
            ).fetchone()["c"]
            rel_count = conn.execute(
                "SELECT COUNT(*) AS c FROM code_relations WHERE project_id = ?", (project_id,)
            ).fetchone()["c"]
            man_count = conn.execute(
                "SELECT COUNT(*) AS c FROM code_manifests WHERE project_id = ?", (project_id,)
            ).fetchone()["c"]
        return {
            "project_id": project_id,
            "meta": self.get_meta(project_id),
            "languages": {row["language"]: int(row["c"]) for row in lang_rows},
            "file_count": sum(int(row["c"]) for row in lang_rows),
            "symbol_count": int(sym_count),
            "import_count": int(imp_count),
            "relation_count": int(rel_count),
            "manifest_count": int(man_count),
        }


def _build_symbol_chunks(
    project_id: str,
    project_name: str,
    rel_path: str,
    content: str,
    parsed: ParsedFile,
) -> list[dict[str, Any]]:
    lines = content.splitlines()
    chunks: list[dict[str, Any]] = []
    if parsed.symbols:
        for sym in parsed.symbols[:MAX_CHUNKS_PER_FILE]:
            if sym.symbol_type == "variable":
                continue
            start = max(1, sym.start_line)
            end = min(len(lines), max(start, sym.end_line))
            snippet = "\n".join(lines[start - 1 : end])
            redacted, _ = redact_secrets(snippet)
            text = f"FILE: {rel_path}:{start}-{end} ({parsed.language} {sym.symbol_type} {sym.name})\n{redacted[:MAX_CHUNK_CHARS]}"
            chunks.append(
                {
                    "source_id": f"{project_id}:{rel_path}::{sym.name}#{start}",
                    "text": text,
                    "digest": _sha256_text(text),
                    "metadata": {
                        "path": rel_path,
                        "language": parsed.language,
                        "symbol": sym.name,
                        "symbol_type": sym.symbol_type,
                        "start_line": start,
                        "end_line": end,
                        "project_name": project_name,
                    },
                }
            )
    if not chunks and content.strip():
        redacted, _ = redact_secrets(content[:MAX_CHUNK_CHARS])
        text = f"FILE: {rel_path}:1-{len(lines)} ({parsed.language})\n{redacted}"
        chunks.append(
            {
                "source_id": f"{project_id}:{rel_path}",
                "text": text,
                "digest": _sha256_text(text),
                "metadata": {
                    "path": rel_path,
                    "language": parsed.language,
                    "symbol": "",
                    "start_line": 1,
                    "end_line": max(1, len(lines)),
                    "project_name": project_name,
                },
            }
        )
    return chunks


class ProjectIndexer:
    """Orchestrates discovery, parsing, incremental SQLite indexing, and optional embedding."""

    def __init__(
        self,
        memory_manager: MemoryManager,
        *,
        registry: ParserRegistry | None = None,
        index_store: ProjectIndexStore | None = None,
        vector_store: SQLiteVectorStore | None = None,
    ) -> None:
        self.memory_manager = memory_manager
        self.registry = registry or ParserRegistry()
        self.index_store = index_store or ProjectIndexStore(memory_manager.store)
        self.vector_store = vector_store or SQLiteVectorStore(memory_manager.store)

    def index_project(
        self,
        project_root: str | os.PathLike[str],
        *,
        force: bool = False,
        max_files: int = DEFAULT_INDEX_MAX_FILES,
        max_file_bytes: int = DEFAULT_INDEX_MAX_FILE_BYTES,
        max_total_bytes: int = DEFAULT_INDEX_MAX_TOTAL_BYTES,
        timeout_seconds: float = DEFAULT_INDEX_TIMEOUT_SECONDS,
        respect_gitignore: bool = True,
        cancel_event: threading.Event | None = None,
        should_cancel: CancelCallback | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        prune_old_models: bool = False,
        progress_cb: Callable[[str], None] | None = None,
    ) -> IndexReport:
        started = time.monotonic()
        project = self.memory_manager.register_project(project_root)
        discovery = discover_project_files(
            project_root,
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            timeout_seconds=timeout_seconds,
            respect_gitignore=respect_gitignore,
            cancel_event=cancel_event,
            should_cancel=should_cancel,
        )

        meta = self.index_store.get_meta(project.id)
        parser_changed = meta is not None and meta["parser_version"] != PARSER_VERSION
        effective_force = force or parser_changed

        existing_hashes = self.index_store.get_file_hashes(project.id)
        known_paths = {f.rel_path for f in discovery.files}
        deleted_paths = sorted(set(existing_hashes) - known_paths) if not discovery.cancelled and not discovery.limit_reached else []
        files_deleted = self.index_store.delete_file_entries(project.id, deleted_paths)

        files_indexed = 0
        files_unchanged = 0
        total_symbols = 0
        total_imports = 0
        total_relations = 0
        chunks_to_embed: list[dict[str, Any]] = []
        cancelled = discovery.cancelled
        limit_reasons = list(discovery.limit_reasons)

        for item in discovery.files:
            if (cancel_event is not None and cancel_event.is_set()) or (
                should_cancel is not None and should_cancel()
            ):
                cancelled = True
                if "cancelled" not in limit_reasons:
                    limit_reasons.append("cancelled")
                break
            if (time.monotonic() - started) >= timeout_seconds:
                if "timeout" not in limit_reasons:
                    limit_reasons.append("timeout")
                break

            try:
                content = item.abs_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            digest = _sha256_text(content)
            prev = existing_hashes.get(item.rel_path)
            if not effective_force and prev is not None and prev[1] == digest:
                files_unchanged += 1
                if embedding_provider is not None and not self.index_store.has_file_embedding(
                    project.id,
                    item.rel_path,
                    embedding_provider.model_name,
                    embedding_provider.model_version,
                ):
                    parser = self.registry.get(item.language)
                    if parser is not None:
                        parsed = parser.parse(content, rel_path=item.rel_path, language=item.language)
                        chunks_to_embed.extend(
                            _build_symbol_chunks(project.id, project.name, item.rel_path, content, parsed)
                        )
                continue

            parser = self.registry.get(item.language)
            if parser is None:
                continue
            parsed = parser.parse(content, rel_path=item.rel_path, language=item.language)
            resolved_imports = [
                _resolve_internal_import(imp.raw_target, item.rel_path, item.language, known_paths)
                for imp in parsed.imports
            ]
            self.index_store.replace_file_entry(
                project_id=project.id,
                rel_path=item.rel_path,
                size_bytes=item.size_bytes,
                content_hash=digest,
                parsed=parsed,
                resolved_imports=resolved_imports,
            )
            files_indexed += 1
            total_symbols += len(parsed.symbols)
            total_imports += len(parsed.imports)
            total_relations += len(parsed.relations)
            if progress_cb:
                progress_cb(f"Indexed {item.rel_path} ({item.language}: {len(parsed.symbols)} symbols)")

            if embedding_provider is not None:
                # Clear stale chunk embeddings for this changed file before re-embedding.
                with self.memory_manager.store._lock, self.memory_manager.store._connect(write=True) as conn:
                    conn.execute(
                        "DELETE FROM embeddings WHERE source_type = 'project_doc' AND project_id = ? AND (source_id = ? OR source_id LIKE ?)",
                        (project.id, f"{project.id}:{item.rel_path}", f"{project.id}:{item.rel_path}::%"),
                    )
                chunks_to_embed.extend(
                    _build_symbol_chunks(project.id, project.name, item.rel_path, content, parsed)
                )

        # Manifests
        manifest_paths: set[str] = set()
        manifests_indexed = 0
        for manifest in discovery.manifests:
            manifest_paths.add(manifest.rel_path)
            try:
                content = manifest.abs_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            deps = parse_manifest(manifest.manifest_type, content)
            self.index_store.replace_manifest(project.id, manifest.rel_path, manifest.manifest_type, deps)
            manifests_indexed += 1
        if not cancelled and not discovery.limit_reached:
            self.index_store.delete_stale_manifests(project.id, manifest_paths)

        # Embeddings (reusing Phase 2 provider & SQLiteVectorStore)
        chunks_embedded = 0
        if embedding_provider is not None and chunks_to_embed and not cancelled:
            for offset in range(0, len(chunks_to_embed), EMBED_BATCH_SIZE):
                if (cancel_event is not None and cancel_event.is_set()) or (
                    should_cancel is not None and should_cancel()
                ):
                    cancelled = True
                    if "cancelled" not in limit_reasons:
                        limit_reasons.append("cancelled")
                    break
                batch = chunks_to_embed[offset : offset + EMBED_BATCH_SIZE]
                texts = [c["text"] for c in batch]
                vectors = embedding_provider.embed_texts(texts)
                for chunk, vector in zip(batch, vectors):
                    self.vector_store.upsert(
                        source_type="project_doc",
                        source_id=chunk["source_id"],
                        text_preview=chunk["text"],
                        content_hash=chunk["digest"],
                        vector=vector,
                        provider=embedding_provider.provider_name,
                        model_name=embedding_provider.model_name,
                        model_version=embedding_provider.model_version,
                        project_id=project.id,
                        session_id=None,
                        metadata=chunk["metadata"],
                    )
                    chunks_embedded += 1
            if prune_old_models and not cancelled:
                self.vector_store.delete_other_models(
                    embedding_provider.model_name,
                    embedding_provider.model_version,
                    source_types=("project_doc",),
                    project_id=project.id,
                )

        duration_ms = (time.monotonic() - started) * 1000.0
        self.index_store.save_meta(
            project_id=project.id,
            files_indexed=len(discovery.files),
            files_skipped=discovery.skipped_count,
            duration_ms=duration_ms,
            limit_reached=bool(limit_reasons),
            limit_reasons=tuple(limit_reasons),
        )
        return IndexReport(
            project_id=project.id,
            root_path=str(discovery.root),
            files_discovered=len(discovery.files),
            files_indexed=files_indexed,
            files_unchanged=files_unchanged,
            files_deleted=files_deleted,
            files_skipped=discovery.skipped_count,
            symbols_extracted=total_symbols,
            imports_extracted=total_imports,
            relations_extracted=total_relations,
            manifests_indexed=manifests_indexed,
            chunks_embedded=chunks_embedded,
            duration_ms=round(duration_ms, 2),
            limit_reached=bool(limit_reasons),
            limit_reasons=tuple(limit_reasons),
            cancelled=cancelled,
        )

    def semantic_search(
        self,
        project_root: str | os.PathLike[str],
        query: str,
        provider: EmbeddingProvider,
        *,
        top_k: int = 5,
        min_score: float = 0.0,
    ) -> list[SearchResult]:
        """Search indexed project_doc embeddings strictly isolated to project_root."""
        project = self.memory_manager.store.get_project_by_root(project_root)
        if project is None:
            return []
        clean_query, _ = redact_secrets(query.strip())
        if not clean_query:
            return []
        query_vector = provider.embed_texts([clean_query])[0]
        return self.vector_store.search(
            query_vector,
            provider.model_name,
            provider.model_version,
            source_types=("project_doc",),
            project_id=project.id,
            top_k=top_k,
            min_score=min_score,
        )

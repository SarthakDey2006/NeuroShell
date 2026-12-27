"""Incremental semantic indexing and retrieval over memory and project docs."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from agent.project_analyzer import collect_project_excerpts, redact_secrets
from intelligence.embeddings import EmbeddingProvider
from intelligence.vector_store import SQLiteVectorStore, SearchResult
from memory.manager import MemoryManager


@dataclass(frozen=True)
class IndexStats:
    indexed: int
    skipped_unchanged: int
    deleted_stale: int = 0
    pruned_old_models: int = 0


def _content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _doc_source_id(project_id: str, relative_path: str) -> str:
    return f"{project_id}:{relative_path}"


class SemanticSearchService:
    """Orchestrates incremental embeddings, re-indexing, and similarity search."""

    def __init__(
        self,
        memory_manager: MemoryManager,
        provider: EmbeddingProvider,
        vector_store: SQLiteVectorStore | None = None,
    ) -> None:
        self.memory_manager = memory_manager
        self.provider = provider
        self.vector_store = vector_store or SQLiteVectorStore(memory_manager.store)

    def _needs_update(self, source_type: str, source_id: str, digest: str, *, force: bool) -> bool:
        if force:
            return True
        existing = self.vector_store.get_content_hash(
            source_type,
            source_id,
            self.provider.model_name,
            self.provider.model_version,
        )
        return existing != digest

    def _embed_and_store_batch(self, items: list[dict[str, Any]]) -> int:
        if not items:
            return 0
        texts = [item["text"] for item in items]
        vectors = self.provider.embed_texts(texts)
        for item, vector in zip(items, vectors):
            self.vector_store.upsert(
                source_type=item["source_type"],
                source_id=item["source_id"],
                text_preview=item["text"],
                content_hash=item["digest"],
                vector=vector,
                provider=self.provider.provider_name,
                model_name=self.provider.model_name,
                model_version=self.provider.model_version,
                project_id=item.get("project_id"),
                session_id=item.get("session_id"),
                metadata=item.get("metadata"),
            )
        return len(items)

    def index_all_memories(self, *, project_root: str | os.PathLike[str] | None = None, force: bool = False) -> IndexStats:
        """Incrementally embed conversation messages and project memories."""
        pending: list[dict[str, Any]] = []
        skipped = 0
        store = self.memory_manager.store

        # Conversations
        sessions = store.list_sessions(limit=500)
        for session in sessions:
            if project_root is not None:
                project = store.get_project_by_root(project_root)
                if project is None or session.project_id != project.id:
                    continue
            for msg in store.get_messages(session.id, limit=500):
                redacted, _ = redact_secrets(msg.content)
                text = f"{msg.role}: {redacted}"
                digest = _content_hash(text)
                sid = str(msg.id)
                if not self._needs_update("message", sid, digest, force=force):
                    skipped += 1
                    continue
                pending.append(
                    {
                        "source_type": "message",
                        "source_id": sid,
                        "text": text,
                        "digest": digest,
                        "project_id": session.project_id,
                        "session_id": session.id,
                        "metadata": {"role": msg.role, "session_title": session.title},
                    }
                )

        # Project memories
        if project_root is not None:
            proj = store.get_project_by_root(project_root)
            projects = [proj] if proj else []
        else:
            projects = store.list_projects(limit=500)

        for project in projects:
            if project is None:
                continue
            for item in store.list_project_memories(project.id, limit=500):
                raw_text = f"[{item.kind}] {item.title}\n{item.content}"
                if item.outcome:
                    raw_text += f"\nOutcome: {item.outcome}"
                text, _ = redact_secrets(raw_text)
                digest = _content_hash(text)
                sid = str(item.id)
                if not self._needs_update("project_memory", sid, digest, force=force):
                    skipped += 1
                    continue
                pending.append(
                    {
                        "source_type": "project_memory",
                        "source_id": sid,
                        "text": text,
                        "digest": digest,
                        "project_id": project.id,
                        "session_id": None,
                        "metadata": {"kind": item.kind, "title": item.title, "project_name": project.name},
                    }
                )

        indexed = self._embed_and_store_batch(pending)
        return IndexStats(indexed=indexed, skipped_unchanged=skipped)

    def index_project_documents(
        self,
        project_root: str | os.PathLike[str],
        *,
        max_files: int = 50,
        force: bool = False,
    ) -> IndexStats:
        """Incrementally embed bounded, secret-redacted Python project documents."""
        project = self.memory_manager.register_project(project_root)
        files, _redactions = collect_project_excerpts(project_root, limit=max_files)
        pending: list[dict[str, Any]] = []
        skipped = 0
        for rel_path, content in files:
            text = f"FILE: {rel_path}\n{content}"
            digest = _content_hash(text)
            sid = _doc_source_id(project.id, rel_path)
            if not self._needs_update("project_doc", sid, digest, force=force):
                skipped += 1
                continue
            pending.append(
                {
                    "source_type": "project_doc",
                    "source_id": sid,
                    "text": text,
                    "digest": digest,
                    "project_id": project.id,
                    "session_id": None,
                    "metadata": {"path": rel_path, "project_name": project.name},
                }
            )
        indexed = self._embed_and_store_batch(pending)
        return IndexStats(indexed=indexed, skipped_unchanged=skipped)

    def reindex(
        self,
        *,
        project_root: str | os.PathLike[str] | None = None,
        include_docs: bool = False,
        clear_other_models: bool = False,
    ) -> IndexStats:
        """Re-embed memories (and optionally docs) under the active model/version."""
        mem_stats = self.index_all_memories(project_root=project_root, force=True)
        doc_indexed = 0
        doc_skipped = 0
        if include_docs and project_root is not None:
            doc_stats = self.index_project_documents(project_root, force=True)
            doc_indexed = doc_stats.indexed
            doc_skipped = doc_stats.skipped_unchanged
        pruned = (
            self.vector_store.delete_other_models(self.provider.model_name, self.provider.model_version)
            if clear_other_models
            else 0
        )
        return IndexStats(
            indexed=mem_stats.indexed + doc_indexed,
            skipped_unchanged=mem_stats.skipped_unchanged + doc_skipped,
            pruned_old_models=pruned,
        )

    def delete_document_embedding(self, project_root: str | os.PathLike[str], relative_path: str) -> int:
        project = self.memory_manager.store.get_project_by_root(project_root)
        if project is None:
            return 0
        return self.vector_store.delete_source("project_doc", _doc_source_id(project.id, relative_path))

    def clear_embeddings(self) -> int:
        return self.vector_store.delete_all()

    def search(
        self,
        query: str,
        *,
        source_types: Sequence[str] | None = None,
        project_root: str | os.PathLike[str] | None = None,
        session_id: str | None = None,
        metadata_filter: dict[str, Any] | None = None,
        top_k: int = 5,
        min_score: float = 0.0,
    ) -> list[SearchResult]:
        clean_query, _ = redact_secrets(query.strip())
        if not clean_query:
            return []
        project_id: str | None = None
        if project_root is not None:
            project = self.memory_manager.store.get_project_by_root(project_root)
            if project is None:
                return []
            project_id = project.id
        query_vector = self.provider.embed_texts([clean_query])[0]
        return self.vector_store.search(
            query_vector,
            self.provider.model_name,
            self.provider.model_version,
            source_types=source_types,
            project_id=project_id,
            session_id=session_id,
            metadata_filter=metadata_filter,
            top_k=top_k,
            min_score=min_score,
        )

    def retrieve_similar_tasks(
        self,
        query: str,
        *,
        project_root: str | os.PathLike[str] | None = None,
        top_k: int = 5,
    ) -> list[SearchResult]:
        return self.search(
            query,
            source_types=("project_memory",),
            project_root=project_root,
            metadata_filter={"kind": "task"},
            top_k=top_k,
        )

    def retrieve_context_memories(
        self,
        query: str,
        *,
        project_root: str | os.PathLike[str] | None = None,
        session_id: str | None = None,
        top_k: int = 3,
    ) -> list[SearchResult]:
        return self.search(
            query,
            source_types=("message", "project_memory"),
            project_root=project_root,
            session_id=session_id,
            top_k=top_k,
        )

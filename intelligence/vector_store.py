"""SQLite-backed float32 vector store with model-version tracking and filtering."""

from __future__ import annotations

import json
import math
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence

from agent.project_analyzer import redact_secrets
from memory.models import PersistentMemoryError, VALID_EMBEDDING_SOURCE_TYPES
from memory.store import MemoryStore, _sanitize_preference_value


@dataclass(frozen=True)
class EmbeddingRecord:
    id: int
    source_type: str
    source_id: str
    project_id: str | None
    session_id: str | None
    provider: str
    model_name: str
    model_version: str
    dimension: int
    content_hash: str
    text_preview: str
    metadata: dict[str, Any]
    updated_at: str


@dataclass(frozen=True)
class SearchResult:
    score: float
    record: EmbeddingRecord


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def pack_vector(vector: Sequence[float]) -> bytes:
    if not vector:
        raise PersistentMemoryError("Cannot pack an empty embedding vector.")
    values: list[float] = []
    for item in vector:
        num = float(item)
        if not math.isfinite(num):
            raise PersistentMemoryError("Embedding vector contains non-finite values.")
        values.append(num)
    return struct.pack(f"<{len(values)}f", *values)


def unpack_vector(blob: bytes, dimension: int) -> tuple[float, ...]:
    expected_bytes = dimension * 4
    if dimension <= 0 or len(blob) != expected_bytes:
        raise PersistentMemoryError("Stored embedding blob length does not match its dimension.")
    return struct.unpack(f"<{dimension}f", blob)


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for x, y in zip(a, b):
        dot += x * y
        norm_a += x * x
        norm_b += y * y
    if norm_a <= 0.0 or norm_b <= 0.0:
        return 0.0
    return dot / (math.sqrt(norm_a) * math.sqrt(norm_b))


def _metadata_matches(metadata: dict[str, Any], required: dict[str, Any] | None) -> bool:
    if not required:
        return True
    for key, expected in required.items():
        if key not in metadata or metadata[key] != expected:
            return False
    return True


class SQLiteVectorStore:
    """Stores versioned float32 embeddings inside NeuroShell's existing SQLite DB."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def upsert(
        self,
        *,
        source_type: str,
        source_id: str,
        text_preview: str,
        content_hash: str,
        vector: Sequence[float],
        provider: str,
        model_name: str,
        model_version: str,
        project_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.store.initialize()
        if source_type not in VALID_EMBEDDING_SOURCE_TYPES:
            raise PersistentMemoryError(f"Invalid embedding source type {source_type!r}.")
        blob = pack_vector(vector)
        dimension = len(vector)
        redacted_preview, _ = redact_secrets(text_preview)
        preview = redacted_preview.strip()[:400]
        clean_meta: dict[str, Any] = {}
        if metadata:
            sanitized, _ = _sanitize_preference_value(metadata)
            if isinstance(sanitized, dict):
                clean_meta = sanitized
        now = _utc_now()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO embeddings (
                    source_type, source_id, project_id, session_id,
                    provider, model_name, model_version, dimension,
                    content_hash, text_preview, metadata_json, vector,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_type, source_id, model_name, model_version) DO UPDATE SET
                    project_id = excluded.project_id,
                    session_id = excluded.session_id,
                    provider = excluded.provider,
                    dimension = excluded.dimension,
                    content_hash = excluded.content_hash,
                    text_preview = excluded.text_preview,
                    metadata_json = excluded.metadata_json,
                    vector = excluded.vector,
                    updated_at = excluded.updated_at
                """,
                (
                    source_type,
                    str(source_id),
                    project_id,
                    session_id,
                    provider,
                    model_name,
                    model_version,
                    dimension,
                    content_hash,
                    preview,
                    json.dumps(clean_meta, ensure_ascii=False),
                    blob,
                    now,
                    now,
                ),
            )

    def get_content_hash(
        self,
        source_type: str,
        source_id: str,
        model_name: str,
        model_version: str,
    ) -> str | None:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute(
                """
                SELECT content_hash FROM embeddings
                WHERE source_type = ? AND source_id = ? AND model_name = ? AND model_version = ?
                """,
                (source_type, str(source_id), model_name, model_version),
            ).fetchone()
        return str(row["content_hash"]) if row else None

    def delete_source(self, source_type: str, source_id: str) -> int:
        self.store.initialize()
        with self.store._lock, self.store._connect(write=True) as conn:
            cursor = conn.execute(
                "DELETE FROM embeddings WHERE source_type = ? AND source_id = ?",
                (source_type, str(source_id)),
            )
            return cursor.rowcount

    def delete_other_models(
        self,
        active_model: str,
        active_version: str,
        *,
        source_types: Sequence[str] | None = None,
        project_id: str | None = None,
    ) -> int:
        self.store.initialize()
        clauses = ["NOT (model_name = ? AND model_version = ?)"]
        params: list[Any] = [active_model, active_version]
        if source_types:
            placeholders = ", ".join("?" for _ in source_types)
            clauses.append(f"source_type IN ({placeholders})")
            params.extend(source_types)
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        with self.store._lock, self.store._connect(write=True) as conn:
            cursor = conn.execute(
                f"DELETE FROM embeddings WHERE {' AND '.join(clauses)}",
                params,
            )
            return cursor.rowcount

    def delete_all(self) -> int:
        self.store.initialize()
        with self.store._lock, self.store._connect(write=True) as conn:
            cursor = conn.execute("DELETE FROM embeddings")
            return cursor.rowcount

    def list_models(self) -> list[dict[str, Any]]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                """
                SELECT provider, model_name, model_version, dimension, COUNT(*) AS count
                FROM embeddings
                GROUP BY provider, model_name, model_version, dimension
                ORDER BY model_name, model_version
                """
            ).fetchall()
        return [
            {
                "provider": row["provider"],
                "model_name": row["model_name"],
                "model_version": row["model_version"],
                "dimension": int(row["dimension"]),
                "count": int(row["count"]),
            }
            for row in rows
        ]

    def count(
        self,
        *,
        source_type: str | None = None,
        model_name: str | None = None,
        model_version: str | None = None,
    ) -> int:
        self.store.initialize()
        clauses: list[str] = []
        params: list[Any] = []
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if model_name:
            clauses.append("model_name = ?")
            params.append(model_name)
        if model_version:
            clauses.append("model_version = ?")
            params.append(model_version)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute(f"SELECT COUNT(*) AS c FROM embeddings {where}", params).fetchone()
        return int(row["c"]) if row else 0

    def search(
        self,
        query_vector: Sequence[float],
        model_name: str,
        model_version: str,
        *,
        source_types: Sequence[str] | None = None,
        project_id: str | None = None,
        session_id: str | None = None,
        metadata_filter: dict[str, Any] | None = None,
        top_k: int = 5,
        min_score: float = -1.0,
    ) -> list[SearchResult]:
        self.store.initialize()
        if top_k <= 0 or not query_vector:
            return []
        clauses = ["model_name = ?", "model_version = ?", "dimension = ?"]
        params: list[Any] = [model_name, model_version, len(query_vector)]
        if source_types:
            placeholders = ", ".join("?" for _ in source_types)
            clauses.append(f"source_type IN ({placeholders})")
            params.extend(source_types)
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)

        sql = f"SELECT * FROM embeddings WHERE {' AND '.join(clauses)}"
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        scored: list[SearchResult] = []
        for row in rows:
            try:
                meta = json.loads(row["metadata_json"])
                if not isinstance(meta, dict):
                    meta = {}
            except json.JSONDecodeError:
                meta = {}
            if not _metadata_matches(meta, metadata_filter):
                continue
            try:
                vec = unpack_vector(row["vector"], int(row["dimension"]))
            except PersistentMemoryError:
                continue
            score = cosine_similarity(query_vector, vec)
            if score < min_score:
                continue
            record = EmbeddingRecord(
                id=int(row["id"]),
                source_type=row["source_type"],
                source_id=row["source_id"],
                project_id=row["project_id"],
                session_id=row["session_id"],
                provider=row["provider"],
                model_name=row["model_name"],
                model_version=row["model_version"],
                dimension=int(row["dimension"]),
                content_hash=row["content_hash"],
                text_preview=row["text_preview"],
                metadata=meta,
                updated_at=row["updated_at"],
            )
            scored.append(SearchResult(score=score, record=record))

        scored.sort(key=lambda item: (-item.score, item.record.id))
        return scored[:top_k]

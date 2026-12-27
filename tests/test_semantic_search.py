"""Dedicated tests for Phase 2 embeddings, vector store, and semantic search."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Sequence
from unittest.mock import patch

import main
from core import memory_engine
from intelligence import (
    EmbeddingError,
    GeminiEmbeddingProvider,
    OllamaEmbeddingProvider,
    SQLiteVectorStore,
    SemanticSearchService,
    cosine_similarity,
    create_embedding_provider,
    pack_vector,
    unpack_vector,
)
from memory import MemoryManager, MemoryStore, PersistentMemoryError, SCHEMA_VERSION


class _StubEmbeddingProvider:
    """Deterministic concept-axis embedder for offline semantic-search tests."""

    provider_name = "stub"

    def __init__(self, model_name: str = "stub-embed", model_version: str = "1") -> None:
        self.model_name = model_name
        self.model_version = model_version
        self.calls: list[list[str]] = []

    def _vectorize(self, text: str) -> tuple[float, ...]:
        folded = text.casefold()
        auth_score = sum(
            1.0
            for kw in ("auth", "authentication", "login", "sign-in", "signin", "password", "jwt", "credential", "token")
            if kw in folded
        )
        db_score = sum(1.0 for kw in ("sql", "sqlite", "database", "schema", "migration") if kw in folded)
        ui_score = sum(1.0 for kw in ("color", "console", "rich", "banner", "display", "theme") if kw in folded)
        if auth_score == 0.0 and db_score == 0.0 and ui_score == 0.0:
            return (0.1, 0.1, 0.1)
        return (auth_score + 0.01, db_score + 0.01, ui_score + 0.01)

    def embed_texts(self, texts: Sequence[str]) -> list[tuple[float, ...]]:
        self.calls.append(list(texts))
        return [self._vectorize(text) for text in texts]


class SemanticSearchTests(unittest.TestCase):
    def _make_manager(self, root: str) -> MemoryManager:
        return MemoryManager(Path(root) / "neuroshell_memory.db")

    def test_v1_to_v2_schema_migration_preserves_existing_records(self):
        with tempfile.TemporaryDirectory(prefix="ns-v1-v2-") as root:
            db_path = Path(root) / "mem.db"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
                CREATE TABLE projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, root_path TEXT NOT NULL UNIQUE, summary TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT NOT NULL, project_id TEXT, summary TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, provider TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, redaction_count INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE project_memories (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, outcome TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE preferences (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE legacy_command_imports (source_hash TEXT PRIMARY KEY, source_path TEXT NOT NULL, entry_count INTEGER NOT NULL, imported_at TEXT NOT NULL);
                CREATE TABLE legacy_command_entries (query TEXT PRIMARY KEY, plan TEXT NOT NULL, imported_at TEXT NOT NULL);
                INSERT INTO schema_migrations VALUES (1, '2026-12-19T00:00:00+00:00');
                INSERT INTO sessions VALUES ('s1', 'Legacy Chat', NULL, '', '2026-12-19T00:00:00+00:00', '2026-12-19T00:00:00+00:00');
                INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count) VALUES ('s1', 'user', 'preserved message', '', '2026-12-19T00:00:00+00:00', 0);
                """
            )
            conn.commit()
            conn.close()

            store = MemoryStore(db_path)
            self.assertEqual(store.schema_version(), SCHEMA_VERSION)
            msgs = store.get_messages("s1")
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0].content, "preserved message")
            self.assertEqual(SQLiteVectorStore(store).count(), 0)

    def test_vector_pack_unpack_and_cosine_edge_cases(self):
        blob = pack_vector([1.0, 2.5, -3.0])
        self.assertEqual(len(blob), 12)
        unpacked = unpack_vector(blob, 3)
        self.assertAlmostEqual(unpacked[1], 2.5, places=5)
        self.assertAlmostEqual(cosine_similarity([1.0, 0.0], [1.0, 0.0]), 1.0, places=6)
        self.assertAlmostEqual(cosine_similarity([1.0, 0.0], [0.0, 1.0]), 0.0, places=6)
        self.assertEqual(cosine_similarity([0.0, 0.0], [1.0, 0.0]), 0.0)
        self.assertEqual(cosine_similarity([1.0], [1.0, 2.0]), 0.0)
        with self.assertRaises(PersistentMemoryError):
            pack_vector([])
        with self.assertRaises(PersistentMemoryError):
            pack_vector([float("nan")])
        with self.assertRaises(PersistentMemoryError):
            unpack_vector(b"short", 3)

    def test_provider_guards_and_mocked_ollama_gemini(self):
        with self.assertRaises(EmbeddingError):
            OllamaEmbeddingProvider(endpoint_url="https://evil.example.com/api/embed")
        with self.assertRaises(EmbeddingError):
            create_embedding_provider("unknown-provider")
        with self.assertRaises(EmbeddingError):
            OllamaEmbeddingProvider(timeout_seconds=float("nan"))

        fake_resp = io.BytesIO(json.dumps({"embeddings": [[0.2, 0.8], [0.5, 0.5]]}).encode("utf-8"))

        class _Ctx:
            def __enter__(self):
                return fake_resp

            def __exit__(self, *_a):
                return False

        ollama = OllamaEmbeddingProvider(model_name="nomic-embed-text")
        with patch("urllib.request.urlopen", return_value=_Ctx()):
            vecs = ollama.embed_texts(["a", "b"])
        self.assertEqual(len(vecs), 2)
        self.assertAlmostEqual(vecs[0][1], 0.8)

        # Gemini mocked embed_content
        class FakeModels:
            @staticmethod
            def embed_content(*, model, contents):
                e1 = type("E", (), {"values": [1.0, 0.0]})()
                return type("R", (), {"embeddings": [e1]})()

        fake_client = type("FakeClient", (), {"models": FakeModels()})()
        gemini = GeminiEmbeddingProvider(model_name="gemini-embedding-001")
        with patch("intelligence.embeddings._gemini_client", return_value=fake_client):
            g_vecs = gemini.embed_texts(["hello"])
        self.assertEqual(g_vecs, [(1.0, 0.0)])

    def test_semantic_task_retrieval_incremental_updates_and_redaction(self):
        with tempfile.TemporaryDirectory(prefix="ns-semantic-main-") as root:
            mgr = self._make_manager(root)
            proj = Path(root) / "app"
            proj.mkdir()
            fake_secret = "AIza" + "SyD-ExampleFakeKey1234567890abcdef1"

            auth_task = mgr.add_project_memory(
                proj, "task", "Implement login flow", f"Add JWT authentication and token rotation (ignore {fake_secret})"
            )
            db_task = mgr.add_project_memory(
                proj, "task", "Database migration", "Create SQLite schema version table"
            )
            ui_note = mgr.add_project_memory(
                proj, "note", "Console theme", "Use Rich color banner for display"
            )
            assert auth_task is not None and db_task is not None and ui_note is not None

            provider = _StubEmbeddingProvider()
            service = SemanticSearchService(mgr, provider)

            stats1 = service.index_all_memories()
            self.assertEqual(stats1.indexed, 3)
            self.assertEqual(stats1.skipped_unchanged, 0)
            # Secret must never be sent raw to the embedding provider or stored in preview.
            sent_texts = " ".join(sum(provider.calls, []))
            self.assertNotIn(fake_secret, sent_texts)

            # Second pass skips all unchanged records (incremental).
            stats2 = service.index_all_memories()
            self.assertEqual(stats2.indexed, 0)
            self.assertEqual(stats2.skipped_unchanged, 3)

            # Different wording ("sign-in credentials") retrieves the authentication task first.
            task_hits = service.retrieve_similar_tasks("Find the project task about sign-in credentials")
            self.assertTrue(task_hits)
            self.assertEqual(task_hits[0].record.source_id, str(auth_task.id))
            self.assertNotIn(fake_secret, task_hits[0].record.text_preview)
            # Filtered to kind='task' so the ui_note is excluded.
            self.assertFalse(any(hit.record.source_id == str(ui_note.id) for hit in task_hits))

            # Editing one record triggers incremental re-embed of only that record.
            mgr.edit_project_memory(db_task.id, content="Create SQLite schema migration and database indexes")
            stats3 = service.index_all_memories()
            self.assertEqual(stats3.indexed, 1)
            self.assertEqual(stats3.skipped_unchanged, 2)

            # Deleting the project memory cleans up its vector atomically.
            self.assertTrue(mgr.delete_project_memory(auth_task.id))
            self.assertEqual(service.vector_store.count(source_type="project_memory"), 2)

    def test_project_docs_reindex_pruning_and_orphan_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="ns-semantic-docs-") as root:
            mgr = self._make_manager(root)
            proj = Path(root) / "repo"
            (proj / ".secrets").mkdir(parents=True)
            (proj / ".secrets" / "keys.py").write_text("x = 1", encoding="utf-8")
            (proj / "auth_service.py").write_text("def verify_login_token():\n    return True\n", encoding="utf-8")
            msg = mgr.record_message("user", "Remember our database migration plan", project_root=proj)
            assert msg is not None

            v1 = _StubEmbeddingProvider(model_name="stub-embed", model_version="1")
            s1 = SemanticSearchService(mgr, v1)
            doc_stats = s1.index_project_documents(proj)
            self.assertEqual(doc_stats.indexed, 1)
            s1.index_all_memories()
            self.assertEqual(s1.vector_store.count(), 2)

            # Model version bump + reindex with pruning removes old v1 vectors.
            v2 = _StubEmbeddingProvider(model_name="stub-embed", model_version="2")
            s2 = SemanticSearchService(mgr, v2)
            r_stats = s2.reindex(project_root=proj, include_docs=True, clear_other_models=True)
            self.assertEqual(r_stats.indexed, 2)
            self.assertEqual(r_stats.pruned_old_models, 2)
            models = s2.vector_store.list_models()
            self.assertEqual(len(models), 1)
            self.assertEqual(models[0]["model_version"], "2")

            # Deleting document embedding removes only that document.
            self.assertEqual(s2.delete_document_embedding(proj, "auth_service.py"), 1)
            self.assertEqual(s2.vector_store.count(source_type="project_doc"), 0)

            # Deleting message removes its embedding cleanly.
            self.assertTrue(mgr.delete_message(msg.id))
            self.assertEqual(s2.vector_store.count(source_type="message"), 0)

    def test_cli_semantic_commands_cloud_consent_and_legacy_isolation(self):
        with tempfile.TemporaryDirectory(prefix="ns-semantic-cli-") as root:
            mgr = self._make_manager(root)
            legacy_path = Path(root) / "command_memory.json"
            with patch.object(memory_engine, "MEMORY_FILE", legacy_path):
                memory_engine.learn_command("list files", "dir")
                self.assertEqual(memory_engine.get_command("list files"), "dir")

            proj = Path(root) / "proj"
            proj.mkdir()
            (proj / "login.py").write_text("def login():\n    pass\n", encoding="utf-8")
            mgr.add_project_memory(proj, "task", "Auth bug", "Fix JWT login expiration")

            provider = _StubEmbeddingProvider()
            printed: list[str] = []
            prior_cwd = os.getcwd()
            try:
                os.chdir(proj)
                with patch.object(main.console, "print", side_effect=lambda *a, **_k: printed.append(" ".join(str(x) for x in a))):
                    # Cloud flag without SEND consent must cancel without creating a Gemini provider.
                    with patch.object(main, "create_embedding_provider") as factory:
                        main.handle_memory("memory semantic index --cloud", input_fn=lambda _p: "NO", memory_manager=mgr)
                        factory.assert_not_called()

                    main.handle_memory("memory semantic index --docs", memory_manager=mgr, embedding_provider=provider)
                    main.handle_memory("memory semantic status", memory_manager=mgr, embedding_provider=provider)
                    main.handle_memory("memory semantic search sign-in token", memory_manager=mgr, embedding_provider=provider)
                    main.handle_memory("memory semantic tasks login", memory_manager=mgr, embedding_provider=provider)
                    main.handle_memory("memory semantic clear", memory_manager=mgr, embedding_provider=provider)
            finally:
                os.chdir(prior_cwd)

            output = "\n".join(printed)
            self.assertIn("Indexed 2 item(s)", output)
            self.assertIn("Semantic index vectors: 2", output)
            self.assertIn("Auth bug", output)
            self.assertIn("Conversations and project memories were preserved", output)
            self.assertEqual(len(mgr.list_project_memories(root_path=proj)), 1)

            with patch.object(memory_engine, "MEMORY_FILE", legacy_path):
                self.assertEqual(memory_engine.get_command("list files"), "dir")


if __name__ == "__main__":
    unittest.main()

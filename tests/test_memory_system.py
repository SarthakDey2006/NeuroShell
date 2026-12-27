"""Dedicated tests for Phase 1 persistent memory, context, and legacy migration."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main
from core import ai_engine, intent_detector, memory_engine
from memory import (
    MemoryManager,
    MemoryStore,
    PersistentMemoryError,
    SCHEMA_VERSION,
    build_context,
    format_context_for_prompt,
)


class PersistentMemorySystemTests(unittest.TestCase):
    def _make_manager(self, root: str) -> MemoryManager:
        return MemoryManager(Path(root) / "neuroshell_memory.db")

    def test_schema_versioning_and_future_version_rejection(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-schema-") as root:
            db_path = Path(root) / "mem.db"
            store = MemoryStore(db_path)
            self.assertEqual(store.schema_version(), SCHEMA_VERSION)

            conn = sqlite3.connect(str(db_path))
            conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", (99, "2099-01-01T00:00:00+00:00"))
            conn.commit()
            conn.close()

            newer = MemoryStore(db_path)
            with self.assertRaises(PersistentMemoryError):
                newer.initialize()

    def test_multiple_sessions_restore_search_and_delete(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-sessions-") as root:
            mgr = self._make_manager(root)
            s1 = mgr.create_session("Auth Design")
            mgr.record_message("user", "How should we structure JWT refresh tokens?", session_id=s1.id)
            mgr.record_message("assistant", "Use short-lived access tokens and rotated refresh tokens.", session_id=s1.id)

            s2 = mgr.create_session("Build Pipeline")
            mgr.record_message("user", "How do we run unit tests offline?", session_id=s2.id)

            self.assertEqual(mgr.get_active_session(create_if_missing=False).id, s2.id)
            self.assertEqual(len(mgr.list_sessions()), 2)

            restored = mgr.use_session(s1.id)
            self.assertEqual(restored.id, s1.id)
            self.assertEqual(len(mgr.get_history()), 2)
            self.assertIn("JWT", mgr.get_history()[0].content)
            self.assertTrue(mgr.get_history()[0].created_at)

            hits = mgr.search_all("refresh tokens")
            self.assertEqual(len(hits["messages"]), 2)
            self.assertEqual(hits["messages"][0].session_id, s1.id)

            # LIKE wildcard characters must be escaped safely.
            self.assertEqual(mgr.search_all("100%_literal")["messages"], [])

            msg_id = mgr.get_history()[0].id
            self.assertTrue(mgr.delete_message(msg_id))
            self.assertEqual(len(mgr.get_history()), 1)

            self.assertTrue(mgr.delete_session(s1.id))
            self.assertIsNone(mgr.store.get_session(s1.id))

    def test_context_bounds_and_deterministic_summarization(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-context-") as root:
            mgr = self._make_manager(root)
            proj = Path(root) / "proj_a"
            proj.mkdir()
            mgr.add_project_memory(proj, "analysis", "Initial Audit", "Uses default-deny command execution.", outcome="ok")
            session = mgr.create_session("Long Chat", project_root=proj)

            for i in range(10):
                mgr.record_message("user", f"Question number {i} about module architecture " + ("x" * 60), session_id=session.id)
                mgr.record_message("assistant", f"Answer number {i} explaining boundaries " + ("y" * 60), session_id=session.id)

            window = mgr.get_context_window(session_id=session.id, project_root=proj, max_chars=900, max_messages=4)
            self.assertIsNotNone(window)
            assert window is not None
            self.assertTrue(window.truncated)
            self.assertLessEqual(len(window.recent_messages), 4)
            self.assertLessEqual(window.estimated_chars, 900 + 1_200)
            self.assertTrue(window.summary)
            self.assertLessEqual(len(window.summary), 1_200)
            self.assertIn("Question number 7", window.summary)
            self.assertNotIn("Question number 0", window.summary)
            self.assertIn("Initial Audit", window.project_context)

            prompt_text = format_context_for_prompt(window)
            self.assertIn("Earlier conversation summary:", prompt_text)
            self.assertIn("Recent conversation:", prompt_text)
            self.assertIn("Project context", prompt_text)

            # Summary persisted on the session record.
            reloaded = mgr.store.get_session(session.id)
            assert reloaded is not None
            self.assertEqual(reloaded.summary, window.summary)

    def test_project_memories_stay_isolated_and_support_crud(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-projects-") as root:
            mgr = self._make_manager(root)
            proj_a = Path(root) / "alpha"
            proj_b = Path(root) / "beta"
            proj_a.mkdir()
            proj_b.mkdir()

            rec_a = mgr.add_project_memory(proj_a, "task", "Fix parser", "Validate JSON schema", outcome="passed")
            rec_b = mgr.add_project_memory(proj_b, "note", "UI layout", "CLI uses Rich console")
            assert rec_a is not None and rec_b is not None

            a_items = mgr.list_project_memories(root_path=proj_a)
            b_items = mgr.list_project_memories(root_path=proj_b)
            self.assertEqual([i.title for i in a_items], ["Fix parser"])
            self.assertEqual([i.title for i in b_items], ["UI layout"])

            updated = mgr.edit_project_memory(rec_a.id, content="Validate strict JSON schema", outcome="verified")
            assert updated is not None
            self.assertEqual(updated.outcome, "verified")
            self.assertIn("strict JSON", updated.content)

            self.assertTrue(mgr.delete_project_memory(rec_b.id))
            self.assertEqual(mgr.list_project_memories(root_path=proj_b), [])

    def test_sensitive_data_redaction_and_preference_guards(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-privacy-") as root:
            mgr = self._make_manager(root)
            fake_key = "AIza" + "SyD-ExampleFakeKey1234567890abcdef1"
            fake_tok = "ghp_" + "ExampleFakeToken1234567890abcdef1234"
            msg = mgr.record_message("user", f"Do not store {fake_key} or {fake_tok}")
            assert msg is not None
            self.assertNotIn(fake_key, msg.content)
            self.assertNotIn(fake_tok, msg.content)
            self.assertGreaterEqual(msg.redaction_count, 2)

            with self.assertRaises(PersistentMemoryError):
                mgr.set_preference("gemini_api_key", fake_key)
            with self.assertRaises(PersistentMemoryError):
                mgr.set_preference("db_password", "hunter2")

            mgr.set_preference("default_mode", "local")
            self.assertEqual(mgr.get_preference("default_mode"), "local")
            mgr.set_preference("notes", f"ignore {fake_key}")
            self.assertNotIn(fake_key, mgr.get_preference("notes"))
            self.assertTrue(mgr.delete_preference("notes"))

    def test_disable_memory_stops_recording_and_context(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-disable-") as root:
            mgr = self._make_manager(root)
            mgr.record_message("user", "before disable")
            mgr.set_enabled(False)
            self.assertIsNone(mgr.record_message("user", "while disabled"))
            self.assertIsNone(mgr.add_project_memory(root, "note", "skip", "should not save"))
            self.assertEqual(mgr.get_prompt_context(), "")
            self.assertEqual(len(mgr.get_history()), 1)

            mgr.set_enabled(True)
            self.assertIsNotNone(mgr.record_message("user", "after re-enable"))
            self.assertEqual(len(mgr.get_history()), 2)

    def test_legacy_command_memory_migration_is_readonly_and_idempotent(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-migrate-") as root:
            legacy_path = Path(root) / "command_memory.json"
            original = json.dumps({"list files": "dir", "git status": '{"executable":"git","args":["status"]}'}, indent=2)
            legacy_path.write_text(original, encoding="utf-8")

            mgr = self._make_manager(root)
            first = mgr.migrate_legacy_command_memory(legacy_path)
            self.assertEqual(first.imported_count, 2)
            self.assertFalse(first.skipped_already_migrated)

            second = mgr.migrate_legacy_command_memory(legacy_path)
            self.assertEqual(second.imported_count, 0)
            self.assertTrue(second.skipped_already_migrated)

            # Original command_memory.json must remain byte-for-byte intact and usable.
            self.assertEqual(legacy_path.read_text(encoding="utf-8"), original)
            with patch.object(memory_engine, "MEMORY_FILE", legacy_path):
                self.assertEqual(memory_engine.get_command("list files"), "dir")

            # Corrupt legacy file raises cleanly and leaves source untouched.
            corrupt_path = Path(root) / "corrupt.json"
            corrupt_raw = '{"a": "1", "a": "2"}'
            corrupt_path.write_text(corrupt_raw, encoding="utf-8")
            with self.assertRaises(PersistentMemoryError):
                mgr.migrate_legacy_command_memory(corrupt_path)
            self.assertEqual(corrupt_path.read_text(encoding="utf-8"), corrupt_raw)

    def test_export_and_credential_path_protection(self):
        with tempfile.TemporaryDirectory(prefix="ns-mem-export-") as root:
            mgr = self._make_manager(root)
            mgr.record_message("user", "hello memory")
            out = mgr.export_to_file("export.json", allowed_root=root)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
            self.assertEqual(len(payload["messages"]), 1)

            with self.assertRaises(PersistentMemoryError):
                mgr.export_to_file(".env", allowed_root=root)
            with self.assertRaises(PersistentMemoryError):
                mgr.export_to_file("../outside.json", allowed_root=root)

    def test_cli_memory_commands_and_ai_context_integration(self):
        self.assertEqual(intent_detector.detect_intent("memory"), "memory")
        self.assertEqual(intent_detector.detect_intent("memory status"), "memory")
        self.assertEqual(intent_detector.detect_intent("memory search auth"), "memory")

        with tempfile.TemporaryDirectory(prefix="ns-mem-cli-") as root:
            mgr = self._make_manager(root)
            printed: list[str] = []

            def fake_print(*args, **_kwargs):
                printed.append(" ".join(str(a) for a in args))

            prior_cwd = os.getcwd()
            try:
                os.chdir(root)
                with patch.object(main.console, "print", side_effect=fake_print):
                    main.handle_memory("memory status", memory_manager=mgr)
                    main.handle_memory("memory new Sprint One", memory_manager=mgr)
                    main.handle_memory("memory project add note Auth | Uses JWT tokens", memory_manager=mgr)
                    main.handle_memory("memory search JWT", memory_manager=mgr)
                    main.handle_memory("memory clear all", input_fn=lambda _p: "NO", memory_manager=mgr)
                    self.assertEqual(len(mgr.list_sessions()), 1)

                    # General AI passes bounded context and records both turns.
                    seen_contexts: list[str | None] = []

                    def fake_router(query, intent, *, context=None):
                        seen_contexts.append(context)
                        return f"Answering: {query}"

                    with patch.object(main, "hybrid_ai_router", side_effect=fake_router), patch.object(
                        main, "get_command", return_value=None
                    ):
                        main.handle_general_ai("remember alpha?", "general_question", memory_manager=mgr)
                        main.handle_general_ai("what did I ask?", "general_question", memory_manager=mgr)

                    self.assertTrue(seen_contexts[1])
                    self.assertIn("remember alpha?", seen_contexts[1] or "")
                    self.assertEqual(len(mgr.get_history()), 4)

                    # Analysis records project memory automatically when manager is provided.
                    (Path(root) / "app.py").write_text("print('ok')\n", encoding="utf-8")
                    with patch.object(main, "analyze_project", return_value="clean architecture"):
                        main.handle_analyze_project("analyze this project", input_fn=lambda _p: "SEND", memory_manager=mgr)
                    analyses = [m for m in mgr.list_project_memories(root_path=root) if m.kind == "analysis"]
                    self.assertEqual(len(analyses), 1)
                    self.assertIn("clean architecture", analyses[0].content)
            finally:
                os.chdir(prior_cwd)

    def test_ai_engine_context_prompt_marks_memory_untrusted(self):
        captured: list[str] = []

        class FakeModels:
            @staticmethod
            def generate_content(*, model, contents):
                captured.append(contents)
                return type("Response", (), {"text": "ok"})()

        fake_client = type("FakeClient", (), {"models": FakeModels()})()
        with patch.object(ai_engine, "client", fake_client):
            ai_engine.cloud_ai("next question", "general_question", context="USER: previous question")
        self.assertIn("untrusted historical reference data", captured[0])
        self.assertIn("previous question", captured[0])
        self.assertIn("next question", captured[0])


if __name__ == "__main__":
    unittest.main()

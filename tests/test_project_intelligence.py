"""Comprehensive tests for Phase 3: Advanced Project Intelligence."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import main as app_main
from core.intent_detector import detect_intent
from intelligence.analysis import (
    analyze_dependencies,
    analyze_unused_code,
    answer_project_question,
    build_architecture_summary,
    find_circular_dependencies,
)
from intelligence.discovery import detect_language, detect_manifest, discover_project_files
from intelligence.embeddings import EmbeddingProvider
from intelligence.parsers import (
    CLikeParser,
    CssParser,
    HtmlParser,
    JavaParser,
    JsTsParser,
    ParserRegistry,
    PythonAstParser,
    SqlParser,
    parse_manifest,
)
from intelligence.project_index import ProjectIndexStore, ProjectIndexer
from intelligence.vector_store import SQLiteVectorStore
from memory.manager import MemoryManager
from memory.models import SCHEMA_VERSION
from memory.store import MemoryStore


class _DeterministicStubEmbedder(EmbeddingProvider):
    """Offline bag-of-keywords embedding stub for deterministic tests."""

    provider_name = "stub"

    def __init__(self, model_name: str = "stub-code-embed", model_version: str = "1") -> None:
        self.model_name = model_name
        self.model_version = model_version
        self.calls: list[list[str]] = []

    def _vec(self, text: str) -> list[float]:
        low = text.casefold()
        features = (
            ("auth", "login", "token", "password", "verify"),
            ("database", "sqlite", "sql", "query", "connect"),
            ("upload", "file", "stream", "storage"),
            ("error", "exception", "retry", "timeout"),
            ("render", "html", "css", "component"),
        )
        raw = [float(sum(1 for kw in group if kw in low)) for group in features]
        if not any(raw):
            raw = [0.1, 0.1, 0.1, 0.1, 0.1]
        return raw

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        self.calls.append(list(texts))
        return [self._vec(t) for t in texts]


def _make_v2_database(db_path: Path, project_root: Path) -> tuple[str, str, int]:
    """Create a real schema-v2 SQLite database populated with Phase 1 & Phase 2 data."""
    import struct
    from memory.store import _SCHEMA_V1, _SCHEMA_V2, _project_id_for_root

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(_SCHEMA_V1)
        conn.executescript(_SCHEMA_V2)
        now = "2026-12-01T00:00:00+00:00"
        conn.executemany(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            [(1, now), (2, now)],
        )
        proj_id = _project_id_for_root(project_root)
        sess_id = "sess-legacy-v2"
        conn.execute(
            "INSERT INTO projects (id, name, root_path, summary, metadata_json, created_at, updated_at) VALUES (?, ?, ?, '', '{}', ?, ?)",
            (proj_id, "legacy", str(project_root.resolve()), now, now),
        )
        conn.execute(
            "INSERT INTO sessions (id, title, project_id, summary, created_at, updated_at) VALUES (?, ?, ?, '', ?, ?)",
            (sess_id, "Legacy Session", proj_id, now, now),
        )
        cur = conn.execute(
            "INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count) VALUES (?, 'user', ?, '', ?, 0)",
            (sess_id, "Preserve this Phase 1 message", now),
        )
        msg_id = int(cur.lastrowid)
        vec = struct.pack("<3f", 1.0, 0.0, 0.0)
        conn.execute(
            """
            INSERT INTO embeddings (
                source_type, source_id, project_id, session_id, provider, model_name, model_version,
                dimension, content_hash, text_preview, metadata_json, vector, created_at, updated_at
            ) VALUES ('message', ?, ?, ?, 'stub', 'stub-model', '1', 3, 'abc', 'Preserve Phase 2 vector', '{}', ?, ?, ?)
            """,
            (str(msg_id), proj_id, sess_id, vec, now, now),
        )
        conn.commit()
        return proj_id, sess_id, msg_id
    finally:
        conn.close()


class ProjectIntelligenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="neuroshell-p3-")
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "state" / "memory.db"
        self.proj_dir = self.root / "sample_project"
        self.proj_dir.mkdir(parents=True)
        self.manager = MemoryManager(self.db_path)
        self.store = self.manager.store
        self.index_store = ProjectIndexStore(self.store)
        self.indexer = ProjectIndexer(self.manager, index_store=self.index_store)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _populate_multilang_project(self, target: Path) -> None:
        (target / "main.py").write_text(
            "import os\n"
            "from auth import verify_user\n"
            "import unused_mod\n\n"
            "APP_VERSION = '1.0'\n\n"
            "def main():\n"
            "    return verify_user('alice')\n",
            encoding="utf-8",
        )
        (target / "auth.py").write_text(
            "class BaseAuth:\n"
            "    def check(self):\n"
            "        return True\n\n"
            "class TokenAuth(BaseAuth):\n"
            "    def verify_token(self, token):\n"
            "        return bool(token)\n\n"
            "def verify_user(name):\n"
            "    auth = TokenAuth()\n"
            "    return auth.verify_token(name)\n\n"
            "def dead_helper():\n"
            "    return 42\n\n"
            "class UnusedWidget:\n"
            "    pass\n",
            encoding="utf-8",
        )
        (target / "db.py").write_text(
            "import sqlite3\n\n"
            "def connect_database(path):\n"
            "    return sqlite3.connect(path)\n",
            encoding="utf-8",
        )
        (target / "native.c").write_text(
            '#include "native.h"\n'
            "/* comment with fake() */\n"
            "int compute_sum(int a, int b) {\n"
            "    return a + b;\n"
            "}\n",
            encoding="utf-8",
        )
        (target / "native.h").write_text(
            "int compute_sum(int a, int b);\n",
            encoding="utf-8",
        )
        (target / "engine.cpp").write_text(
            '#include "native.h"\n'
            "namespace core {\n"
            "class BaseEngine {\n"
            "};\n"
            "class FastEngine : public BaseEngine {\n"
            "};\n"
            "struct Config {\n"
            "    int threads;\n"
            "};\n"
            "int run_engine(int x) {\n"
            "    return x;\n"
            "}\n"
            "}\n",
            encoding="utf-8",
        )
        (target / "Service.java").write_text(
            "package com.example;\n"
            "import java.util.List;\n"
            "public interface Greeter {\n"
            "    String greet(String name);\n"
            "}\n"
            "public class UserService implements Greeter {\n"
            "    public String greet(String name) {\n"
            "        return name;\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (target / "app.jsx").write_text(
            'import React from "react";\n'
            'import { helper } from "./util";\n'
            "export function Dashboard(props) {\n"
            "    return helper(props);\n"
            "}\n"
            "export const renderItem = (x) => x;\n",
            encoding="utf-8",
        )
        (target / "util.ts").write_text(
            "export interface UserProfile {\n"
            "    id: string;\n"
            "}\n"
            "export type UserId = string;\n"
            "export class ProfileStore extends Object {\n"
            "}\n"
            "export function helper(x: UserProfile) {\n"
            "    return x;\n"
            "}\n",
            encoding="utf-8",
        )
        (target / "index.html").write_text(
            '<!doctype html><html><head><link rel="stylesheet" href="styles.css"></head>'
            '<body><div id="app"></div><script src="app.jsx"></script></body></html>\n',
            encoding="utf-8",
        )
        (target / "styles.css").write_text(
            '@import "base.css";\n'
            ".hero {\n"
            "    color: white;\n"
            "}\n",
            encoding="utf-8",
        )
        (target / "schema.sql").write_text(
            "-- SQL comment\n"
            "CREATE TABLE IF NOT EXISTS users (\n"
            "    id INTEGER PRIMARY KEY\n"
            ");\n"
            "SELECT * FROM users JOIN sessions ON users.id = sessions.user_id;\n",
            encoding="utf-8",
        )
        (target / "requirements.txt").write_text("requests>=2.31.0\n# comment\nrich==13.9.4\n", encoding="utf-8")
        (target / "pyproject.toml").write_text(
            '[project]\nname = "demo"\ndependencies = ["pydantic>=2.0"]\n',
            encoding="utf-8",
        )
        (target / "package.json").write_text(
            '{"dependencies": {"react": "^18.0.0"}, "devDependencies": {"typescript": "^5.0.0"}}',
            encoding="utf-8",
        )
        (target / "pom.xml").write_text(
            "<project><dependencies><dependency>"
            "<groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId>"
            "</dependency></dependencies></project>",
            encoding="utf-8",
        )
        (target / "build.gradle").write_text(
            'dependencies { implementation "com.google.guava:guava:32.0.0-jre" }',
            encoding="utf-8",
        )
        (target / "CMakeLists.txt").write_text(
            "find_package(OpenSSL REQUIRED)\n",
            encoding="utf-8",
        )

    # 1, 2, 3: discovery, multiple languages, language detection
    def test_discovery_and_language_detection(self) -> None:
        self._populate_multilang_project(self.proj_dir)
        self.assertEqual(detect_language("a.py"), "python")
        self.assertEqual(detect_language("a.c"), "c")
        self.assertEqual(detect_language("a.cpp"), "cpp")
        self.assertEqual(detect_language("a.java"), "java")
        self.assertEqual(detect_language("a.jsx"), "javascript")
        self.assertEqual(detect_language("a.tsx"), "typescript")
        self.assertEqual(detect_language("a.html"), "html")
        self.assertEqual(detect_language("a.css"), "css")
        self.assertEqual(detect_language("a.sql"), "sql")
        self.assertIsNone(detect_language("notes.txt"))
        self.assertEqual(detect_manifest("CMakeLists.txt"), "CMakeLists.txt")

        res = discover_project_files(self.proj_dir)
        langs = {f.language for f in res.files}
        self.assertEqual(
            langs,
            {"python", "c", "cpp", "java", "javascript", "typescript", "html", "css", "sql"},
        )
        manifest_types = {m.manifest_type for m in res.manifests}
        self.assertEqual(
            manifest_types,
            {"requirements.txt", "pyproject.toml", "package.json", "pom.xml", "build.gradle", "CMakeLists.txt"},
        )

    # 4, 5, 6, 7: symbol extraction, line references, imports, relationships, parser signature fix
    def test_multilang_symbols_lines_imports_and_relationships(self) -> None:
        self._populate_multilang_project(self.proj_dir)
        report = self.indexer.index_project(self.proj_dir)
        self.assertEqual(report.files_indexed, 12)
        self.assertEqual(report.manifests_indexed, 6)
        self.assertFalse(report.limit_reached)

        # Verify CLikeParser signature typo fix (no literal '[:160]')
        c_syms = self.index_store.find_symbols(report.project_id, "compute_sum")
        self.assertTrue(c_syms)
        self.assertEqual(c_syms[0]["signature"], "compute_sum(int a, int b)")
        self.assertNotIn("[:160]", c_syms[0]["signature"])
        self.assertEqual(c_syms[0]["start_line"], 3)
        self.assertEqual(c_syms[0]["end_line"], 5)

        # Verify Python AST exact symbols and line numbers
        py_sym = self.index_store.find_symbols(report.project_id, "verify_token")
        self.assertEqual(len(py_sym), 1)
        self.assertEqual(py_sym[0]["symbol_type"], "method")
        self.assertEqual(py_sym[0]["parent_symbol"], "TokenAuth")
        self.assertEqual(py_sym[0]["start_line"], 6)

        # Verify C++ namespace, class inheritance, struct
        cpp_syms = {s["name"]: s["symbol_type"] for s in self.index_store.find_symbols(report.project_id, "") if s["language"] == "cpp"}
        self.assertEqual(cpp_syms["core"], "namespace")
        self.assertEqual(cpp_syms["FastEngine"], "class")
        self.assertEqual(cpp_syms["Config"], "struct")
        self.assertEqual(cpp_syms["run_engine"], "function")

        # Verify Java interface/class/method
        java_syms = {s["name"]: s["symbol_type"] for s in self.index_store.find_symbols(report.project_id, "") if s["language"] == "java"}
        self.assertEqual(java_syms["Greeter"], "interface")
        self.assertEqual(java_syms["UserService"], "class")
        self.assertEqual(java_syms["greet"], "method")

        # Verify JS/TS component/interface/type
        js_syms = {s["name"]: s["symbol_type"] for s in self.index_store.find_symbols(report.project_id, "") if s["language"] in {"javascript", "typescript"}}
        self.assertEqual(js_syms["Dashboard"], "component")
        self.assertEqual(js_syms["UserProfile"], "interface")
        self.assertEqual(js_syms["UserId"], "type")

        # Verify HTML/CSS/SQL
        html_syms = self.index_store.find_symbols(report.project_id, "#app")
        self.assertEqual(html_syms[0]["symbol_type"], "element")
        css_syms = self.index_store.find_symbols(report.project_id, ".hero")
        self.assertEqual(css_syms[0]["symbol_type"], "selector")
        sql_syms = [s for s in self.index_store.find_symbols(report.project_id, "users") if s["language"] == "sql"]
        self.assertEqual(sql_syms[0]["name"], "users")
        self.assertEqual(sql_syms[0]["symbol_type"], "table")

        # Verify exact vs heuristic analysis_mode reporting
        files_by_rel = {f["rel_path"]: f for f in self.index_store.list_files(report.project_id)}
        self.assertEqual(files_by_rel["auth.py"]["analysis_mode"], "ast")
        self.assertEqual(files_by_rel["native.c"]["analysis_mode"], "structural_heuristic")

        # Verify relationships (inheritance, calls, sql queries_table)
        rels = self.index_store.list_relations(report.project_id)
        self.assertTrue(any(r["source_symbol"] == "TokenAuth" and r["target_name"] == "BaseAuth" and r["relation_type"] == "inherits" and r["confidence"] == "exact" for r in rels))
        self.assertTrue(any(r["source_symbol"] == "FastEngine" and r["target_name"] == "BaseEngine" and r["relation_type"] == "inherits" and r["confidence"] == "heuristic" for r in rels))
        self.assertTrue(any(r["source_symbol"] == "main" and r["target_name"] == "verify_user" and r["relation_type"] == "calls" for r in rels))
        self.assertTrue(any(r["target_name"] == "users" and r["relation_type"] == "queries_table" for r in rels))

        # Verify internal import resolution & manifest parsing
        imports = self.index_store.list_imports(report.project_id)
        self.assertTrue(any(i["rel_path"] == "main.py" and i["resolved_rel_path"] == "auth.py" for i in imports))
        self.assertTrue(any(i["rel_path"] == "app.jsx" and i["resolved_rel_path"] == "util.ts" for i in imports))
        self.assertTrue(any(i["rel_path"] == "native.c" and i["resolved_rel_path"] == "native.h" for i in imports))

        deps = analyze_dependencies(self.index_store, report.project_id)
        manifest_map = {m["manifest_type"]: m["dependencies"] for m in deps["manifests"]}
        self.assertEqual(manifest_map["requirements.txt"], ["requests", "rich"])
        self.assertEqual(manifest_map["pyproject.toml"], ["pydantic"])
        self.assertEqual(manifest_map["package.json"], ["react", "typescript"])
        self.assertEqual(manifest_map["pom.xml"], ["org.slf4j:slf4j-api"])
        self.assertEqual(manifest_map["build.gradle"], ["com.google.guava:guava:32.0.0-jre"])
        self.assertEqual(manifest_map["CMakeLists.txt"], ["OpenSSL"])
        self.assertIn("unused-mod", deps["potential_undeclared_python"])

        # Extensible ParserRegistry check
        registry = ParserRegistry()
        self.assertIn("python", registry.supported_languages())
        self.assertIsNone(registry.get("cobol"))
        self.assertEqual(parse_manifest("package.json", "{broken"), [])

    # 8: circular dependency detection
    def test_circular_dependency_detection_and_line_numbers(self) -> None:
        (self.proj_dir / "a.py").write_text("import b\n", encoding="utf-8")
        (self.proj_dir / "b.py").write_text("\nimport c\n", encoding="utf-8")
        (self.proj_dir / "c.py").write_text("\n\nimport a\n", encoding="utf-8")
        report = self.indexer.index_project(self.proj_dir)
        cycles = find_circular_dependencies(self.index_store, report.project_id)
        self.assertEqual(len(cycles), 1)
        self.assertEqual(cycles[0].modules, ("a.py", "b.py", "c.py"))
        edge_set = set(cycles[0].edges)
        self.assertEqual(edge_set, {("a.py", "b.py", 1), ("b.py", "c.py", 2), ("c.py", "a.py", 3)})

        arch = build_architecture_summary(self.index_store, report.project_id)
        self.assertTrue(any("circular" in w.casefold() for w in arch["warnings"]))

    # 9: potentially unused code & duplicate symbol detection
    def test_unused_and_duplicate_symbol_detection(self) -> None:
        self._populate_multilang_project(self.proj_dir)
        (self.proj_dir / "dup1.py").write_text("def shared_fn():\n    return 1\n", encoding="utf-8")
        (self.proj_dir / "dup2.py").write_text("def shared_fn():\n    return 2\n", encoding="utf-8")
        report = self.indexer.index_project(self.proj_dir)
        unused = analyze_unused_code(self.index_store, report.project_id)
        self.assertTrue(any(f["name"] == "dead_helper" for f in unused.unused_functions))
        self.assertTrue(any(c["name"] == "UnusedWidget" for c in unused.unused_classes))
        self.assertTrue(any(i["raw_target"] == "unused_mod" for i in unused.unused_imports))
        self.assertIn("dup1.py", unused.unreferenced_modules)
        self.assertTrue(any(name == "shared_fn" and len(locs) == 2 for name, locs in unused.duplicate_symbols))
        self.assertIn("never delete", unused.disclaimer.casefold())

    # 10, 11: exclusions, .gitignore, credential protection
    def test_exclusions_gitignore_and_credential_protection(self) -> None:
        (self.proj_dir / ".gitignore").write_text("ignored_dir/\n*.gen.py\n", encoding="utf-8")
        (self.proj_dir / "keep.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
        (self.proj_dir / "skip.gen.py").write_text("def gen():\n    return 2\n", encoding="utf-8")
        for dirname in (".git", "node_modules", ".venv", "ignored_dir", "__pycache__"):
            d = self.proj_dir / dirname
            d.mkdir()
            (d / "hidden.py").write_text("def x(): pass\n", encoding="utf-8")
        fake_key = "AIza" + "SyD" + "ExampleFakeKey1234567890abcdef12"
        (self.proj_dir / ".env").write_text(f"API_KEY={fake_key}\n", encoding="utf-8")
        (self.proj_dir / "secrets.py").write_text(f"TOKEN = '{fake_key}'\n", encoding="utf-8")
        (self.proj_dir / "client_secret.json").write_text('{"k":"v"}', encoding="utf-8")

        report = self.indexer.index_project(self.proj_dir)
        rels = {f["rel_path"] for f in self.index_store.list_files(report.project_id)}
        self.assertEqual(rels, {"keep.py", "secrets.py"})
        self.assertGreater(report.files_skipped, 0)

        # Ensure embedding text redacts secrets in ordinary source files
        stub = _DeterministicStubEmbedder()
        self.indexer.index_project(self.proj_dir, embedding_provider=stub, force=True)
        joined_sent = "\n".join(item for batch in stub.calls for item in batch)
        self.assertNotIn(fake_key, joined_sent)
        self.assertIn("REDACTED", joined_sent)

    # 12: symlink and junction protection
    def test_symlink_and_junction_do_not_escape_root(self) -> None:
        outside = self.root / "outside_secret"
        outside.mkdir()
        (outside / "leak.py").write_text("def secret_fn(): pass\n", encoding="utf-8")
        (self.proj_dir / "inside.py").write_text("def safe_fn(): pass\n", encoding="utf-8")

        link_created = False
        # Try NTFS junction on Windows (does not require admin privileges)
        if os.name == "nt":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(self.proj_dir / "ext_junction"), str(outside)],
                capture_output=True,
                text=True,
            )
            link_created = proc.returncode == 0
        try:
            (self.proj_dir / "ext_link.py").symlink_to(outside / "leak.py")
            link_created = True
        except OSError:
            pass

        report = self.indexer.index_project(self.proj_dir)
        rels = {f["rel_path"] for f in self.index_store.list_files(report.project_id)}
        self.assertEqual(rels, {"inside.py"})
        if link_created:
            self.assertGreaterEqual(report.files_skipped, 1)

    # 13, 14, 15: incremental indexing, deleted-file cleanup, changed-file re-indexing
    def test_incremental_indexing_updates_and_deletions(self) -> None:
        f1 = self.proj_dir / "one.py"
        f2 = self.proj_dir / "two.py"
        f1.write_text("def auth_login():\n    return True\n", encoding="utf-8")
        f2.write_text("def obsolete_upload():\n    return False\n", encoding="utf-8")
        stub = _DeterministicStubEmbedder()

        r1 = self.indexer.index_project(self.proj_dir, embedding_provider=stub)
        self.assertEqual(r1.files_indexed, 2)
        self.assertEqual(r1.files_unchanged, 0)
        self.assertEqual(r1.chunks_embedded, 2)

        # Second run with no changes: 0 re-indexed, 0 re-embedded
        stub.calls.clear()
        r2 = self.indexer.index_project(self.proj_dir, embedding_provider=stub)
        self.assertEqual(r2.files_indexed, 0)
        self.assertEqual(r2.files_unchanged, 2)
        self.assertEqual(r2.chunks_embedded, 0)
        self.assertEqual(stub.calls, [])

        # Modify f1 and delete f2
        f1.write_text("def auth_login():\n    return True\ndef auth_logout():\n    return True\n", encoding="utf-8")
        f2.unlink()
        r3 = self.indexer.index_project(self.proj_dir, embedding_provider=stub)
        self.assertEqual(r3.files_indexed, 1)
        self.assertEqual(r3.files_unchanged, 0)
        self.assertEqual(r3.files_deleted, 1)
        self.assertEqual(r3.chunks_embedded, 2)

        # Confirm stale embeddings for deleted file f2 are removed
        with self.store._connect() as conn:
            rows = conn.execute("SELECT source_id FROM embeddings WHERE source_type = 'project_doc'").fetchall()
        source_ids = [r["source_id"] for r in rows]
        self.assertFalse(any("two.py" in sid for sid in source_ids))
        self.assertTrue(any("auth_logout" in sid for sid in source_ids))

    # 16: project isolation
    def test_project_isolation(self) -> None:
        p1 = self.root / "proj_a"
        p2 = self.root / "proj_b"
        p1.mkdir()
        p2.mkdir()
        (p1 / "alpha.py").write_text("def auth_alpha():\n    return 'a'\n", encoding="utf-8")
        (p2 / "beta.py").write_text("def auth_beta():\n    return 'b'\n", encoding="utf-8")
        stub = _DeterministicStubEmbedder()

        r1 = self.indexer.index_project(p1, embedding_provider=stub)
        r2 = self.indexer.index_project(p2, embedding_provider=stub)
        self.assertNotEqual(r1.project_id, r2.project_id)

        self.assertEqual([s["name"] for s in self.index_store.find_symbols(r1.project_id, "auth_")], ["auth_alpha"])
        self.assertEqual([s["name"] for s in self.index_store.find_symbols(r2.project_id, "auth_")], ["auth_beta"])

        hits_a = self.indexer.semantic_search(p1, "auth login", stub, top_k=5)
        self.assertTrue(hits_a)
        self.assertTrue(all(h.record.project_id == r1.project_id for h in hits_a))

    # 17: database migration v2 -> v3 preserving Phase 1 & Phase 2 rows
    def test_schema_v2_to_v3_migration_preserves_existing_data(self) -> None:
        mig_db = self.root / "mig.db"
        proj_id, sess_id, msg_id = _make_v2_database(mig_db, self.proj_dir)
        migrated_store = MemoryStore(mig_db)
        migrated_store.initialize()
        self.assertEqual(migrated_store.schema_version(), SCHEMA_VERSION)
        self.assertGreaterEqual(SCHEMA_VERSION, 3)

        # Verify Phase 1 message and Phase 2 embedding survived untouched
        self.assertEqual(migrated_store.get_messages(sess_id)[0].content, "Preserve this Phase 1 message")
        vec_store = SQLiteVectorStore(migrated_store)
        self.assertEqual(vec_store.count(source_type="message"), 1)
        self.assertEqual(migrated_store.get_project_by_root(self.proj_dir).id, proj_id)

        # Verify v3 tables exist and work immediately
        (self.proj_dir / "mod.py").write_text("def hello(): pass\n", encoding="utf-8")
        report = ProjectIndexer(MemoryManager(mig_db)).index_project(self.proj_dir)
        self.assertEqual(report.project_id, proj_id)
        self.assertEqual(report.files_indexed, 1)
        self.assertTrue(msg_id > 0)

    # 18, 19, 20: embedding integration, strict project_doc isolation, model-version invalidation & scoped prune
    def test_semantic_search_isolation_and_scoped_model_pruning(self) -> None:
        p1 = self.root / "sem_a"
        p2 = self.root / "sem_b"
        p1.mkdir()
        p2.mkdir()
        (p1 / "auth_service.py").write_text("def verify_auth_token(token):\n    return token\n", encoding="utf-8")
        (p1 / "db_service.py").write_text("def connect_database_sqlite():\n    return None\n", encoding="utf-8")
        (p2 / "other.py").write_text("def auth_other():\n    return None\n", encoding="utf-8")

        # Seed a conversation message embedding with an old model so we verify --prune doesn't erase it
        self.manager.record_message("user", "auth password discussion", project_root=p1)
        vec_store = SQLiteVectorStore(self.store)
        old_stub = _DeterministicStubEmbedder(model_name="stub-old", model_version="1")
        new_stub = _DeterministicStubEmbedder(model_name="stub-new", model_version="2")
        vec_store.upsert(
            source_type="message",
            source_id="999",
            text_preview="auth password discussion",
            content_hash="h-msg",
            vector=old_stub.embed_texts(["auth password discussion"])[0],
            provider="stub",
            model_name="stub-old",
            model_version="1",
            project_id=self.manager.register_project(p1).id,
        )

        # Index p1 & p2 with old model
        self.indexer.index_project(p1, embedding_provider=old_stub)
        self.indexer.index_project(p2, embedding_provider=old_stub)

        # Verify semantic search returns project_doc only (never message) and top match is auth_service.py
        hits = self.indexer.semantic_search(p1, "authentication login token", old_stub, top_k=3)
        self.assertTrue(hits)
        self.assertEqual(hits[0].record.metadata["path"], "auth_service.py")
        self.assertTrue(all(h.record.source_type == "project_doc" for h in hits))

        # Re-index p1 with new model WITHOUT prune_old_models: new model sees 0 old-model hits until indexed, then embeds unchanged files
        r_new = self.indexer.index_project(p1, embedding_provider=new_stub, prune_old_models=True)
        self.assertEqual(r_new.files_unchanged, 2)
        self.assertEqual(r_new.chunks_embedded, 2)

        # Message embedding AND p2's old-model embeddings MUST survive scoped pruning!
        self.assertEqual(vec_store.count(source_type="message", model_name="stub-old"), 1)
        p2_id = self.manager.register_project(p2).id
        with self.store._connect() as conn:
            p2_old = conn.execute(
                "SELECT COUNT(*) AS c FROM embeddings WHERE project_id = ? AND model_name = 'stub-old'",
                (p2_id,),
            ).fetchone()["c"]
            p1_old = conn.execute(
                "SELECT COUNT(*) AS c FROM embeddings WHERE project_id = ? AND source_type = 'project_doc' AND model_name = 'stub-old'",
                (r_new.project_id,),
            ).fetchone()["c"]
        self.assertEqual(p2_old, 1)
        self.assertEqual(p1_old, 0)

    # 21: cancellation
    def test_cancellation_stops_discovery_and_indexing(self) -> None:
        for i in range(10):
            (self.proj_dir / f"m{i}.py").write_text(f"def fn_{i}(): return {i}\n", encoding="utf-8")
        ev = threading.Event()
        calls = 0

        def _cancel_soon() -> bool:
            nonlocal calls
            calls += 1
            if calls >= 3:
                ev.set()
                return True
            return False

        report = self.indexer.index_project(self.proj_dir, cancel_event=ev, should_cancel=_cancel_soon)
        self.assertTrue(report.cancelled)
        self.assertIn("cancelled", report.limit_reasons)
        self.assertLess(report.files_indexed, 10)

    # 22: resource limits
    def test_resource_limits(self) -> None:
        for i in range(5):
            (self.proj_dir / f"f{i}.py").write_text("x = 1\n" * 40, encoding="utf-8")
        (self.proj_dir / "huge.py").write_text("a = 1\n" * 500, encoding="utf-8")

        res_files = discover_project_files(self.proj_dir, max_files=2)
        self.assertEqual(len(res_files.files), 2)
        self.assertIn("max_files", res_files.limit_reasons)

        res_size = discover_project_files(self.proj_dir, max_file_bytes=400)
        self.assertIn("max_file_bytes", res_size.limit_reasons)
        self.assertNotIn("huge.py", {f.rel_path for f in res_size.files})

        res_total = discover_project_files(self.proj_dir, max_total_bytes=450)
        self.assertIn("max_total_bytes", res_total.limit_reasons)

        with self.assertRaises(ValueError):
            discover_project_files(self.proj_dir, max_files=0)
        with self.assertRaises(ValueError):
            discover_project_files(self.proj_dir, timeout_seconds=0)

    # 23: malformed, binary, and unsupported source files
    def test_malformed_binary_and_unsupported_files(self) -> None:
        (self.proj_dir / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
        (self.proj_dir / "binary.py").write_bytes(b"def x():\x00\x01\x02")
        (self.proj_dir / "readme.unknown").write_text("hello", encoding="utf-8")

        report = self.indexer.index_project(self.proj_dir)
        self.assertEqual(report.files_indexed, 1)
        files = self.index_store.list_files(report.project_id)
        self.assertIn("SyntaxError", files[0]["parse_error"])

    # 24: empty project
    def test_empty_project(self) -> None:
        report = self.indexer.index_project(self.proj_dir)
        self.assertEqual(report.files_discovered, 0)
        self.assertEqual(report.files_indexed, 0)
        self.assertEqual(report.symbols_extracted, 0)
        arch = build_architecture_summary(self.index_store, report.project_id)
        self.assertEqual(arch["entry_points"], [])

    # 25: larger synthetic project & grounded Q&A + CLI routing/consent
    def test_large_project_grounded_qa_and_cli_routing(self) -> None:
        for i in range(60):
            (self.proj_dir / f"module_{i:02d}.py").write_text(
                f"class Service{i:02d}:\n"
                f"    def handle_request_{i:02d}(self, item):\n"
                f"        return item\n",
                encoding="utf-8",
            )
        report = self.indexer.index_project(self.proj_dir, max_files=100)
        self.assertEqual(report.files_indexed, 60)
        self.assertEqual(report.symbols_extracted, 120)

        # Grounded Q&A cites file:line and reports uncertainty for missing symbols
        hit_q = answer_project_question(self.manager, self.proj_dir, "Where is handle_request_05 implemented?")
        self.assertTrue(hit_q["grounded"])
        self.assertTrue(any("module_05.py:2" in r for r in hit_q["references"]))
        miss_q = answer_project_question(self.manager, self.proj_dir, "Where is QuantumFluxCapacitor?")
        self.assertFalse(miss_q["grounded"])

        # Intent detector routes `project ...` cleanly without colliding with `memory ...`
        self.assertEqual(detect_intent("project index"), "project_intel")
        self.assertEqual(detect_intent("project find unused"), "project_intel")
        self.assertEqual(detect_intent("memory project list"), "memory")

        # CLI `project index`, `project symbols`, `project ask --cloud` SEND cancellation
        with patch.object(app_main.console, "print") as mock_print, patch("pathlib.Path.cwd", return_value=self.proj_dir):
            app_main.handle_project_intel(
                f'project index "{self.proj_dir}"',
                memory_manager=self.manager,
            )
            app_main.handle_project_intel("project symbols Service07", memory_manager=self.manager)
            with patch.object(app_main, "create_embedding_provider") as mock_factory:
                app_main.handle_project_intel(
                    "project ask Where is handle_request_05? --cloud",
                    input_fn=lambda _p="": "NOPE",
                    memory_manager=self.manager,
                )
                mock_factory.assert_not_called()
            printed = "\n".join(" ".join(str(a) for a in c.args) for c in mock_print.call_args_list)
        self.assertIn("module_07.py", printed)
        self.assertIn("cancelled", printed.casefold())


if __name__ == "__main__":
    unittest.main()

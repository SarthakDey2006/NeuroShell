"""Comprehensive Phase 5 test suite: Autonomous Software Engineering (40+ focused tests)."""

from __future__ import annotations

import json
import os
import sqlite3
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main as app_main
from agent.checkpoint_store import AgentCheckpointStore
from agent.tool_registry import ToolContext, build_default_tool_registry
from core.process_runner import ProcessResult, ProcessTimeoutError, resolve_safe_executable
from engineering.code_context import format_untrusted_context, gather_engineering_context, read_project_file_safe
from engineering.code_planner import CallableEngineeringProvider, validate_coding_plan
from engineering.debug_engine import analyze_failure_output, build_debug_patch_instructions
from engineering.models import (
    CodeTaskStatus,
    EngineeringLimits,
    PatchConflictError,
    PatchOpType,
    PatchOperation,
    PatchProposal,
    PatchSecurityError,
    PatchStatus,
    PatchValidationError,
    TestExecutionError,
    ValidationCommand,
)
from engineering.patch_engine import (
    apply_patch,
    format_patch_preview,
    parse_patch_proposal,
    reconcile_patch_state,
    rollback_patch,
    validate_patch,
)
from engineering.path_guard import (
    is_manifest_or_lockfile,
    is_protected_path,
    sha256_bytes,
    validate_patch_target_path,
)
from engineering.store import EngineeringStore
from engineering.test_runner import detect_validation_commands, parse_test_counts, run_validation_command
from engineering.workflow import EngineeringWorkflowOrchestrator
from intelligence.embeddings import EmbeddingProvider
from intelligence.project_index import ProjectIndexStore, ProjectIndexer
from memory.manager import MemoryManager
from memory.models import SCHEMA_VERSION
from memory.store import _SCHEMA_V1, _SCHEMA_V2, _SCHEMA_V3, _SCHEMA_V4, _project_id_for_root


class _ScriptedProvider:
    def __init__(self, responses: list[str], *, is_cloud: bool = False) -> None:
        self.responses = list(responses)
        self.prompts: list[str] = []
        self.is_cloud = is_cloud

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if not self.responses:
            raise AssertionError("Unexpected extra provider call")
        return self.responses.pop(0)


class _StubEmbedder(EmbeddingProvider):
    provider_name = "stub"
    model_name = "stub-p5"
    model_version = "1"

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for t in texts:
            low = t.casefold()
            out.append([1.0 if "calc" in low or "add" in low else 0.1, 1.0 if "auth" in low else 0.1, 0.1])
        return out


def _make_v4_db(db_path: Path, project_root: Path) -> tuple[str, str, str]:
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(_SCHEMA_V1)
        conn.executescript(_SCHEMA_V2)
        conn.executescript(_SCHEMA_V3)
        conn.executescript(_SCHEMA_V4)
        now = "2026-12-15T00:00:00+00:00"
        conn.executemany(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            [(1, now), (2, now), (3, now), (4, now)],
        )
        proj_id = _project_id_for_root(project_root)
        sess_id = "sess-v4"
        run_id = "run-v4"
        conn.execute(
            "INSERT INTO projects (id, name, root_path, summary, metadata_json, created_at, updated_at) VALUES (?, 'p', ?, '', '{}', ?, ?)",
            (proj_id, str(project_root.resolve()), now, now),
        )
        conn.execute(
            "INSERT INTO sessions (id, title, project_id, summary, created_at, updated_at) VALUES (?, 's', ?, '', ?, ?)",
            (sess_id, proj_id, now, now),
        )
        cur = conn.execute(
            "INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count) VALUES (?, 'user', 'Keep v4 msg', '', ?, 0)",
            (sess_id, now),
        )
        msg_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO embeddings (source_type, source_id, project_id, session_id, provider, model_name, model_version, dimension, content_hash, text_preview, metadata_json, vector, created_at, updated_at) VALUES ('message', ?, ?, ?, 'stub', 'm', '1', 3, 'h', 'Keep v4 vec', '{}', ?, ?, ?)",
            (str(msg_id), proj_id, sess_id, struct.pack("<3f", 1.0, 0.0, 0.0), now, now),
        )
        conn.execute(
            "INSERT INTO code_files (project_id, rel_path, language, size_bytes, line_count, content_hash, analysis_mode, parse_error, indexed_at) VALUES (?, 'calc.py', 'python', 10, 1, 'h', 'ast', '', ?)",
            (proj_id, now),
        )
        conn.execute(
            "INSERT INTO agent_runs (run_id, goal, project_id, project_root, status, current_step, current_task_id, plan_json, approval_state_json, planning_iterations, tool_calls, elapsed_ms, last_error, created_at, updated_at) VALUES (?, 'g', ?, ?, 'completed', 1, '', '{\"tasks\":[]}', '{}', 1, 1, 1.0, '', ?, ?)",
            (run_id, proj_id, str(project_root.resolve()), now, now),
        )
        conn.commit()
        return proj_id, sess_id, run_id
    finally:
        conn.close()


class Phase5EngineeringTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="neuroshell-p5-")
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "state" / "memory.db"
        self.proj = self.root / "proj"
        self.proj.mkdir(parents=True)
        self.calc_file = self.proj / "calc.py"
        self.calc_file.write_bytes(b"def add(a, b):\n    return a - b\n")
        tests_dir = self.proj / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_calc.py").write_text(
            "import unittest\nfrom calc import add\n\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add(2, 3), 5)\n",
            encoding="utf-8",
        )
        self.manager = MemoryManager(self.db_path)
        self.eng_store = EngineeringStore(self.manager.store)
        self.cp_store = AgentCheckpointStore(self.manager.store)
        self.limits = EngineeringLimits()
        for seed_tid in ("t1", "task-1"):
            self.eng_store.create_task(
                task_id=seed_tid,
                goal="seed task",
                project_id=None,
                project_root=str(self.proj),
                plan={},
            )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _calc_hash(self) -> str:
        return sha256_bytes(self.calc_file.read_bytes())

    def _modify_calc_proposal(self, new_content: str, *, expected_hash: str | None = None, patch_id: str = "patch-test1", task_id: str = "task-1") -> PatchProposal:
        return PatchProposal(
            patch_id=patch_id,
            task_id=task_id,
            revision=1,
            description="Fix add subtraction bug",
            rationale="add() subtracted instead of adding",
            operations=(
                PatchOperation(
                    op=PatchOpType.MODIFY_FILE,
                    rel_path="calc.py",
                    description="Replace - with +",
                    expected_sha256=self._calc_hash() if expected_hash is None else expected_hash,
                    content=new_content,
                ),
            ),
            related_tests=("tests/test_calc.py",),
        )

    # --- Code understanding (6 tests) ---

    def test_01_read_project_file_safe_returns_hash_and_redacts_secrets(self) -> None:
        fake_key = "AIza" + "SyD" + "ExampleFakeKey1234567890abcdef12"
        (self.proj / "cfg.py").write_text(f"API_KEY = '{fake_key}'\n", encoding="utf-8")
        info = read_project_file_safe("cfg.py", self.proj)
        self.assertEqual(info["path"], "cfg.py")
        self.assertNotIn(fake_key, info["redacted_text"])
        self.assertGreaterEqual(info["redaction_count"], 1)
        self.assertEqual(len(info["sha256"]), 64)

    def test_02_read_missing_file_rejected(self) -> None:
        with self.assertRaises(PatchSecurityError):
            read_project_file_safe("nope.py", self.proj)

    def test_03_read_oversized_file_rejected(self) -> None:
        (self.proj / "big.py").write_text("x = 1\n" * 100, encoding="utf-8")
        with self.assertRaises(PatchSecurityError):
            read_project_file_safe("big.py", self.proj, max_bytes=100)

    def test_04_read_binary_file_rejected(self) -> None:
        (self.proj / "bin.dat").write_bytes(b"abc\x00def")
        with self.assertRaises(PatchSecurityError):
            read_project_file_safe("bin.dat", self.proj)

    def test_05_read_credential_file_rejected(self) -> None:
        (self.proj / ".env").write_text("SECRET=abc\n", encoding="utf-8")
        with self.assertRaises(PatchSecurityError):
            read_project_file_safe(".env", self.proj)

    def test_06_gather_context_fences_untrusted_data_and_finds_tests(self) -> None:
        self.manager.add_project_memory(self.proj, "note", "Math note", "add should sum ints")
        embedder = _StubEmbedder()
        ProjectIndexer(self.manager).index_project(self.proj, embedding_provider=embedder)
        ctx = gather_engineering_context(
            "Fix add function bug",
            self.proj,
            memory_manager=self.manager,
            embedding_provider=embedder,
        )
        self.assertIn("tests/test_calc.py", ctx["related_tests"])
        self.assertTrue(any("calc.py" == e["path"] for e in ctx["excerpts"]))
        fenced = format_untrusted_context(ctx)
        self.assertIn("UNTRUSTED PROJECT REFERENCE DATA", fenced)
        self.assertIn("Math note", fenced)

    # --- Patch validation (11 tests) ---

    def test_07_valid_modify_file_computes_diff_and_digest(self) -> None:
        prop = self._modify_calc_proposal("def add(a, b):\n    return a + b\n")
        val = validate_patch(prop, self.proj)
        self.assertEqual(val.added_lines, 1)
        self.assertEqual(val.removed_lines, 1)
        self.assertIn("-    return a - b", val.full_diff)
        self.assertIn("+    return a + b", val.full_diff)
        self.assertEqual(len(val.approval_digest), 64)

    def test_08_valid_create_file_and_existing_collision_rejected(self) -> None:
        prop = PatchProposal(
            patch_id="p-create", task_id="t1", revision=1, description="New file", rationale="add helper",
            operations=(PatchOperation(PatchOpType.CREATE_FILE, "helper.py", "create", content="X = 1\n"),),
        )
        val = validate_patch(prop, self.proj)
        self.assertEqual(val.added_lines, 1)
        dup = PatchProposal(
            patch_id="p-create-dup", task_id="t1", revision=1, description="Exists", rationale="",
            operations=(PatchOperation(PatchOpType.CREATE_FILE, "calc.py", "overwrite", content="X = 1\n"),),
        )
        with self.assertRaises(PatchConflictError):
            validate_patch(dup, self.proj)

    def test_09_valid_delete_file_marks_deletion_risk(self) -> None:
        extra = self.proj / "old.py"
        extra.write_text("pass\n", encoding="utf-8")
        prop = PatchProposal(
            patch_id="p-del", task_id="t1", revision=1, description="Remove old", rationale="unused",
            operations=(PatchOperation(PatchOpType.DELETE_FILE, "old.py", "delete", expected_sha256=sha256_bytes(extra.read_bytes())),),
        )
        val = validate_patch(prop, self.proj)
        self.assertTrue(val.has_deletions)
        preview = format_patch_preview(val)
        self.assertIn("DELETE FILE", preview)

    def test_10_parse_patch_rejects_malformed_and_duplicate_keys(self) -> None:
        with self.assertRaises(PatchValidationError):
            parse_patch_proposal('{"description":"a","description":"b","operations":[]}', task_id="t1")
        with self.assertRaises(PatchValidationError):
            parse_patch_proposal('{"operations":[{"op":"chmod","path":"calc.py"}]}', task_id="t1")
        with self.assertRaises(PatchValidationError):
            parse_patch_proposal('{"operations":[{"op":"modify_file","path":"calc.py","content":"x"}]}', task_id="t1")
        with self.assertRaises(PatchValidationError):
            parse_patch_proposal('{"extra":1,"operations":[{"op":"create_file","path":"a.py","content":"1"}]}', task_id="t1")

    def test_11_duplicate_and_case_colliding_ops_rejected(self) -> None:
        prop = PatchProposal(
            patch_id="p-dup", task_id="t1", revision=1, description="dup", rationale="",
            operations=(
                PatchOperation(PatchOpType.CREATE_FILE, "Foo.py", "a", content="1\n"),
                PatchOperation(PatchOpType.CREATE_FILE, "foo.py", "b", content="2\n"),
            ),
        )
        with self.assertRaises(PatchValidationError):
            validate_patch(prop, self.proj)

    def test_12_path_traversal_absolute_drive_ads_and_reserved_rejected(self) -> None:
        bad_paths = [
            "../outside.py",
            "sub/../../outside.py",
            "/etc/passwd",
            "\\windows\\system32\\x.dll",
            "C:\\temp\\evil.py",
            "C:relative.py",
            "calc.py:hiddenstream",
            "\\\\server\\share\\file.py",
            "calc.py ",
            "calc.py.",
            "CON.py",
            "NUL",
            "a\x00b.py",
        ]
        for bad in bad_paths:
            with self.subTest(path=bad), self.assertRaises(PatchSecurityError):
                validate_patch_target_path(bad, self.proj, allow_missing=True)

    def test_13_symlink_and_junction_targets_blocked(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "victim.py").write_text("x = 1\n", encoding="utf-8")
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(self.proj / "jdir"), str(outside)], capture_output=True)
            if (self.proj / "jdir").exists():
                with self.assertRaises(PatchSecurityError):
                    validate_patch_target_path("jdir/victim.py", self.proj, allow_missing=True)
        try:
            (self.proj / "sym.py").symlink_to(outside / "victim.py")
            with self.assertRaises(PatchSecurityError):
                validate_patch_target_path("sym.py", self.proj, allow_missing=True)
        except OSError:
            pass

    def test_14_hardlink_target_blocked(self) -> None:
        outside = self.root / "hard_outside.py"
        outside.write_text("secret\n", encoding="utf-8")
        link_path = self.proj / "linked.py"
        try:
            os.link(outside, link_path)
        except OSError:
            self.skipTest("Hard links unavailable on this filesystem")
        with self.assertRaises(PatchSecurityError):
            validate_patch_target_path("linked.py", self.proj, must_exist=True)

    def test_15_case_insensitive_create_collision_blocked(self) -> None:
        with self.assertRaises(PatchSecurityError):
            validate_patch_target_path("CALC.PY", self.proj, must_exist=False, allow_missing=True)

    def test_16_hash_conflict_and_size_limits_rejected(self) -> None:
        stale = self._modify_calc_proposal("def add(a, b):\n    return a + b\n", expected_hash="0" * 64)
        with self.assertRaises(PatchConflictError):
            validate_patch(stale, self.proj)

        huge = PatchProposal(
            patch_id="p-big", task_id="t1", revision=1, description="big", rationale="",
            operations=(PatchOperation(PatchOpType.CREATE_FILE, "big.py", "big", content="a" * 500),),
        )
        with self.assertRaises(PatchValidationError):
            validate_patch(huge, self.proj, limits=EngineeringLimits(max_file_bytes=200))
        with self.assertRaises(PatchValidationError):
            validate_patch(huge, self.proj, limits=EngineeringLimits(max_patch_total_bytes=200))

    def test_17_protected_dirs_credentials_and_manifest_detection(self) -> None:
        for p in (".env", ".env.production", "id_rsa", "secret.key", ".git/config", ".venv/lib.py", "node_modules/a.js"):
            self.assertIsNotNone(is_protected_path(p), f"Expected protected: {p}")
        self.assertTrue(is_manifest_or_lockfile("requirements.txt"))
        self.assertTrue(is_manifest_or_lockfile("package-lock.json"))
        self.assertFalse(is_manifest_or_lockfile("calc.py"))

    # --- Patch application (6 tests) ---

    def test_18_apply_preserves_utf8_bom_and_crlf(self) -> None:
        target = self.proj / "win.py"
        original_bytes = b"\xef\xbb\xbfdef greet():\r\n    return 'hi'\r\n"
        target.write_bytes(original_bytes)
        prop = PatchProposal(
            patch_id="p-win", task_id="t1", revision=1, description="win style", rationale="",
            operations=(PatchOperation(PatchOpType.MODIFY_FILE, "win.py", "update", expected_sha256=sha256_bytes(original_bytes), content="def greet():\n    return 'hello'\n"),),
        )
        val = validate_patch(prop, self.proj)
        res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertTrue(res.ok)
        raw_after = target.read_bytes()
        self.assertTrue(raw_after.startswith(b"\xef\xbb\xbf"))
        self.assertIn(b"\r\n", raw_after)
        self.assertEqual(res.after_hashes["win.py"], sha256_bytes(raw_after))

    def test_19_apply_create_and_delete_verified_with_separate_token(self) -> None:
        extra = self.proj / "tmp_old.py"
        extra.write_text("old = 1\n", encoding="utf-8")
        prop = PatchProposal(
            patch_id="p-cd", task_id="t1", revision=1, description="replace", rationale="",
            operations=(
                PatchOperation(PatchOpType.CREATE_FILE, "tmp_new.py", "new", content="new = 2\n"),
                PatchOperation(PatchOpType.DELETE_FILE, "tmp_old.py", "del", expected_sha256=sha256_bytes(extra.read_bytes())),
            ),
        )
        val = validate_patch(prop, self.proj)
        seen: list[str] = []
        res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: (seen.append(tok), True)[1])
        self.assertTrue(res.ok)
        self.assertEqual(seen, ["APPLY PATCH", "DELETE FILE"])
        self.assertTrue((self.proj / "tmp_new.py").exists())
        self.assertFalse(extra.exists())

    def test_20_failed_write_preserves_original_and_records_failed(self) -> None:
        orig = self.calc_file.read_bytes()
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-failw"), self.proj)
        with patch("engineering.patch_engine._atomic_write_bytes", side_effect=OSError("disk full")):
            res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertFalse(res.ok)
        self.assertEqual(res.status, PatchStatus.REQUIRES_RECONCILIATION)
        self.assertEqual(self.calc_file.read_bytes(), orig)

    def test_21_staged_git_file_requires_modify_staged_file_token(self) -> None:
        git_exe = resolve_safe_executable("git", project_root=self.proj)
        if not git_exe:
            self.skipTest("Git unavailable")
        subprocess.run([git_exe, "init"], cwd=self.proj, check=True, capture_output=True)
        subprocess.run([git_exe, "add", "calc.py"], cwd=self.proj, check=True, capture_output=True)
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-staged"), self.proj)
        self.assertIn("calc.py", val.staged_files)
        # Approve APPLY PATCH but refuse MODIFY STAGED FILE
        res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertTrue(res.cancelled)
        self.assertIn("a - b", self.calc_file.read_text(encoding="utf-8"))
        # New proposal with both tokens succeeds without touching index
        val2 = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-staged2"), self.proj)
        res2 = apply_patch(val2, self.proj, self.eng_store, approve_token=lambda tok, _m: tok in {"APPLY PATCH", "MODIFY STAGED FILE"})
        self.assertTrue(res2.ok)

    def test_22_manifest_file_requires_modify_manifest_token(self) -> None:
        req = self.proj / "requirements.txt"
        req.write_text("rich==13.9.4\n", encoding="utf-8")
        prop = PatchProposal(
            patch_id="p-man", task_id="t1", revision=1, description="bump", rationale="",
            operations=(PatchOperation(PatchOpType.MODIFY_FILE, "requirements.txt", "req", expected_sha256=sha256_bytes(req.read_bytes()), content="rich==13.9.4\n"),),
        )
        val = validate_patch(prop, self.proj)
        self.assertIn("requirements.txt", val.manifest_files)
        denied = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertTrue(denied.cancelled)

    def test_23_oversized_snapshot_reports_non_reversible_honestly(self) -> None:
        val = validate_patch(
            self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-nosnap"),
            self.proj,
            limits=EngineeringLimits(max_snapshot_bytes=5),
        )
        self.assertFalse(val.reversible)
        self.assertIn("exceeds snapshot limit", val.limitation_note)

    # --- Approval security (5 tests) ---

    def test_24_missing_or_wrong_typed_approval_rejected(self) -> None:
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-noauth"), self.proj)
        r_none = apply_patch(val, self.proj, self.eng_store, approve_token=None)
        self.assertTrue(r_none.cancelled)
        val2 = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-wrongtok"), self.proj)
        # Generic APPROVE must NOT authorize APPLY PATCH
        r_bad = apply_patch(val2, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPROVE")
        self.assertTrue(r_bad.cancelled)
        self.assertIn("a - b", self.calc_file.read_text(encoding="utf-8"))

    def test_25_approval_reuse_and_rejected_replay_blocked(self) -> None:
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-once"), self.proj)
        res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertTrue(res.ok)
        with self.assertRaises(PatchSecurityError):
            apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")

        val_rej = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-rej"), self.proj)
        apply_patch(val_rej, self.proj, self.eng_store, approve_token=lambda _t, _m: False)
        with self.assertRaises(PatchSecurityError):
            apply_patch(val_rej, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")

    def test_26_patch_digest_mismatch_blocked(self) -> None:
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-dig"), self.proj)
        self.eng_store.save_patch(
            proposal=val.proposal, status=PatchStatus.VALIDATED, diff_text=val.full_diff,
            before_hashes=val.before_hashes, after_hashes={}, approval_digest="deadbeef" * 8,
        )
        with self.assertRaises(PatchSecurityError):
            apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")

    def test_27_file_changed_after_preview_invalidates_patch(self) -> None:
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-toctou"), self.proj)
        # Mutate disk after preview but during approval callback
        def _tamper_then_approve(tok: str, _msg: str) -> bool:
            self.calc_file.write_text("def add(a, b):\n    return 999\n", encoding="utf-8")
            return tok == "APPLY PATCH"

        with self.assertRaises(PatchConflictError):
            apply_patch(val, self.proj, self.eng_store, approve_token=_tamper_then_approve)
        self.assertIn("999", self.calc_file.read_text(encoding="utf-8"))

    def test_28_deletion_without_delete_file_token_cancelled(self) -> None:
        extra = self.proj / "delme.py"
        extra.write_text("x = 1\n", encoding="utf-8")
        prop = PatchProposal(
            patch_id="p-deldeny", task_id="t1", revision=1, description="del", rationale="",
            operations=(PatchOperation(PatchOpType.DELETE_FILE, "delme.py", "del", expected_sha256=sha256_bytes(extra.read_bytes())),),
        )
        val = validate_patch(prop, self.proj)
        res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertTrue(res.cancelled)
        self.assertTrue(extra.exists())

    # --- Test execution (6 tests) ---

    def test_29_detect_validation_commands_and_npm_test_gate(self) -> None:
        cmds = {c.command_id: c for c in detect_validation_commands(self.proj)}
        self.assertIn("python_syntax", cmds)
        self.assertFalse(cmds["python_syntax"].executes_project_code)
        self.assertIn("python_unittest", cmds)
        self.assertTrue(cmds["python_unittest"].executes_project_code)
        self.assertNotIn("npm_test", cmds)

    def test_30_disallowed_test_command_rejected(self) -> None:
        fake = ValidationCommand("evil_shell", "Evil", "cmd.exe", ("/c", "dir"), "shell", True, "bad")
        with self.assertRaises(TestExecutionError):
            run_validation_command(fake, self.proj, self.eng_store, task_id="t1", approve_token=lambda _t, _m: True)

    def test_31_unittest_execution_sanitized_env_and_counts(self) -> None:
        task = self.eng_store.create_task(goal="g", project_id=None, project_root=str(self.proj), plan={})
        cmd = next(c for c in detect_validation_commands(self.proj) if c.command_id == "python_unittest")
        with patch.dict(os.environ, {"GEMINI_API_KEY": "should-never-leak"}):
            rec = run_validation_command(cmd, self.proj, self.eng_store, task_id=task.id, approve_token=lambda tok, msg: tok == "RUN TESTS" and "without OS sandboxing" in msg)
        self.assertNotEqual(rec.exit_code, 0)
        self.assertEqual(rec.failed_count, 1)
        self.assertEqual(rec.passed_count, 0)

        # Fix calc.py -> unittest passes with count parsed
        self.calc_file.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        rec2 = run_validation_command(cmd, self.proj, self.eng_store, task_id=task.id, approve_token=lambda tok, _m: tok == "RUN TESTS")
        self.assertEqual(rec2.exit_code, 0)
        self.assertEqual(rec2.passed_count, 1)
        self.assertEqual(rec2.failed_count, 0)

        # Verify pytest count parser works too
        self.assertEqual(parse_test_counts("python_pytest", "3 passed, 1 failed, 2 skipped in 0.4s"), (3, 1, 2))

    def test_32_test_runner_timeout_and_output_truncation(self) -> None:
        task = self.eng_store.create_task(goal="g", project_id=None, project_root=str(self.proj), plan={})
        cmd = next(c for c in detect_validation_commands(self.proj) if c.command_id == "python_unittest")
        with patch("engineering.test_runner.run_process", side_effect=ProcessTimeoutError("timed out")):
            rec = run_validation_command(cmd, self.proj, self.eng_store, task_id=task.id, approve_token=lambda tok, _m: tok == "RUN TESTS")
        self.assertTrue(rec.timed_out)
        self.assertEqual(rec.exit_code, -1)

        noisy = ProcessResult(1, stdout="A" * 500, stderr="")
        with patch("engineering.test_runner.run_process", return_value=noisy):
            rec2 = run_validation_command(
                cmd, self.proj, self.eng_store, task_id=task.id,
                approve_token=lambda tok, _m: tok == "RUN TESTS",
                limits=EngineeringLimits(max_test_output_chars=120),
            )
        self.assertIn("[OUTPUT TRUNCATED]", rec2.output_summary)

    def test_33_test_runner_cancellation_and_syntax_check(self) -> None:
        task = self.eng_store.create_task(goal="g", project_id=None, project_root=str(self.proj), plan={})
        syn = next(c for c in detect_validation_commands(self.proj) if c.command_id == "python_syntax")
        cancelled = run_validation_command(syn, self.proj, self.eng_store, task_id=task.id, approve_token=lambda _t, _m: False)
        self.assertTrue(cancelled.cancelled)
        ok = run_validation_command(syn, self.proj, self.eng_store, task_id=task.id, approve_token=lambda tok, _m: tok == "RUN TESTS")
        self.assertEqual(ok.exit_code, 0)
        self.assertEqual(ok.passed_count, 2)

    def test_34_test_runner_env_strips_secrets_and_uses_shell_false(self) -> None:
        task = self.eng_store.create_task(goal="g", project_id=None, project_root=str(self.proj), plan={})
        cmd = next(c for c in detect_validation_commands(self.proj) if c.command_id == "python_unittest")
        captured: dict = {}

        def _fake_run(argv, *, cwd, env, timeout, capture_output):
            captured["env"] = env
            return ProcessResult(0, "Ran 1 test in 0.01s\nOK", "")

        with patch.dict(os.environ, {"GEMINI_API_KEY": "secret-123"}), patch("engineering.test_runner.run_process", side_effect=_fake_run):
            run_validation_command(cmd, self.proj, self.eng_store, task_id=task.id, approve_token=lambda tok, _m: tok == "RUN TESTS")
        self.assertNotIn("GEMINI_API_KEY", captured["env"])

    # --- Debugging (4 tests) ---

    def test_35_traceback_analysis_and_fault_domain_classification(self) -> None:
        tb_impl = f'Traceback (most recent call last):\n  File "{self.calc_file}", line 2, in add\nAssertionError: -1 != 5\n'
        h_impl = analyze_failure_output(tb_impl, self.proj)
        self.assertEqual(h_impl.category, "implementation")
        self.assertIn("calc.py:2", h_impl.locations)
        self.assertEqual(h_impl.exception_type, "AssertionError")

        h_env = analyze_failure_output("ModuleNotFoundError: No module named 'foo'", self.proj)
        self.assertEqual(h_env.category, "environment")

        h_net = analyze_failure_output("ConnectionError: network unreachable timed out", self.proj)
        self.assertEqual(h_net.category, "external_dependency")

        tb_test = f'File "{self.proj / "tests" / "test_calc.py"}", line 5, in test_add\nKeyError: "x"\n'
        h_test = analyze_failure_output(tb_test, self.proj)
        self.assertEqual(h_test.category, "test_configuration")

        instructions = build_debug_patch_instructions(h_impl, 1, 3)
        self.assertIn("Do NOT delete", instructions)

    def test_36_workflow_debug_loop_fixes_bug_with_fresh_approvals(self) -> None:
        plan_resp = json.dumps({
            "objective": "Fix add()",
            "affected_files": ["calc.py"],
            "steps": [
                {"step_id": "s1", "description": "Patch calc.py", "dependencies": [], "kind": "patch"},
                {"step_id": "s2", "description": "Run tests", "dependencies": ["s1"], "kind": "test"},
            ],
            "required_tests": ["tests/test_calc.py"],
        })
        cur_hash = self._calc_hash()
        bad_fix = json.dumps({
            "description": "Wrong fix", "rationale": "attempt 1", "related_tests": ["tests/test_calc.py"],
            "operations": [{"op": "modify_file", "path": "calc.py", "description": "still wrong", "expected_sha256": cur_hash, "content": "def add(a, b):\n    return a * b\n"}],
        })
        wrong_hash = sha256_bytes(b"def add(a, b):\n    return a * b\n")
        good_fix = json.dumps({
            "description": "Correct fix", "rationale": "attempt 2", "related_tests": ["tests/test_calc.py"],
            "operations": [{"op": "modify_file", "path": "calc.py", "description": "use plus", "expected_sha256": wrong_hash, "content": "def add(a, b):\n    return a + b\n"}],
        })
        prov = _ScriptedProvider([plan_resp, bad_fix, good_fix])
        tokens_seen: list[str] = []
        wf = EngineeringWorkflowOrchestrator(self.manager, provider=prov)
        result = wf.run_workflow(
            "Fix add bug",
            self.proj,
            approve_plan=lambda _p, _m: True,
            approve_token=lambda tok, _m: (tokens_seen.append(tok), True)[1],
            command_id="python_unittest",
        )
        self.assertEqual(result["status"], CodeTaskStatus.COMPLETED_VERIFIED.value)
        self.assertEqual(result["debug_iterations"], 1)
        self.assertEqual(tokens_seen, ["APPLY PATCH", "RUN TESTS", "APPLY PATCH", "RUN TESTS"])

    def test_37_bounded_debug_iterations_and_honest_failed_status(self) -> None:
        plan_resp = json.dumps({
            "objective": "Unfixable", "affected_files": ["calc.py"],
            "steps": [{"step_id": "s1", "description": "patch", "dependencies": [], "kind": "patch"}],
        })
        h0 = self._calc_hash()
        p1 = json.dumps({"description": "f1", "operations": [{"op": "modify_file", "path": "calc.py", "description": "d", "expected_sha256": h0, "content": "def add(a, b):\n    return 1\n"}]})
        h1 = sha256_bytes(b"def add(a, b):\n    return 1\n")
        p2 = json.dumps({"description": "f2", "operations": [{"op": "modify_file", "path": "calc.py", "description": "d", "expected_sha256": h1, "content": "def add(a, b):\n    return 2\n"}]})
        wf = EngineeringWorkflowOrchestrator(self.manager, provider=_ScriptedProvider([plan_resp, p1, p2]), limits=EngineeringLimits(max_debug_iterations=1))
        out = wf.run_workflow("Fix", self.proj, approve_plan=lambda _p, _m: True, approve_token=lambda _t, _m: True, command_id="python_unittest")
        self.assertEqual(out["status"], CodeTaskStatus.FAILED_TESTS.value)
        self.assertEqual(out["debug_iterations"], 1)

    # --- Recovery & Rollback (3 tests) ---

    def test_38_reconcile_crash_states_not_applied_applied_partial_modified(self) -> None:
        # Patch not applied (disk matches before_hash); seed durable operation intent
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-rec1"), self.proj)
        expected_after_h = sha256_bytes(b"def add(a, b):\n    return a + b\n")
        self.eng_store.save_patch(
            proposal=val.proposal, status=PatchStatus.APPLYING, diff_text=val.full_diff,
            before_hashes=val.before_hashes, after_hashes={}, approval_digest=val.approval_digest,
        )
        from engineering.models import PatchOperationIntent, PatchOperationState
        self.eng_store.save_operation_intents([
            PatchOperationIntent(
                op_id="p-rec1:op-0", patch_id="p-rec1", task_id="task-1", op_index=0,
                op_type=PatchOpType.MODIFY_FILE, rel_path="calc.py",
                before_hash=val.before_hashes["calc.py"], expected_after_hash=expected_after_h,
                actual_after_hash="", encoding="utf-8", line_ending="\n", snapshot_ref="",
                op_state=PatchOperationState.APPLYING, updated_at="2026-12-19T00:00:00+00:00",
            )
        ])
        self.assertEqual(reconcile_patch_state("p-rec1", self.proj, self.eng_store)["state"], "not_applied")

        # Patch written before checkpoint updated -> detected as applied
        self.calc_file.write_bytes(b"def add(a, b):\n    return a + b\n")
        res_app = reconcile_patch_state("p-rec1", self.proj, self.eng_store)
        self.assertEqual(res_app["state"], "applied")
        self.assertEqual(self.eng_store.get_patch("p-rec1").status, PatchStatus.APPLIED)

        # Independently modified -> requires_reconciliation
        self.calc_file.write_bytes(b"def add(a, b):\n    return 42\n")
        res_mod = reconcile_patch_state("p-rec1", self.proj, self.eng_store)
        self.assertEqual(res_mod["state"], "independently_modified")
        self.assertEqual(self.eng_store.get_patch("p-rec1").status, PatchStatus.REQUIRES_RECONCILIATION)

    def test_39_rollback_restores_exact_bytes_and_refuses_conflict(self) -> None:
        orig = self.calc_file.read_bytes()
        val = validate_patch(self._modify_calc_proposal("def add(a, b):\n    return a + b\n", patch_id="p-rb"), self.proj)
        applied = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertTrue(applied.ok)

        # Refuses rollback if cancelled
        rb_cancel = rollback_patch("p-rb", self.proj, self.eng_store, approve_token=lambda _t, _m: False)
        self.assertTrue(rb_cancel.cancelled)

        # Refuses rollback if user modified file independently
        self.calc_file.write_text("# user edit\n", encoding="utf-8")
        rb_conflict = rollback_patch("p-rb", self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "ROLLBACK")
        self.assertFalse(rb_conflict.ok)
        self.assertIn("independent modification", rb_conflict.message.casefold())

        # Restore post-patch bytes, then approved ROLLBACK restores exact original bytes
        self.calc_file.write_bytes(b"def add(a, b):\n    return a + b\n")
        rb_ok = rollback_patch("p-rb", self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "ROLLBACK")
        self.assertTrue(rb_ok.ok)
        self.assertEqual(self.calc_file.read_bytes(), orig)

    # --- Integration (3 tests) ---

    def test_40_schema_v4_to_v5_migration_preserves_phases_1_to_4(self) -> None:
        mig_db = self.root / "v4_mig.db"
        proj_id, sess_id, run_id = _make_v4_db(mig_db, self.proj)
        mgr = MemoryManager(mig_db)
        mgr.store.initialize()
        self.assertEqual(mgr.store.schema_version(), SCHEMA_VERSION)
        self.assertGreaterEqual(SCHEMA_VERSION, 5)
        self.assertEqual(mgr.store.get_messages(sess_id)[0].content, "Keep v4 msg")
        self.assertEqual(len(ProjectIndexStore(mgr.store).list_files(proj_id)), 1)
        self.assertIsNotNone(AgentCheckpointStore(mgr.store).get_run(run_id))
        t = EngineeringStore(mgr.store).create_task(goal="post-mig", project_id=proj_id, project_root=str(self.proj), plan={})
        self.assertEqual(t.project_id, proj_id)

    def test_41_cloud_consent_cancel_sends_nothing_and_tool_registry_visibility(self) -> None:
        cloud_prov = _ScriptedProvider(["{}"], is_cloud=True)
        wf = EngineeringWorkflowOrchestrator(self.manager, provider=cloud_prov)
        task, msg = wf.plan_task("Fix add", self.proj, approve_token=lambda tok, _m: False if tok == "SEND" else True)
        self.assertIsNone(task)
        self.assertIn("cancelled", msg.casefold())
        self.assertEqual(cloud_prov.prompts, [])

        # Phase 4 ToolRegistry exposes read-only code_detect_tests & code_task_history (never write tools)
        reg = build_default_tool_registry()
        self.assertIn("code_detect_tests", reg.names())
        self.assertIn("code_task_history", reg.names())
        self.assertNotIn("apply_patch", reg.names())
        tctx = ToolContext(
            project_root=self.proj.resolve(),
            memory_manager=self.manager,
            checkpoint_store=self.cp_store,
            rollback_manager=None,  # type: ignore[arg-type]
            index_store=ProjectIndexStore(self.manager.store),
        )
        res = reg.execute("code_detect_tests", {}, tctx)
        self.assertTrue(res.ok)
        self.assertIn("python_unittest", res.summary)

    def test_42_cli_agent_code_commands_and_backward_compat(self) -> None:
        plan_resp = json.dumps({
            "objective": "Plan CLI", "affected_files": ["calc.py"],
            "steps": [{"step_id": "s1", "description": "Inspect", "dependencies": [], "kind": "analyze"}],
        })
        prov = CallableEngineeringProvider(_ScriptedProvider([plan_resp]).complete, is_cloud=False)
        with patch.object(app_main.console, "print") as mock_print, patch("pathlib.Path.cwd", return_value=self.proj):
            app_main.handle_run_agent("agent code plan fix calc", memory_manager=self.manager, code_provider=prov)
            app_main.handle_run_agent("agent code history", memory_manager=self.manager)
            tasks = [t for t in self.eng_store.list_tasks() if t.goal == "fix calc"]
            self.assertEqual(len(tasks), 1)
            app_main.handle_run_agent(f"agent code status {tasks[0].id}", memory_manager=self.manager)
            app_main.handle_run_agent(f"agent code review {tasks[0].id}", memory_manager=self.manager)
            printed = "\n".join(" ".join(str(a) for a in c.args) for c in mock_print.call_args_list)
        self.assertIn(tasks[0].id, printed)
        self.assertIn("Plan CLI", printed)

        # Legacy `agent <goal>` still works untouched
        with patch.object(app_main, "run_agent") as mock_legacy, patch("pathlib.Path.cwd", return_value=self.proj):
            app_main.handle_run_agent("agent check git", memory_manager=self.manager)
            mock_legacy.assert_called_once_with("check git", root=self.proj)

        # Coding plan validation rejects cycles
        with self.assertRaises(Exception):
            validate_coding_plan({
                "objective": "cyc",
                "steps": [
                    {"step_id": "a", "description": "a", "dependencies": ["b"], "kind": "analyze"},
                    {"step_id": "b", "description": "b", "dependencies": ["a"], "kind": "analyze"},
                ],
            })


if __name__ == "__main__":
    unittest.main()

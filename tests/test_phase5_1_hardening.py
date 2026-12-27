"""Phase 5.1 hardening tests: durable crash-recovery hashing and deterministic hard-link guards."""

from __future__ import annotations

import os
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import engineering.patch_engine as patch_engine
from engineering.code_context import read_project_file_safe
from engineering.models import (
    PatchOpType,
    PatchOperation,
    PatchOperationState,
    PatchProposal,
    PatchSecurityError,
    PatchStatus,
)
from engineering.patch_engine import apply_patch, reconcile_patch_state, rollback_patch, validate_patch
from engineering.path_guard import sha256_bytes, validate_patch_target_path
from engineering.store import EngineeringStore
from memory.manager import MemoryManager
from memory.models import SCHEMA_VERSION
from memory.store import _SCHEMA_V1, _SCHEMA_V2, _SCHEMA_V3, _SCHEMA_V4, _SCHEMA_V5, _project_id_for_root


class _SimulatedCrash(RuntimeError):
    """Raised in crash-injection tests to simulate abrupt termination."""


def _make_v5_db(db_path: Path, project_root: Path) -> tuple[str, str, str]:
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(_SCHEMA_V1)
        conn.executescript(_SCHEMA_V2)
        conn.executescript(_SCHEMA_V3)
        conn.executescript(_SCHEMA_V4)
        conn.executescript(_SCHEMA_V5)
        now = "2026-12-19T00:00:00+00:00"
        conn.executemany(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            [(1, now), (2, now), (3, now), (4, now), (5, now)],
        )
        proj_id = _project_id_for_root(project_root)
        sess_id = "sess-v5"
        task_id = "code-v5"
        conn.execute(
            "INSERT INTO projects (id, name, root_path, summary, metadata_json, created_at, updated_at) VALUES (?, 'p', ?, '', '{}', ?, ?)",
            (proj_id, str(project_root.resolve()), now, now),
        )
        conn.execute(
            "INSERT INTO sessions (id, title, project_id, summary, created_at, updated_at) VALUES (?, 's', ?, '', ?, ?)",
            (sess_id, proj_id, now, now),
        )
        cur = conn.execute(
            "INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count) VALUES (?, 'user', 'Keep v5 msg', '', ?, 0)",
            (sess_id, now),
        )
        msg_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO embeddings (source_type, source_id, project_id, session_id, provider, model_name, model_version, dimension, content_hash, text_preview, metadata_json, vector, created_at, updated_at) VALUES ('message', ?, ?, ?, 'stub', 'm', '1', 3, 'h', 'Keep v5 vec', '{}', ?, ?, ?)",
            (str(msg_id), proj_id, sess_id, struct.pack("<3f", 1.0, 0.0, 0.0), now, now),
        )
        conn.execute(
            "INSERT INTO code_tasks (id, run_id, project_id, project_root, goal, status, plan_json, context_summary, debug_iterations, max_debug_iterations, last_error, created_at, updated_at) VALUES (?, NULL, ?, ?, 'v5 goal', 'patched_unverified', '{}', '', 0, 3, '', ?, ?)",
            (task_id, proj_id, str(project_root.resolve()), now, now),
        )
        conn.execute(
            "INSERT INTO code_patches (patch_id, task_id, revision, description, rationale, status, patch_json, diff_text, before_hashes_json, after_hashes_json, snapshot_dir, approval_digest, approval_used, rollback_status, staged_warning, reversible, limitation_note, created_at, updated_at) VALUES ('patch-v5', ?, 1, 'd', '', 'applying', '{\"patch_id\":\"patch-v5\",\"task_id\":\"code-v5\",\"revision\":1,\"description\":\"d\",\"rationale\":\"\",\"related_tests\":[],\"operations\":[{\"op\":\"modify_file\",\"path\":\"a.py\",\"description\":\"\",\"expected_sha256\":\"aa\",\"content\":\"x = 2\\n\",\"risk_note\":\"\"}]}', '', '{\"a.py\":\"aa\"}', '{}', '', 'dig', 1, 'none', 0, 1, '', ?, ?)",
            (task_id, now, now),
        )
        conn.commit()
        return proj_id, sess_id, task_id
    finally:
        conn.close()


class Phase51HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="neuroshell-p51-")
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "state" / "memory.db"
        self.proj = self.root / "proj"
        self.proj.mkdir(parents=True)
        self.manager = MemoryManager(self.db_path)
        self.eng_store = EngineeringStore(self.manager.store)
        self.task = self.eng_store.create_task(
            task_id="t51",
            goal="hardening",
            project_id=None,
            project_root=str(self.proj),
            plan={},
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_crash_after_replace(self, rel_path: str, orig_bytes: bytes, new_content: str, patch_id: str) -> tuple[bytes, bytes]:
        """Apply a modify_file patch, simulate crash after os.replace BEFORE final SQLite checkpoint."""
        target = self.proj / rel_path
        target.write_bytes(orig_bytes)
        prop = PatchProposal(
            patch_id=patch_id,
            task_id=self.task.id,
            revision=1,
            description=f"Modify {rel_path}",
            rationale="crash test",
            operations=(
                PatchOperation(
                    PatchOpType.MODIFY_FILE,
                    rel_path,
                    "update",
                    expected_sha256=sha256_bytes(orig_bytes),
                    content=new_content,
                ),
            ),
        )
        val = validate_patch(prop, self.proj)

        real_update_patch = self.eng_store.update_patch

        def _crash_on_final_applied(pid: str, **kwargs) -> None:
            if kwargs.get("status") is PatchStatus.APPLIED:
                raise _SimulatedCrash("crash before final code_patches checkpoint")
            real_update_patch(pid, **kwargs)

        with patch.object(self.eng_store, "update_patch", side_effect=_crash_on_final_applied):
            with self.assertRaises(_SimulatedCrash):
                apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        # Simulate abrupt crash leaving patch in APPLYING with empty after_hashes.
        real_update_patch(patch_id, status=PatchStatus.APPLYING, after_hashes={})
        return orig_bytes, target.read_bytes()

    def test_01_crash_recovery_utf8_lf_raw_bytes(self) -> None:
        orig, after = self._run_crash_after_replace(
            "lf.py",
            b"def f():\n    return 1\n",
            "def f():\n    return 2\n",
            "p-lf",
        )
        self.assertEqual(after, b"def f():\n    return 2\n")
        rec = reconcile_patch_state("p-lf", self.proj, self.eng_store)
        self.assertEqual(rec["state"], "applied")
        self.assertFalse(rec["requires_reconciliation"])
        self.assertEqual(rec["details"]["lf.py"], "applied")
        stored = self.eng_store.get_patch("p-lf")
        self.assertEqual(stored.status, PatchStatus.APPLIED)
        self.assertEqual(stored.after_hashes["lf.py"], sha256_bytes(after))
        rb = rollback_patch("p-lf", self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "ROLLBACK")
        self.assertTrue(rb.ok)
        self.assertEqual((self.proj / "lf.py").read_bytes(), orig)

    def test_02_crash_recovery_utf8_crlf_raw_bytes(self) -> None:
        orig, after = self._run_crash_after_replace(
            "crlf.py",
            b"def f():\r\n    return 1\r\n",
            "def f():\n    return 2\n",
            "p-crlf",
        )
        self.assertEqual(after, b"def f():\r\n    return 2\r\n")
        rec = reconcile_patch_state("p-crlf", self.proj, self.eng_store)
        self.assertEqual(rec["state"], "applied")
        self.assertFalse(rec["requires_reconciliation"])
        self.assertEqual(self.eng_store.get_patch("p-crlf").after_hashes["crlf.py"], sha256_bytes(after))
        # Confirm durable intent stored CRLF encoding metadata + exact expected hash.
        intent = self.eng_store.list_operation_intents("p-crlf")[0]
        self.assertEqual(intent.encoding, "utf-8")
        self.assertEqual(intent.line_ending, "\r\n")
        self.assertEqual(intent.expected_after_hash, sha256_bytes(after))
        rb = rollback_patch("p-crlf", self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "ROLLBACK")
        self.assertTrue(rb.ok)
        self.assertEqual((self.proj / "crlf.py").read_bytes(), orig)

    def test_03_crash_recovery_utf8_bom_and_crlf_raw_bytes(self) -> None:
        orig, after = self._run_crash_after_replace(
            "bom.py",
            b"\xef\xbb\xbfdef f():\r\n    return 1\r\n",
            "def f():\n    return 2\n",
            "p-bom",
        )
        self.assertEqual(after, b"\xef\xbb\xbfdef f():\r\n    return 2\r\n")
        rec = reconcile_patch_state("p-bom", self.proj, self.eng_store)
        self.assertEqual(rec["state"], "applied")
        self.assertFalse(rec["requires_reconciliation"])
        intent = self.eng_store.list_operation_intents("p-bom")[0]
        self.assertEqual(intent.encoding, "utf-8-sig")
        self.assertEqual(intent.line_ending, "\r\n")
        self.assertEqual(intent.before_hash, sha256_bytes(orig))
        self.assertEqual(intent.expected_after_hash, sha256_bytes(after))
        rb = rollback_patch("p-bom", self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "ROLLBACK")
        self.assertTrue(rb.ok)
        self.assertEqual((self.proj / "bom.py").read_bytes(), orig)

    def test_04_crash_recovery_no_final_newline_and_empty_file(self) -> None:
        orig_nn, after_nn = self._run_crash_after_replace(
            "nonewline.py",
            b"x = 1",
            "x = 2",
            "p-nn",
        )
        self.assertEqual(after_nn, b"x = 2")
        self.assertFalse(after_nn.endswith(b"\n"))
        self.assertEqual(reconcile_patch_state("p-nn", self.proj, self.eng_store)["state"], "applied")
        self.assertNotEqual(sha256_bytes(orig_nn), sha256_bytes(after_nn))

        orig_empty, after_empty = self._run_crash_after_replace(
            "empty.py",
            b"",
            "x = 1\n",
            "p-empty",
        )
        self.assertEqual(orig_empty, b"")
        self.assertEqual(after_empty, b"x = 1\n")
        self.assertEqual(reconcile_patch_state("p-empty", self.proj, self.eng_store)["state"], "applied")

        # Modifying a non-empty file down to empty bytes also reconciles cleanly.
        _o2, a2 = self._run_crash_after_replace("shrink.py", b"old = 1\n", "", "p-shrink")
        self.assertEqual(a2, b"")
        self.assertEqual(reconcile_patch_state("p-shrink", self.proj, self.eng_store)["state"], "applied")

    def test_05_crash_before_replacement_and_after_temp_file_creation(self) -> None:
        target = self.proj / "pre.py"
        orig = b"def ok():\n    return True\n"
        target.write_bytes(orig)
        prop = PatchProposal(
            patch_id="p-pre", task_id=self.task.id, revision=1, description="pre-crash", rationale="",
            operations=(PatchOperation(PatchOpType.MODIFY_FILE, "pre.py", "m", expected_sha256=sha256_bytes(orig), content="def ok():\n    return False\n"),),
        )
        val = validate_patch(prop, self.proj)

        # Simulate crash right after writing orphan temp file, BEFORE os.replace.
        def _crash_after_tmp(dest: Path, data: bytes) -> None:
            tmp = dest.parent / ".neuroshell-patch-orphan-test"
            tmp.write_bytes(data)
            raise _SimulatedCrash("crash after temp creation")

        with patch("engineering.patch_engine._atomic_write_bytes", side_effect=_crash_after_tmp):
            res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertFalse(res.ok)
        self.assertEqual(res.status, PatchStatus.REQUIRES_RECONCILIATION)
        self.assertEqual(target.read_bytes(), orig)

        rec = reconcile_patch_state("p-pre", self.proj, self.eng_store)
        self.assertEqual(rec["state"], "not_applied")
        self.assertFalse(rec["requires_reconciliation"])
        self.assertEqual(rec["orphan_temp_files"], [".neuroshell-patch-orphan-test"])
        # Orphan temp file is reported read-only, never silently deleted.
        self.assertTrue((self.proj / ".neuroshell-patch-orphan-test").exists())
        # Single-use approval stays consumed; cannot replay without fresh authorization.
        stored = self.eng_store.get_patch("p-pre")
        self.assertTrue(stored.approval_used)
        with self.assertRaises(PatchSecurityError):
            apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")

    def test_06_create_and_delete_crash_recovery_and_ambiguity(self) -> None:
        # CREATE_FILE
        c_prop = PatchProposal(
            patch_id="p-cr", task_id=self.task.id, revision=1, description="create", rationale="",
            operations=(PatchOperation(PatchOpType.CREATE_FILE, "new_mod.py", "c", content="VAL = 7\n"),),
        )
        c_val = validate_patch(c_prop, self.proj)
        with patch("engineering.patch_engine._atomic_write_bytes", side_effect=_SimulatedCrash("before create")):
            apply_patch(c_val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertEqual(reconcile_patch_state("p-cr", self.proj, self.eng_store)["state"], "not_applied")

        # Unexpected foreign content at create path -> independently_modified / requires_reconciliation
        (self.proj / "new_mod.py").write_bytes(b"USER_CONTENT = 999\n")
        rec_c = reconcile_patch_state("p-cr", self.proj, self.eng_store)
        self.assertEqual(rec_c["state"], "independently_modified")
        self.assertTrue(rec_c["requires_reconciliation"])
        self.assertEqual((self.proj / "new_mod.py").read_bytes(), b"USER_CONTENT = 999\n")

        # DELETE_FILE
        del_target = self.proj / "bye.py"
        del_orig = b"bye = True\n"
        del_target.write_bytes(del_orig)
        d_prop = PatchProposal(
            patch_id="p-del", task_id=self.task.id, revision=1, description="delete", rationale="",
            operations=(PatchOperation(PatchOpType.DELETE_FILE, "bye.py", "d", expected_sha256=sha256_bytes(del_orig)),),
        )
        d_val = validate_patch(d_prop, self.proj)
        real_update = self.eng_store.update_patch

        def _crash_after_del(pid: str, **kwargs) -> None:
            if kwargs.get("status") is PatchStatus.APPLIED:
                raise _SimulatedCrash("after delete")
            real_update(pid, **kwargs)

        with patch.object(self.eng_store, "update_patch", side_effect=_crash_after_del):
            with self.assertRaises(_SimulatedCrash):
                apply_patch(d_val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok in {"APPLY PATCH", "DELETE FILE"})
        self.assertFalse(del_target.exists())
        real_update("p-del", status=PatchStatus.APPLYING, after_hashes={})
        self.assertEqual(reconcile_patch_state("p-del", self.proj, self.eng_store)["state"], "applied")

        # If a different file appears at the deleted path -> requires_reconciliation
        del_target.write_bytes(b"recreated = True\n")
        rec_d = reconcile_patch_state("p-del", self.proj, self.eng_store)
        self.assertEqual(rec_d["state"], "independently_modified")
        self.assertTrue(rec_d["requires_reconciliation"])

    def test_07_unexpectedly_missing_modify_target_and_partial_multi_op(self) -> None:
        a = self.proj / "a.py"
        b = self.proj / "b.py"
        a.write_bytes(b"a = 1\n")
        b.write_bytes(b"b = 1\n")
        prop = PatchProposal(
            patch_id="p-multi", task_id=self.task.id, revision=1, description="multi", rationale="",
            operations=(
                PatchOperation(PatchOpType.MODIFY_FILE, "a.py", "a", expected_sha256=sha256_bytes(b"a = 1\n"), content="a = 2\n"),
                PatchOperation(PatchOpType.MODIFY_FILE, "b.py", "b", expected_sha256=sha256_bytes(b"b = 1\n"), content="b = 2\n"),
            ),
        )
        val = validate_patch(prop, self.proj)
        calls = 0
        real_write = patch_engine._atomic_write_bytes

        def _crash_on_second(dest: Path, data: bytes) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise _SimulatedCrash("mid-patch failure")
            real_write(dest, data)

        with patch("engineering.patch_engine._atomic_write_bytes", side_effect=_crash_on_second):
            res = apply_patch(val, self.proj, self.eng_store, approve_token=lambda tok, _m: tok == "APPLY PATCH")
        self.assertEqual(res.status, PatchStatus.REQUIRES_RECONCILIATION)
        rec = reconcile_patch_state("p-multi", self.proj, self.eng_store)
        self.assertEqual(rec["state"], "partially_applied")
        self.assertTrue(rec["requires_reconciliation"])
        self.assertEqual(rec["details"], {"a.py": "applied", "b.py": "not_applied"})

        # Removing b.py independently -> unexpectedly_missing (never guesses!)
        b.unlink()
        rec_miss = reconcile_patch_state("p-multi", self.proj, self.eng_store)
        self.assertEqual(rec_miss["state"], "unexpectedly_missing")
        self.assertTrue(rec_miss["requires_reconciliation"])
        self.assertEqual(rec_miss["details"]["b.py"], "unexpectedly_missing")

    def test_08_legacy_patch_without_intents_never_guesses_encoding(self) -> None:
        mig_db = self.root / "v5_mig.db"
        proj_id, sess_id, _task_id = _make_v5_db(mig_db, self.proj)
        (self.proj / "a.py").write_bytes(b"\xef\xbb\xbfx = 2\r\n")
        mgr = MemoryManager(mig_db)
        mgr.store.initialize()
        self.assertEqual(mgr.store.schema_version(), SCHEMA_VERSION)
        self.assertGreaterEqual(SCHEMA_VERSION, 6)
        self.assertEqual(mgr.store.get_messages(sess_id)[0].content, "Keep v5 msg")
        self.assertEqual(mgr.store.get_project_by_root(self.proj).id, proj_id)

        store = EngineeringStore(mgr.store)
        rec = reconcile_patch_state("patch-v5", self.proj, store)
        self.assertEqual(rec["state"], "requires_reconciliation")
        self.assertTrue(rec["requires_reconciliation"])
        self.assertEqual(rec["details"]["a.py"], "missing_expected_hash")

    def test_09_deterministic_hardlink_protection_mocked_lstat(self) -> None:
        target = self.proj / "shared.py"
        target.write_bytes(b"secret = 1\n")
        real_lstat = os.lstat

        def _fake_hardlink_lstat(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            if Path(path).resolve(strict=False) == target.resolve(strict=False):
                return SimpleNamespace(
                    st_mode=st.st_mode,
                    st_size=st.st_size,
                    st_nlink=2,
                    st_file_attributes=getattr(st, "st_file_attributes", 0),
                )
            return st

        with patch("engineering.path_guard.os.lstat", side_effect=_fake_hardlink_lstat):
            with self.assertRaisesRegex(PatchSecurityError, "hard links"):
                validate_patch_target_path("shared.py", self.proj, must_exist=True)
            with self.assertRaisesRegex(PatchSecurityError, "hard links"):
                read_project_file_safe("shared.py", self.proj)
            prop_mod = PatchProposal(
                patch_id="p-hl-mod", task_id=self.task.id, revision=1, description="mod", rationale="",
                operations=(PatchOperation(PatchOpType.MODIFY_FILE, "shared.py", "m", expected_sha256=sha256_bytes(b"secret = 1\n"), content="secret = 2\n"),),
            )
            with self.assertRaisesRegex(PatchSecurityError, "hard links"):
                validate_patch(prop_mod, self.proj)
            prop_del = PatchProposal(
                patch_id="p-hl-del", task_id=self.task.id, revision=1, description="del", rationale="",
                operations=(PatchOperation(PatchOpType.DELETE_FILE, "shared.py", "d", expected_sha256=sha256_bytes(b"secret = 1\n")),),
            )
            with self.assertRaisesRegex(PatchSecurityError, "hard links"):
                validate_patch(prop_del, self.proj)


if __name__ == "__main__":
    unittest.main()

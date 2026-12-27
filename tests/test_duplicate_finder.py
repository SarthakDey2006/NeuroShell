"""Unit tests for Phase 7 Duplicate File Finder."""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent.duplicate_finder import (
    PARTIAL_HASH_CHUNK_BYTES,
    delete_duplicate_files,
    find_duplicates,
    format_duplicate_report,
    plan_duplicate_deletions,
)
from agent.tool_registry import ToolContext, build_default_tool_registry
from core.intent_detector import detect_intent
import main


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class DuplicateFinderTests(unittest.TestCase):
    def test_01_finds_exact_duplicates_and_computes_wasted_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"hello neuroshell duplicate " * 50
            _write(root / "a.txt", payload)
            _write(root / "sub" / "b.txt", payload)
            _write(root / "sub" / "deep" / "c.txt", payload)
            _write(root / "unique.txt", b"different content")

            report = find_duplicates(root)
            self.assertEqual(len(report.groups), 1)
            g = report.groups[0]
            self.assertEqual(g.paths, ("a.txt", "sub/b.txt", "sub/deep/c.txt"))
            self.assertEqual(g.size_bytes, len(payload))
            self.assertEqual(g.wasted_bytes, len(payload) * 2)
            self.assertEqual(g.sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(report.total_duplicate_files, 2)
            self.assertEqual(report.total_wasted_bytes, len(payload) * 2)

    def test_02_same_size_different_content_not_grouped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "one.bin", b"A" * 1024)
            _write(root / "two.bin", b"B" * 1024)

            report = find_duplicates(root)
            self.assertEqual(report.groups, ())
            self.assertEqual(report.total_duplicate_files, 0)

    def test_03_partial_hash_collision_caught_by_full_sha256(self) -> None:
        """Two large files sharing identical head+tail 64 KiB but differing in the middle must NOT match."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            edge = b"X" * PARTIAL_HASH_CHUNK_BYTES
            _write(root / "p1.bin", edge + b"1111" + edge)
            _write(root / "p2.bin", edge + b"2222" + edge)

            report = find_duplicates(root)
            self.assertEqual(report.groups, ())
            self.assertGreater(report.bytes_hashed, 0)

    def test_04_empty_files_skipped_by_default_and_included_when_requested(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "empty1.txt", b"")
            _write(root / "empty2.txt", b"")

            default_report = find_duplicates(root)
            self.assertEqual(default_report.groups, ())

            included_report = find_duplicates(root, min_size_bytes=0)
            self.assertEqual(len(included_report.groups), 1)
            self.assertEqual(included_report.groups[0].size_bytes, 0)
            self.assertEqual(included_report.groups[0].wasted_bytes, 0)
            self.assertEqual(included_report.groups[0].paths, ("empty1.txt", "empty2.txt"))

    def test_05_ignore_dirs_skipped_by_default_and_optional(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"cached duplicate bytes"
            _write(root / "keep.txt", data)
            _write(root / "node_modules" / "pkg" / "dup.txt", data)
            _write(root / "__pycache__" / "dup.txt", data)

            report_default = find_duplicates(root)
            self.assertEqual(report_default.groups, ())

            report_all = find_duplicates(root, include_ignored=True)
            self.assertEqual(len(report_all.groups), 1)
            self.assertEqual(len(report_all.groups[0].paths), 3)

    def test_06_credentials_and_git_always_excluded_even_with_include_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_like = b"API_KEY=" + b"synthetic_placeholder_123456"
            _write(root / ".env", secret_like)
            _write(root / "copy.env", secret_like)
            _write(root / "id_rsa", secret_like)
            _write(root / "neuroshell-key.json", secret_like)
            _write(root / ".git" / "config", secret_like)
            _write(root / "normal.txt", secret_like)

            report = find_duplicates(root, include_ignored=True)
            self.assertEqual(report.groups, ())

    def test_07_hardlink_deduplication_mocked_lstat(self) -> None:
        """Deterministically verify shared (st_dev, st_ino) with st_nlink > 1 is not counted as duplicate space."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"shared inode content"
            f1 = _write(root / "orig.txt", data)
            f2 = _write(root / "alias.txt", data)

            real_lstat = os.lstat

            def _fake_lstat(path, *args, **kwargs):
                st = real_lstat(path, *args, **kwargs)
                if Path(path) in {f1, f2}:
                    return SimpleNamespace(
                        st_mode=stat.S_IFREG | 0o644,
                        st_size=st.st_size,
                        st_nlink=2,
                        st_dev=999,
                        st_ino=123456,
                        st_mtime_ns=st.st_mtime_ns,
                    )
                return st

            with patch("agent.duplicate_finder.os.lstat", side_effect=_fake_lstat):
                report = find_duplicates(root)

            self.assertEqual(report.groups, ())
            self.assertEqual(report.hardlink_aliases_skipped, 1)
            self.assertEqual(report.total_wasted_bytes, 0)

    def test_08_hardlink_integration_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = _write(root / "real.txt", b"hardlink payload bytes")
            f2 = root / "link.txt"
            try:
                os.link(f1, f2)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"os.link() unavailable in environment: {exc}")

            report = find_duplicates(root)
            self.assertEqual(report.groups, ())
            self.assertEqual(report.hardlink_aliases_skipped, 1)

    def test_09_symlink_and_junction_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "real.txt", b"duplicate data here")
            fake_link = _write(root / "sym.txt", b"duplicate data here")

            with patch(
                "agent.duplicate_finder._is_link_or_junction",
                side_effect=lambda p: p == fake_link,
            ):
                report = find_duplicates(root)

            self.assertEqual(report.groups, ())
            self.assertGreaterEqual(report.files_skipped, 1)

    def test_10_invalid_arguments_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                find_duplicates(root, min_size_bytes=-1)
            with self.assertRaises(ValueError):
                find_duplicates(root, max_file_bytes=0)
            with self.assertRaises(ValueError):
                find_duplicates(root, max_total_hash_bytes=0)
            with self.assertRaises(ValueError):
                find_duplicates(root, max_files=0)
            with self.assertRaises(ValueError):
                find_duplicates(root, max_depth=-1)
            with self.assertRaises(ValueError):
                find_duplicates(root, timeout_seconds=float("nan"))
            with self.assertRaises(ValueError):
                find_duplicates(root, timeout_seconds=float("inf"))
            with self.assertRaises(ValueError):
                find_duplicates(root, timeout_seconds=0)

    def test_11_max_files_and_max_depth_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(6):
                _write(root / f"f{i}.txt", b"same content")
            _write(root / "d1" / "d2" / "d3" / "deep.txt", b"same content")

            r_files = find_duplicates(root, max_files=3)
            self.assertTrue(r_files.limit_reached)
            self.assertIn("max_files", r_files.limit_reasons)
            self.assertLessEqual(r_files.files_scanned, 3)

            r_depth = find_duplicates(root, max_depth=1)
            self.assertTrue(r_depth.limit_reached)
            self.assertIn("max_depth", r_depth.limit_reasons)

    def test_12_max_total_hash_budget_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"Z" * 4096
            _write(root / "a.bin", payload)
            _write(root / "b.bin", payload)

            report = find_duplicates(root, max_total_hash_bytes=1024)
            self.assertTrue(report.limit_reached)
            self.assertIn("max_total_hash_bytes", report.limit_reasons)
            self.assertEqual(report.groups, ())

    def test_13_cancellation_event_and_callback_and_keyboard_interrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "a.txt", b"abc")
            _write(root / "b.txt", b"abc")

            ev = threading.Event()
            ev.set()
            r1 = find_duplicates(root, cancel_event=ev)
            self.assertTrue(r1.cancelled)
            self.assertIn("cancelled", r1.limit_reasons)

            r2 = find_duplicates(root, should_cancel=lambda: True)
            self.assertTrue(r2.cancelled)
            self.assertIn("cancelled", r2.limit_reasons)

            with patch("agent.duplicate_finder.os.walk", side_effect=KeyboardInterrupt):
                r3 = find_duplicates(root)
            self.assertTrue(r3.cancelled)
            self.assertIn("cancelled", r3.limit_reasons)

    def test_14_timeout_and_walk_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "a.txt", b"abc")
            _write(root / "b.txt", b"abc")

            clock = iter([0.0, 100.0, 100.0])
            with patch("agent.duplicate_finder.time.monotonic", side_effect=lambda: next(clock, 100.0)):
                r_timeout = find_duplicates(root, timeout_seconds=1.0)
            self.assertTrue(r_timeout.limit_reached)
            self.assertIn("timeout", r_timeout.limit_reasons)

            def _walk_with_err(_root, topdown=True, onerror=None, followlinks=False):
                if onerror:
                    onerror(PermissionError("denied"))
                return iter([])

            with patch("agent.duplicate_finder.os.walk", side_effect=_walk_with_err):
                r_err = find_duplicates(root)
            self.assertEqual(r_err.errors_encountered, 1)

    def test_15_plan_strategies_and_format_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"duplicate plan test"
            _write(root / "alpha" / "very_long_name.txt", data)
            _write(root / "z.txt", data)

            report = find_duplicates(root)
            p_first = plan_duplicate_deletions(report, keep_strategy="first")
            self.assertEqual(p_first["keep"], ["alpha/very_long_name.txt"])
            self.assertEqual(p_first["delete"], ["z.txt"])

            p_short = plan_duplicate_deletions(report, keep_strategy="shortest")
            self.assertEqual(p_short["keep"], ["z.txt"])
            self.assertEqual(p_short["delete"], ["alpha/very_long_name.txt"])

            with self.assertRaises(ValueError):
                plan_duplicate_deletions(report, keep_strategy="random")

            text = format_duplicate_report(report)
            self.assertIn("Duplicate groups: 1", text)
            self.assertIn("Redundant files: 1", text)

    def test_16_delete_requires_approval_and_protects_last_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"keep one safe"
            f1 = _write(root / "a.txt", data)
            f2 = _write(root / "b.txt", data)
            digest = hashlib.sha256(data).hexdigest()

            with self.assertRaises(ValueError):
                delete_duplicate_files(["b.txt"], [], root=root, approve=lambda _: True)

            with self.assertRaises(ValueError):
                delete_duplicate_files(["a.txt"], ["a.txt"], root=root, approve=lambda _: True)

            denied = delete_duplicate_files(
                ["b.txt"],
                ["a.txt"],
                root=root,
                expected_hashes={"b.txt": digest},
                approve=lambda _: False,
            )
            self.assertTrue(denied.cancelled)
            self.assertTrue(f1.exists() and f2.exists())

            no_cb = delete_duplicate_files(["b.txt"], ["a.txt"], root=root, expected_hashes={"b.txt": digest})
            self.assertTrue(no_cb.cancelled)
            self.assertTrue(f1.exists() and f2.exists())

    def test_17_delete_toctou_guards_modified_dup_and_missing_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"original identical content"
            f_keep = _write(root / "keep.txt", data)
            f_dup = _write(root / "dup.txt", data)
            digest = hashlib.sha256(data).hexdigest()

            # Modify duplicate after preview -> must fail without deleting
            f_dup.write_bytes(b"user edited this after scan!")
            res1 = delete_duplicate_files(
                ["dup.txt"],
                ["keep.txt"],
                root=root,
                expected_hashes={"dup.txt": digest},
                approve=lambda _: True,
            )
            self.assertEqual(res1.deleted, ())
            self.assertEqual(res1.failed, ("dup.txt",))
            self.assertTrue(f_dup.exists())

            # Restore dup, but remove kept copy -> must refuse to delete last copy
            f_dup.write_bytes(data)
            f_keep.unlink()
            res2 = delete_duplicate_files(
                ["dup.txt"],
                ["keep.txt"],
                root=root,
                expected_hashes={"dup.txt": digest},
                approve=lambda _: True,
            )
            self.assertEqual(res2.deleted, ())
            self.assertEqual(res2.failed, ("dup.txt",))
            self.assertTrue(f_dup.exists())

    def test_18_delete_rejects_traversal_credentials_hardlinks_and_succeeds_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"safe duplicate deletion test"
            f_keep = _write(root / "keep.txt", data)
            f_dup = _write(root / "dup.txt", data)
            f_env = _write(root / ".env", data)
            digest = hashlib.sha256(data).hexdigest()

            res_bad = delete_duplicate_files(
                ["../escape.txt", ".env"],
                ["keep.txt"],
                root=root,
                expected_hashes={"../escape.txt": digest, ".env": digest},
                approve=lambda _: True,
            )
            self.assertEqual(res_bad.deleted, ())
            self.assertEqual(len(res_bad.failed), 2)
            self.assertTrue(f_env.exists())

            real_lstat = os.lstat

            def _fake_hardlink_lstat(path, *args, **kwargs):
                st = real_lstat(path, *args, **kwargs)
                if Path(path) == f_dup:
                    return SimpleNamespace(
                        st_mode=stat.S_IFREG | 0o644,
                        st_size=st.st_size,
                        st_nlink=2,
                        st_dev=1,
                        st_ino=1,
                        st_mtime_ns=st.st_mtime_ns,
                    )
                return st

            with patch("agent.duplicate_finder.os.lstat", side_effect=_fake_hardlink_lstat):
                res_hl = delete_duplicate_files(
                    ["dup.txt"],
                    ["keep.txt"],
                    root=root,
                    expected_hashes={"dup.txt": digest},
                    approve=lambda _: True,
                )
            self.assertEqual(res_hl.deleted, ())
            self.assertEqual(res_hl.failed, ("dup.txt",))
            self.assertTrue(f_dup.exists())

            # Clean approved deletion
            res_ok = delete_duplicate_files(
                ["dup.txt"],
                ["keep.txt"],
                root=root,
                expected_hashes={"dup.txt": digest},
                approve=lambda _: True,
            )
            self.assertEqual(res_ok.deleted, ("dup.txt",))
            self.assertEqual(res_ok.failed, ())
            self.assertEqual(res_ok.bytes_reclaimed, len(data))
            self.assertTrue(f_keep.exists())
            self.assertFalse(f_dup.exists())

    def test_19_intent_cli_and_tool_registry_integration(self) -> None:
        self.assertEqual(detect_intent("duplicates scan"), "find_duplicates")
        self.assertEqual(detect_intent("duplicate help"), "find_duplicates")
        self.assertEqual(detect_intent("find duplicates"), "find_duplicates")
        self.assertEqual(detect_intent("find duplicate files in src"), "find_duplicates")

        registry = build_default_tool_registry()
        spec = registry.get("find_duplicates")
        self.assertIsNotNone(spec)
        self.assertFalse(spec.mutating)
        self.assertEqual(spec.required_permission, "none")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"cli integration duplicate bytes"
            _write(root / "a.txt", data)
            _write(root / "b.txt", data)

            # Tool registry invocation
            ctx = ToolContext(
                project_root=root,
                memory_manager=SimpleNamespace(),
                checkpoint_store=SimpleNamespace(),
                rollback_manager=SimpleNamespace(),
                index_store=SimpleNamespace(),
            )
            tool_res = registry.execute("find_duplicates", {}, ctx)
            self.assertTrue(tool_res.ok)
            self.assertEqual(tool_res.data["group_count"], 1)

            # CLI scan does not delete
            with patch.object(main.console, "print"):
                main.handle_find_duplicates(f'duplicates scan "{root}"')
            self.assertTrue((root / "a.txt").exists() and (root / "b.txt").exists())

            # CLI clean denied deletes nothing
            with patch.object(main.console, "print"):
                main.handle_find_duplicates(f'duplicates clean "{root}"', input_fn=lambda _: "no")
            self.assertTrue((root / "a.txt").exists() and (root / "b.txt").exists())

            # CLI clean approved with exact typed DELETE removes only b.txt
            with patch.object(main.console, "print"):
                main.handle_find_duplicates(f'duplicates clean "{root}"', input_fn=lambda _: "DELETE")
            self.assertTrue((root / "a.txt").exists())
            self.assertFalse((root / "b.txt").exists())


if __name__ == "__main__":
    unittest.main()

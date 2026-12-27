"""Comprehensive security and unit tests for Phase 8 Archive Inspector & Manual Extractor."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import struct
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from download_manager import archive_extractor, archive_inspector
from download_manager.archive_extractor import (
    ArchiveExtractor,
    extract_archive,
    preview_extraction,
    verify_staging_tree_post_extract,
)
from download_manager.archive_inspector import (
    detect_archive_format,
    inspect_archive,
    normalize_and_check_entry_name,
)
from download_manager.models import (
    ApprovalError,
    ArchiveError,
    ArchiveLimits,
    ArchiveSecurityError,
)


def _make_zip(path: Path, entries: list[tuple[str, bytes, int, int]]) -> Path:
    """Create a ZIP where each entry is (name, data, external_attr, compress_type)."""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data, ext_attr, comp_type in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type = comp_type
            zi.external_attr = ext_attr
            zf.writestr(zi, data)
    return path


def _make_tar(path: Path, mode: str, builder_fn) -> Path:
    with tarfile.open(path, mode) as tf:
        builder_fn(tf)
    return path


def _add_tar_file(tf: tarfile.TarFile, name: str, data: bytes, *, mode: int = 0o644, uid: int = 0, gid: int = 0) -> None:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.REGTYPE
    ti.size = len(data)
    ti.mode = mode
    ti.uid = uid
    ti.gid = gid
    tf.addfile(ti, io.BytesIO(data))


def _add_tar_dir(tf: tarfile.TarFile, name: str, *, mode: int = 0o755) -> None:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    ti.mode = mode
    tf.addfile(ti)


class ArchiveManagerSecurityTests(unittest.TestCase):
    def test_01_read_only_inspection_across_all_five_supported_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            small = b"hello"
            large = b"archive-body-" * 40

            zpath = _make_zip(
                root / "bundle.zip",
                [
                    ("docs/", b"", (stat.S_IFDIR | 0o755) << 16, zipfile.ZIP_STORED),
                    ("docs/readme.txt", small, (stat.S_IFREG | 0o644) << 16, zipfile.ZIP_DEFLATED),
                    ("docs/data.bin", large, (stat.S_IFREG | 0o644) << 16, zipfile.ZIP_DEFLATED),
                ],
            )
            zrep = inspect_archive(zpath)
            self.assertTrue(zrep.supported)
            self.assertTrue(zrep.extraction_eligible)
            self.assertEqual(zrep.archive_format, "zip")
            self.assertEqual(zrep.entry_count, 3)
            self.assertEqual(zrep.directory_count, 1)
            self.assertEqual(zrep.file_count, 2)
            self.assertEqual(zrep.total_uncompressed_bytes, len(small) + len(large))
            self.assertEqual(zrep.largest_entry_path, "docs/data.bin")
            self.assertEqual(zrep.largest_entry_bytes, len(large))
            self.assertEqual(zrep.directory_structure, ("docs",))
            self.assertIsNotNone(zrep.overall_compression_ratio)
            self.assertEqual(zrep.archive_sha256, hashlib.sha256(zpath.read_bytes()).hexdigest())

            for ext, mode, expected_fmt in (
                (".tar", "w:", "tar"),
                (".tgz", "w:gz", "tar.gz"),
                (".tbz2", "w:bz2", "tar.bz2"),
                (".txz", "w:xz", "tar.xz"),
            ):
                with self.subTest(ext=ext):
                    tpath = _make_tar(
                        root / f"pkg{ext}",
                        mode,
                        lambda tf: (
                            _add_tar_dir(tf, "src"),
                            _add_tar_file(tf, "src/a.txt", small),
                            _add_tar_file(tf, "src/b.bin", large),
                        ),
                    )
                    rep = inspect_archive(tpath)
                    self.assertTrue(rep.supported)
                    self.assertTrue(rep.extraction_eligible)
                    self.assertEqual(rep.archive_format, expected_fmt)
                    self.assertEqual(rep.entry_count, 3)
                    self.assertEqual(rep.file_count, 2)
                    self.assertEqual(rep.largest_entry_path, "src/b.bin")
                    self.assertEqual(rep.directory_structure, ("src",))

    def test_02_unsupported_archive_formats_return_structured_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for fname, fmt in (("backup.7z", "7z"), ("media.rar", "rar"), ("disk.iso", "iso")):
                with self.subTest(fname=fname):
                    fpath = root / fname
                    fpath.write_bytes(b"opaque-bytes")
                    rep = inspect_archive(fpath)
                    self.assertFalse(rep.supported)
                    self.assertFalse(rep.extraction_eligible)
                    self.assertEqual(rep.archive_format, fmt)
                    self.assertTrue(any("Unsupported archive format" in r for r in rep.suspicious_reasons))
                    with self.assertRaises(ArchiveError):
                        preview_extraction(fpath, root)

    def test_03_benign_root_dot_tar_dirtype_allowed_but_non_dir_dot_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            benign_tar = _make_tar(
                root / "dot_ok.tar.gz",
                "w:gz",
                lambda tf: (
                    _add_tar_dir(tf, "./"),
                    _add_tar_file(tf, "./sub/hello.txt", b"hi"),
                ),
            )
            rep_ok = inspect_archive(benign_tar)
            self.assertTrue(rep_ok.extraction_eligible)
            self.assertEqual(rep_ok.file_count, 1)
            self.assertEqual(rep_ok.entries[0].normalized_path, "sub/hello.txt")

            evil_tar = _make_tar(
                root / "dot_file.tar",
                "w:",
                lambda tf: _add_tar_file(tf, ".", b"not-a-dir"),
            )
            rep_bad = inspect_archive(evil_tar)
            self.assertFalse(rep_bad.extraction_eligible)
            self.assertTrue(rep_bad.suspicious_reasons)

    def test_04_forbidden_entry_names_rejected_across_zip_and_tar(self) -> None:
        bad_names = [
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "../escape.txt",
            "sub/../../escape.txt",
            "C:drive_rel.txt",
            "C:\\abs\\file.txt",
            "\\\\server\\share\\x.txt",
            "file.txt:stream.exe",
            "dir/CON",
            "NUL.txt",
            "COM1",
            "bad\x00name.txt",
            "ctrl\nname.txt",
            "bidi\u202eexe.txt",
            "trailing. ",
            "trailing.",
        ]
        for raw in bad_names:
            with self.subTest(raw_name=raw):
                chk = normalize_and_check_entry_name(raw, is_dir=False)
                self.assertTrue(chk.issues)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zpath = _make_zip(
                root / "evil.zip",
                [("../pwn.txt", b"x", 0, zipfile.ZIP_STORED), ("dir/NUL.txt", b"y", 0, zipfile.ZIP_STORED)],
            )
            zrep = inspect_archive(zpath)
            self.assertFalse(zrep.extraction_eligible)
            self.assertGreaterEqual(len(zrep.suspicious_reasons), 2)

            tpath = _make_tar(
                root / "evil.tar",
                "w:",
                lambda tf: _add_tar_file(tf, "/abs/path.txt", b"x"),
            )
            trep = inspect_archive(tpath)
            self.assertFalse(trep.extraction_eligible)

    def test_05_zip_and_tar_symlinks_hardlinks_devices_fifos_and_special_types_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # ZIP Unix mode symlink, FIFO, device.
            zpath = _make_zip(
                root / "special.zip",
                [
                    ("sym", b"/etc/passwd", (stat.S_IFLNK | 0o777) << 16, zipfile.ZIP_STORED),
                    ("pipe", b"", (stat.S_IFIFO | 0o600) << 16, zipfile.ZIP_STORED),
                    ("dev", b"", (stat.S_IFCHR | 0o600) << 16, zipfile.ZIP_STORED),
                ],
            )
            zrep = inspect_archive(zpath)
            self.assertFalse(zrep.extraction_eligible)
            self.assertEqual([e.entry_type for e in zrep.entries], ["symlink", "fifo", "device"])

            # TAR symlink, hardlink, FIFO, char device.
            def _build_special_tar(tf: tarfile.TarFile) -> None:
                sym = tarfile.TarInfo("s")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "/etc/passwd"
                tf.addfile(sym)

                hl = tarfile.TarInfo("h")
                hl.type = tarfile.LNKTYPE
                hl.linkname = "target"
                tf.addfile(hl)

                fifo = tarfile.TarInfo("p")
                fifo.type = tarfile.FIFOTYPE
                tf.addfile(fifo)

                dev = tarfile.TarInfo("d")
                dev.type = tarfile.CHRTYPE
                tf.addfile(dev)

            tpath = _make_tar(root / "special.tar", "w:", _build_special_tar)
            trep = inspect_archive(tpath)
            self.assertFalse(trep.extraction_eligible)
            self.assertEqual([e.entry_type for e in trep.entries], ["symlink", "hardlink", "device", "device"])
            self.assertTrue(all(e.issues for e in trep.entries))

    def test_06_duplicates_case_collisions_and_file_dir_conflicts_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Duplicate exact + case-insensitive collision
            z_dup = _make_zip(
                root / "dup.zip",
                [
                    ("a.txt", b"1", 0, zipfile.ZIP_STORED),
                    ("a.txt", b"2", 0, zipfile.ZIP_STORED),
                    ("Sub/Item.txt", b"3", 0, zipfile.ZIP_STORED),
                    ("sub/item.txt", b"4", 0, zipfile.ZIP_STORED),
                ],
            )
            rep_dup = inspect_archive(z_dup)
            self.assertFalse(rep_dup.extraction_eligible)
            self.assertTrue(any("Duplicate" in r for r in rep_dup.suspicious_reasons))
            self.assertTrue(any("Case-insensitive" in r for r in rep_dup.suspicious_reasons))

            # File/directory conflict
            z_conf = _make_zip(
                root / "conf.zip",
                [
                    ("node", b"file-first", 0, zipfile.ZIP_STORED),
                    ("node/child.txt", b"child", 0, zipfile.ZIP_STORED),
                ],
            )
            rep_conf = inspect_archive(z_conf)
            self.assertFalse(rep_conf.extraction_eligible)
            self.assertTrue(any("File/directory conflict" in r for r in rep_conf.suspicious_reasons))

    def test_07_encrypted_and_unsupported_compression_zip_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zpath = _make_zip(root / "enc.zip", [("secret.txt", b"cipher", 0, zipfile.ZIP_STORED)])
            with zipfile.ZipFile(zpath, "r") as zr:
                enc_info = zr.infolist()[0]
                enc_info.flag_bits |= 0x1
            with patch("download_manager.archive_inspector.zipfile.ZipFile.infolist", return_value=[enc_info]):
                rep = inspect_archive(zpath)
            self.assertFalse(rep.extraction_eligible)
            self.assertTrue(rep.entries[0].is_encrypted)
            self.assertTrue(any("Encrypted" in r for r in rep.suspicious_reasons))

            # Unsupported compression method (e.g. 99)
            zpath2 = _make_zip(root / "badcomp.zip", [("a.txt", b"plain", 0, zipfile.ZIP_STORED)])
            with zipfile.ZipFile(zpath2, "r") as zr:
                zi0 = zr.infolist()[0]
                zi0.compress_type = 99
            with patch("download_manager.archive_inspector.zipfile.ZipFile.infolist", return_value=[zi0]):
                rep2 = inspect_archive(zpath2)
            self.assertFalse(rep2.extraction_eligible)
            self.assertTrue(any("Unsupported ZIP compression method" in r for r in rep2.suspicious_reasons))

    def test_08_preflight_limits_entries_total_file_ratio_depth_and_length(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            limits = ArchiveLimits(
                max_entries=3,
                max_total_uncompressed_bytes=50,
                max_file_bytes=30,
                max_compression_ratio=5.0,
                max_path_depth=3,
                max_path_length=25,
            )

            # 1. max_entries exceeded
            z_entries = _make_zip(
                root / "entries.zip",
                [(f"f{i}.txt", b"a", 0, zipfile.ZIP_STORED) for i in range(4)],
            )
            self.assertFalse(inspect_archive(z_entries, limits=limits).extraction_eligible)

            # 2. max_file_bytes & max_total_uncompressed_bytes exceeded
            z_size = _make_zip(root / "big.zip", [("big.bin", b"x" * 35, 0, zipfile.ZIP_STORED)])
            rep_size = inspect_archive(z_size, limits=limits)
            self.assertFalse(rep_size.extraction_eligible)
            self.assertTrue(any("max_file_bytes" in v for v in rep_size.limit_violations))

            z_tot = _make_zip(
                root / "tot.zip",
                [("a.bin", b"x" * 28, 0, zipfile.ZIP_STORED), ("b.bin", b"y" * 28, 0, zipfile.ZIP_STORED)],
            )
            rep_tot = inspect_archive(z_tot, limits=limits)
            self.assertTrue(any("max_total_uncompressed_bytes" in v for v in rep_tot.limit_violations))

            # 3. Compression ratio bomb (highly compressible zeros)
            z_bomb = _make_zip(root / "bomb.zip", [("zeros.bin", b"\x00" * 5000, 0, zipfile.ZIP_DEFLATED)])
            rep_bomb = inspect_archive(z_bomb, limits=ArchiveLimits(max_compression_ratio=5.0))
            self.assertFalse(rep_bomb.extraction_eligible)
            self.assertTrue(any("compression ratio" in v.casefold() for v in rep_bomb.limit_violations))

            # 4. Path depth & path length limits
            z_deep = _make_zip(root / "deep.zip", [("a/b/c/d.txt", b"x", 0, zipfile.ZIP_STORED)])
            rep_deep = inspect_archive(z_deep, limits=limits)
            self.assertTrue(any("max_path_depth" in v for v in rep_deep.limit_violations))

            z_long = _make_zip(root / "long.zip", [("very_long_filename_exceeding_25.txt", b"x", 0, zipfile.ZIP_STORED)])
            rep_long = inspect_archive(z_long, limits=limits)
            self.assertTrue(any("max_path_length" in v for v in rep_long.limit_violations))

    def test_09_streaming_spoofed_zip_header_and_zero_compressed_bomb_aborted(self) -> None:
        """Even if a ZIP lies about uncompressed file_size or compress_size, streaming catches it."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "out"
            dest.mkdir()

            # Create valid zip with 1024-byte deflated file, then bypass preflight to simulate spoofed header.
            zpath = _make_zip(root / "spoof.zip", [("payload.bin", b"A" * 1024, 0, zipfile.ZIP_DEFLATED)])
            fake_report = inspect_archive(zpath)
            preview = preview_extraction(zpath, dest)

            # Craft a spoofed ZipInfo whose declared file_size is 10 bytes while stream emits 1024 bytes.
            with zipfile.ZipFile(zpath, "r") as zr:
                real_info = zr.infolist()[0]
                real_info.file_size = 10

            with patch.object(zipfile.ZipFile, "infolist", return_value=[real_info]), patch.object(
                zipfile.ZipFile, "open", return_value=io.BytesIO(b"A" * 1024)
            ):
                res = extract_archive(
                    zpath,
                    dest,
                    limits=ArchiveLimits(max_file_bytes=2000),
                    approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE",
                    preview=preview,
                )
            self.assertFalse(res.ok)
            self.assertEqual(res.error_code, "archive_security_error")
            self.assertIn("spoofed header", res.message)
            self.assertFalse(Path(preview.staging_dir).exists())

            # Zero-compress-size bomb test during streaming.
            preview_zero = preview_extraction(zpath, dest)
            with zipfile.ZipFile(zpath, "r") as zr:
                zero_info = zr.infolist()[0]
                zero_info.compress_size = 0
                zero_info.file_size = 1024

            with patch.object(zipfile.ZipFile, "infolist", return_value=[zero_info]), patch.object(
                zipfile.ZipFile, "open", return_value=io.BytesIO(b"A" * 1024)
            ):
                res_zero = extract_archive(
                    zpath,
                    dest,
                    approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE",
                    preview=preview_zero,
                )
            self.assertFalse(res_zero.ok)
            self.assertEqual(res_zero.error_code, "archive_security_error")
            self.assertIn("0 compressed bytes", res_zero.message)

    def test_10_compressed_tar_bomb_bounded_by_decompressed_stream_inspector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 200 KiB of zeros compresses tiny in .tar.gz -> exceeds max_compression_ratio=2.0
            bomb_tar = _make_tar(
                root / "bomb.tar.gz",
                "w:gz",
                lambda tf: _add_tar_file(tf, "zeros.bin", b"\x00" * (200 * 1024)),
            )
            rep = inspect_archive(bomb_tar, limits=ArchiveLimits(max_compression_ratio=2.0))
            self.assertFalse(rep.extraction_eligible)
            self.assertTrue(rep.limit_violations)

    def test_11_manual_extraction_never_calls_extractall_or_tar_extract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()

            zpath = _make_zip(
                root / "ok.zip",
                [("sub/hello.txt", b"hello-zip", 0, zipfile.ZIP_DEFLATED)],
            )
            tpath = _make_tar(
                root / "ok.tar.gz",
                "w:gz",
                lambda tf: _add_tar_file(tf, "sub/hello.txt", b"hello-tar", mode=0o4777, uid=0, gid=0),
            )

            with patch.object(
                zipfile.ZipFile, "extractall", side_effect=AssertionError("ZipFile.extractall forbidden")
            ), patch.object(
                tarfile.TarFile, "extractall", side_effect=AssertionError("TarFile.extractall forbidden")
            ), patch.object(
                tarfile.TarFile, "extract", side_effect=AssertionError("TarFile.extract forbidden")
            ):
                r_zip = extract_archive(
                    zpath, dest, approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE"
                )
                r_tar = extract_archive(
                    tpath, dest, approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE"
                )

            self.assertTrue(r_zip.ok)
            self.assertTrue(r_tar.ok)
            self.assertEqual((Path(r_zip.staging_dir) / "sub" / "hello.txt").read_bytes(), b"hello-zip")
            extracted_tar_file = Path(r_tar.staging_dir) / "sub" / "hello.txt"
            self.assertEqual(extracted_tar_file.read_bytes(), b"hello-tar")
            # Conservative permissions: never setuid/setgid/0777.
            mode = stat.S_IMODE(os.lstat(extracted_tar_file).st_mode)
            self.assertEqual(mode & (stat.S_ISUID | stat.S_ISGID), 0)

    def test_12_nested_archives_kept_inert_and_never_recursively_extracted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()
            inner_zip = _make_zip(
                root / "inner.zip",
                [("../would_escape.txt", b"bad", 0, zipfile.ZIP_STORED)],
            )
            inner_bytes = inner_zip.read_bytes()
            outer_zip = _make_zip(
                root / "outer.zip",
                [("nested/inner.zip", inner_bytes, 0, zipfile.ZIP_DEFLATED)],
            )

            res = extract_archive(
                outer_zip, dest, approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE"
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.extracted_files, ("nested/inner.zip",))
            nested_out = Path(res.staging_dir) / "nested" / "inner.zip"
            self.assertEqual(nested_out.read_bytes(), inner_bytes)
            self.assertFalse((dest / "would_escape.txt").exists())

    def test_13_post_extraction_tree_verification_catches_tampering_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()
            staging = dest / ".extract-test-12345678"
            staging.mkdir()
            f = staging / "a.txt"
            f.write_bytes(b"12345")

            verify_staging_tree_post_extract(staging, dest, expected_files=1, expected_bytes=5)

            with self.assertRaises(ArchiveSecurityError):
                verify_staging_tree_post_extract(staging, dest, expected_files=2, expected_bytes=5)
            with self.assertRaises(ArchiveSecurityError):
                verify_staging_tree_post_extract(staging, dest, expected_files=1, expected_bytes=99)

            with patch.object(archive_extractor, "is_reparse_point", side_effect=lambda p: Path(p) == f):
                with self.assertRaises(ArchiveSecurityError):
                    verify_staging_tree_post_extract(staging, dest, expected_files=1, expected_bytes=5)

    def test_14_failure_and_cancellation_cleanup_preserves_archive_and_existing_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()
            preexisting = dest / "keep.txt"
            preexisting.write_bytes(b"keep-intact")

            zpath = _make_zip(
                root / "bundle.zip",
                [("a.txt", b"first", 0, zipfile.ZIP_STORED), ("b.txt", b"second", 0, zipfile.ZIP_STORED)],
            )
            orig_bytes = zpath.read_bytes()

            cancel_event = threading.Event()
            preview = preview_extraction(zpath, dest)

            # Cancel mid-stream during _write_all
            real_write_all = archive_extractor._write_all

            def _cancel_on_write(fd, data):
                cancel_event.set()
                return real_write_all(fd, data)

            with patch.object(archive_extractor, "_write_all", side_effect=_cancel_on_write):
                res = extract_archive(
                    zpath,
                    dest,
                    approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE",
                    cancel_event=cancel_event,
                    preview=preview,
                )
            self.assertFalse(res.ok)
            self.assertTrue(res.cancelled)
            self.assertEqual(res.error_code, "cancelled")
            self.assertFalse(Path(preview.staging_dir).exists())
            self.assertEqual(preexisting.read_bytes(), b"keep-intact")
            self.assertEqual(zpath.read_bytes(), orig_bytes)
            self.assertEqual([p.name for p in dest.iterdir()], ["keep.txt"])

    def test_15_single_use_extract_approval_bound_to_sha256_dest_and_replay_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()
            zpath = _make_zip(root / "data.zip", [("file.txt", b"v1", 0, zipfile.ZIP_STORED)])

            extractor = ArchiveExtractor()
            preview = extractor.preview_extraction(zpath, dest)

            # 1. Approval declined cancels cleanly.
            res_declined = extractor.extract_archive(
                zpath, dest, preview=preview, approve_token=lambda _t, _p: False
            )
            self.assertFalse(res_declined.ok)
            self.assertTrue(res_declined.cancelled)
            self.assertFalse(Path(preview.staging_dir).exists())

            # 2. Archive mutated after preview -> ApprovalError (SHA-256 mismatch).
            _make_zip(zpath, [("file.txt", b"v2-modified", 0, zipfile.ZIP_STORED)])
            with self.assertRaises(ApprovalError):
                extractor.extract_archive(
                    zpath,
                    dest,
                    preview=preview,
                    approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE",
                )

            # 3. Fresh preview succeeds once; replaying same approval_request raises ApprovalError.
            preview2 = extractor.preview_extraction(zpath, dest)
            req = extractor.approval_manager.create_request(
                archive_extractor.ApprovalAction.EXTRACT_ARCHIVE,
                preview2.archive_path,
                {
                    "archive_path": preview2.archive_path,
                    "archive_sha256": preview2.archive_sha256,
                    "dest_dir": preview2.destination_dir,
                    "staging_dir": preview2.staging_dir,
                    "entry_count": preview2.report.entry_count,
                    "total_uncompressed_bytes": preview2.report.total_uncompressed_bytes,
                },
                "preview",
            )
            ok_res = extractor.extract_archive(
                zpath,
                dest,
                preview=preview2,
                approval_request=req,
                approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE",
            )
            self.assertTrue(ok_res.ok)
            with self.assertRaises(ApprovalError):
                extractor.extract_archive(
                    zpath,
                    dest,
                    preview=preview2,
                    approval_request=req,
                    approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE",
                )

    def test_16_archive_file_symlink_and_hardlink_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zpath = _make_zip(root / "ok.zip", [("a.txt", b"hi", 0, zipfile.ZIP_STORED)])

            with patch.object(archive_inspector, "is_reparse_point", side_effect=lambda p: Path(p) == zpath):
                with self.assertRaises(ArchiveSecurityError):
                    inspect_archive(zpath)

            real_lstat = os.lstat

            def _hl_lstat(p):
                st = real_lstat(p)
                if Path(p) == zpath:
                    return SimpleNamespace(
                        st_mode=st.st_mode,
                        st_ino=st.st_ino,
                        st_dev=st.st_dev,
                        st_nlink=2,
                        st_size=st.st_size,
                        st_file_attributes=0,
                    )
                return st

            with patch("download_manager.archive_inspector.os.lstat", side_effect=_hl_lstat):
                with self.assertRaises(ArchiveSecurityError):
                    inspect_archive(zpath)

    def test_17_archive_allowed_root_containment_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            outside = root / "outside"
            proj.mkdir()
            outside.mkdir()
            out_zip = _make_zip(outside / "x.zip", [("a.txt", b"1", 0, zipfile.ZIP_STORED)])
            with self.assertRaises(Exception):
                inspect_archive(out_zip, allowed_root=proj)

            in_zip = _make_zip(proj / "in.zip", [("a.txt", b"1", 0, zipfile.ZIP_STORED)])
            with self.assertRaises(Exception):
                preview_extraction(in_zip, outside, allowed_root=proj)

    def test_18_detect_archive_format_and_empty_archive(self) -> None:
        self.assertEqual(detect_archive_format(Path("a.tar.gz")), ("tar.gz", True))
        self.assertEqual(detect_archive_format(Path("a.TGZ")), ("tar.gz", True))
        self.assertEqual(detect_archive_format(Path("a.tar.bz2")), ("tar.bz2", True))
        self.assertEqual(detect_archive_format(Path("a.tar.xz")), ("tar.xz", True))
        self.assertEqual(detect_archive_format(Path("a.7z")), ("7z", False))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()
            empty_zip = _make_zip(root / "empty.zip", [])
            rep = inspect_archive(empty_zip)
            self.assertTrue(rep.supported)
            self.assertTrue(rep.extraction_eligible)
            self.assertEqual(rep.entry_count, 0)
            res = extract_archive(empty_zip, dest, approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE")
            self.assertTrue(res.ok)
            self.assertEqual(res.extracted_files, ())

    def test_19_malformed_pax_sparse_tar_raises_archive_error_not_unhandled_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            t_sparse = root / "malformed_pax_sparse.tar"
            with tarfile.open(t_sparse, "w:", format=tarfile.PAX_FORMAT) as tf:
                ti = tarfile.TarInfo("sparse.bin")
                ti.type = tarfile.REGTYPE
                ti.size = 10
                ti.pax_headers = {
                    "GNU.sparse.major": "1",
                    "GNU.sparse.minor": "0",
                    "GNU.sparse.realsize": "999999999",
                }
                tf.addfile(ti, io.BytesIO(b"0123456789"))

            with self.assertRaises(ArchiveError):
                inspect_archive(t_sparse)

    def test_20_adversarial_pax_override_backslash_zip_crc_and_compressed_tar_bombs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()
            keep = dest / "keep.txt"
            keep.write_bytes(b"safe")

            # PAX header path override traversal
            tpax = root / "pax_escape.tar"
            with tarfile.open(tpax, "w:", format=tarfile.PAX_FORMAT) as tf:
                ti = tarfile.TarInfo("innocent.txt")
                ti.size = 3
                ti.pax_headers = {"path": "../evil.txt"}
                tf.addfile(ti, io.BytesIO(b"bad"))
            rep_pax = inspect_archive(tpax)
            self.assertFalse(rep_pax.extraction_eligible)
            self.assertTrue(any("traversal" in r.casefold() for r in rep_pax.suspicious_reasons))

            # ZIP backslash traversal and reverse file/dir conflict
            zbs = _make_zip(root / "bs.zip", [("sub\\..\\..\\evil.txt", b"bad", 0, zipfile.ZIP_STORED)])
            self.assertFalse(inspect_archive(zbs).extraction_eligible)

            zrev = _make_zip(
                root / "rev.zip",
                [("pkg/sub.txt", b"1", 0, zipfile.ZIP_STORED), ("pkg", b"2", 0, zipfile.ZIP_STORED)],
            )
            rep_rev = inspect_archive(zrev)
            self.assertFalse(rep_rev.extraction_eligible)
            self.assertTrue(any("File/directory conflict" in r for r in rep_rev.suspicious_reasons))

            # Compressed tar.bz2 and tar.xz bombs bounded by decompressed stream meter
            for ext, mode in ((".tar.bz2", "w:bz2"), (".tar.xz", "w:xz")):
                tbomb = _make_tar(
                    root / f"bomb{ext}",
                    mode,
                    lambda tf: _add_tar_file(tf, "zeros.bin", b"\x00" * (200 * 1024)),
                )
                rep_b = inspect_archive(tbomb, limits=ArchiveLimits(max_compression_ratio=2.0))
                self.assertFalse(rep_b.extraction_eligible)
                self.assertTrue(rep_b.limit_violations)

            # Corrupt ZIP CRC during extraction cleans up staging and preserves archive & dest
            zcorrupt = _make_zip(root / "crc.zip", [("a.txt", b"hello-world", 0, zipfile.ZIP_STORED)])
            raw = bytearray(zcorrupt.read_bytes())
            idx = raw.find(b"hello-world")
            self.assertNotEqual(idx, -1)
            raw[idx] ^= 0xFF
            zcorrupt.write_bytes(bytes(raw))
            orig_corrupt = bytes(raw)

            res = extract_archive(zcorrupt, dest, approve_token=lambda tok, _p: tok == "EXTRACT ARCHIVE")
            self.assertFalse(res.ok)
            self.assertEqual(res.error_code, "archive_error")
            self.assertEqual(zcorrupt.read_bytes(), orig_corrupt)
            self.assertEqual([p.name for p in dest.iterdir()], ["keep.txt"])
            self.assertEqual(keep.read_bytes(), b"safe")


if __name__ == "__main__":
    unittest.main()

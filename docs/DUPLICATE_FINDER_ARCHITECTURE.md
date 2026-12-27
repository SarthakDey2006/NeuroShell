# NeuroShell Duplicate File Finder Architecture (Phase 7)

**Status:** Implemented (2026-12-19)  
**Model:** Bounded, deterministic 3-stage hashing (size -> partial SHA-256 -> full SHA-256) with preview-first, TOCTOU-safe deletion  
**Dependencies Added:** `0` (pure Python standard library)

---

## 1. Module Architecture

| Module | Responsibility |
|---|---|
| `agent/duplicate_finder.py` | Frozen dataclasses (`DuplicateGroup`, `DuplicateScanReport`, `DuplicateDeleteResult`), bounded 3-stage `find_duplicates()`, deterministic `plan_duplicate_deletions()` (`first`/`shortest`), TOCTOU-safe `delete_duplicate_files()`, and console-safe `format_duplicate_report()`. |
| `agent/tool_registry.py` | Registers read-only `find_duplicates` tool (`mutating=False`, `RiskClass.READ_ONLY`, `required_permission="none"`; total registry tools: **40**). |
| `core/intent_detector.py` | Routes `duplicates ...`, `duplicate ...`, and `find duplicate(s) ...` to `"find_duplicates"`. |
| `main.py` | CLI handler `handle_find_duplicates()` and `_print_duplicates_help()` supporting read-only scanning and interactive preview + typed `DELETE` cleanup. |

---

## 2. 3-Stage Hashing Pipeline

1. **Stage 1 — Bounded Traversal & Size Grouping:** Uses deterministic `os.walk(..., topdown=True, followlinks=False)` with `max_files`, `max_depth`, `timeout_seconds`, `min_size_bytes` (default `1`), `max_file_bytes` (default `512 MiB`), `cancel_event`, `should_cancel`, and `onerror`. Excludes `IGNORE_DIRS` by default (`--include-ignored` opts in), and **always** excludes `.git`, credential files (`is_credential_path()`), and `*.env`. Deduplicates hardlinks sharing `(st_dev, st_ino)` with `st_nlink > 1` so shared inodes are never counted as reclaimable duplicate disk space.
2. **Stage 2 — Partial SHA-256 Fingerprint:** Only for size buckets with `>= 2` distinct inodes. Reads head `64 KiB` and tail `64 KiB` (with `fstat` drift checks and `max_total_hash_bytes` budget of `2 GiB`).
3. **Stage 3 — Full Streaming SHA-256 Verification:** Only for partial-hash buckets with `>= 2` distinct inodes. Streams in `64 KiB` chunks so large files never load into memory, catching files that share edges but differ in the middle.

---

## 3. Security & Safety Invariants

- **Read-Only by Default:** `find_duplicates()` and the `ToolRegistry` `find_duplicates` tool never modify files.
- **No Shell Execution:** Pure stdlib `os.walk`, `os.lstat`, `open`, `hashlib.sha256`, and single-file `os.unlink`.
- **Link & Root-Boundary Protection:** Symlinks and junctions are skipped during traversal and rejected during deletion; every path is re-validated via `resolve_project_path(..., root=project_root, must_exist=True)`.
- **Credential & VCS Protection:** `.git`, credential filenames/suffixes, and `*.env` files are skipped even when `include_ignored=True` and rejected by deletion.
- **Hardlink Protection:** Hardlink aliases are deduplicated during scanning and rejected (`st_nlink > 1`) during deletion.
- **Last-Copy & TOCTOU Protection:** `delete_duplicate_files()` refuses empty `keep_paths` or deleting any kept path, requires explicit approval (CLI demands exact typed `DELETE`), verifies every target's live SHA-256 matches the previewed hash, **and** verifies a live surviving kept copy matching that hash still exists under `root` before calling `os.unlink()`.
- **Console Safety:** Report paths are escaped via `_ascii_path()` to stay safe on legacy Windows encodings.

---

## 4. CLI Commands

```text
duplicates help
duplicates scan [path] [--min-size BYTES] [--include-ignored] [--include-empty] [--limit N]
duplicates clean [path] [--keep first|shortest] [--include-ignored] [--include-empty]
find duplicates [path]
```

---

## 5. Known Limitations

- `os.link()` integration testing is skipped inside the Windows sandbox; hardlink deduplication and deletion blocking are deterministically unit-tested via mocked `os.lstat`.
- Scanning compares exact byte identity (SHA-256); fuzzy/perceptual image or document similarity is intentionally out of scope.
- Deletion uses `os.unlink()` directly (not OS Recycle Bin/Trash); explicit preview and typed `DELETE` are mandatory.

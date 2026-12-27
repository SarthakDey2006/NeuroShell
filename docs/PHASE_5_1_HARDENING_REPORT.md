# NeuroShell — Phase 5.1 Hardening Report: Patch Recovery Integrity

**Completion Date:** 2026-12-19  
**Scope:** Crash-safe patch recovery hashing, deterministic hard-link protection testing, and regression verification (no new major features; Phase 6 not started).  
**Environment:** Windows, Python 3.13.12 (`.venv`), Gitleaks `8.30.1`  
**Runtime Dependencies Added:** `0`

---

## 1. Root Cause

In Phase 5, `engineering/patch_engine.py`'s `reconcile_patch_state()` reconstructed a missing `after_hashes_json` entry using hardcoded `encoding="utf-8"` and `line_ending="\n"`. If the process crashed after `os.replace()` on a **UTF-8 with BOM (`utf-8-sig`)** or **CRLF (`\r\n`)** file (before the final `code_patches` update committed), recovery computed the wrong expected SHA-256 hash and misclassified a cleanly applied patch as `independently_modified`. In addition, per-operation intents (`before_hash`, `expected_after_hash`, snapshot reference, encoding, line ending, and operation state) were not durably persisted before filesystem replacement, and `os.link()` could not run inside the Windows sandbox so `st_nlink > 1` lacked deterministic unit coverage.

## 2. Architecture Changes

- **SQLite Schema v5 → v6** (`memory/models.py`, `memory/store.py`): added `code_patch_operations` table (`op_id`, `patch_id`, `task_id`, `op_index`, `op_type`, `rel_path`, `before_hash`, `expected_after_hash`, `actual_after_hash`, `encoding`, `line_ending`, `snapshot_ref`, `op_state`, `updated_at`, `UNIQUE(patch_id, op_index)`) with index `idx_code_patch_ops_patch` and transactional `if current < 6:` migration preserving all Phase 1–5 rows.
- **Models** (`engineering/models.py`, `engineering/__init__.py`): added `PatchOperationState` (`prepared`, `applying`, `applied`, `failed`, `requires_reconciliation`, `rolled_back`) and `PatchOperationIntent`.
- **Store** (`engineering/store.py`): added transactional `save_operation_intents()`, `update_operation_state()`, and `list_operation_intents()`.
- **Patch Engine** (`engineering/patch_engine.py`):
  - Added `_copy_file_durable()` (`flush` + `os.fsync` + snapshot SHA-256 verification).
  - Added `_expected_encoded_bytes()` to compute exact resulting raw bytes once (preserving encoding, BOM, CRLF/LF, no-final-newline, and empty files) and persist `expected_after_hash` durably **before** touching any project file.
  - Added `_find_orphan_temp_files()` (read-only detection of leftover `.neuroshell-patch-*` temp files).
  - Hardened `apply_patch()` to persist `PREPARED` intents and `APPLYING` patch status with `approval_used = True` before disk replacement, transition each op `PREPARED → APPLYING → APPLIED` (or `REQUIRES_RECONCILIATION` / `FAILED`), and re-verify `before_hash` immediately prior to replacement/unlink.
  - Hardened `rollback_patch()` to transition operation intents to `ROLLED_BACK`.
  - Replaced guessed UTF-8 LF logic in `reconcile_patch_state()` with `_classify_operation_disk_state()` comparing raw-byte disk hashes strictly against durable `code_patch_operations` intents.

## 3. Crash-Recovery Behavior

- **Per-operation rules:**
  - `create_file`: absent → `not_applied`; regular & matches `expected_after_hash` → `applied`; regular & differs → `independently_modified` (`requires_reconciliation = True`); non-regular/reparse → `conflict_non_regular`.
  - `modify_file`: missing → `unexpectedly_missing` (`requires_reconciliation = True`); matches `expected_after_hash` → `applied`; matches `before_hash` → `not_applied`; no-op (`before_hash == expected_after_hash`) uses recorded `op_state`; neither → `independently_modified`.
  - `delete_file`: absent → `applied`; regular & matches `before_hash` → `not_applied`; regular & differs → `independently_modified`.
- **No guessing:** Legacy pre-5.1 patches lacking both durable intents and `after_hashes_json` return `missing_expected_hash` / `requires_reconciliation`.
- **No silent overwrites or stale approval reuse:** `approval_used` is never reset for `not_applied` patches (fresh authorization is required). Orphan temp files are reported read-only and never silently deleted. Never reapplies operations automatically.
- **Stricter failure classification:** When `_atomic_write_bytes()` raises an I/O error, `apply_patch()` now conservatively marks the patch `REQUIRES_RECONCILIATION` rather than assuming `os.replace` did not occur.

## 4. Hard-Link Test Improvements

- Retained `st.st_nlink > 1` enforcement in `engineering/path_guard.py` and the `os.link()` integration test (`test_14_hardlink_target_blocked`, skipped when sandbox blocks `os.link()`).
- Added deterministic mocked `os.lstat` test (`test_09_deterministic_hardlink_protection_mocked_lstat`) confirming `st_nlink = 2` blocks `validate_patch_target_path()`, `read_project_file_safe()`, `modify_file`, and `delete_file` regardless of OS/sandbox hard-link support.

## 5. New Tests

Added `tests/test_phase5_1_hardening.py` (9 comprehensive methods):
1. `test_01_crash_recovery_utf8_lf_raw_bytes`
2. `test_02_crash_recovery_utf8_crlf_raw_bytes`
3. `test_03_crash_recovery_utf8_bom_and_crlf_raw_bytes`
4. `test_04_crash_recovery_no_final_newline_and_empty_file`
5. `test_05_crash_before_replacement_and_after_temp_file_creation`
6. `test_06_create_and_delete_crash_recovery_and_ambiguity`
7. `test_07_unexpectedly_missing_modify_target_and_partial_multi_op`
8. `test_08_legacy_patch_without_intents_never_guesses_encoding` (includes real v5 → v6 migration preserving Phases 1–5 rows)
9. `test_09_deterministic_hardlink_protection_mocked_lstat`

Updated `tests/test_engineering_assistant.py`:
- `test_20_failed_write_preserves_original_and_records_failed`: asserts stricter fail-closed `PatchStatus.REQUIRES_RECONCILIATION`.
- `test_38_reconcile_crash_states_not_applied_applied_partial_modified`: seeds durable `PatchOperationIntent` row.
- `test_40_schema_v4_to_v5_migration_preserves_phases_1_to_4`: relaxed `SCHEMA_VERSION == 5` to `>= 5`.

## 6. Full Test Results

- **Command:** `.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -v` (with Gitleaks `8.30.1` on `PATH`)
- **Total:** `151`
- **Passed:** `150`
- **Failed:** `0`
- **Errors:** `0`
- **Skipped:** `1` (`test_14_hardlink_target_blocked` — `os.link()` unavailable in Windows sandbox; deterministically covered by `test_09_deterministic_hardlink_protection_mocked_lstat`)
- **Duration:** `133.578s` (includes durable `fsync` on snapshot/write paths)
- **Live Gitleaks `8.30.1`:** Passed
- **Syntax check:** `SYNTAX_OK: 57 files` (zero bytecode emitted)
- **Repo-root DB pollution:** `RepoRootDbCreatedByTests: False`

## 7. Remaining Limitations

- SQLite and the filesystem cannot participate in a single atomic OS transaction; the durable intent log + `requires_reconciliation` state machine explicitly guards the window between them.
- `test_14_hardlink_target_blocked` still skips inside the sandbox where `os.link()` is unavailable (real check is active and unit-verified via mocked `os.lstat`).
- Legacy pre-5.1 patches without durable intents and without `after_hashes_json` require manual reconciliation rather than guessed hash recovery.
- Host validation commands still run without OS-level container/VM sandboxing (disclosed prior to `RUN TESTS`).

## 8. Git Status

- Branch: `main...origin/main`
- Modified tracked files: `.gitignore`, `README.md`, `core/ai_engine.py`, `core/config.py`, `core/intent_detector.py`, `docs/DEVELOPMENT_ROADMAP.md`, `docs/FEATURE_INVENTORY.md`, `docs/PROJECT_ARCHITECTURE.md`, `docs/TESTING_REPORT.md`, `main.py`
- New/untracked files include `engineering/`, `tests/test_phase5_1_hardening.py`, `docs/PHASE_5_1_HARDENING_REPORT.md`, plus prior uncommitted Phases 1–5 files.
- Ignored & preserved: `.env`, `.venv/`, `command_memory.json`, `neuroshell-key.json`

## 9. Confirmation

Nothing was staged, committed, or pushed to Git, and no destructive Git operations were executed. No runtime dependencies were added. All existing user modifications and Phase 1–5 functionality remain intact.

*Phase 5.1 is complete. Stopping here awaiting explicit authorization before starting Phase 6.*

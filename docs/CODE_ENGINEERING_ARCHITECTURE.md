# NeuroShell Code Engineering Architecture (Phase 5)

**Status:** Implemented (2026-12-19)  
**Storage:** SQLite `code_tasks`, `code_patches`, `code_test_runs`, and `code_patch_operations` inside `neuroshell_memory.db` (Schema Version `6`, stdlib `sqlite3`)  
**Dependencies Added:** `0` (pure Python standard library + existing NeuroShell modules)

---

## 1. Architecture & Data Flow

Phase 5 extends Phases 1–4 without replacing them, introducing a dedicated `engineering/` package:

```text
Development Goal
  -> engineering/code_context.py   (Phases 1-3: memory, semantic search, project index, redacted excerpts)
  -> engineering/code_planner.py   (structured DAG plan + deterministic validation)
  -> engineering/patch_engine.py   (JSON patch proposal -> strict validation -> diff preview -> single-use typed approval -> atomic write + snapshot)
  -> engineering/test_runner.py    (allowlisted validation commands, shell=False, sanitized env, RUN TESTS approval)
  -> engineering/debug_engine.py   (traceback parsing, fault-domain classification, bounded corrective patch prompts)
  -> engineering/workflow.py       (EngineeringWorkflowOrchestrator linked to Phase 4 AgentCheckpointStore & ledger)
```

| Module | Responsibility |
|---|---|
| `engineering/models.py` | Typed enums (`PatchOpType`, `PatchStatus`, `CodeTaskStatus`), `EngineeringLimits`, `PatchOperation`, `PatchProposal`, `ValidatedPatch`, `PatchApplyResult`, `StoredPatchRecord`, `CodeTaskRecord`, `ValidationCommand`, `TestRunRecord`, `DebugHypothesis`, and domain exceptions. |
| `engineering/path_guard.py` | Hardened project-relative path validation (rejects absolute/UNC/drive-relative/ADS/traversal/trailing-space-or-dot/reserved-Windows-names/symlinks/junctions/reparse points/hard links/case-insensitive collisions), protected directory & credential blocks, manifest/lockfile detection, UTF-8/BOM/CRLF preservation, and read-only Git staged-file lookup. |
| `engineering/store.py` | Thread-safe SQLite v5 persistence (`code_tasks`, `code_patches`, `code_test_runs`) with secret redaction on every stored field. |
| `engineering/code_context.py` | Safe source retrieval and bounded untrusted context gathering reusing Phase 1 memories, Phase 2 semantic search, and Phase 3 project indexing. |
| `engineering/code_planner.py` | Provider-independent `EngineeringProvider` protocol, DAG-validated structured coding plans, and reviewable plan previews. |
| `engineering/patch_engine.py` | Strict patch parsing (duplicate-key rejection), validation, unified diffs, content-bound `approval_digest`, single-use typed approvals, bounded raw-byte snapshots, atomic temp-file + `os.replace` writes, post-write SHA-256 verification, conflict-checked `ROLLBACK`, and crash-recovery reconciliation. |
| `engineering/test_runner.py` | Project-config-grounded validation command detection (`python_syntax`, `python_unittest`, `ruff`, `mypy`, `npm_test`, `tsc_check`, `ctest`, `maven_test`, `gradle_test`), `shell=False`, sanitized minimal env, `RUN TESTS` disclosure/approval, bounded timeout/output, cancellation, and honest pass/fail/skip count parsing. |
| `engineering/debug_engine.py` | Python traceback & compiler error parsing, project-local frame mapping, fault-domain classification (`implementation`, `test_configuration`, `environment`, `external_dependency`), and corrective patch instructions forbidding test deletion or security weakening. |
| `engineering/workflow.py` | `EngineeringWorkflowOrchestrator` linking Phase 4 `agent_runs`/`agent_ledger` with bounded iterative debugging (`max_debug_iterations=3`) and cloud `SEND` consent gating. |

---

## 2. Security Boundaries & Patch Approval Workflow

1. **No Direct Model-to-Filesystem Writes:** Models emit strict JSON patch proposals only (`create_file`, `modify_file`, `delete_file`). Phase 4's `ToolRegistry` exposes only read-only visibility tools (`code_detect_tests`, `code_task_history`) and **never** registers unrestricted write tools.
2. **Untrusted Content Fencing:** All source code, docs, comments, memories, semantic hits, tracebacks, and test outputs are fenced as untrusted reference data.
3. **Mandatory Path & File Protection:** Rejects absolute paths, `..` traversal, Windows drive-relative paths (`C:foo`), alternate data streams (`:`), UNC paths, trailing dots/spaces, Windows reserved device names (`CON`, `NUL`, etc.), symlinks, NTFS junctions, Windows `FILE_ATTRIBUTE_REPARSE_POINT`, hard-linked files (`st_nlink > 1`), case-insensitive collisions, binary files, `.git/`, `.venv/`, `venv/`, `node_modules/`, caches, and all `is_credential_path()` files.
4. **Preserving User Work:** Two TOCTOU checks verify exact SHA-256 hashes immediately before asking approval and immediately after approval before touching disk. Files with staged Git changes require `MODIFY STAGED FILE`. Dependency manifests/lockfiles require `MODIFY MANIFEST`.
5. **Single-Use Content-Bound Typed Approvals:**
   - Plan approval (`APPROVE`) **never** authorizes file writes or tests.
   - `APPLY PATCH` is bound to `approval_digest = SHA256(task_id, project_root, canonical_ops, before_hashes)`.
   - `DELETE FILE` is separately required for any `delete_file` operation.
   - `MODIFY STAGED FILE` is separately required when targeting staged Git paths (the Git index is never modified).
   - `MODIFY MANIFEST` is separately required when targeting dependency manifests or lockfiles.
   - `RUN TESTS` is separately required for validation commands and explicitly discloses when project code executes without OS sandboxing.
   - `ROLLBACK` is separately required to restore snapshotted files.
   - `SEND` is separately required before transmitting redacted context/patches to any cloud provider.
   - Consumed (`approval_used = 1`) and `rejected` proposals cannot be replayed.

---

## 3. Database Schema (Version 5 & Version 6 Migrations)

`MemoryStore.initialize()` migrates v1–v5 databases transactionally to **v6**, preserving all existing Phase 1–5 rows:

- `code_tasks` — linked optionally to Phase 4 `agent_runs(run_id)`, stores goal, status (`planned`, `awaiting_approval`, `patched_unverified`, `testing`, `completed_verified`, `failed_tests`, `failed`, `cancelled`, `requires_reconciliation`), validated plan JSON, context summary, and debug iteration counters.
- `code_patches` — revisioned proposals, redacted unified diffs, `before_hashes_json`, `after_hashes_json`, `snapshot_dir`, `approval_digest`, `approval_used`, `rollback_status`, `staged_warning`, `reversible`, `limitation_note`.
- `code_patch_operations` (Schema v6 / Phase 5.1) — durable per-operation intents persisted **before** any filesystem replacement: `op_id`, `patch_id`, `task_id`, `op_index`, `op_type`, `rel_path`, `before_hash`, `expected_after_hash` (computed from exact encoded raw bytes), `actual_after_hash`, `encoding`, `line_ending`, `snapshot_ref`, `op_state` (`prepared`, `applying`, `applied`, `failed`, `requires_reconciliation`, `rolled_back`).
- `code_test_runs` — command ID, argv, timestamps, duration, exit code, parsed passed/failed/skipped counts, timed_out/cancelled flags, redacted truncated output.

---

## 4. Recovery, Rollback & Debugging Loop

- **Atomic Writes & Durable Snapshots:** Recovery snapshots are copied via `_copy_file_durable()` (`flush` + `os.fsync` + SHA-256 verification). Exact resulting raw bytes (preserving UTF-8 / UTF-8-SIG BOM and dominant CRLF / LF line endings, plus no-final-newline and empty files) are computed and their `expected_after_hash` is durably persisted in `code_patch_operations` **before** any replacement. Writes go to a temporary file in the target's parent directory (`mkstemp` + `flush` + `fsync`) followed by `os.replace`, with post-write raw-byte SHA-256 verification.
- **Rollback:** Verifies every target's current hash matches recorded `after_hashes` (refuses overwrite if independently modified by the user), requires typed `ROLLBACK`, restores raw-byte snapshots or removes created files, verifies restored hashes match `before_hashes`, and marks operation intents `rolled_back`.
- **Crash Reconciliation (`reconcile_patch_state`):** Compares actual raw-byte disk hashes strictly against durable `code_patch_operations` intents (never guesses encoding or line endings). Classifies `create_file`, `modify_file`, and `delete_file` separately as `applied`, `not_applied`, `partially_applied`, `independently_modified`, `unexpectedly_missing`, `conflict_non_regular`, or `missing_expected_hash` (`requires_reconciliation = True` for any uncertain/conflicting state). Reports leftover `.neuroshell-patch-*` temp files read-only in `orphan_temp_files` without deleting them, and never resets `approval_used` (unapplied patches require fresh authorization).
- **Controlled Debugging Loop:** Never marks a task `completed_verified` just because a patch was applied. Runs approved validation tests, parses failures, forms a `DebugHypothesis`, proposes a focused corrective patch within `max_debug_iterations = 3`, and requires **fresh** `APPLY PATCH` + `RUN TESTS` approvals on every iteration.

---

## 5. CLI Commands

```text
agent code help
agent code <goal> [--cloud]
agent code plan <goal> [--cloud]
agent code review <task_id>
agent code status <task_id>
agent code apply <task_id>
agent code test <task_id> [command_id]
agent code debug <task_id> [--cloud]
agent code history
agent code rollback <task_id|patch_id>
```

---

## 6. Known Limitations

- Validation commands execute on the host without OS-level container/VM sandboxing (disclosed explicitly before `RUN TESTS`).
- Default planning and patch generation use local Ollama (`llama3`); complex multi-file diffs may fail strict JSON parsing or produce imperfect patches (which fail closed safely and remain bounded by `max_debug_iterations = 3`).
- Patches exceeding `max_file_bytes` (`256 KiB`), `max_patch_total_bytes` (`512 KiB`), or `max_patch_files` (`10`) are rejected; patches exceeding `max_snapshot_bytes` (`10 MiB`) are marked non-reversible.
- Binary files and non-UTF-8 text files are refused for patching.
- `python_syntax` runs in-process via `ast.parse`; other tools (`ruff`, `mypy`, `npm`, `tsc`, `ctest`, `mvn`, `gradle`) are offered only when safely resolved outside the untrusted project root and matching project config.
- `reconcile_patch_state()` requires durable `code_patch_operations` intents (Schema v6 / Phase 5.1) or fully populated `after_hashes_json`; legacy pre-5.1 patches lacking both are honestly flagged `requires_reconciliation` rather than guessing UTF-8 LF.

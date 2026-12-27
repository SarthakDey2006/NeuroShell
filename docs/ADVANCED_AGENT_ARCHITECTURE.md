# NeuroShell Advanced Agentic AI Architecture (Phase 4)

**Status:** Implemented (2026-12-19)  
**Storage:** SQLite `agent_*` tables inside `neuroshell_memory.db` (Schema Version `4`, stdlib `sqlite3`)  
**Legacy Compatibility:** `agent/agent_loop.py` (`agent <goal>`) remains intact and backward compatible.

---

## 1. Architecture Overview

Phase 4 decomposes agentic execution into modular, independently testable responsibilities without duplicating Phases 1–3:

| Module | Responsibility |
|---|---|
| `agent/task_models.py` | Typed states (`AgentTaskStatus`), `RiskClass`, `AgentLimits`, `TaskNode`, `ExecutionPlan`, `ToolResult`, `LedgerEntry`, `RollbackRecord`, `AgentRunRecord`, strict duplicate-key-rejecting JSON parser (`strict_json_loads`). |
| `agent/tool_registry.py` | Central allowlist `ToolRegistry`, `ToolSpec`, `ArgRule`, `ToolContext`, independent argument/permission enforcement, output truncation, secret redaction, and 25 registered tools across `project_intel`, `memory`, `system`, and `git`. |
| `agent/task_planner.py` | Provider-independent `PlannerProvider` protocol (defaulting to local Ollama `local_agent_reasoning`), `interpret_goal()` (gathering bounded untrusted Phase 1–3 context), `validate_dependency_graph()` (Kahn DAG cycle detection), `validate_plan()`, `create_plan()`, and bounded `replan()`. |
| `agent/checkpoint_store.py` | Thread-safe SQLite CRUD for `agent_runs`, `agent_task_results`, `agent_ledger`, and `agent_rollbacks` with secret redaction on every persisted field. |
| `agent/rollback_manager.py` | Bounded snapshot capture (`<= 10 MB`, symlink/junction-safe) before `cleanup_project`, before/after-state conflict detection, non-reversible limitation logging, and approval-gated `ROLLBACK` execution. |
| `agent/task_executor.py` | `format_plan_preview()` and `AgentOrchestrator`: plan approval, per-action typed approvals, topological DAG execution, pre-execution `running` checkpointing, safe retry/replan policy, loop/budget guards, crash reconciliation, resume, cancel, status, and rollback coordination. |

---

## 2. Task Representation & Limits

Each `TaskNode` records: `task_id`, `parent_task_id`, `description`, `purpose`, `required_tool`, `args`, `dependencies`, `expected_result`, `risk_class`, `required_permission`, `mutating`, `idempotent`, `timeout_seconds`, `max_retries`, `retry_count`, `status`, `result_summary`, `error_summary`, `mutated_state`, and `rollback_id`.

Default `AgentLimits`:
- `max_planning_iterations = 3`
- `max_tasks_per_plan = 12`
- `max_execution_steps = 20`
- `max_retries_per_task = 2` (mutating tasks are forced to `max_retries = 0`)
- `max_tool_calls = 24`
- `max_wall_clock_seconds = 120.0`
- `max_tool_output_chars = 8,000`
- `max_stored_result_chars = 4,000`
- `max_repeated_actions = 3` (applied to distinct non-retry dispatches)
- `max_snapshot_bytes = 10 MiB`

---

## 3. Tool Registry & Permission Model

- **Project Intelligence (10 tools):** `project_index`, `project_architecture`, `project_search`, `project_symbols`, `project_dependencies`, `project_graph`, `project_circular_deps`, `project_find_unused`, `project_analyze_local` (`LOCAL`), `project_analyze_cloud` (`SEND`).
- **Memory & Context (5 tools):** `memory_conversations`, `memory_project_list`, `memory_semantic_search`, `memory_similar_tasks`, `agent_execution_history`.
- **System & Filesystem (6 tools):** `scan_disk`, `inspect_project`, `organize_project`, `check_dependencies`, `plan_cleanup`, `cleanup_project` (`DELETE`, mutating, snapshotted).
- **Git (4 tools):** `check_git_status`, `git_staged_diff`, `init_git` (`INIT GIT`, mutating, non-reversible), `commit_code` (`REVIEWED COMMIT`, mutating, staged-only + Gitleaks, non-reversible).

**Security Guarantees:**
1. Model output and checkpoint JSON never confer authority — `validate_plan()` always overwrites `risk_class`, `mutating`, `required_permission`, `idempotent`, and `max_retries` from the trusted `ToolRegistry`.
2. Unknown tool names, unexpected argument keys, bool-as-int values, NUL bytes, out-of-range ints, and duplicate JSON keys are rejected.
3. Approving an overall plan (`APPROVE`) **never** auto-authorizes mutating or cloud-sharing tools; each still invokes its own typed prompt (`DELETE`, `INIT GIT`, `REVIEWED COMMIT`, `SEND`, `LOCAL`).
4. Resuming a checkpoint re-validates the plan against `ToolRegistry`, verifies `project_root` matches exactly, and **invalidates any stale pre-interruption approvals**.

---

## 4. Database Schema (Version 4 Migration)

`MemoryStore.initialize()` migrates v1/v2/v3 databases to **v4** transactionally (`if current < 4:`), preserving all Phase 1–3 records:

- `agent_runs` — run metadata, serialized redacted `plan_json`, `approval_state_json`, step/tool/elapsed counters, status.
- `agent_task_results` — per-task status, attempt count, redacted summaries, `mutated_state`, `rollback_id`, duration (`UNIQUE(run_id, task_id)`).
- `agent_ledger` — chronological event log (`plan_created`, `plan_approved`, `plan_rejected`, `task_completed`, `task_failed`, `retry_scheduled`, `plan_revised`, `reconciliation_required`, `reconciled`, `rollback`, `loop_prevented`, `limit_reached`, `cancelled`).
- `agent_rollbacks` — snapshot directory path, before/after state manifests, `reversible` flag, `limitation_note`, status.

Indexes: `idx_agent_runs_project`, `idx_agent_runs_status`, `idx_agent_ledger_run`, `idx_agent_rollbacks_run`.

---

## 5. Checkpoint, Reconciliation & Dynamic Replanning

- Before executing any task, `AgentOrchestrator` persists `status = running` into SQLite.
- On `resume_run()`:
  - `completed` tasks are **never** re-executed.
  - Interrupted idempotent read-only tasks return safely to `planned`.
  - Interrupted mutating or non-idempotent tasks transition to **`requires_reconciliation`** so uncertain side effects are never blindly duplicated; the user must explicitly reconcile them (`completed`, `retry`, or leave paused).
- When an idempotent read-only task exhausts bounded retries, `replan()` produces a revised validated DAG preserving completed tasks and requesting **renewed `APPROVE`** whenever mutations or step tools change.

---

## 6. CLI Commands

```text
agent help
agent <goal>                  # legacy 8-step bounded loop (backward compatible)
agent plan <goal>             # create & preview DAG plan without executing
agent run <goal>              # plan, approve, and execute with checkpoints
agent tasks                   # list checkpointed runs for cwd project
agent status <run_id>         # inspect plan, tasks, retries, and ledger tail
agent resume <run_id>         # revalidate and resume safely
agent cancel <run_id>         # cancel a saved run
agent history                 # show recent execution ledger events
agent rollback <rollback_id>  # preview and restore a snapshot (requires ROLLBACK)
```

---

## 7. Known Limitations

- Phase 5 (`engineering/`, Schema v5) extends this orchestrator with controlled software engineering (`agent code ...`) and adds read-only visibility tools `code_detect_tests` and `code_task_history` (27 total registered tools; zero unrestricted write tools exposed to models). See [CODE_ENGINEERING_ARCHITECTURE.md](CODE_ENGINEERING_ARCHITECTURE.md).
- Rollback supports small snapshotted junk-directory cleanups (`<= 10 MiB`) only; `init_git`, `commit_code`, external calls, and oversized cleanups are explicitly recorded as non-reversible.
- Default planning uses local Ollama reasoning (`CallablePlannerProvider`); plan quality depends on the local model's JSON adherence (malformed plans fail closed safely).

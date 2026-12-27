"""Bounded SQLite-backed checkpoint, execution-ledger, and rollback storage (Schema v4)."""

from __future__ import annotations

import json
import uuid
from typing import Any

from agent.project_analyzer import redact_secrets
from agent.task_models import (
    AgentRunRecord,
    AgentTaskStatus,
    AgentValidationError,
    ExecutionPlan,
    LedgerEntry,
    RollbackRecord,
    strict_json_loads,
    utc_now_iso,
)
from memory.store import MemoryStore


def _sanitize_str(value: str, max_chars: int = 4_000) -> str:
    redacted, _ = redact_secrets(str(value))
    if len(redacted) > max_chars:
        return redacted[:max_chars] + "\n[TRUNCATED]"
    return redacted


def _sanitize_json_payload(payload: Any, max_chars: int = 32_000) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    redacted, _ = redact_secrets(raw)
    if len(redacted) > max_chars:
        raise AgentValidationError("Serialized checkpoint payload exceeds allowed size limit.")
    return redacted


class AgentCheckpointStore:
    """Persists Phase 4 agent runs, per-task results, ledger events, and rollback metadata."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create_run(
        self,
        *,
        goal: str,
        project_id: str | None,
        project_root: str,
        plan: ExecutionPlan,
        status: AgentTaskStatus = AgentTaskStatus.AWAITING_APPROVAL,
        run_id: str | None = None,
    ) -> AgentRunRecord:
        self.store.initialize()
        rid = run_id or uuid.uuid4().hex[:12]
        now = utc_now_iso()
        clean_goal = _sanitize_str(goal, 1_000)
        plan_json = _sanitize_json_payload(plan.to_dict(), max_chars=128_000)
        approval_json = json.dumps({"plan_approved": False, "stale_invalidated": False})
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_runs (
                    run_id, goal, project_id, project_root, status, current_step,
                    current_task_id, plan_json, approval_state_json, planning_iterations,
                    tool_calls, elapsed_ms, last_error, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 0, '', ?, ?, ?, 0, 0.0, '', ?, ?)
                """,
                (
                    rid,
                    clean_goal,
                    project_id,
                    project_root,
                    status.value,
                    plan_json,
                    approval_json,
                    plan.planning_iteration,
                    now,
                    now,
                ),
            )
            for task in plan.tasks:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO agent_task_results (
                        run_id, task_id, status, attempt, result_summary, error_summary,
                        mutated_state, rollback_id, duration_ms, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0.0, ?)
                    """,
                    (
                        rid,
                        task.task_id,
                        task.status.value,
                        task.retry_count,
                        _sanitize_str(task.result_summary),
                        _sanitize_str(task.error_summary, 1_000),
                        1 if task.mutated_state else 0,
                        task.rollback_id,
                        now,
                    ),
                )
        return self.get_run(rid)  # type: ignore[return-value]

    def update_run(
        self,
        run_id: str,
        *,
        status: AgentTaskStatus | None = None,
        current_step: int | None = None,
        current_task_id: str | None = None,
        plan: ExecutionPlan | None = None,
        approval_state: dict[str, Any] | None = None,
        planning_iterations: int | None = None,
        tool_calls: int | None = None,
        elapsed_ms: float | None = None,
        last_error: str | None = None,
    ) -> None:
        self.store.initialize()
        sets = ["updated_at = ?"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            sets.append("status = ?")
            params.append(status.value)
        if current_step is not None:
            sets.append("current_step = ?")
            params.append(int(current_step))
        if current_task_id is not None:
            sets.append("current_task_id = ?")
            params.append(current_task_id)
        if plan is not None:
            sets.append("plan_json = ?")
            params.append(_sanitize_json_payload(plan.to_dict(), max_chars=128_000))
        if approval_state is not None:
            sets.append("approval_state_json = ?")
            params.append(_sanitize_json_payload(approval_state, max_chars=8_000))
        if planning_iterations is not None:
            sets.append("planning_iterations = ?")
            params.append(int(planning_iterations))
        if tool_calls is not None:
            sets.append("tool_calls = ?")
            params.append(int(tool_calls))
        if elapsed_ms is not None:
            sets.append("elapsed_ms = ?")
            params.append(round(float(elapsed_ms), 2))
        if last_error is not None:
            sets.append("last_error = ?")
            params.append(_sanitize_str(last_error, 1_000))
        params.append(run_id)
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(f"UPDATE agent_runs SET {', '.join(sets)} WHERE run_id = ?", params)

    def save_task_result(
        self,
        run_id: str,
        *,
        task_id: str,
        status: AgentTaskStatus,
        attempt: int,
        result_summary: str = "",
        error_summary: str = "",
        mutated_state: bool = False,
        rollback_id: str = "",
        duration_ms: float = 0.0,
    ) -> None:
        self.store.initialize()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_task_results (
                    run_id, task_id, status, attempt, result_summary, error_summary,
                    mutated_state, rollback_id, duration_ms, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, task_id) DO UPDATE SET
                    status = excluded.status,
                    attempt = excluded.attempt,
                    result_summary = excluded.result_summary,
                    error_summary = excluded.error_summary,
                    mutated_state = excluded.mutated_state,
                    rollback_id = excluded.rollback_id,
                    duration_ms = excluded.duration_ms,
                    updated_at = excluded.updated_at
                """,
                (
                    run_id,
                    task_id,
                    status.value,
                    int(attempt),
                    _sanitize_str(result_summary),
                    _sanitize_str(error_summary, 1_000),
                    1 if mutated_state else 0,
                    rollback_id,
                    round(float(duration_ms), 2),
                    utc_now_iso(),
                ),
            )

    def append_ledger(
        self,
        run_id: str,
        *,
        event_type: str,
        status: str,
        summary: str,
        task_id: str = "",
        tool_name: str = "",
        duration_ms: float = 0.0,
    ) -> None:
        self.store.initialize()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_ledger (
                    run_id, task_id, event_type, tool_name, status, summary, duration_ms, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    task_id,
                    event_type[:64],
                    tool_name[:64],
                    status[:48],
                    _sanitize_str(summary, 2_000),
                    round(float(duration_ms), 2),
                    utc_now_iso(),
                ),
            )

    def get_run(self, run_id: str) -> AgentRunRecord | None:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute("SELECT * FROM agent_runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        return self._row_to_run(row)

    def list_runs(
        self,
        *,
        project_id: str | None = None,
        status: AgentTaskStatus | None = None,
        limit: int = 30,
    ) -> list[AgentRunRecord]:
        self.store.initialize()
        clauses: list[str] = []
        params: list[Any] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 200)))
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM agent_runs {where} ORDER BY updated_at DESC, created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_run(r) for r in rows]

    def get_ledger(self, run_id: str, *, limit: int = 100) -> list[LedgerEntry]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agent_ledger WHERE run_id = ? ORDER BY id ASC LIMIT ?",
                (run_id, max(1, min(limit, 500))),
            ).fetchall()
        return [
            LedgerEntry(
                id=int(r["id"]),
                run_id=str(r["run_id"]),
                task_id=str(r["task_id"]),
                event_type=str(r["event_type"]),
                tool_name=str(r["tool_name"]),
                status=str(r["status"]),
                summary=str(r["summary"]),
                duration_ms=float(r["duration_ms"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def list_recent_ledger(self, *, project_id: str | None = None, limit: int = 30) -> list[LedgerEntry]:
        self.store.initialize()
        capped = max(1, min(limit, 200))
        with self.store._lock, self.store._connect() as conn:
            if project_id is not None:
                rows = conn.execute(
                    """
                    SELECT l.* FROM agent_ledger l
                    JOIN agent_runs r ON r.run_id = l.run_id
                    WHERE r.project_id = ?
                    ORDER BY l.id DESC LIMIT ?
                    """,
                    (project_id, capped),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM agent_ledger ORDER BY id DESC LIMIT ?",
                    (capped,),
                ).fetchall()
        return [
            LedgerEntry(
                id=int(r["id"]),
                run_id=str(r["run_id"]),
                task_id=str(r["task_id"]),
                event_type=str(r["event_type"]),
                tool_name=str(r["tool_name"]),
                status=str(r["status"]),
                summary=str(r["summary"]),
                duration_ms=float(r["duration_ms"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def create_rollback_record(
        self,
        *,
        run_id: str,
        task_id: str,
        action_type: str,
        target_paths: list[str],
        snapshot_dir: str,
        before_state: dict[str, Any],
        after_state: dict[str, Any],
        reversible: bool,
        limitation_note: str = "",
        rollback_id: str | None = None,
    ) -> RollbackRecord:
        self.store.initialize()
        rb_id = rollback_id or f"rb-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_rollbacks (
                    id, run_id, task_id, action_type, target_paths_json, snapshot_dir,
                    before_state_json, after_state_json, reversible, limitation_note, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rb_id,
                    run_id,
                    task_id,
                    action_type[:64],
                    _sanitize_json_payload(target_paths, max_chars=16_000),
                    snapshot_dir,
                    _sanitize_json_payload(before_state, max_chars=32_000),
                    _sanitize_json_payload(after_state, max_chars=32_000),
                    1 if reversible else 0,
                    _sanitize_str(limitation_note, 500),
                    "available" if reversible else "not_reversible",
                    now,
                ),
            )
        return self.get_rollback(rb_id)  # type: ignore[return-value]

    def update_rollback_state(
        self,
        rollback_id: str,
        *,
        after_state: dict[str, Any] | None = None,
        status: str | None = None,
    ) -> None:
        self.store.initialize()
        sets: list[str] = []
        params: list[Any] = []
        if after_state is not None:
            sets.append("after_state_json = ?")
            params.append(_sanitize_json_payload(after_state, max_chars=32_000))
        if status is not None:
            sets.append("status = ?")
            params.append(status[:48])
        if not sets:
            return
        params.append(rollback_id)
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(f"UPDATE agent_rollbacks SET {', '.join(sets)} WHERE id = ?", params)

    def get_rollback(self, rollback_id: str) -> RollbackRecord | None:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute("SELECT * FROM agent_rollbacks WHERE id = ?", (rollback_id,)).fetchone()
        if row is None:
            return None
        return self._row_to_rollback(row)

    def list_rollbacks(self, run_id: str | None = None) -> list[RollbackRecord]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            if run_id is not None:
                rows = conn.execute(
                    "SELECT * FROM agent_rollbacks WHERE run_id = ? ORDER BY created_at DESC",
                    (run_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM agent_rollbacks ORDER BY created_at DESC LIMIT 50").fetchall()
        return [self._row_to_rollback(r) for r in rows]

    @staticmethod
    def _row_to_run(row: Any) -> AgentRunRecord:
        plan_dict = strict_json_loads(str(row["plan_json"]))
        approval_dict = strict_json_loads(str(row["approval_state_json"]))
        if not isinstance(approval_dict, dict):
            approval_dict = {}
        return AgentRunRecord(
            run_id=str(row["run_id"]),
            goal=str(row["goal"]),
            project_id=str(row["project_id"]) if row["project_id"] is not None else None,
            project_root=str(row["project_root"]),
            status=AgentTaskStatus(str(row["status"])),
            current_step=int(row["current_step"]),
            current_task_id=str(row["current_task_id"]),
            plan=ExecutionPlan.from_dict(plan_dict),
            approval_state=approval_dict,
            planning_iterations=int(row["planning_iterations"]),
            tool_calls=int(row["tool_calls"]),
            elapsed_ms=float(row["elapsed_ms"]),
            last_error=str(row["last_error"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_rollback(row: Any) -> RollbackRecord:
        targets = strict_json_loads(str(row["target_paths_json"]))
        before = strict_json_loads(str(row["before_state_json"]))
        after = strict_json_loads(str(row["after_state_json"]))
        return RollbackRecord(
            id=str(row["id"]),
            run_id=str(row["run_id"]),
            task_id=str(row["task_id"]),
            action_type=str(row["action_type"]),
            target_paths=tuple(str(p) for p in (targets if isinstance(targets, list) else [])),
            snapshot_dir=str(row["snapshot_dir"]),
            before_state=before if isinstance(before, dict) else {},
            after_state=after if isinstance(after, dict) else {},
            reversible=bool(row["reversible"]),
            limitation_note=str(row["limitation_note"]),
            status=str(row["status"]),
            created_at=str(row["created_at"]),
        )

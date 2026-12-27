"""Thread-safe SQLite v5 persistence for Phase 5 code tasks, patches, and test runs."""

from __future__ import annotations

import json
import uuid
from typing import Any

from agent.project_analyzer import redact_secrets
from agent.task_models import strict_json_loads, utc_now_iso
from engineering.models import (
    CodeTaskRecord,
    CodeTaskStatus,
    PatchOpType,
    PatchOperationIntent,
    PatchOperationState,
    PatchProposal,
    PatchStatus,
    StoredPatchRecord,
    TestRunRecord,
)
from memory.store import MemoryStore


def _clean_text(value: str, max_chars: int = 8_000) -> str:
    redacted, _ = redact_secrets(str(value))
    if len(redacted) > max_chars:
        return redacted[:max_chars] + "\n[TRUNCATED]"
    return redacted


def _clean_json(payload: Any, max_chars: int = 512_000) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    redacted, _ = redact_secrets(raw)
    if len(redacted) > max_chars:
        raise ValueError("Serialized engineering record exceeds maximum size.")
    return redacted


class EngineeringStore:
    """Persists Phase 5 code_tasks, code_patches, and code_test_runs inside NeuroShell's SQLite DB."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def create_task(
        self,
        *,
        goal: str,
        project_id: str | None,
        project_root: str,
        plan: dict[str, Any],
        context_summary: str = "",
        run_id: str | None = None,
        status: CodeTaskStatus = CodeTaskStatus.AWAITING_APPROVAL,
        max_debug_iterations: int = 3,
        task_id: str | None = None,
    ) -> CodeTaskRecord:
        self.store.initialize()
        tid = task_id or f"code-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO code_tasks (
                    id, run_id, project_id, project_root, goal, status,
                    plan_json, context_summary, debug_iterations, max_debug_iterations,
                    last_error, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, '', ?, ?)
                """,
                (
                    tid,
                    run_id,
                    project_id,
                    project_root,
                    _clean_text(goal, 1_000),
                    status.value,
                    _clean_json(plan, 128_000),
                    _clean_text(context_summary, 4_000),
                    int(max_debug_iterations),
                    now,
                    now,
                ),
            )
        return self.get_task(tid)  # type: ignore[return-value]

    def update_task(
        self,
        task_id: str,
        *,
        status: CodeTaskStatus | None = None,
        run_id: str | None = None,
        debug_iterations: int | None = None,
        last_error: str | None = None,
        plan: dict[str, Any] | None = None,
    ) -> None:
        self.store.initialize()
        sets = ["updated_at = ?"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            sets.append("status = ?")
            params.append(status.value)
        if run_id is not None:
            sets.append("run_id = ?")
            params.append(run_id)
        if debug_iterations is not None:
            sets.append("debug_iterations = ?")
            params.append(int(debug_iterations))
        if last_error is not None:
            sets.append("last_error = ?")
            params.append(_clean_text(last_error, 2_000))
        if plan is not None:
            sets.append("plan_json = ?")
            params.append(_clean_json(plan, 128_000))
        params.append(task_id)
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(f"UPDATE code_tasks SET {', '.join(sets)} WHERE id = ?", params)

    def get_task(self, task_id: str) -> CodeTaskRecord | None:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute("SELECT * FROM code_tasks WHERE id = ?", (task_id,)).fetchone()
        return self._row_to_task(row) if row else None

    def list_tasks(self, *, project_id: str | None = None, limit: int = 30) -> list[CodeTaskRecord]:
        self.store.initialize()
        capped = max(1, min(limit, 200))
        with self.store._lock, self.store._connect() as conn:
            if project_id is not None:
                rows = conn.execute(
                    "SELECT * FROM code_tasks WHERE project_id = ? ORDER BY updated_at DESC, created_at DESC LIMIT ?",
                    (project_id, capped),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM code_tasks ORDER BY updated_at DESC, created_at DESC LIMIT ?",
                    (capped,),
                ).fetchall()
        return [self._row_to_task(r) for r in rows]

    def save_patch(
        self,
        *,
        proposal: PatchProposal,
        status: PatchStatus,
        diff_text: str,
        before_hashes: dict[str, str],
        after_hashes: dict[str, str],
        approval_digest: str,
        staged_warning: bool = False,
        reversible: bool = True,
        limitation_note: str = "",
        snapshot_dir: str = "",
    ) -> StoredPatchRecord:
        self.store.initialize()
        now = utc_now_iso()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO code_patches (
                    patch_id, task_id, revision, description, rationale, status,
                    patch_json, diff_text, before_hashes_json, after_hashes_json,
                    snapshot_dir, approval_digest, approval_used, rollback_status,
                    staged_warning, reversible, limitation_note, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'none', ?, ?, ?, ?, ?)
                """,
                (
                    proposal.patch_id,
                    proposal.task_id,
                    proposal.revision,
                    _clean_text(proposal.description, 500),
                    _clean_text(proposal.rationale, 1_500),
                    status.value,
                    json.dumps(proposal.to_dict(), ensure_ascii=False),
                    _clean_text(diff_text, 64_000),
                    json.dumps(before_hashes, sort_keys=True),
                    json.dumps(after_hashes, sort_keys=True),
                    snapshot_dir,
                    approval_digest,
                    1 if staged_warning else 0,
                    1 if reversible else 0,
                    _clean_text(limitation_note, 500),
                    now,
                    now,
                ),
            )
        return self.get_patch(proposal.patch_id)  # type: ignore[return-value]

    def update_patch(
        self,
        patch_id: str,
        *,
        status: PatchStatus | None = None,
        after_hashes: dict[str, str] | None = None,
        snapshot_dir: str | None = None,
        approval_used: bool | None = None,
        rollback_status: str | None = None,
        limitation_note: str | None = None,
    ) -> None:
        self.store.initialize()
        sets = ["updated_at = ?"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            sets.append("status = ?")
            params.append(status.value)
        if after_hashes is not None:
            sets.append("after_hashes_json = ?")
            params.append(json.dumps(after_hashes, sort_keys=True))
        if snapshot_dir is not None:
            sets.append("snapshot_dir = ?")
            params.append(snapshot_dir)
        if approval_used is not None:
            sets.append("approval_used = ?")
            params.append(1 if approval_used else 0)
        if rollback_status is not None:
            sets.append("rollback_status = ?")
            params.append(rollback_status[:48])
        if limitation_note is not None:
            sets.append("limitation_note = ?")
            params.append(_clean_text(limitation_note, 500))
        params.append(patch_id)
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(f"UPDATE code_patches SET {', '.join(sets)} WHERE patch_id = ?", params)

    def get_patch(self, patch_id: str) -> StoredPatchRecord | None:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute("SELECT * FROM code_patches WHERE patch_id = ?", (patch_id,)).fetchone()
        return self._row_to_patch(row) if row else None

    def list_patches(self, task_id: str) -> list[StoredPatchRecord]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_patches WHERE task_id = ? ORDER BY revision ASC, created_at ASC",
                (task_id,),
            ).fetchall()
        return [self._row_to_patch(r) for r in rows]

    def get_latest_patch(self, task_id: str) -> StoredPatchRecord | None:
        patches = self.list_patches(task_id)
        return patches[-1] if patches else None

    def save_operation_intents(self, intents: list[PatchOperationIntent]) -> None:
        """Durably persist per-operation intents in one transaction before touching project files."""
        if not intents:
            return
        self.store.initialize()
        now = utc_now_iso()
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.executemany(
                """
                INSERT INTO code_patch_operations (
                    op_id, patch_id, task_id, op_index, op_type, rel_path,
                    before_hash, expected_after_hash, actual_after_hash,
                    encoding, line_ending, snapshot_ref, op_state, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(patch_id, op_index) DO UPDATE SET
                    before_hash = excluded.before_hash,
                    expected_after_hash = excluded.expected_after_hash,
                    actual_after_hash = excluded.actual_after_hash,
                    encoding = excluded.encoding,
                    line_ending = excluded.line_ending,
                    snapshot_ref = excluded.snapshot_ref,
                    op_state = excluded.op_state,
                    updated_at = excluded.updated_at
                """,
                [
                    (
                        item.op_id,
                        item.patch_id,
                        item.task_id,
                        int(item.op_index),
                        item.op_type.value,
                        item.rel_path,
                        item.before_hash,
                        item.expected_after_hash,
                        item.actual_after_hash,
                        item.encoding,
                        item.line_ending,
                        item.snapshot_ref,
                        item.op_state.value,
                        now,
                    )
                    for item in intents
                ],
            )

    def update_operation_state(
        self,
        op_id: str,
        *,
        op_state: PatchOperationState,
        actual_after_hash: str | None = None,
    ) -> None:
        self.store.initialize()
        sets = ["op_state = ?", "updated_at = ?"]
        params: list[Any] = [op_state.value, utc_now_iso()]
        if actual_after_hash is not None:
            sets.append("actual_after_hash = ?")
            params.append(actual_after_hash)
        params.append(op_id)
        with self.store._lock, self.store._connect(write=True) as conn:
            conn.execute(f"UPDATE code_patch_operations SET {', '.join(sets)} WHERE op_id = ?", params)

    def list_operation_intents(self, patch_id: str) -> list[PatchOperationIntent]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_patch_operations WHERE patch_id = ? ORDER BY op_index ASC",
                (patch_id,),
            ).fetchall()
        return [
            PatchOperationIntent(
                op_id=str(r["op_id"]),
                patch_id=str(r["patch_id"]),
                task_id=str(r["task_id"]),
                op_index=int(r["op_index"]),
                op_type=PatchOpType(str(r["op_type"])),
                rel_path=str(r["rel_path"]),
                before_hash=str(r["before_hash"]),
                expected_after_hash=str(r["expected_after_hash"]),
                actual_after_hash=str(r["actual_after_hash"]),
                encoding=str(r["encoding"]),
                line_ending=str(r["line_ending"]),
                snapshot_ref=str(r["snapshot_ref"]),
                op_state=PatchOperationState(str(r["op_state"])),
                updated_at=str(r["updated_at"]),
            )
            for r in rows
        ]

    def record_test_run(
        self,
        *,
        task_id: str,
        patch_id: str,
        command_id: str,
        project_root: str,
        argv: list[str] | tuple[str, ...],
        started_at: str,
        ended_at: str,
        duration_ms: float,
        exit_code: int,
        passed_count: int | None,
        failed_count: int | None,
        skipped_count: int | None,
        timed_out: bool,
        cancelled: bool,
        output_summary: str,
    ) -> TestRunRecord:
        self.store.initialize()
        now = utc_now_iso()
        with self.store._lock, self.store._connect(write=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO code_test_runs (
                    task_id, patch_id, command_id, project_root, argv_json,
                    started_at, ended_at, duration_ms, exit_code,
                    passed_count, failed_count, skipped_count,
                    timed_out, cancelled, output_summary, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    patch_id,
                    command_id[:64],
                    project_root,
                    json.dumps(list(argv)),
                    started_at,
                    ended_at,
                    round(float(duration_ms), 2),
                    int(exit_code),
                    passed_count,
                    failed_count,
                    skipped_count,
                    1 if timed_out else 0,
                    1 if cancelled else 0,
                    _clean_text(output_summary, 16_000),
                    now,
                ),
            )
            rid = int(cur.lastrowid)
        with self.store._lock, self.store._connect() as conn:
            row = conn.execute("SELECT * FROM code_test_runs WHERE id = ?", (rid,)).fetchone()
        return self._row_to_test_run(row)

    def list_test_runs(self, task_id: str) -> list[TestRunRecord]:
        self.store.initialize()
        with self.store._lock, self.store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM code_test_runs WHERE task_id = ? ORDER BY id ASC",
                (task_id,),
            ).fetchall()
        return [self._row_to_test_run(r) for r in rows]

    @staticmethod
    def _row_to_task(row: Any) -> CodeTaskRecord:
        plan_obj = strict_json_loads(str(row["plan_json"]))
        return CodeTaskRecord(
            id=str(row["id"]),
            run_id=str(row["run_id"]) if row["run_id"] is not None else None,
            project_id=str(row["project_id"]) if row["project_id"] is not None else None,
            project_root=str(row["project_root"]),
            goal=str(row["goal"]),
            status=CodeTaskStatus(str(row["status"])),
            plan=plan_obj if isinstance(plan_obj, dict) else {},
            context_summary=str(row["context_summary"]),
            debug_iterations=int(row["debug_iterations"]),
            max_debug_iterations=int(row["max_debug_iterations"]),
            last_error=str(row["last_error"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_patch(row: Any) -> StoredPatchRecord:
        patch_dict = strict_json_loads(str(row["patch_json"]))
        before = strict_json_loads(str(row["before_hashes_json"]))
        after = strict_json_loads(str(row["after_hashes_json"]))
        return StoredPatchRecord(
            patch_id=str(row["patch_id"]),
            task_id=str(row["task_id"]),
            revision=int(row["revision"]),
            description=str(row["description"]),
            rationale=str(row["rationale"]),
            status=PatchStatus(str(row["status"])),
            proposal=PatchProposal.from_dict(patch_dict),
            diff_text=str(row["diff_text"]),
            before_hashes=before if isinstance(before, dict) else {},
            after_hashes=after if isinstance(after, dict) else {},
            snapshot_dir=str(row["snapshot_dir"]),
            approval_digest=str(row["approval_digest"]),
            approval_used=bool(row["approval_used"]),
            rollback_status=str(row["rollback_status"]),
            staged_warning=bool(row["staged_warning"]),
            reversible=bool(row["reversible"]),
            limitation_note=str(row["limitation_note"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_test_run(row: Any) -> TestRunRecord:
        argv = strict_json_loads(str(row["argv_json"]))
        return TestRunRecord(
            id=int(row["id"]),
            task_id=str(row["task_id"]),
            patch_id=str(row["patch_id"]),
            command_id=str(row["command_id"]),
            project_root=str(row["project_root"]),
            argv=tuple(str(a) for a in (argv if isinstance(argv, list) else [])),
            started_at=str(row["started_at"]),
            ended_at=str(row["ended_at"]),
            duration_ms=float(row["duration_ms"]),
            exit_code=int(row["exit_code"]),
            passed_count=int(row["passed_count"]) if row["passed_count"] is not None else None,
            failed_count=int(row["failed_count"]) if row["failed_count"] is not None else None,
            skipped_count=int(row["skipped_count"]) if row["skipped_count"] is not None else None,
            timed_out=bool(row["timed_out"]),
            cancelled=bool(row["cancelled"]),
            output_summary=str(row["output_summary"]),
            created_at=str(row["created_at"]),
        )

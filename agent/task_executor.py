"""Dependency-aware, checkpoint-backed Phase 4 agent orchestrator."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Callable

from agent.checkpoint_store import AgentCheckpointStore
from agent.rollback_manager import RollbackManager, RollbackResult
from agent.task_models import (
    AgentLimits,
    AgentRunRecord,
    AgentSecurityError,
    AgentTaskStatus,
    AgentValidationError,
    ExecutionPlan,
    LedgerEntry,
    TaskNode,
)
from agent.task_planner import (
    CallablePlannerProvider,
    PlannerProvider,
    create_plan,
    replan,
    validate_dependency_graph,
    validate_plan,
)
from agent.tool_registry import ApprovalPromptFn, ToolContext, ToolRegistry, build_default_tool_registry
from core.ai_engine import AIError
from intelligence.embeddings import EmbeddingProvider
from intelligence.project_index import ProjectIndexStore
from memory.manager import MemoryManager


PlanApprovalFn = Callable[[ExecutionPlan, str], bool]
ProgressFn = Callable[[str], None]


def format_plan_preview(plan: ExecutionPlan, limits: AgentLimits) -> str:
    """Render a clear user-reviewable preview before executing a structured plan."""
    lines = [
        f"Plan Objective: {plan.objective}",
        f"Project Root: {plan.project_root}",
        f"Planning Iteration: {plan.planning_iteration}/{limits.max_planning_iterations}",
        f"Risk Summary: {plan.risk_summary}",
        f"Limits: max_steps={limits.max_execution_steps}, max_tool_calls={limits.max_tool_calls}, "
        f"max_retries={limits.max_retries_per_task}, max_runtime={limits.max_wall_clock_seconds:.0f}s",
        "Steps:",
    ]
    for task in plan.tasks:
        deps = f" [depends on: {', '.join(task.dependencies)}]" if task.dependencies else ""
        mut = f" MUTATING (requires {task.required_permission})" if task.mutating else (
            f" (requires {task.required_permission})" if task.required_permission != "none" else ""
        )
        args_str = json.dumps(task.args, sort_keys=True) if task.args else "{}"
        lines.append(
            f"  - {task.task_id} [{task.status.value}] {task.required_tool}({args_str}) "
            f"risk={task.risk_class.value}{mut}{deps}"
        )
        lines.append(f"      {task.description}")
        if task.expected_result:
            lines.append(f"      Expected: {task.expected_result}")
    lines.append("Note: Approving this plan does NOT auto-authorize mutating or cloud-sharing tools.")
    return "\n".join(lines)


class AgentOrchestrator:
    """Coordinates planning, approvals, DAG execution, dynamic replanning, checkpoints, and rollback."""

    def __init__(
        self,
        memory_manager: MemoryManager,
        *,
        registry: ToolRegistry | None = None,
        planner: PlannerProvider | None = None,
        limits: AgentLimits | None = None,
        checkpoint_store: AgentCheckpointStore | None = None,
        rollback_manager: RollbackManager | None = None,
    ) -> None:
        self.memory_manager = memory_manager
        self.registry = registry or build_default_tool_registry()
        self.planner = planner or CallablePlannerProvider()
        self.limits = limits or AgentLimits()
        self.checkpoint_store = checkpoint_store or AgentCheckpointStore(memory_manager.store)
        self.rollback_manager = rollback_manager or RollbackManager(self.checkpoint_store)
        self.index_store = ProjectIndexStore(memory_manager.store)

    def plan_goal(
        self,
        goal: str,
        project_root: str | Path,
        *,
        embedding_provider: EmbeddingProvider | None = None,
    ) -> AgentRunRecord:
        root = Path(project_root).resolve(strict=True)
        plan = create_plan(
            goal,
            project_root=root,
            memory_manager=self.memory_manager,
            index_store=self.index_store,
            registry=self.registry,
            planner=self.planner,
            limits=self.limits,
            embedding_provider=embedding_provider,
        )
        run = self.checkpoint_store.create_run(
            goal=plan.goal,
            project_id=plan.project_id,
            project_root=str(root),
            plan=plan,
            status=AgentTaskStatus.AWAITING_APPROVAL,
        )
        self.checkpoint_store.append_ledger(
            run.run_id,
            event_type="plan_created",
            status=AgentTaskStatus.AWAITING_APPROVAL.value,
            summary=f"Created plan with {len(plan.tasks)} task(s).",
        )
        return run

    def run_goal(
        self,
        goal: str,
        project_root: str | Path,
        *,
        approve_plan: PlanApprovalFn | None = None,
        approve_token: ApprovalPromptFn | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        cancel_event: threading.Event | None = None,
        progress_cb: ProgressFn | None = None,
    ) -> AgentRunRecord:
        run = self.plan_goal(goal, project_root, embedding_provider=embedding_provider)
        return self.execute_run(
            run.run_id,
            project_root=project_root,
            approve_plan=approve_plan,
            approve_token=approve_token,
            embedding_provider=embedding_provider,
            cancel_event=cancel_event,
            progress_cb=progress_cb,
        )

    def resume_run(
        self,
        run_id: str,
        project_root: str | Path | None = None,
        *,
        approve_plan: PlanApprovalFn | None = None,
        approve_token: ApprovalPromptFn | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        cancel_event: threading.Event | None = None,
        progress_cb: ProgressFn | None = None,
        reconcile_handler: Callable[[TaskNode], str] | None = None,
    ) -> AgentRunRecord:
        """Resume a checkpointed run after re-validating plan, boundaries, and approvals."""
        run = self.checkpoint_store.get_run(run_id)
        if run is None:
            raise AgentValidationError(f"Agent run {run_id!r} was not found.")
        if run.status in {AgentTaskStatus.COMPLETED, AgentTaskStatus.CANCELLED}:
            raise AgentValidationError(f"Agent run {run_id!r} is already {run.status.value}.")

        expected_root = Path(run.project_root).resolve(strict=True)
        if project_root is not None:
            supplied = Path(project_root).resolve(strict=True)
            if supplied != expected_root:
                raise AgentSecurityError("Resumed run project root does not match the checkpointed project root.")

        # Re-validate checkpointed plan strictly; never trust checkpoint metadata blindly.
        revalidated = validate_plan(
            run.plan.to_dict(),
            goal=run.goal,
            project_id=run.project_id or "",
            project_root=str(expected_root),
            registry=self.registry,
            limits=self.limits,
            planning_iteration=run.planning_iterations,
        )

        # Invalidate any stale approval from before interruption!
        self.checkpoint_store.update_run(
            run_id,
            approval_state={"plan_approved": False, "stale_invalidated": True},
        )
        self.checkpoint_store.append_ledger(
            run_id,
            event_type="resume_requested",
            status="validating",
            summary="Re-validated plan and invalidated stale approvals.",
        )

        needs_reconciliation = False
        for task in revalidated.tasks:
            if task.status in {AgentTaskStatus.RUNNING, AgentTaskStatus.INTERRUPTED}:
                if task.mutating or not task.idempotent:
                    task.status = AgentTaskStatus.REQUIRES_RECONCILIATION
                    task.error_summary = "Interrupted during a non-idempotent/mutating action; inspect state before continuing."
                    self.checkpoint_store.save_task_result(
                        run_id,
                        task_id=task.task_id,
                        status=task.status,
                        attempt=task.retry_count,
                        error_summary=task.error_summary,
                    )
                    self.checkpoint_store.append_ledger(
                        run_id,
                        task_id=task.task_id,
                        event_type="reconciliation_required",
                        tool_name=task.required_tool,
                        status=task.status.value,
                        summary=task.error_summary,
                    )
                    needs_reconciliation = True
                else:
                    # Idempotent read-only tasks can safely return to planned.
                    task.status = AgentTaskStatus.PLANNED
                    self.checkpoint_store.save_task_result(
                        run_id,
                        task_id=task.task_id,
                        status=task.status,
                        attempt=task.retry_count,
                    )
            elif task.status is AgentTaskStatus.REQUIRES_RECONCILIATION:
                needs_reconciliation = True

        if needs_reconciliation:
            for task in revalidated.tasks:
                if task.status is AgentTaskStatus.REQUIRES_RECONCILIATION and reconcile_handler is not None:
                    choice = reconcile_handler(task).strip().casefold()
                    if choice == "completed":
                        task.status = AgentTaskStatus.COMPLETED
                        task.result_summary = "Marked completed after manual reconciliation."
                        self.checkpoint_store.save_task_result(
                            run_id,
                            task_id=task.task_id,
                            status=task.status,
                            attempt=task.retry_count,
                            result_summary=task.result_summary,
                        )
                        self.checkpoint_store.append_ledger(
                            run_id, task_id=task.task_id, event_type="reconciled", status="completed",
                            summary="User reconciled interrupted task as completed.",
                        )
                    elif choice == "retry":
                        task.status = AgentTaskStatus.PLANNED
                        self.checkpoint_store.save_task_result(
                            run_id, task_id=task.task_id, status=task.status, attempt=task.retry_count,
                        )
                        self.checkpoint_store.append_ledger(
                            run_id, task_id=task.task_id, event_type="reconciled", status="planned",
                            summary="User reconciled interrupted task to retry (fresh approval required).",
                        )
            still_blocked = any(t.status is AgentTaskStatus.REQUIRES_RECONCILIATION for t in revalidated.tasks)
            if still_blocked:
                self.checkpoint_store.update_run(
                    run_id,
                    status=AgentTaskStatus.REQUIRES_RECONCILIATION,
                    plan=revalidated,
                    last_error="One or more interrupted mutating tasks require reconciliation before resuming.",
                )
                return self.checkpoint_store.get_run(run_id)  # type: ignore[return-value]

        self.checkpoint_store.update_run(
            run_id,
            status=AgentTaskStatus.AWAITING_APPROVAL,
            plan=revalidated,
        )
        return self.execute_run(
            run_id,
            project_root=expected_root,
            approve_plan=approve_plan,
            approve_token=approve_token,
            embedding_provider=embedding_provider,
            cancel_event=cancel_event,
            progress_cb=progress_cb,
        )

    def execute_run(
        self,
        run_id: str,
        *,
        project_root: str | Path | None = None,
        approve_plan: PlanApprovalFn | None = None,
        approve_token: ApprovalPromptFn | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        cancel_event: threading.Event | None = None,
        progress_cb: ProgressFn | None = None,
    ) -> AgentRunRecord:
        run = self.checkpoint_store.get_run(run_id)
        if run is None:
            raise AgentValidationError(f"Agent run {run_id!r} was not found.")

        root = Path(run.project_root if project_root is None else project_root).resolve(strict=True)
        if root != Path(run.project_root).resolve(strict=True):
            raise AgentSecurityError("Project root does not match checkpointed run.")

        # Revalidate plan before asking for approval.
        plan = validate_plan(
            run.plan.to_dict(),
            goal=run.goal,
            project_id=run.project_id or "",
            project_root=str(root),
            registry=self.registry,
            limits=self.limits,
            planning_iteration=run.planning_iterations,
        )
        preview = format_plan_preview(plan, self.limits)
        if approve_plan is None or not approve_plan(plan, preview):
            self.checkpoint_store.update_run(
                run_id,
                status=AgentTaskStatus.CANCELLED,
                approval_state={"plan_approved": False, "stale_invalidated": False},
            )
            self.checkpoint_store.append_ledger(
                run_id, event_type="plan_rejected", status="cancelled", summary="Plan rejected or approval omitted."
            )
            return self.checkpoint_store.get_run(run_id)  # type: ignore[return-value]

        self.checkpoint_store.update_run(
            run_id,
            status=AgentTaskStatus.RUNNING,
            approval_state={"plan_approved": True, "stale_invalidated": False},
        )
        self.checkpoint_store.append_ledger(
            run_id, event_type="plan_approved", status="running", summary="User approved plan overview (mutations still gated individually)."
        )

        started = time.monotonic()
        step_count = run.current_step
        tool_calls = run.tool_calls
        planning_iterations = plan.planning_iteration
        recent_signatures: list[str] = []
        last_error = ""
        final_status = AgentTaskStatus.COMPLETED

        def _elapsed_ms() -> float:
            return run.elapsed_ms + (time.monotonic() - started) * 1000.0

        while True:
            if cancel_event is not None and cancel_event.is_set():
                final_status = AgentTaskStatus.CANCELLED
                last_error = "Execution cancelled by user."
                self.checkpoint_store.append_ledger(run_id, event_type="cancelled", status="cancelled", summary=last_error)
                break

            if (time.monotonic() - started) >= self.limits.max_wall_clock_seconds:
                final_status = AgentTaskStatus.FAILED
                last_error = "Maximum wall-clock runtime exceeded."
                self.checkpoint_store.append_ledger(run_id, event_type="limit_reached", status="failed", summary=last_error)
                break

            if step_count >= self.limits.max_execution_steps:
                final_status = AgentTaskStatus.FAILED
                last_error = f"Maximum execution steps ({self.limits.max_execution_steps}) reached."
                self.checkpoint_store.append_ledger(run_id, event_type="limit_reached", status="failed", summary=last_error)
                break

            if tool_calls >= self.limits.max_tool_calls:
                final_status = AgentTaskStatus.FAILED
                last_error = f"Maximum tool calls ({self.limits.max_tool_calls}) reached."
                self.checkpoint_store.append_ledger(run_id, event_type="limit_reached", status="failed", summary=last_error)
                break

            by_id = {t.task_id: t for t in plan.tasks}
            pending = [t for t in plan.tasks if t.status not in {AgentTaskStatus.COMPLETED, AgentTaskStatus.CANCELLED}]
            if not pending:
                final_status = AgentTaskStatus.COMPLETED
                break

            # Select next ready task (all dependencies strictly COMPLETED).
            topo = validate_dependency_graph(plan.tasks)
            ready: TaskNode | None = None
            for tid in topo:
                candidate = by_id[tid]
                if candidate.status is AgentTaskStatus.PLANNED and all(
                    by_id[dep].status is AgentTaskStatus.COMPLETED for dep in candidate.dependencies
                ):
                    ready = candidate
                    break

            if ready is None:
                blocked = any(t.status is AgentTaskStatus.REQUIRES_RECONCILIATION for t in plan.tasks)
                final_status = AgentTaskStatus.REQUIRES_RECONCILIATION if blocked else AgentTaskStatus.FAILED
                last_error = last_error or "No runnable tasks remain (dependencies blocked or failed)."
                break

            # Repeated-action guard (skip during legitimate bounded retry of the same task).
            if ready.retry_count == 0:
                sig = f"{ready.required_tool}:{json.dumps(ready.args, sort_keys=True)}"
                recent_signatures.append(sig)
                if (
                    len(recent_signatures) >= self.limits.max_repeated_actions
                    and len(set(recent_signatures[-self.limits.max_repeated_actions :])) == 1
                ):
                    final_status = AgentTaskStatus.FAILED
                    last_error = f"Repeated action detected ({ready.required_tool}); stopping to prevent a loop."
                    self.checkpoint_store.append_ledger(
                        run_id, task_id=ready.task_id, event_type="loop_prevented", tool_name=ready.required_tool,
                        status="failed", summary=last_error,
                    )
                    break

            step_count += 1
            tool_calls += 1
            ready.status = AgentTaskStatus.RUNNING
            # Persist RUNNING checkpoint BEFORE execution so crashes are detectable on resume.
            self.checkpoint_store.update_run(
                run_id,
                status=AgentTaskStatus.RUNNING,
                current_step=step_count,
                current_task_id=ready.task_id,
                plan=plan,
                tool_calls=tool_calls,
                elapsed_ms=_elapsed_ms(),
            )
            self.checkpoint_store.save_task_result(
                run_id, task_id=ready.task_id, status=AgentTaskStatus.RUNNING, attempt=ready.retry_count + 1
            )
            if progress_cb:
                progress_cb(f"[step {step_count}] Running {ready.task_id}: {ready.required_tool}")

            ctx = ToolContext(
                project_root=root,
                memory_manager=self.memory_manager,
                checkpoint_store=self.checkpoint_store,
                rollback_manager=self.rollback_manager,
                index_store=self.index_store,
                run_id=run_id,
                task_id=ready.task_id,
                embedding_provider=embedding_provider,
                approve_token=approve_token,
                cancel_event=cancel_event,
                limits=self.limits,
            )
            t0 = time.monotonic()
            try:
                result = self.registry.execute(ready.required_tool, ready.args, ctx)
            except Exception as exc:
                dur = (time.monotonic() - t0) * 1000.0
                err_msg = f"{type(exc).__name__}: {exc}"[:400]
                ready.error_summary = err_msg
                ready.retry_count += 1
                if ready.mutating:
                    ready.status = AgentTaskStatus.REQUIRES_RECONCILIATION
                    last_error = err_msg
                    self.checkpoint_store.save_task_result(
                        run_id, task_id=ready.task_id, status=ready.status, attempt=ready.retry_count,
                        error_summary=err_msg, duration_ms=dur,
                    )
                    self.checkpoint_store.append_ledger(
                        run_id, task_id=ready.task_id, event_type="task_exception", tool_name=ready.required_tool,
                        status=ready.status.value, summary=err_msg, duration_ms=dur,
                    )
                    final_status = AgentTaskStatus.REQUIRES_RECONCILIATION
                    break
                result = None
                last_error = err_msg
                self.checkpoint_store.append_ledger(
                    run_id, task_id=ready.task_id, event_type="task_failed", tool_name=ready.required_tool,
                    status="failed", summary=err_msg, duration_ms=dur,
                )
            else:
                dur = (time.monotonic() - t0) * 1000.0
                if result.cancelled:
                    ready.status = AgentTaskStatus.CANCELLED
                    ready.error_summary = result.summary
                    last_error = result.summary
                    self.checkpoint_store.save_task_result(
                        run_id, task_id=ready.task_id, status=ready.status, attempt=ready.retry_count + 1,
                        error_summary=result.summary, duration_ms=dur,
                    )
                    self.checkpoint_store.append_ledger(
                        run_id, task_id=ready.task_id, event_type="task_cancelled", tool_name=ready.required_tool,
                        status="cancelled", summary=result.summary, duration_ms=dur,
                    )
                    final_status = AgentTaskStatus.CANCELLED
                    break
                if result.ok:
                    ready.status = AgentTaskStatus.COMPLETED
                    ready.result_summary = result.summary[: self.limits.max_stored_result_chars]
                    ready.mutated_state = result.mutated_state
                    ready.rollback_id = result.rollback_id
                    ready.error_summary = ""
                    self.checkpoint_store.save_task_result(
                        run_id, task_id=ready.task_id, status=ready.status, attempt=ready.retry_count + 1,
                        result_summary=ready.result_summary, mutated_state=ready.mutated_state,
                        rollback_id=ready.rollback_id, duration_ms=dur,
                    )
                    self.checkpoint_store.append_ledger(
                        run_id, task_id=ready.task_id, event_type="task_completed", tool_name=ready.required_tool,
                        status="completed", summary=ready.result_summary[:400], duration_ms=dur,
                    )
                    if progress_cb:
                        progress_cb(f"[step {step_count}] Completed {ready.task_id}")
                    self.checkpoint_store.update_run(
                        run_id, plan=plan, current_step=step_count, tool_calls=tool_calls, elapsed_ms=_elapsed_ms()
                    )
                    continue

                # Non-cancelled failure
                ready.retry_count += 1
                ready.error_summary = result.summary[:400]
                last_error = ready.error_summary
                self.checkpoint_store.append_ledger(
                    run_id, task_id=ready.task_id, event_type="task_failed", tool_name=ready.required_tool,
                    status="failed", summary=last_error, duration_ms=dur,
                )

            # Retry policy (idempotent read-only tasks only).
            if ready.idempotent and not ready.mutating and ready.retry_count <= ready.max_retries:
                ready.status = AgentTaskStatus.PLANNED
                self.checkpoint_store.save_task_result(
                    run_id, task_id=ready.task_id, status=ready.status, attempt=ready.retry_count,
                    error_summary=last_error,
                )
                self.checkpoint_store.append_ledger(
                    run_id, task_id=ready.task_id, event_type="retry_scheduled", tool_name=ready.required_tool,
                    status="planned", summary=f"Retry {ready.retry_count}/{ready.max_retries}.",
                )
                continue

            # Exhausted retries -> attempt bounded dynamic replanning.
            ready.status = AgentTaskStatus.FAILED
            self.checkpoint_store.save_task_result(
                run_id, task_id=ready.task_id, status=ready.status, attempt=ready.retry_count,
                error_summary=last_error,
            )
            if planning_iterations >= self.limits.max_planning_iterations:
                final_status = AgentTaskStatus.FAILED
                break

            try:
                revised, needs_renewed_approval = replan(
                    plan,
                    ready,
                    last_error,
                    registry=self.registry,
                    planner=self.planner,
                    limits=self.limits,
                )
            except (AIError, AgentValidationError, AgentSecurityError) as exc:
                last_error = f"Replanning failed: {exc}"[:400]
                self.checkpoint_store.append_ledger(
                    run_id, task_id=ready.task_id, event_type="replan_failed", status="failed", summary=last_error
                )
                final_status = AgentTaskStatus.FAILED
                break

            planning_iterations = revised.planning_iteration
            self.checkpoint_store.append_ledger(
                run_id, task_id=ready.task_id, event_type="plan_revised",
                status="awaiting_approval" if needs_renewed_approval else "running",
                summary=f"Revised plan iteration {planning_iterations} ({len(revised.tasks)} tasks).",
            )
            if needs_renewed_approval:
                rev_preview = format_plan_preview(revised, self.limits)
                if approve_plan is None or not approve_plan(revised, rev_preview):
                    plan = revised
                    final_status = AgentTaskStatus.CANCELLED
                    last_error = "Revised plan was rejected."
                    break
            plan = revised
            self.checkpoint_store.update_run(
                run_id, plan=plan, planning_iterations=planning_iterations, elapsed_ms=_elapsed_ms()
            )

        self.checkpoint_store.update_run(
            run_id,
            status=final_status,
            current_step=step_count,
            current_task_id="",
            plan=plan,
            planning_iterations=planning_iterations,
            tool_calls=tool_calls,
            elapsed_ms=_elapsed_ms(),
            last_error=last_error,
        )
        if self.memory_manager.is_enabled():
            try:
                self.memory_manager.add_project_memory(
                    root,
                    "task",
                    run.goal[:160],
                    f"Agent run {run_id} ({final_status.value}): {step_count} steps, {tool_calls} tool calls.",
                    outcome=final_status.value,
                )
            except Exception:
                pass
        return self.checkpoint_store.get_run(run_id)  # type: ignore[return-value]

    def cancel_run(self, run_id: str) -> bool:
        run = self.checkpoint_store.get_run(run_id)
        if run is None or run.status in {AgentTaskStatus.COMPLETED, AgentTaskStatus.CANCELLED}:
            return False
        self.checkpoint_store.update_run(run_id, status=AgentTaskStatus.CANCELLED, last_error="Cancelled by user.")
        self.checkpoint_store.append_ledger(run_id, event_type="cancelled", status="cancelled", summary="Run cancelled by user.")
        return True

    def list_runs(self, project_root: str | Path | None = None, *, limit: int = 20) -> list[AgentRunRecord]:
        project_id = None
        if project_root is not None:
            proj = self.memory_manager.store.get_project_by_root(project_root)
            if proj is None:
                return []
            project_id = proj.id
        return self.checkpoint_store.list_runs(project_id=project_id, limit=limit)

    def get_run_status(self, run_id: str) -> tuple[AgentRunRecord | None, list[LedgerEntry]]:
        run = self.checkpoint_store.get_run(run_id)
        if run is None:
            return None, []
        return run, self.checkpoint_store.get_ledger(run_id, limit=50)

    def rollback(
        self,
        rollback_id: str,
        project_root: str | Path,
        *,
        approve: Callable[[str], bool] | None = None,
    ) -> RollbackResult:
        record = self.checkpoint_store.get_rollback(rollback_id)
        if record is None:
            return RollbackResult(False, f"Rollback record {rollback_id!r} was not found.")
        run = self.checkpoint_store.get_run(record.run_id)
        root = Path(project_root).resolve(strict=True)
        if run is not None and Path(run.project_root).resolve(strict=True) != root:
            return RollbackResult(False, "Rollback target project root does not match the recorded run's project root.")
        return self.rollback_manager.execute_rollback(rollback_id, root, approve=approve)

"""Controlled Phase 5 software engineering workflow orchestrator built atop Phases 1-4."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from agent.checkpoint_store import AgentCheckpointStore
from agent.task_models import AgentTaskStatus, ExecutionPlan, RiskClass, TaskNode
from engineering.code_context import gather_engineering_context
from engineering.code_planner import (
    CallableEngineeringProvider,
    EngineeringProvider,
    create_coding_plan,
    format_coding_plan_preview,
)
from engineering.debug_engine import analyze_failure_output, build_debug_patch_instructions
from engineering.models import (
    CodeTaskRecord,
    CodeTaskStatus,
    DebugHypothesis,
    EngineeringLimits,
    PatchApplyResult,
    PatchStatus,
    StoredPatchRecord,
    TestRunRecord,
)
from engineering.patch_engine import (
    TokenApprovalFn,
    apply_patch,
    format_patch_preview,
    generate_patch_proposal,
    reconcile_patch_state,
    rollback_patch,
    validate_patch,
)
from engineering.store import EngineeringStore
from engineering.test_runner import detect_validation_commands, run_validation_command
from intelligence.embeddings import EmbeddingProvider
from intelligence.project_index import ProjectIndexStore
from memory.manager import MemoryManager


PlanConfirmFn = Callable[[dict[str, Any], str], bool]


class EngineeringWorkflowOrchestrator:
    """Coordinates understand -> plan -> patch -> diff -> approve -> apply -> test -> debug."""

    def __init__(
        self,
        memory_manager: MemoryManager,
        *,
        provider: EngineeringProvider | None = None,
        limits: EngineeringLimits | None = None,
        eng_store: EngineeringStore | None = None,
        checkpoint_store: AgentCheckpointStore | None = None,
    ) -> None:
        self.memory_manager = memory_manager
        self.limits = limits or EngineeringLimits()
        self.eng_store = eng_store or EngineeringStore(memory_manager.store)
        self.checkpoint_store = checkpoint_store or AgentCheckpointStore(memory_manager.store)
        self.index_store = ProjectIndexStore(memory_manager.store)
        if provider is None:
            from core.ai_engine import local_agent_reasoning

            self.provider: EngineeringProvider = CallableEngineeringProvider(local_agent_reasoning, is_cloud=False)
        else:
            self.provider = provider

    def _check_cloud_consent(
        self,
        context: dict[str, Any],
        approve_token: TokenApprovalFn | None,
    ) -> bool:
        if not getattr(self.provider, "is_cloud", False):
            return True
        file_list = "\n".join(
            f"- {exc['path']} ({exc['size_bytes']} bytes, redacted={exc['redaction_count']})"
            for exc in context["excerpts"]
        )
        preview = (
            f"Cloud coding request will transmit {len(context['excerpts'])} redacted file excerpt(s) "
            f"({context['total_chars']} chars, {context['total_redactions']} secret-like pattern(s) redacted):\n"
            f"{file_list or '(none)'}"
        )
        return approve_token is not None and approve_token("SEND", preview)

    def _create_phase4_run_link(
        self,
        goal: str,
        project_id: str,
        root: Path,
        coding_plan: dict[str, Any],
    ) -> str:
        tasks = [
            TaskNode(
                task_id=step["step_id"],
                description=step["description"],
                purpose=f"Phase 5 {step['kind']} step",
                required_tool="project_index" if step["kind"] == "analyze" else "project_architecture",
                dependencies=tuple(step["dependencies"]),
                risk_class=RiskClass.MEDIUM if step["kind"] == "patch" else RiskClass.LOW,
                required_permission="APPLY PATCH" if step["kind"] == "patch" else ("RUN TESTS" if step["kind"] == "test" else "none"),
                mutating=step["kind"] == "patch",
                idempotent=step["kind"] != "patch",
            )
            for step in coding_plan["steps"]
        ]
        exec_plan = ExecutionPlan(
            goal=goal,
            objective=coding_plan["objective"],
            project_id=project_id,
            project_root=str(root),
            tasks=tasks,
            risk_summary="Phase 5 engineering plan (each patch and test run requires separate typed approval).",
        )
        run = self.checkpoint_store.create_run(
            goal=goal,
            project_id=project_id,
            project_root=str(root),
            plan=exec_plan,
            status=AgentTaskStatus.AWAITING_APPROVAL,
        )
        self.checkpoint_store.append_ledger(
            run.run_id,
            event_type="code_plan_created",
            status=AgentTaskStatus.AWAITING_APPROVAL.value,
            summary=f"Created engineering plan with {len(coding_plan['steps'])} step(s).",
        )
        return run.run_id

    def plan_task(
        self,
        goal: str,
        project_root: str | Path,
        *,
        approve_token: TokenApprovalFn | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        explicit_files: list[str] | None = None,
    ) -> tuple[CodeTaskRecord | None, str]:
        root = Path(project_root).resolve(strict=True)
        context = gather_engineering_context(
            goal,
            root,
            memory_manager=self.memory_manager,
            index_store=self.index_store,
            embedding_provider=embedding_provider,
            limits=self.limits,
            explicit_files=explicit_files,
        )
        if not self._check_cloud_consent(context, approve_token):
            return None, "Cloud planning cancelled. Nothing was sent."

        coding_plan = create_coding_plan(goal, context, self.provider)
        run_id = self._create_phase4_run_link(goal, context["project_id"], root, coding_plan)
        summary = (
            f"Files: {len(context['excerpts'])}, chars: {context['total_chars']}, "
            f"redactions: {context['total_redactions']}, tests: {', '.join(context['related_tests'][:5]) or 'none'}"
        )
        task = self.eng_store.create_task(
            goal=goal,
            project_id=context["project_id"],
            project_root=str(root),
            plan=coding_plan,
            context_summary=summary,
            run_id=run_id,
            status=CodeTaskStatus.AWAITING_APPROVAL,
            max_debug_iterations=self.limits.max_debug_iterations,
        )
        return task, format_coding_plan_preview(coding_plan)

    def propose_patch(
        self,
        task_id: str,
        *,
        approve_token: TokenApprovalFn | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        extra_instructions: str = "",
        explicit_files: list[str] | None = None,
    ) -> tuple[StoredPatchRecord | None, str]:
        task = self.eng_store.get_task(task_id)
        if task is None:
            raise ValueError(f"Code task {task_id!r} was not found.")
        root = Path(task.project_root).resolve(strict=True)
        files_hint = explicit_files or list(task.plan.get("affected_files") or ())
        context = gather_engineering_context(
            task.goal,
            root,
            memory_manager=self.memory_manager,
            index_store=self.index_store,
            embedding_provider=embedding_provider,
            limits=self.limits,
            explicit_files=files_hint or None,
        )
        if not self._check_cloud_consent(context, approve_token):
            return None, "Cloud patch generation cancelled. Nothing was sent."

        existing = self.eng_store.list_patches(task_id)
        revision = (existing[-1].revision + 1) if existing else 1
        proposal = generate_patch_proposal(
            task.goal,
            context,
            self.provider,
            task_id=task_id,
            revision=revision,
            limits=self.limits,
            extra_instructions=extra_instructions,
        )
        validated = validate_patch(proposal, root, limits=self.limits)
        stored = self.eng_store.save_patch(
            proposal=validated.proposal,
            status=PatchStatus.VALIDATED,
            diff_text=validated.full_diff,
            before_hashes=validated.before_hashes,
            after_hashes={},
            approval_digest=validated.approval_digest,
            staged_warning=bool(validated.staged_files),
            reversible=validated.reversible,
            limitation_note=validated.limitation_note,
        )
        if task.run_id:
            self.checkpoint_store.append_ledger(
                task.run_id,
                task_id=task_id,
                event_type="patch_proposed",
                tool_name="generate_patch",
                status="validated",
                summary=f"Proposed {stored.patch_id} rev={revision} (+{validated.added_lines}/-{validated.removed_lines}).",
            )
        return stored, format_patch_preview(validated)

    def apply_task_patch(
        self,
        task_id: str,
        *,
        patch_id: str | None = None,
        approve_token: TokenApprovalFn | None = None,
    ) -> PatchApplyResult:
        task = self.eng_store.get_task(task_id)
        if task is None:
            raise ValueError(f"Code task {task_id!r} was not found.")
        stored = self.eng_store.get_patch(patch_id) if patch_id else self.eng_store.get_latest_patch(task_id)
        if stored is None:
            raise ValueError(f"No patch proposal found for task {task_id!r}.")
        root = Path(task.project_root).resolve(strict=True)
        # Re-validate from stored proposal immediately before applying.
        validated = validate_patch(stored.proposal, root, limits=self.limits)
        result = apply_patch(
            validated,
            root,
            self.eng_store,
            approve_token=approve_token,
            checkpoint_store=self.checkpoint_store,
            run_id=task.run_id or "",
            limits=self.limits,
        )
        if result.ok:
            # Patch applied != verified complete!
            self.eng_store.update_task(task_id, status=CodeTaskStatus.PATCHED_UNVERIFIED)
        elif result.status is PatchStatus.REQUIRES_RECONCILIATION:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.REQUIRES_RECONCILIATION, last_error=result.message)
        elif result.cancelled:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.CANCELLED)
        else:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.FAILED, last_error=result.message)
        return result

    def run_task_tests(
        self,
        task_id: str,
        *,
        command_id: str | None = None,
        approve_token: TokenApprovalFn | None = None,
        timeout_seconds: float | None = None,
    ) -> TestRunRecord:
        task = self.eng_store.get_task(task_id)
        if task is None:
            raise ValueError(f"Code task {task_id!r} was not found.")
        root = Path(task.project_root).resolve(strict=True)
        available = detect_validation_commands(root)
        if not available:
            raise ValueError("No supported validation tools were detected for this project.")
        selected = None
        if command_id:
            selected = next((c for c in available if c.command_id == command_id), None)
            if selected is None:
                raise ValueError(f"Validation command {command_id!r} is not available for this project.")
        else:
            selected = next((c for c in available if c.command_id == "python_unittest"), available[0])

        latest_patch = self.eng_store.get_latest_patch(task_id)
        self.eng_store.update_task(task_id, status=CodeTaskStatus.TESTING)
        rec = run_validation_command(
            selected,
            root,
            self.eng_store,
            task_id=task_id,
            patch_id=latest_patch.patch_id if latest_patch else "",
            approve_token=approve_token,
            timeout_seconds=timeout_seconds,
            limits=self.limits,
        )
        if task.run_id:
            self.checkpoint_store.append_ledger(
                task.run_id,
                task_id=task_id,
                event_type="test_executed",
                tool_name=rec.command_id,
                status="cancelled" if rec.cancelled else ("passed" if rec.exit_code == 0 else "failed"),
                summary=f"{rec.command_id} exit={rec.exit_code} passed={rec.passed_count} failed={rec.failed_count} ({rec.duration_ms:.1f} ms)",
                duration_ms=rec.duration_ms,
            )
        if rec.cancelled:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.PATCHED_UNVERIFIED)
        elif rec.exit_code == 0 and not rec.timed_out:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.COMPLETED_VERIFIED, last_error="")
            if task.run_id:
                self.checkpoint_store.update_run(task.run_id, status=AgentTaskStatus.COMPLETED)
        else:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.FAILED_TESTS, last_error=rec.output_summary[:400])
        return rec

    def debug_task(
        self,
        task_id: str,
        *,
        approve_token: TokenApprovalFn | None = None,
        embedding_provider: EmbeddingProvider | None = None,
    ) -> tuple[DebugHypothesis, StoredPatchRecord | None, str]:
        task = self.eng_store.get_task(task_id)
        if task is None:
            raise ValueError(f"Code task {task_id!r} was not found.")
        if task.debug_iterations >= task.max_debug_iterations:
            raise ValueError(
                f"Task {task_id} reached max_debug_iterations={task.max_debug_iterations}. Stopping debugging loop."
            )
        runs = self.eng_store.list_test_runs(task_id)
        evidence = runs[-1].output_summary if runs else task.last_error
        hypothesis = analyze_failure_output(evidence, task.project_root)
        next_iter = task.debug_iterations + 1
        self.eng_store.update_task(task_id, debug_iterations=next_iter)
        instructions = build_debug_patch_instructions(hypothesis, next_iter, task.max_debug_iterations)
        files = [loc.split(":", 1)[0] for loc in hypothesis.locations]
        patch, preview = self.propose_patch(
            task_id,
            approve_token=approve_token,
            embedding_provider=embedding_provider,
            extra_instructions=instructions,
            explicit_files=files or None,
        )
        return hypothesis, patch, preview

    def run_workflow(
        self,
        goal: str,
        project_root: str | Path,
        *,
        approve_plan: PlanConfirmFn | None = None,
        approve_token: TokenApprovalFn | None = None,
        command_id: str | None = None,
        embedding_provider: EmbeddingProvider | None = None,
    ) -> dict[str, Any]:
        """Run the full controlled workflow with independent approval at every boundary."""
        task, plan_preview = self.plan_task(goal, project_root, approve_token=approve_token, embedding_provider=embedding_provider)
        if task is None:
            return {"status": "cancelled", "message": plan_preview}
        if approve_plan is None or not approve_plan(task.plan, plan_preview):
            self.eng_store.update_task(task.id, status=CodeTaskStatus.CANCELLED)
            if task.run_id:
                self.checkpoint_store.update_run(task.run_id, status=AgentTaskStatus.CANCELLED)
            return {"status": "cancelled", "task_id": task.id, "message": "Coding plan rejected. No patches proposed or applied."}

        patch, _patch_preview = self.propose_patch(task.id, approve_token=approve_token, embedding_provider=embedding_provider)
        if patch is None:
            self.eng_store.update_task(task.id, status=CodeTaskStatus.CANCELLED)
            return {"status": "cancelled", "task_id": task.id, "message": "Patch proposal cancelled."}

        apply_res = self.apply_task_patch(task.id, patch_id=patch.patch_id, approve_token=approve_token)
        if not apply_res.ok:
            return {"status": apply_res.status.value, "task_id": task.id, "patch_id": patch.patch_id, "message": apply_res.message}

        test_rec = self.run_task_tests(task.id, command_id=command_id, approve_token=approve_token)
        last_patch_id = patch.patch_id
        # Bounded iterative debugging loop (every corrective patch & test run gets fresh approval).
        while test_rec.exit_code != 0 and not test_rec.cancelled:
            refreshed = self.eng_store.get_task(task.id)
            if refreshed is None or refreshed.debug_iterations >= refreshed.max_debug_iterations:
                break
            _hyp, fix_patch, _fix_prev = self.debug_task(task.id, approve_token=approve_token, embedding_provider=embedding_provider)
            if fix_patch is None:
                break
            fix_apply = self.apply_task_patch(task.id, patch_id=fix_patch.patch_id, approve_token=approve_token)
            if not fix_apply.ok:
                break
            last_patch_id = fix_patch.patch_id
            test_rec = self.run_task_tests(task.id, command_id=command_id, approve_token=approve_token)

        final_task = self.eng_store.get_task(task.id)
        if final_task and self.memory_manager.is_enabled():
            try:
                self.memory_manager.add_project_memory(
                    project_root,
                    "outcome",
                    f"Code task: {goal[:120]}",
                    f"Task {final_task.id} status={final_task.status.value} patch={last_patch_id} debug_iters={final_task.debug_iterations}",
                    outcome=final_task.status.value,
                )
            except Exception:
                pass
        return {
            "status": final_task.status.value if final_task else "unknown",
            "task_id": task.id,
            "patch_id": last_patch_id,
            "test_exit_code": test_rec.exit_code,
            "debug_iterations": final_task.debug_iterations if final_task else 0,
        }

    def rollback(
        self,
        identifier: str,
        project_root: str | Path,
        *,
        approve_token: TokenApprovalFn | None = None,
    ) -> PatchApplyResult:
        """Accept either a patch_id or a task_id (rolls back the latest applied patch)."""
        patch = self.eng_store.get_patch(identifier)
        if patch is None:
            patches = [p for p in self.eng_store.list_patches(identifier) if p.status is PatchStatus.APPLIED]
            patch = patches[-1] if patches else None
        if patch is None:
            return PatchApplyResult(False, identifier, PatchStatus.FAILED, f"No applied patch found for {identifier!r}.")
        task = self.eng_store.get_task(patch.task_id)
        root = Path(project_root).resolve(strict=True)
        if task is not None and Path(task.project_root).resolve(strict=True) != root:
            return PatchApplyResult(False, patch.patch_id, PatchStatus.FAILED, "Rollback project root does not match task project root.")
        return rollback_patch(
            patch.patch_id,
            root,
            self.eng_store,
            approve_token=approve_token,
            checkpoint_store=self.checkpoint_store,
            run_id=task.run_id if task and task.run_id else "",
        )

    def reconcile_task(self, task_id: str) -> dict[str, Any]:
        task = self.eng_store.get_task(task_id)
        if task is None:
            return {"found": False, "state": "unknown"}
        latest = self.eng_store.get_latest_patch(task_id)
        if latest is None:
            return {"found": True, "task_id": task_id, "state": "no_patches"}
        res = reconcile_patch_state(latest.patch_id, task.project_root, self.eng_store)
        if res["state"] in {"independently_modified", "partially_applied"}:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.REQUIRES_RECONCILIATION)
        elif res["state"] == "applied" and task.status is CodeTaskStatus.REQUIRES_RECONCILIATION:
            self.eng_store.update_task(task_id, status=CodeTaskStatus.PATCHED_UNVERIFIED)
        return res

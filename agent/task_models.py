"""Typed models, states, limits, and exceptions for Phase 4 advanced agentic execution."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class AgentError(RuntimeError):
    """Base error for advanced agent planning and execution."""


class AgentValidationError(AgentError):
    """Raised when a goal plan, tool call, dependency graph, or checkpoint fails validation."""


class AgentSecurityError(AgentError):
    """Raised when an operation violates permission, path, or approval boundaries."""


class AgentLimitError(AgentError):
    """Raised when an execution budget or loop-prevention limit is reached."""


class AgentTaskStatus(str, Enum):
    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"
    REQUIRES_RECONCILIATION = "requires_reconciliation"


class RiskClass(str, Enum):
    READ_ONLY = "read_only"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


TERMINAL_STATUSES = frozenset({
    AgentTaskStatus.COMPLETED,
    AgentTaskStatus.FAILED,
    AgentTaskStatus.CANCELLED,
})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def strict_json_loads(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys."""
    if not isinstance(raw, str) or "\x00" in raw:
        raise AgentValidationError("JSON payload must be a valid string without NUL bytes.")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise AgentValidationError(f"Duplicate JSON key {key!r} is not allowed.")
            obj[key] = value
        return obj

    try:
        return json.loads(raw, object_pairs_hook=_no_dups)
    except json.JSONDecodeError as exc:
        raise AgentValidationError(f"Malformed JSON payload: {exc.msg}.") from exc


@dataclass(frozen=True)
class AgentLimits:
    max_planning_iterations: int = 3
    max_tasks_per_plan: int = 12
    max_execution_steps: int = 20
    max_retries_per_task: int = 2
    max_tool_calls: int = 24
    max_wall_clock_seconds: float = 120.0
    max_tool_output_chars: int = 8_000
    max_stored_result_chars: int = 4_000
    max_repeated_actions: int = 3
    max_snapshot_bytes: int = 10 * 1024 * 1024


@dataclass
class TaskNode:
    task_id: str
    description: str
    purpose: str
    required_tool: str
    args: dict[str, Any] = field(default_factory=dict)
    dependencies: tuple[str, ...] = ()
    expected_result: str = ""
    parent_task_id: str = ""
    risk_class: RiskClass = RiskClass.READ_ONLY
    required_permission: str = "none"
    mutating: bool = False
    idempotent: bool = True
    timeout_seconds: float = 30.0
    max_retries: int = 1
    retry_count: int = 0
    status: AgentTaskStatus = AgentTaskStatus.PLANNED
    result_summary: str = ""
    error_summary: str = ""
    mutated_state: bool = False
    rollback_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "parent_task_id": self.parent_task_id,
            "description": self.description,
            "purpose": self.purpose,
            "required_tool": self.required_tool,
            "args": dict(self.args),
            "dependencies": list(self.dependencies),
            "expected_result": self.expected_result,
            "risk_class": self.risk_class.value,
            "required_permission": self.required_permission,
            "mutating": self.mutating,
            "idempotent": self.idempotent,
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "retry_count": self.retry_count,
            "status": self.status.value,
            "result_summary": self.result_summary,
            "error_summary": self.error_summary,
            "mutated_state": self.mutated_state,
            "rollback_id": self.rollback_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TaskNode":
        if not isinstance(data, dict):
            raise AgentValidationError("Task entry must be a JSON object.")
        return cls(
            task_id=str(data["task_id"]),
            parent_task_id=str(data.get("parent_task_id", "")),
            description=str(data.get("description", "")),
            purpose=str(data.get("purpose", "")),
            required_tool=str(data["required_tool"]),
            args=dict(data.get("args") or {}),
            dependencies=tuple(str(d) for d in (data.get("dependencies") or ())),
            expected_result=str(data.get("expected_result", "")),
            risk_class=RiskClass(str(data.get("risk_class", RiskClass.READ_ONLY.value))),
            required_permission=str(data.get("required_permission", "none")),
            mutating=bool(data.get("mutating", False)),
            idempotent=bool(data.get("idempotent", True)),
            timeout_seconds=float(data.get("timeout_seconds", 30.0)),
            max_retries=int(data.get("max_retries", 1)),
            retry_count=int(data.get("retry_count", 0)),
            status=AgentTaskStatus(str(data.get("status", AgentTaskStatus.PLANNED.value))),
            result_summary=str(data.get("result_summary", "")),
            error_summary=str(data.get("error_summary", "")),
            mutated_state=bool(data.get("mutated_state", False)),
            rollback_id=str(data.get("rollback_id", "")),
        )


@dataclass
class ExecutionPlan:
    goal: str
    objective: str
    project_id: str
    project_root: str
    tasks: list[TaskNode]
    planning_iteration: int = 1
    risk_summary: str = ""
    notes: tuple[str, ...] = ()
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "objective": self.objective,
            "project_id": self.project_id,
            "project_root": self.project_root,
            "planning_iteration": self.planning_iteration,
            "risk_summary": self.risk_summary,
            "notes": list(self.notes),
            "created_at": self.created_at,
            "tasks": [task.to_dict() for task in self.tasks],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ExecutionPlan":
        if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
            raise AgentValidationError("Checkpoint plan must be a JSON object with a task list.")
        return cls(
            goal=str(data.get("goal", "")),
            objective=str(data.get("objective", "")),
            project_id=str(data.get("project_id", "")),
            project_root=str(data.get("project_root", "")),
            planning_iteration=int(data.get("planning_iteration", 1)),
            risk_summary=str(data.get("risk_summary", "")),
            notes=tuple(str(n) for n in (data.get("notes") or ())),
            created_at=str(data.get("created_at", utc_now_iso())),
            tasks=[TaskNode.from_dict(item) for item in data["tasks"]],
        )


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    truncated: bool = False
    mutated_state: bool = False
    rollback_id: str = ""
    error_code: str = ""
    cancelled: bool = False


@dataclass(frozen=True)
class LedgerEntry:
    id: int
    run_id: str
    task_id: str
    event_type: str
    tool_name: str
    status: str
    summary: str
    duration_ms: float
    created_at: str


@dataclass(frozen=True)
class RollbackRecord:
    id: str
    run_id: str
    task_id: str
    action_type: str
    target_paths: tuple[str, ...]
    snapshot_dir: str
    before_state: dict[str, Any]
    after_state: dict[str, Any]
    reversible: bool
    limitation_note: str
    status: str
    created_at: str


@dataclass(frozen=True)
class AgentRunRecord:
    run_id: str
    goal: str
    project_id: str | None
    project_root: str
    status: AgentTaskStatus
    current_step: int
    current_task_id: str
    plan: ExecutionPlan
    approval_state: dict[str, Any]
    planning_iterations: int
    tool_calls: int
    elapsed_ms: float
    last_error: str
    created_at: str
    updated_at: str

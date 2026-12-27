"""Typed models, statuses, limits, and exceptions for Phase 5 software engineering."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EngineeringError(RuntimeError):
    """Base error for Phase 5 autonomous software engineering operations."""


class PatchValidationError(EngineeringError):
    """Raised when a patch proposal fails structure, hash, size, or policy validation."""


class PatchSecurityError(EngineeringError):
    """Raised when a patch violates filesystem, path, credential, or approval boundaries."""


class PatchConflictError(EngineeringError):
    """Raised when target file content changed unexpectedly or conflicts with restoration."""


class TestExecutionError(EngineeringError):
    """Raised when a validation command is disallowed, unavailable, or fails to start."""


class PatchOpType(str, Enum):
    CREATE_FILE = "create_file"
    MODIFY_FILE = "modify_file"
    DELETE_FILE = "delete_file"


class PatchStatus(str, Enum):
    PROPOSED = "proposed"
    VALIDATED = "validated"
    APPLYING = "applying"
    APPLIED = "applied"
    REJECTED = "rejected"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    REQUIRES_RECONCILIATION = "requires_reconciliation"


class PatchOperationState(str, Enum):
    PREPARED = "prepared"
    APPLYING = "applying"
    APPLIED = "applied"
    FAILED = "failed"
    REQUIRES_RECONCILIATION = "requires_reconciliation"
    ROLLED_BACK = "rolled_back"


class CodeTaskStatus(str, Enum):
    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    PATCHED_UNVERIFIED = "patched_unverified"
    TESTING = "testing"
    COMPLETED_VERIFIED = "completed_verified"
    FAILED_TESTS = "failed_tests"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REQUIRES_RECONCILIATION = "requires_reconciliation"


@dataclass(frozen=True)
class EngineeringLimits:
    max_patch_files: int = 10
    max_file_bytes: int = 256 * 1024
    max_patch_total_bytes: int = 512 * 1024
    max_diff_chars: int = 64_000
    max_snapshot_bytes: int = 10 * 1024 * 1024
    max_debug_iterations: int = 3
    max_test_timeout_seconds: float = 60.0
    max_test_output_chars: int = 16_000
    max_context_files: int = 12
    max_context_chars: int = 24_000


@dataclass(frozen=True)
class PatchOperation:
    op: PatchOpType
    rel_path: str
    description: str
    expected_sha256: str = ""
    content: str = ""
    risk_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": self.op.value,
            "path": self.rel_path,
            "description": self.description,
            "expected_sha256": self.expected_sha256,
            "content": self.content,
            "risk_note": self.risk_note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PatchOperation":
        return cls(
            op=PatchOpType(str(data["op"])),
            rel_path=str(data["path"]),
            description=str(data.get("description", "")),
            expected_sha256=str(data.get("expected_sha256", "")),
            content=str(data.get("content", "")),
            risk_note=str(data.get("risk_note", "")),
        )


@dataclass(frozen=True)
class PatchProposal:
    patch_id: str
    task_id: str
    revision: int
    description: str
    rationale: str
    operations: tuple[PatchOperation, ...]
    related_tests: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "patch_id": self.patch_id,
            "task_id": self.task_id,
            "revision": self.revision,
            "description": self.description,
            "rationale": self.rationale,
            "related_tests": list(self.related_tests),
            "operations": [op.to_dict() for op in self.operations],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PatchProposal":
        return cls(
            patch_id=str(data["patch_id"]),
            task_id=str(data["task_id"]),
            revision=int(data.get("revision", 1)),
            description=str(data.get("description", "")),
            rationale=str(data.get("rationale", "")),
            related_tests=tuple(str(t) for t in (data.get("related_tests") or ())),
            operations=tuple(PatchOperation.from_dict(item) for item in (data.get("operations") or ())),
        )


@dataclass(frozen=True)
class ValidatedPatch:
    proposal: PatchProposal
    project_root: str
    full_diff: str
    added_lines: int
    removed_lines: int
    before_hashes: dict[str, str]
    encodings: dict[str, str]
    line_endings: dict[str, str]
    staged_files: tuple[str, ...]
    manifest_files: tuple[str, ...]
    risks: tuple[str, ...]
    approval_digest: str
    reversible: bool = True
    limitation_note: str = ""

    @property
    def has_deletions(self) -> bool:
        return any(op.op is PatchOpType.DELETE_FILE for op in self.proposal.operations)


@dataclass(frozen=True)
class PatchApplyResult:
    ok: bool
    patch_id: str
    status: PatchStatus
    message: str
    before_hashes: dict[str, str] = field(default_factory=dict)
    after_hashes: dict[str, str] = field(default_factory=dict)
    applied_paths: tuple[str, ...] = ()
    cancelled: bool = False


@dataclass(frozen=True)
class PatchOperationIntent:
    op_id: str
    patch_id: str
    task_id: str
    op_index: int
    op_type: PatchOpType
    rel_path: str
    before_hash: str
    expected_after_hash: str
    actual_after_hash: str
    encoding: str
    line_ending: str
    snapshot_ref: str
    op_state: PatchOperationState
    updated_at: str


@dataclass(frozen=True)
class StoredPatchRecord:
    patch_id: str
    task_id: str
    revision: int
    description: str
    rationale: str
    status: PatchStatus
    proposal: PatchProposal
    diff_text: str
    before_hashes: dict[str, str]
    after_hashes: dict[str, str]
    snapshot_dir: str
    approval_digest: str
    approval_used: bool
    rollback_status: str
    staged_warning: bool
    reversible: bool
    limitation_note: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class CodeTaskRecord:
    id: str
    run_id: str | None
    project_id: str | None
    project_root: str
    goal: str
    status: CodeTaskStatus
    plan: dict[str, Any]
    context_summary: str
    debug_iterations: int
    max_debug_iterations: int
    last_error: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class ValidationCommand:
    command_id: str
    label: str
    executable: str
    args: tuple[str, ...]
    language: str
    executes_project_code: bool
    description: str


@dataclass(frozen=True)
class TestRunRecord:
    id: int
    task_id: str
    patch_id: str
    command_id: str
    project_root: str
    argv: tuple[str, ...]
    started_at: str
    ended_at: str
    duration_ms: float
    exit_code: int
    passed_count: int | None
    failed_count: int | None
    skipped_count: int | None
    timed_out: bool
    cancelled: bool
    output_summary: str
    created_at: str


@dataclass(frozen=True)
class DebugHypothesis:
    category: str  # implementation | test_configuration | environment | external_dependency
    summary: str
    locations: tuple[str, ...]
    exception_type: str = ""
    exception_message: str = ""
    evidence: str = ""

"""Structured tool registry and independent permission layer for Phase 4 agent execution."""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from agent.agent_brain import organize_project
from agent.checkpoint_store import AgentCheckpointStore
from agent.cleanup_agent import execute_cleanup, plan_cleanup
from agent.dependency_agent import check_dependencies
from agent.disk_scanner import scan_disk_detailed
from agent.git_agent import _git, commit_changes, get_git_status, init_git
from agent.project_analyzer import collect_project_excerpts, collect_project_files, redact_secrets
from agent.rollback_manager import RollbackManager
from agent.task_models import (
    AgentLimits,
    AgentSecurityError,
    AgentValidationError,
    RiskClass,
    ToolResult,
)
from core.ai_engine import AIError, analyze_project, analyze_project_local
from core.process_runner import ProcessTimeoutError
from core.security_validator import is_credential_path, resolve_project_path
from intelligence.analysis import (
    analyze_dependencies,
    analyze_unused_code,
    build_architecture_summary,
    find_circular_dependencies,
)
from intelligence.embeddings import EmbeddingError, EmbeddingProvider
from intelligence.project_index import ProjectIndexStore, ProjectIndexer
from intelligence.semantic_search import SemanticSearchService
from intelligence.vector_store import SQLiteVectorStore
from memory.manager import MemoryManager


ApprovalPromptFn = Callable[[str, str], bool]  # (token, preview_message) -> bool
ToolHandler = Callable[[dict[str, Any], "ToolContext"], ToolResult]


@dataclass(frozen=True)
class ArgRule:
    expected_type: type
    required: bool = False
    max_length: int = 256
    min_value: int | float | None = None
    max_value: int | float | None = None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    category: str  # project_intel | memory | system | git
    input_schema: dict[str, ArgRule]
    output_schema: str
    required_permission: str  # none | LOCAL | SEND | DELETE | INIT GIT | REVIEWED COMMIT
    mutating: bool
    risk_class: RiskClass
    project_scoped: bool = True
    timeout_seconds: float = 30.0
    max_output_chars: int = 8_000
    cancellable: bool = True
    idempotent: bool = True
    handler: ToolHandler | None = field(default=None, repr=False, compare=False)


@dataclass
class ToolContext:
    project_root: Path
    memory_manager: MemoryManager
    checkpoint_store: AgentCheckpointStore
    rollback_manager: RollbackManager
    index_store: ProjectIndexStore
    run_id: str = ""
    task_id: str = ""
    embedding_provider: EmbeddingProvider | None = None
    approve_token: ApprovalPromptFn | None = None
    cancel_event: threading.Event | None = None
    limits: AgentLimits = field(default_factory=AgentLimits)
    download_store: Any | None = None
    download_manager: Any | None = None
    archive_extractor: Any | None = None
    package_manager: Any | None = None
    voice_controller: Any | None = None

    def is_cancelled(self) -> bool:
        return self.cancel_event is not None and self.cancel_event.is_set()

    def request_approval(self, token: str, preview: str) -> bool:
        if self.approve_token is None:
            return False
        return bool(self.approve_token(token, preview))


def _truncate_and_redact(text: str, max_chars: int) -> tuple[str, bool]:
    redacted, _ = redact_secrets(text)
    if len(redacted) > max_chars:
        return redacted[:max_chars] + "\n[TRUNCATED]", True
    return redacted, False


class ToolRegistry:
    """Central allowlist registry enforcing argument schemas and independent permissions."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if not spec.name or spec.handler is None:
            raise ValueError("ToolSpec must declare a name and handler.")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def specs(self) -> tuple[ToolSpec, ...]:
        return tuple(self._tools[name] for name in sorted(self._tools))

    def describe_for_prompt(self) -> str:
        lines: list[str] = []
        for spec in self.specs():
            args_desc = ", ".join(
                f"{k}:{r.expected_type.__name__}{'*' if r.required else ''}"
                for k, r in sorted(spec.input_schema.items())
            ) or "none"
            mut = "mutating" if spec.mutating else "read-only"
            lines.append(
                f"- {spec.name} [{spec.category}, {mut}, risk={spec.risk_class.value}, perm={spec.required_permission}] "
                f"args=({args_desc}): {spec.description}"
            )
        return "\n".join(lines)

    def validate_args(self, tool_name: str, args: Any) -> dict[str, Any]:
        spec = self._tools.get(tool_name)
        if spec is None:
            raise AgentValidationError(f"Unknown tool {tool_name!r}; only registered tools are allowed.")
        if not isinstance(args, dict):
            raise AgentValidationError(f"Tool {tool_name!r} arguments must be a JSON object.")
        unexpected = set(args) - set(spec.input_schema)
        if unexpected:
            raise AgentValidationError(
                f"Tool {tool_name!r} received unexpected argument(s): {', '.join(sorted(unexpected))}."
            )
        cleaned: dict[str, Any] = {}
        for key, rule in spec.input_schema.items():
            if key not in args:
                if rule.required:
                    raise AgentValidationError(f"Tool {tool_name!r} is missing required argument {key!r}.")
                continue
            value = args[key]
            # Reject booleans masquerading as ints/floats in Python.
            if rule.expected_type is int and isinstance(value, bool):
                raise AgentValidationError(f"Argument {key!r} for {tool_name!r} must be an integer.")
            if rule.expected_type is float:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise AgentValidationError(
                        f"Argument {key!r} for {tool_name!r} must be float."
                    )
                value = float(value)
                if not math.isfinite(value):
                    raise AgentValidationError(
                        f"Argument {key!r} for {tool_name!r} must be a finite number."
                    )
            elif not isinstance(value, rule.expected_type):
                raise AgentValidationError(
                    f"Argument {key!r} for {tool_name!r} must be {rule.expected_type.__name__}."
                )
            if isinstance(value, str):
                if "\x00" in value:
                    raise AgentSecurityError(f"Argument {key!r} for {tool_name!r} contains a NUL byte.")
                if len(value) > rule.max_length:
                    raise AgentValidationError(
                        f"Argument {key!r} for {tool_name!r} exceeds maximum length {rule.max_length}."
                    )
                cleaned[key] = value.strip()
            elif isinstance(value, (int, float)):
                if rule.min_value is not None and value < rule.min_value:
                    raise AgentValidationError(f"Argument {key!r} for {tool_name!r} is below minimum {rule.min_value}.")
                if rule.max_value is not None and value > rule.max_value:
                    raise AgentValidationError(f"Argument {key!r} for {tool_name!r} exceeds maximum {rule.max_value}.")
                cleaned[key] = value
            else:
                cleaned[key] = value
        return cleaned

    def execute(self, tool_name: str, args: Any, ctx: ToolContext) -> ToolResult:
        spec = self._tools.get(tool_name)
        if spec is None or spec.handler is None:
            raise AgentValidationError(f"Unknown tool {tool_name!r}; execution denied.")
        if ctx.is_cancelled():
            return ToolResult(False, "Cancelled before tool execution.", cancelled=True, error_code="cancelled")

        cleaned_args = self.validate_args(tool_name, args)
        if spec.project_scoped and not ctx.project_root.is_dir():
            raise AgentSecurityError("Authorized project root is not an existing directory.")

        # Independent permission check: mutating and external-data tools always call their
        # handler with ctx.approve_token so exact previews are verified at execution time.
        if spec.mutating and ctx.approve_token is None:
            return ToolResult(
                False,
                f"Permission denied: {tool_name} requires typed {spec.required_permission} approval.",
                error_code="permission_denied",
                cancelled=True,
            )

        raw_result = spec.handler(cleaned_args, ctx)
        max_chars = min(spec.max_output_chars, ctx.limits.max_tool_output_chars)
        summary, was_truncated = _truncate_and_redact(raw_result.summary, max_chars)
        return ToolResult(
            ok=raw_result.ok,
            summary=summary,
            data=raw_result.data,
            truncated=raw_result.truncated or was_truncated,
            mutated_state=raw_result.mutated_state,
            rollback_id=raw_result.rollback_id,
            error_code=raw_result.error_code,
            cancelled=raw_result.cancelled,
        )


# --- Tool Handlers ---

def _ensure_indexed(ctx: ToolContext) -> str:
    proj = ctx.memory_manager.store.get_project_by_root(ctx.project_root)
    if proj is None:
        indexer = ProjectIndexer(ctx.memory_manager, index_store=ctx.index_store)
        report = indexer.index_project(ctx.project_root, cancel_event=ctx.cancel_event)
        return report.project_id
    return proj.id


def _handle_project_index(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    indexer = ProjectIndexer(ctx.memory_manager, index_store=ctx.index_store)
    report = indexer.index_project(ctx.project_root, cancel_event=ctx.cancel_event)
    if report.cancelled:
        return ToolResult(False, "Project indexing cancelled.", cancelled=True, error_code="cancelled")
    summary = (
        f"Indexed {report.files_indexed} changed/new file(s), {report.files_unchanged} unchanged, "
        f"{report.files_deleted} deleted, {report.files_skipped} skipped; "
        f"{report.symbols_extracted} symbols, {report.manifests_indexed} manifests ({report.duration_ms:.1f} ms)."
    )
    return ToolResult(True, summary, data={"project_id": report.project_id, "files_discovered": report.files_discovered})


def _handle_project_architecture(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    pid = _ensure_indexed(ctx)
    arch = build_architecture_summary(ctx.index_store, pid)
    entry = ", ".join(arch["entry_points"]) or "none detected"
    langs = ", ".join(f"{k}: {v}" for k, v in arch["status"]["languages"].items()) or "none"
    lines = [
        f"Files: {arch['status']['file_count']} ({langs}) | Symbols: {arch['status']['symbol_count']} | "
        f"Imports: {arch['status']['import_count']} | Relations: {arch['status']['relation_count']}",
        f"Entry points: {entry}",
    ]
    for mod in arch["major_modules"][:8]:
        lines.append(f"- {mod['rel_path']} ({mod['language']}, {mod['lines']} lines, {mod['analysis_mode']})")
    for w in arch["warnings"]:
        lines.append(f"Warning: {w}")
    return ToolResult(True, "\n".join(lines), data={"entry_points": arch["entry_points"], "file_count": arch["status"]["file_count"]})


def _handle_project_search(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    query = args["query"]
    top_k = int(args.get("top_k", 5))
    pid = _ensure_indexed(ctx)
    lines: list[str] = []
    mode = "keyword"
    if ctx.embedding_provider is not None:
        try:
            indexer = ProjectIndexer(ctx.memory_manager, index_store=ctx.index_store)
            hits = indexer.semantic_search(ctx.project_root, query, ctx.embedding_provider, top_k=top_k)
            if hits:
                mode = "semantic"
                for hit in hits:
                    meta = hit.record.metadata
                    lines.append(
                        f"[{hit.score:.3f}] {meta.get('path', '')}:{meta.get('start_line', 1)} "
                        f"({meta.get('language', '')}) {meta.get('symbol', '')}"
                    )
        except EmbeddingError:
            pass
    if not lines:
        symbols = ctx.index_store.find_symbols(pid, query, limit=top_k)
        for sym in symbols:
            lines.append(f"[{sym['language']} {sym['symbol_type']}] {sym['name']} -> {sym['rel_path']}:{sym['start_line']}-{sym['end_line']}")
    if not lines:
        return ToolResult(True, f"No matches found for {query!r} ({mode}).", data={"count": 0, "mode": mode})
    return ToolResult(True, f"Matches ({mode}):\n" + "\n".join(lines), data={"count": len(lines), "mode": mode})


def _handle_project_symbols(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    pid = _ensure_indexed(ctx)
    rows = ctx.index_store.find_symbols(pid, args.get("name", ""), limit=int(args.get("limit", 20)))
    if not rows:
        return ToolResult(True, "No matching symbols found.", data={"count": 0})
    lines = [
        f"- [{r['language']} {r['symbol_type']}] {r['name']} -> {r['rel_path']}:{r['start_line']}-{r['end_line']}"
        for r in rows
    ]
    return ToolResult(True, "\n".join(lines), data={"count": len(rows)})


def _handle_project_dependencies(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    pid = _ensure_indexed(ctx)
    deps = analyze_dependencies(ctx.index_store, pid)
    lines = [
        f"Manifests: {len(deps['manifests'])} | Internal edges: {deps['internal_edge_count']} | "
        f"Circular cycles: {len(deps['circular_dependencies'])}"
    ]
    for m in deps["manifests"][:10]:
        lines.append(f"- {m['rel_path']} ({m['manifest_type']}): {', '.join(m['dependencies'][:10]) or 'none'}")
    if deps["potential_undeclared_python"]:
        lines.append("Potentially undeclared Python imports: " + ", ".join(deps["potential_undeclared_python"][:15]))
    return ToolResult(True, "\n".join(lines), data={"manifest_count": len(deps["manifests"]), "cycle_count": len(deps["circular_dependencies"])})


def _handle_project_graph(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    pid = _ensure_indexed(ctx)
    deps = analyze_dependencies(ctx.index_store, pid)
    edges = deps["internal_edges"][:25]
    if not edges:
        return ToolResult(True, "No resolved internal import edges found.", data={"edge_count": 0})
    lines = [f"{e['from']}:{e['line']} -> {e['to']} ({e['kind']})" for e in edges]
    return ToolResult(True, "\n".join(lines), data={"edge_count": deps["internal_edge_count"]})


def _handle_project_circular(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    pid = _ensure_indexed(ctx)
    cycles = find_circular_dependencies(ctx.index_store, pid)
    if not cycles:
        return ToolResult(True, "No circular import dependencies detected.", data={"cycle_count": 0})
    lines = [f"Cycle: {' -> '.join(c.modules)}" for c in cycles]
    return ToolResult(True, "\n".join(lines), data={"cycle_count": len(cycles)})


def _handle_project_unused(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    pid = _ensure_indexed(ctx)
    report = analyze_unused_code(ctx.index_store, pid)
    lines = [
        f"Candidates: {len(report.unused_functions)} functions, {len(report.unused_classes)} classes, "
        f"{len(report.unused_imports)} imports, {len(report.unreferenced_modules)} modules, "
        f"{len(report.duplicate_symbols)} duplicate symbol names",
        report.disclaimer,
    ]
    return ToolResult(True, "\n".join(lines), data={"unused_functions": len(report.unused_functions)})


def _prepare_project_excerpts(ctx: ToolContext) -> tuple[list[tuple[str, str]], int, str]:
    files, redactions = collect_project_excerpts(ctx.project_root)
    if not files:
        return [], 0, ""
    redacted_files: list[tuple[str, str]] = []
    for path, content in files:
        cleaned, count = redact_secrets(content)
        redacted_files.append((path, cleaned))
        redactions += count
    total_bytes = sum(len(c.encode("utf-8")) for _p, c in redacted_files)
    file_list = "\n".join(f"- {p} ({len(c.encode('utf-8'))} bytes)" for p, c in redacted_files)
    note = f"\nRedacted {redactions} secret-like pattern(s) before preview." if redactions else ""
    preview = f"Selected {len(redacted_files)} project file(s) ({total_bytes} bytes).{note}\n{file_list}"
    return redacted_files, redactions, preview


def _handle_analyze_local(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    redacted_files, _redactions, preview = _prepare_project_excerpts(ctx)
    if not redacted_files:
        return ToolResult(True, "No eligible project files found for analysis.")
    if not ctx.request_approval("LOCAL", preview + "\nLocal-only Ollama analysis (no cloud transmission)."):
        return ToolResult(False, "Local project analysis cancelled.", cancelled=True, error_code="cancelled")
    try:
        report = analyze_project_local(redacted_files)
        return ToolResult(True, report, data={"files": len(redacted_files), "mode": "local"})
    except AIError as exc:
        return ToolResult(False, str(exc), error_code="provider_error")


def _handle_analyze_cloud(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    redacted_files, _redactions, preview = _prepare_project_excerpts(ctx)
    if not redacted_files:
        return ToolResult(True, "No eligible project files found for analysis.")
    if not ctx.request_approval("SEND", preview + "\nCloud sharing sends these redacted excerpts externally."):
        return ToolResult(False, "Cloud project analysis cancelled. Nothing was sent.", cancelled=True, error_code="cancelled")
    try:
        report = analyze_project(redacted_files)
        return ToolResult(True, report, data={"files": len(redacted_files), "mode": "cloud"})
    except AIError as exc:
        return ToolResult(False, str(exc), error_code="provider_error")


def _handle_memory_conversations(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    query = args.get("query", "")
    limit = int(args.get("limit", 10))
    if query:
        msgs = ctx.memory_manager.search_all(query, limit=limit)["messages"]
    else:
        msgs = ctx.memory_manager.get_history(limit=limit)
    if not msgs:
        return ToolResult(True, "No matching conversation messages found.", data={"count": 0})
    lines = [f"[#{m.id} {m.role}] {m.content[:180]}" for m in msgs]
    return ToolResult(True, "\n".join(lines), data={"count": len(msgs)})


def _handle_memory_project_list(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    items = ctx.memory_manager.list_project_memories(root_path=ctx.project_root, limit=int(args.get("limit", 15)))
    if not items:
        return ToolResult(True, "No project memories stored for this project.", data={"count": 0})
    lines = [f"[#{pm.id} {pm.kind}] {pm.title}: {pm.content[:160]}" for pm in items]
    return ToolResult(True, "\n".join(lines), data={"count": len(items)})


def _handle_memory_semantic_search(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    query = args["query"]
    top_k = int(args.get("top_k", 5))
    if ctx.embedding_provider is None:
        results = ctx.memory_manager.search_all(query, limit=top_k)
        lines = [f"[msg #{m.id}] {m.content[:160]}" for m in results["messages"]]
        lines.extend(f"[project #{pm.id}] {pm.title}: {pm.content[:140]}" for pm in results["project_memories"])
        return ToolResult(True, "\n".join(lines) or "No matching memories found.", data={"mode": "keyword_fallback"})
    service = SemanticSearchService(ctx.memory_manager, ctx.embedding_provider, SQLiteVectorStore(ctx.memory_manager.store))
    hits = service.search(query, top_k=top_k)
    lines = [f"[{h.score:.3f}] ({h.record.source_type}#{h.record.source_id}) {h.record.text_preview[:160]}" for h in hits]
    return ToolResult(True, "\n".join(lines) or "No semantically matching memories found.", data={"mode": "semantic", "count": len(hits)})


def _handle_memory_similar_tasks(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    query = args["query"]
    top_k = int(args.get("top_k", 5))
    if ctx.embedding_provider is None:
        items = ctx.memory_manager.store.search_project_memories(query, limit=top_k)
        lines = [f"[{pm.kind}] {pm.title}: {pm.content[:160]}" for pm in items]
        return ToolResult(True, "\n".join(lines) or "No similar project tasks found.", data={"mode": "keyword_fallback"})
    service = SemanticSearchService(ctx.memory_manager, ctx.embedding_provider, SQLiteVectorStore(ctx.memory_manager.store))
    hits = service.retrieve_similar_tasks(query, top_k=top_k)
    lines = [f"[{h.score:.3f}] {h.record.text_preview[:160]}" for h in hits]
    return ToolResult(True, "\n".join(lines) or "No similar tasks found.", data={"mode": "semantic", "count": len(hits)})


def _handle_agent_history(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    proj = ctx.memory_manager.store.get_project_by_root(ctx.project_root)
    runs = ctx.checkpoint_store.list_runs(project_id=proj.id if proj else None, limit=int(args.get("limit", 10)))
    if not runs:
        return ToolResult(True, "No previous agent runs recorded for this project.", data={"count": 0})
    lines = [f"- {r.run_id} [{r.status.value}] {r.goal[:100]} (steps={r.current_step})" for r in runs]
    return ToolResult(True, "\n".join(lines), data={"count": len(runs)})


def _handle_scan_disk(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    top_n = int(args.get("top_n", 5))
    report = scan_disk_detailed(ctx.project_root, top_n=top_n, cancel_event=ctx.cancel_event)
    if report.cancelled:
        return ToolResult(False, "Disk scan cancelled.", cancelled=True, error_code="cancelled")
    lines = [
        f"Scanned {report.files_scanned} file(s), visited {report.directories_visited} dir(s), skipped {report.files_skipped}."
    ]
    for size, path in report.largest_files:
        lines.append(f"- {size} bytes: {path}")
    if report.limit_reached:
        lines.append("Limits reached: " + ", ".join(report.limit_reasons))
    return ToolResult(True, "\n".join(lines), data={"files_scanned": report.files_scanned})


def _handle_inspect_project(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    files = collect_project_files(ctx.project_root)
    if not files:
        return ToolResult(True, "No eligible Python source files found.", data={"count": 0})
    lines = [f"- {p}" for p in files[:30]]
    return ToolResult(True, f"Eligible files ({len(files)}):\n" + "\n".join(lines), data={"count": len(files)})


def _handle_organize_project(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    return ToolResult(True, "\n".join(organize_project(ctx.project_root)))


def _handle_check_dependencies(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    return ToolResult(True, check_dependencies(ctx.project_root))


def _handle_plan_cleanup(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    candidates = plan_cleanup(ctx.project_root)
    if not candidates:
        return ToolResult(True, "No disposable cleanup directories found.", data={"candidates": []})
    return ToolResult(True, "Cleanup candidates:\n" + "\n".join(f"- {c}" for c in candidates), data={"candidates": candidates})


def _handle_cleanup_project(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    candidates = plan_cleanup(ctx.project_root)
    if not candidates:
        return ToolResult(True, "No disposable cleanup directories found.", data={"deleted": []})
    preview = "Cleanup preview (project-relative paths):\n" + "\n".join(f"- {c}" for c in candidates)
    rb_id = ""
    rb_rec = None

    def _approve_and_snapshot(items: list[str]) -> bool:
        nonlocal rb_rec, rb_id
        if items != candidates:
            return False
        if not ctx.request_approval("DELETE", preview + "\nDelete ONLY the listed cleanup candidates?"):
            return False
        if ctx.run_id:
            rb_rec = ctx.rollback_manager.snapshot_cleanup_targets(
                run_id=ctx.run_id,
                task_id=ctx.task_id or "cleanup",
                project_root=ctx.project_root,
                rel_paths=items,
                max_bytes=ctx.limits.max_snapshot_bytes,
            )
            rb_id = rb_rec.id
        return True

    result = execute_cleanup(candidates, ctx.project_root, approve=_approve_and_snapshot)
    if result.cancelled:
        return ToolResult(False, "Cleanup cancelled. No files were deleted.", cancelled=True, error_code="cancelled")
    if rb_id:
        ctx.rollback_manager.record_after_cleanup(rb_id, ctx.project_root, result.deleted)
    note = f" (rollback={rb_id})" if (rb_rec and rb_rec.reversible) else ""
    summary = f"Deleted {len(result.deleted)} cleanup candidate(s); {len(result.failed)} failed.{note}"
    return ToolResult(
        ok=not result.failed,
        summary=summary,
        data={"deleted": list(result.deleted), "failed": list(result.failed)},
        mutated_state=bool(result.deleted),
        rollback_id=rb_id,
    )


def _handle_check_git_status(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    return ToolResult(True, get_git_status(ctx.project_root))


def _handle_git_staged_diff(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    try:
        names = _git(["diff", "--cached", "--name-only", "-z"], ctx.project_root)
        stat = _git(["diff", "--cached", "--stat"], ctx.project_root)
    except FileNotFoundError:
        return ToolResult(False, "Git is not installed or could not be found.", error_code="git_missing")
    except (OSError, ProcessTimeoutError):
        return ToolResult(False, "Git staged-diff inspection failed or timed out.", error_code="git_error")
    if names.returncode != 0:
        return ToolResult(False, "Could not inspect staged Git diff.", error_code="git_error")
    paths = [p for p in names.stdout.split("\x00") if p]
    if not paths:
        return ToolResult(True, "No staged changes in Git index.", data={"staged_files": []})
    protected = [p for p in paths if is_credential_path(p)]
    lines = ["Staged files:"] + [f"- {p}" for p in paths]
    if protected:
        lines.append("WARNING: protected credential path(s) staged: " + ", ".join(protected))
    if stat.stdout.strip():
        lines.append("\nDiff summary:\n" + stat.stdout.strip())
    return ToolResult(True, "\n".join(lines), data={"staged_files": paths, "protected": protected})


def _handle_init_git(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    output = init_git(ctx.project_root, approve=lambda preview: ctx.request_approval("INIT GIT", preview))
    if "cancelled" in output.casefold():
        return ToolResult(False, output, cancelled=True, error_code="cancelled")
    mutated = "initialized" in output.casefold()
    rb_id = ""
    if mutated and ctx.run_id:
        rb = ctx.rollback_manager.record_non_reversible(
            run_id=ctx.run_id,
            task_id=ctx.task_id or "init_git",
            action_type="init_git",
            target_paths=[".git"],
            limitation_note="Git repository initialization is not automatically reversed to avoid deleting user Git history.",
        )
        rb_id = rb.id
    return ToolResult(mutated or "already exists" in output.casefold(), output, mutated_state=mutated, rollback_id=rb_id)


def _handle_commit_code(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    message = args["message"]
    output = commit_changes(
        message,
        ctx.project_root,
        approve=lambda preview: ctx.request_approval("REVIEWED COMMIT", preview),
    )
    if "cancelled" in output.casefold():
        return ToolResult(False, output, cancelled=True, error_code="cancelled")
    mutated = "Successfully committed" in output
    rb_id = ""
    if mutated and ctx.run_id:
        rb = ctx.rollback_manager.record_non_reversible(
            run_id=ctx.run_id,
            task_id=ctx.task_id or "commit_code",
            action_type="commit_code",
            target_paths=[],
            limitation_note="Git commits modify repository history and are never automatically rolled back by NeuroShell.",
        )
        rb_id = rb.id
    return ToolResult(mutated, output, mutated_state=mutated, rollback_id=rb_id, error_code="" if mutated else "commit_blocked")


def _handle_code_detect_tests(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from engineering.test_runner import detect_validation_commands

    cmds = detect_validation_commands(ctx.project_root)
    if not cmds:
        return ToolResult(True, "No supported validation commands detected.", data={"count": 0})
    lines = [
        f"- {c.command_id} ({c.language}): {c.label}" + (" [executes project code]" if c.executes_project_code else " [static]")
        for c in cmds
    ]
    return ToolResult(True, "\n".join(lines), data={"count": len(cmds), "command_ids": [c.command_id for c in cmds]})


def _handle_code_task_history(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from engineering.store import EngineeringStore

    proj = ctx.memory_manager.store.get_project_by_root(ctx.project_root)
    tasks = EngineeringStore(ctx.memory_manager.store).list_tasks(
        project_id=proj.id if proj else None,
        limit=int(args.get("limit", 10)),
    )
    if not tasks:
        return ToolResult(True, "No software engineering tasks recorded for this project.", data={"count": 0})
    lines = [f"- {t.id} [{t.status.value}] {t.goal[:100]} (debug={t.debug_iterations}/{t.max_debug_iterations})" for t in tasks]
    return ToolResult(True, "\n".join(lines), data={"count": len(tasks)})


# --- Phase 6 Read-Only System Intelligence Tool Handlers ---

def _sys_collector():
    from system_intelligence import SystemCollector

    return SystemCollector()


def _handle_system_overview(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    from system_intelligence import analyze_health, format_system_report

    snap = _sys_collector().snapshot(sample_interval=0.1, include_processes=True, include_services=False, process_limit=5)
    health = analyze_health(snap)
    return ToolResult(True, format_system_report(snap, health, detailed=False), data={"overall_status": health.overall_status})


def _handle_system_cpu(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    cpu = _sys_collector().adapter.get_cpu_metrics(sample_interval=0.1)
    summary = (
        f"CPU: {cpu.model or 'n/a'} | Logical: {cpu.logical_count or 'n/a'} | Physical: {cpu.physical_count or 'n/a'} | "
        f"Util: {f'{cpu.utilization_percent:.1f}%' if cpu.utilization_percent is not None else 'n/a'} | "
        f"Freq: {f'{cpu.frequency_mhz:.0f} MHz' if cpu.frequency_mhz is not None else 'n/a'} | Status: {cpu.status.value}"
    )
    if cpu.note:
        summary += f"\nNote: {cpu.note}"
    return ToolResult(True, summary, data={"status": cpu.status.value, "utilization_percent": cpu.utilization_percent})


def _handle_system_memory(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    m = _sys_collector().adapter.get_memory_metrics()
    gib = 1024 ** 3
    summary = (
        f"Memory: {f'{m.used_bytes / gib:.2f} GiB' if m.used_bytes is not None else 'n/a'} / "
        f"{f'{m.total_bytes / gib:.2f} GiB' if m.total_bytes is not None else 'n/a'} "
        f"({f'{m.utilization_percent:.1f}%' if m.utilization_percent is not None else 'n/a'}) | "
        f"Available: {f'{m.available_bytes / gib:.2f} GiB' if m.available_bytes is not None else 'n/a'} | Status: {m.status.value}"
    )
    return ToolResult(True, summary, data={"status": m.status.value, "utilization_percent": m.utilization_percent})


def _handle_system_gpu(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    gm = _sys_collector().adapter.get_gpu_metrics()
    if not gm.gpus:
        return ToolResult(True, f"GPU: {gm.status.value} ({gm.note or 'none detected'})", data={"status": gm.status.value, "count": 0})
    lines = [
        f"- {g.vendor} {g.model} | Util: {f'{g.utilization_percent:.1f}%' if g.utilization_percent is not None else 'n/a'} | "
        f"Temp: {f'{g.temperature_celsius:.1f} C' if g.temperature_celsius is not None else 'n/a'} | Source: {g.source}"
        for g in gm.gpus
    ]
    return ToolResult(True, "\n".join(lines), data={"status": gm.status.value, "count": len(gm.gpus)})


def _handle_system_temperature(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    tm = _sys_collector().adapter.get_temperature_metrics()
    if not tm.sensors:
        return ToolResult(True, f"Temperature: {tm.status.value} ({tm.note or 'no sensors'})", data={"status": tm.status.value})
    lines = [f"- {s.name} ({s.category}): {s.temperature_celsius:.1f} C [{s.source}]" for s in tm.sensors]
    return ToolResult(True, "\n".join(lines), data={"status": tm.status.value, "count": len(tm.sensors)})


def _handle_system_battery(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    b = _sys_collector().adapter.get_battery_metrics()
    if not b.battery_present:
        return ToolResult(True, f"Battery: not present ({b.note or b.status.value})", data={"battery_present": False})
    summary = (
        f"Battery: {f'{b.percent:.0f}%' if b.percent is not None else 'n/a'} | "
        f"State: {b.charging_state} | AC: {b.ac_connected} | Health: {b.health_percent or 'n/a'}"
    )
    return ToolResult(True, summary, data={"battery_present": True, "percent": b.percent})


def _handle_system_storage(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    sm = _sys_collector().adapter.get_storage_metrics()
    if not sm.partitions:
        return ToolResult(True, f"Storage: {sm.status.value} ({sm.note})", data={"status": sm.status.value})
    gib = 1024 ** 3
    lines = [
        f"- {p.mount_point} ({p.filesystem_type}): {p.used_bytes / gib:.2f}/{p.total_bytes / gib:.2f} GiB ({p.utilization_percent:.1f}% full)"
        for p in sm.partitions
    ]
    return ToolResult(True, "\n".join(lines), data={"count": len(sm.partitions)})


def _handle_system_processes(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    from system_intelligence import collect_processes

    sort_by = str(args.get("sort_by", "memory")).casefold()
    if sort_by not in {"cpu", "memory"}:
        sort_by = "memory"
    pid = args.get("pid")
    limit = int(args.get("limit", 15))
    pm = collect_processes(_sys_collector().adapter, sort_by=sort_by, pid=pid, limit=limit)
    if not pm.processes:
        return ToolResult(True, f"No matching processes ({pm.status.value}).", data={"count": 0})
    mib = 1024 ** 2
    lines = [
        f"- PID {p.pid} {p.name}: {f'{p.memory_rss_bytes / mib:.1f} MiB' if p.memory_rss_bytes is not None else 'n/a'} "
        f"threads={p.thread_count or 'n/a'}"
        for p in pm.processes
    ]
    return ToolResult(True, "\n".join(lines), data={"count": len(pm.processes), "total_count": pm.total_count})


def _handle_system_services(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    sm = _sys_collector().adapter.get_services(limit=int(args.get("limit", 25)))
    if not sm.services:
        return ToolResult(True, f"Services: {sm.status.value} ({sm.note or 'none returned'})", data={"status": sm.status.value})
    lines = [f"- {s.name}: {s.state}" for s in sm.services]
    return ToolResult(True, f"Manager: {sm.manager}\n" + "\n".join(lines), data={"count": len(sm.services), "manager": sm.manager})


def _handle_system_network(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    nm = _sys_collector().adapter.get_network_metrics()
    if not nm.interfaces:
        return ToolResult(True, f"Network: {nm.status.value} ({nm.note or 'none'})", data={"status": nm.status.value})
    mib = 1024 ** 2
    lines = [
        f"- {i.name} [{'up' if i.is_up else 'down' if i.is_up is False else '?'}]: "
        f"rx={f'{i.bytes_received / mib:.1f} MiB' if i.bytes_received is not None else 'n/a'}, "
        f"tx={f'{i.bytes_sent / mib:.1f} MiB' if i.bytes_sent is not None else 'n/a'}, "
        f"err={i.errors_in or 0}/{i.errors_out or 0}"
        for i in nm.interfaces[:15]
    ]
    return ToolResult(True, "\n".join(lines), data={"count": len(nm.interfaces)})


def _handle_system_health(_args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    from system_intelligence import analyze_health

    snap = _sys_collector().snapshot(sample_interval=0.1, include_processes=True, include_services=False, process_limit=5)
    report = analyze_health(snap)
    lines = [f"Overall health: {report.overall_status.upper()} (samples={report.sample_count})"]
    for w in report.warnings:
        lines.append(f"- [{w.severity}] {w.metric}: {w.observed_value} ({w.explanation})")
    for b in report.bottlenecks:
        lines.append(f"- Bottleneck [{b.category}, {b.confidence}]: {b.observed_condition}")
    lines.append(report.disclaimer)
    return ToolResult(True, "\n".join(lines), data={"overall_status": report.overall_status, "warning_count": len(report.warnings)})


def _handle_system_monitor(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    interval = float(args.get("interval_seconds", 1.0))
    duration = float(args.get("duration_seconds", 3.0))
    samples = _sys_collector().monitor(
        interval_seconds=min(max(interval, 0.5), 10.0),
        duration_seconds=min(max(duration, 0.5), 30.0),
        cancel_event=ctx.cancel_event,
    )
    if not samples:
        return ToolResult(False, "Monitoring cancelled or produced no samples.", cancelled=True, error_code="cancelled")
    lines = [
        f"- {s.timestamp}: cpu={f'{s.cpu_percent:.1f}%' if s.cpu_percent is not None else 'n/a'}, "
        f"mem={f'{s.memory_percent:.1f}%' if s.memory_percent is not None else 'n/a'}"
        for s in samples[-10:]
    ]
    return ToolResult(True, f"Collected {len(samples)} sample(s):\n" + "\n".join(lines), data={"samples": len(samples)})


def _handle_find_duplicates(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from agent.duplicate_finder import find_duplicates, format_duplicate_report

    min_size = int(args.get("min_size_bytes", 1))
    include_ignored = bool(args.get("include_ignored", False))
    limit = int(args.get("limit", 20))
    report = find_duplicates(
        ctx.project_root,
        min_size_bytes=min_size,
        include_ignored=include_ignored,
        cancel_event=ctx.cancel_event,
    )
    if report.cancelled:
        return ToolResult(False, "Duplicate scan cancelled.", cancelled=True, error_code="cancelled")
    summary = format_duplicate_report(report, limit=limit)
    return ToolResult(
        True,
        summary,
        data={
            "group_count": len(report.groups),
            "total_duplicate_files": report.total_duplicate_files,
            "total_wasted_bytes": report.total_wasted_bytes,
            "files_scanned": report.files_scanned,
            "limit_reached": report.limit_reached,
        },
    )


# --- Phase 8 Safe Downloads, Archive & Package Manager Tool Handlers ---

_DEFAULT_DOWNLOAD_STORE_LOCK = threading.Lock()
_DEFAULT_DOWNLOAD_STORE: Any | None = None


def _get_default_download_store():
    global _DEFAULT_DOWNLOAD_STORE
    with _DEFAULT_DOWNLOAD_STORE_LOCK:
        if _DEFAULT_DOWNLOAD_STORE is None:
            from download_manager.download_store import DownloadStore

            _DEFAULT_DOWNLOAD_STORE = DownloadStore(store_path=None)
        return _DEFAULT_DOWNLOAD_STORE


def _get_download_store(ctx: ToolContext):
    if ctx.download_store is not None:
        return ctx.download_store
    if ctx.download_manager is not None and getattr(ctx.download_manager, "store", None) is not None:
        return ctx.download_manager.store
    return _get_default_download_store()


def _get_download_manager(ctx: ToolContext):
    if ctx.download_manager is not None:
        return ctx.download_manager
    from download_manager.download_engine import DownloadManager

    return DownloadManager(store=_get_download_store(ctx))


def _get_archive_extractor(ctx: ToolContext):
    if ctx.archive_extractor is not None:
        return ctx.archive_extractor
    from download_manager.archive_extractor import ArchiveExtractor

    return ArchiveExtractor()


def _get_package_manager(ctx: ToolContext):
    if ctx.package_manager is not None:
        return ctx.package_manager
    from download_manager.package_manager import PackageInstallationManager

    return PackageInstallationManager(project_root=ctx.project_root)


def _sanitize_tool_data(value: Any, *, max_chars: int = 2000) -> Any:
    from download_manager.models import sanitize_untrusted_text

    if isinstance(value, str):
        return sanitize_untrusted_text(value, max_chars=max_chars)
    if isinstance(value, dict):
        return {str(k): _sanitize_tool_data(v, max_chars=max_chars) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_tool_data(item, max_chars=max_chars) for item in value]
    return value


def _record_non_reversible_safely(
    ctx: ToolContext,
    *,
    action_type: str,
    target_paths: list[str],
    limitation_note: str,
) -> str:
    if not ctx.run_id:
        return ""
    recorder = getattr(ctx.rollback_manager, "record_non_reversible", None)
    if not callable(recorder):
        return ""
    rb = recorder(
        run_id=ctx.run_id,
        task_id=ctx.task_id or action_type,
        action_type=action_type,
        target_paths=target_paths,
        limitation_note=limitation_note,
    )
    return str(getattr(rb, "id", "") or "")


def _phase8_error_result(exc: Exception) -> ToolResult:
    from download_manager.models import (
        ApprovalError,
        ArchiveError,
        ArchiveSecurityError,
        ChecksumMismatchError,
        DownloadPathError,
        DownloadSizeError,
        PackageManagerError,
        SSRFBlockedError,
        TransportError,
        UrlValidationError,
        sanitize_untrusted_text,
    )

    if isinstance(exc, ApprovalError):
        code = "approval_invalid"
    elif isinstance(exc, SSRFBlockedError):
        code = "ssrf_blocked"
    elif isinstance(exc, UrlValidationError):
        code = "url_invalid"
    elif isinstance(exc, DownloadSizeError):
        code = "size_limit_exceeded"
    elif isinstance(exc, ChecksumMismatchError):
        code = "checksum_mismatch"
    elif isinstance(exc, DownloadPathError):
        code = "path_error"
    elif isinstance(exc, ArchiveSecurityError):
        code = "archive_security_error"
    elif isinstance(exc, ArchiveError):
        code = "archive_error"
    elif isinstance(exc, PackageManagerError):
        code = "package_manager_error"
    elif isinstance(exc, TransportError):
        code = "transport_error"
    else:
        code = "download_error"
    return ToolResult(False, sanitize_untrusted_text(str(exc), max_chars=400), error_code=code)


def _handle_download_preview(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.download_engine import DownloadManager
    from download_manager.models import DownloadError

    dm = _get_download_manager(ctx)
    dest_dir = args.get("dest_dir") or ctx.project_root
    filename = args["filename"] if "filename" in args else None
    expected_sha256 = args.get("expected_sha256") or None
    try:
        preview = dm.preview_download(
            args["url"],
            dest_dir,
            filename=filename,
            expected_sha256=expected_sha256,
            allowed_root=ctx.project_root,
            cancel_event=ctx.cancel_event,
        )
    except DownloadError as exc:
        return _phase8_error_result(exc)

    summary = DownloadManager.format_preview_text(preview)
    data = _sanitize_tool_data({
        "original_url": preview.original_url,
        "final_url": preview.final_url,
        "redirect_chain": list(preview.redirect_chain),
        "resolved_ips": list(preview.resolved_ips),
        "sanitized_filename": preview.sanitized_filename,
        "destination_dir": preview.destination_dir,
        "target_path": preview.target_path,
        "http_status": preview.http_status,
        "content_length": preview.content_length,
        "content_type": preview.content_type,
        "expected_sha256": preview.expected_sha256,
        "executable_warning": preview.executable_warning,
        "approval_digest": preview.approval_digest,
    })
    return ToolResult(True, summary, data=data)


def _handle_download_file(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    dm = _get_download_manager(ctx)
    dest_dir = args.get("dest_dir") or ctx.project_root
    filename = args["filename"] if "filename" in args else None
    expected_sha256 = args.get("expected_sha256") or None
    try:
        result = dm.download_file(
            args["url"],
            dest_dir,
            filename=filename,
            expected_sha256=expected_sha256,
            allowed_root=ctx.project_root,
            allow_overwrite=False,
            approve_token=ctx.approve_token,
            cancel_event=ctx.cancel_event,
        )
    except DownloadError as exc:
        return _phase8_error_result(exc)

    rec = result.record
    if not result.ok:
        data = _sanitize_tool_data({
            "download_id": rec.download_id if rec else "",
            "status": rec.status.value if rec else "failed",
            "error_code": result.error_code,
        })
        return ToolResult(
            False,
            result.message,
            data=data,
            cancelled=result.cancelled,
            error_code=result.error_code or "download_failed",
        )

    assert rec is not None
    rb_id = _record_non_reversible_safely(
        ctx,
        action_type="download_file",
        target_paths=[rec.destination_path],
        limitation_note="Downloaded files are kept intact on disk and are not deleted automatically by agent rollback.",
    )
    summary_lines = [
        result.message,
        f"Download ID: {rec.download_id}",
        f"SHA-256: {rec.sha256}",
        f"Checksum Trust: {rec.checksum_verification.trust_level.value} — {rec.checksum_verification.note}",
    ]
    if rec.executable_warning:
        summary_lines.append(f"Warning: {rec.executable_warning}")
    data = _sanitize_tool_data({
        "download_id": rec.download_id,
        "original_url": rec.original_url,
        "final_url": rec.final_url,
        "sanitized_filename": rec.sanitized_filename,
        "destination_path": rec.destination_path,
        "bytes_written": rec.bytes_written,
        "sha256": rec.sha256,
        "http_status": rec.http_status,
        "content_type": rec.content_type,
        "status": rec.status.value,
        "checksum_trust_level": rec.checksum_verification.trust_level.value,
        "checksum_matched": rec.checksum_verification.matched,
        "checksum_note": rec.checksum_verification.note,
        "executable_warning": rec.executable_warning,
    })
    return ToolResult(True, "\n".join(summary_lines), data=data, mutated_state=True, rollback_id=rb_id)


def _handle_download_status(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    download_id = args.get("download_id") or None
    limit = int(args.get("limit", 20))
    dm = ctx.download_manager
    if dm is not None:
        raw = dm.get_status(download_id, limit=limit)
    else:
        store = _get_download_store(ctx)
        raw = store.get(download_id) if download_id is not None else store.list_recent(limit=limit)

    if download_id is not None:
        if raw is None:
            return ToolResult(False, f"No download record found for ID {download_id!r}.", error_code="not_found")
        records = [raw]
    else:
        records = list(raw or [])

    if not records:
        return ToolResult(True, "No recent downloads recorded.", data={"count": 0, "records": []})

    lines = [
        f"- {r.download_id} [{r.status.value}] {r.sanitized_filename or '(unknown)'} "
        f"({r.bytes_written} bytes) sha256={r.sha256 or 'n/a'} {r.original_url}"
        for r in records
    ]
    data = _sanitize_tool_data({
        "count": len(records),
        "records": [
            {
                "download_id": r.download_id,
                "original_url": r.original_url,
                "final_url": r.final_url,
                "sanitized_filename": r.sanitized_filename,
                "destination_path": r.destination_path,
                "bytes_written": r.bytes_written,
                "sha256": r.sha256,
                "http_status": r.http_status,
                "status": r.status.value,
                "checksum_trust_level": r.checksum_verification.trust_level.value,
                "created_at": r.created_at,
                "error": r.error,
            }
            for r in records
        ],
    })
    return ToolResult(True, "\n".join(lines), data=data)


def _handle_download_verify(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    dm = _get_download_manager(ctx)
    expected_sha256 = args.get("expected_sha256") or None
    try:
        cv = dm.verify_file(
            args["file_path"],
            expected_sha256=expected_sha256,
            allowed_root=ctx.project_root,
            cancel_event=ctx.cancel_event,
        )
    except DownloadError as exc:
        return _phase8_error_result(exc)

    summary = (
        f"SHA-256: {cv.sha256}\n"
        f"Trust Level: {cv.trust_level.value}\n"
        f"Matched: {cv.matched if cv.matched is not None else 'not checked'}\n"
        f"Note: {cv.note}"
    )
    data = _sanitize_tool_data({
        "sha256": cv.sha256,
        "expected_sha256": cv.expected_sha256,
        "trust_level": cv.trust_level.value,
        "matched": cv.matched,
        "note": cv.note,
    })
    ok = cv.matched is not False
    return ToolResult(ok, summary, data=data, error_code="" if ok else "checksum_mismatch")


def _handle_inspect_archive(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.archive_inspector import inspect_archive
    from download_manager.models import DownloadError

    try:
        report = inspect_archive(args["archive_path"], allowed_root=ctx.project_root)
    except DownloadError as exc:
        return _phase8_error_result(exc)

    ratio_str = (
        "infinite"
        if report.overall_compression_ratio == float("inf")
        else (f"{report.overall_compression_ratio:.2f}:1" if report.overall_compression_ratio is not None else "n/a")
    )
    lines = [
        f"Archive: {report.archive_path}",
        f"Format: {report.archive_format} (supported={'yes' if report.supported else 'NO'})",
        f"Extraction Eligible: {'yes' if report.extraction_eligible else 'NO'}",
        f"SHA-256: {report.archive_sha256}",
        f"Entries: {report.entry_count} (files={report.file_count}, dirs={report.directory_count})",
        f"Compressed: {report.total_compressed_bytes} bytes | Uncompressed: {report.total_uncompressed_bytes} bytes | Ratio: {ratio_str}",
        f"Largest Entry: {report.largest_entry_path or 'none'} ({report.largest_entry_bytes} bytes)",
    ]
    if report.suspicious_reasons:
        lines.append("Suspicious Reasons: " + "; ".join(report.suspicious_reasons))
    if report.limit_violations:
        lines.append("Limit Violations: " + "; ".join(report.limit_violations))

    data = _sanitize_tool_data({
        "archive_path": report.archive_path,
        "archive_sha256": report.archive_sha256,
        "archive_format": report.archive_format,
        "supported": report.supported,
        "extraction_eligible": report.extraction_eligible,
        "entry_count": report.entry_count,
        "directory_count": report.directory_count,
        "file_count": report.file_count,
        "total_compressed_bytes": report.total_compressed_bytes,
        "total_uncompressed_bytes": report.total_uncompressed_bytes,
        "largest_entry_path": report.largest_entry_path,
        "largest_entry_bytes": report.largest_entry_bytes,
        "overall_compression_ratio": None if report.overall_compression_ratio == float("inf") else report.overall_compression_ratio,
        "directory_structure": list(report.directory_structure[:50]),
        "suspicious_reasons": list(report.suspicious_reasons),
        "limit_violations": list(report.limit_violations),
    })
    return ToolResult(True, "\n".join(lines), data=data)


def _handle_extract_archive_preview(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    extractor = _get_archive_extractor(ctx)
    dest_dir = args.get("dest_dir") or ctx.project_root
    try:
        preview = extractor.preview_extraction(
            args["archive_path"],
            dest_dir,
            allowed_root=ctx.project_root,
        )
    except DownloadError as exc:
        return _phase8_error_result(exc)

    rep = preview.report
    lines = [
        f"Archive: {preview.archive_path}",
        f"Format: {rep.archive_format}",
        f"Archive SHA-256: {preview.archive_sha256}",
        f"Destination: {preview.destination_dir}",
        f"Staging Dir: {preview.staging_dir}",
        f"Entries: {rep.entry_count} (files={rep.file_count}, dirs={rep.directory_count})",
        f"Total Uncompressed Bytes: {rep.total_uncompressed_bytes}",
        f"Approval Digest: {preview.approval_digest}",
    ]
    data = _sanitize_tool_data({
        "archive_path": preview.archive_path,
        "archive_sha256": preview.archive_sha256,
        "archive_format": rep.archive_format,
        "destination_dir": preview.destination_dir,
        "staging_dir": preview.staging_dir,
        "entry_count": rep.entry_count,
        "file_count": rep.file_count,
        "directory_count": rep.directory_count,
        "total_uncompressed_bytes": rep.total_uncompressed_bytes,
        "approval_digest": preview.approval_digest,
    })
    return ToolResult(True, "\n".join(lines), data=data)


def _handle_extract_archive(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    extractor = _get_archive_extractor(ctx)
    dest_dir = args.get("dest_dir") or ctx.project_root
    try:
        result = extractor.extract_archive(
            args["archive_path"],
            dest_dir,
            allowed_root=ctx.project_root,
            approve_token=ctx.approve_token,
            cancel_event=ctx.cancel_event,
        )
    except DownloadError as exc:
        return _phase8_error_result(exc)

    if not result.ok:
        data = _sanitize_tool_data({
            "archive_path": result.archive_path,
            "destination_dir": result.destination_dir,
            "staging_dir": result.staging_dir,
            "error_code": result.error_code,
        })
        return ToolResult(
            False,
            result.message,
            data=data,
            cancelled=result.cancelled,
            error_code=result.error_code or "archive_error",
        )

    rb_id = _record_non_reversible_safely(
        ctx,
        action_type="extract_archive",
        target_paths=[result.staging_dir],
        limitation_note="Extracted staging directories are retained intact and not automatically deleted on rollback.",
    )
    summary = (
        f"Extracted {len(result.extracted_files)} file(s) ({result.total_bytes_extracted} bytes) "
        f"into {result.staging_dir}."
    )
    data = _sanitize_tool_data({
        "archive_path": result.archive_path,
        "destination_dir": result.destination_dir,
        "staging_dir": result.staging_dir,
        "extracted_files": list(result.extracted_files[:100]),
        "extracted_count": len(result.extracted_files),
        "total_bytes_extracted": result.total_bytes_extracted,
    })
    return ToolResult(True, summary, data=data, mutated_state=True, rollback_id=rb_id)


def _handle_package_manager_status(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    pm = _get_package_manager(ctx)
    manager = args.get("manager") or None
    try:
        st = pm.get_status(manager=manager)
    except DownloadError as exc:
        return _phase8_error_result(exc)

    lines = [
        f"Manager: {st.manager} | Available: {'yes' if st.available else 'no'} | Supported on OS: {'yes' if st.supported_on_os else 'no'}",
        f"Executable: {st.executable_path or 'none'} | Version: {st.version or 'unknown'}",
        f"Sources: {st.sources_summary}",
        f"Install Privileges: {'yes' if st.has_install_privileges else 'no'} | {st.scope_note}",
    ]
    if st.note:
        lines.append(f"Note: {st.note}")
    data = _sanitize_tool_data({
        "manager": st.manager,
        "available": st.available,
        "supported_on_os": st.supported_on_os,
        "executable_path": st.executable_path,
        "version": st.version,
        "sources_summary": st.sources_summary,
        "has_install_privileges": st.has_install_privileges,
        "scope_note": st.scope_note,
        "note": st.note,
    })
    return ToolResult(True, "\n".join(lines), data=data)


def _handle_search_packages(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    pm = _get_package_manager(ctx)
    manager = args.get("manager") or None
    try:
        results = pm.search_packages(args["query"], manager=manager)
    except DownloadError as exc:
        return _phase8_error_result(exc)

    if not results:
        return ToolResult(True, "No matching packages found.", data={"count": 0, "results": []})

    lines = [
        f"- {r.package_id} ({r.name}) v{r.version or '?'} [{r.manager}, source={r.source}, verified={r.source_verified}]"
        for r in results[:30]
    ]
    data = _sanitize_tool_data({
        "count": len(results),
        "results": [
            {
                "manager": r.manager,
                "package_id": r.package_id,
                "name": r.name,
                "version": r.version,
                "source": r.source,
                "source_verified": r.source_verified,
                "note": r.note,
            }
            for r in results[:50]
        ],
    })
    return ToolResult(True, "\n".join(lines), data=data)


def _handle_inspect_package(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    pm = _get_package_manager(ctx)
    manager = args.get("manager") or None
    try:
        info = pm.inspect_package(args["package_id"], manager=manager)
    except DownloadError as exc:
        return _phase8_error_result(exc)

    lines = [
        f"Manager: {info.manager} | ID: {info.package_id} | Name: {info.name}",
        f"Version: {info.version or 'unknown'} (verified={'yes' if info.version_verified else 'NO'})",
        f"Source: {info.source} (verified={'yes' if info.source_verified else 'NO'})",
        f"Publisher: {info.publisher or 'unknown'} | License: {info.license_info or 'unknown'}",
        f"Declared Scope: {info.declared_scope.value} | Installer Type: {info.installer_type or 'unknown'}",
    ]
    if info.summary:
        lines.append(f"Summary: {info.summary}")
    if info.note:
        lines.append(f"Note: {info.note}")
    data = _sanitize_tool_data({
        "manager": info.manager,
        "package_id": info.package_id,
        "name": info.name,
        "version": info.version,
        "version_verified": info.version_verified,
        "source": info.source,
        "source_verified": info.source_verified,
        "publisher": info.publisher,
        "summary": info.summary,
        "homepage": info.homepage,
        "license_info": info.license_info,
        "declared_scope": info.declared_scope.value,
        "installer_type": info.installer_type,
        "note": info.note,
    })
    return ToolResult(True, "\n".join(lines), data=data)


def _handle_install_package_preview(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError
    from download_manager.package_manager import format_install_preview

    pm = _get_package_manager(ctx)
    manager = args.get("manager") or None
    scope = args.get("scope") or "user"
    try:
        preview = pm.preview_install(args["package_id"], manager=manager, scope=scope)
    except DownloadError as exc:
        return _phase8_error_result(exc)

    data = _sanitize_tool_data({
        "os_name": preview.os_name,
        "manager": preview.manager,
        "package_id": preview.package_id,
        "candidate_version": preview.candidate_version,
        "version_verified": preview.version_verified,
        "source": preview.source,
        "source_verified": preview.source_verified,
        "executable_path": preview.executable_path,
        "argv": list(preview.argv),
        "scope": preview.scope.value,
        "has_required_privileges": preview.has_required_privileges,
        "privileged_escalation_refused": preview.privileged_escalation_refused,
        "expected_impact": preview.expected_impact,
        "warnings": list(preview.warnings),
        "approval_digest": preview.approval_digest,
        "can_execute": preview.can_execute,
        "block_reason": preview.block_reason,
    })
    return ToolResult(True, format_install_preview(preview), data=data)


def _handle_install_package(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from download_manager.models import DownloadError

    pm = _get_package_manager(ctx)
    manager = args.get("manager") or None
    scope = args.get("scope") or "user"
    try:
        result = pm.install_package(
            args["package_id"],
            manager=manager,
            scope=scope,
            approve_token=ctx.approve_token,
            cancel_event=ctx.cancel_event,
        )
    except DownloadError as exc:
        return _phase8_error_result(exc)

    data = _sanitize_tool_data({
        "manager": result.manager,
        "package_id": result.package_id,
        "argv": list(result.argv),
        "returncode": result.returncode,
        "scope": result.scope.value,
        "truncated": result.truncated,
        "timed_out": result.timed_out,
        "error_code": result.error_code,
    })
    if not result.ok:
        return ToolResult(
            False,
            result.message,
            data=data,
            truncated=result.truncated,
            cancelled=result.cancelled,
            error_code=result.error_code or "install_failed",
        )

    rb_id = _record_non_reversible_safely(
        ctx,
        action_type="install_package",
        target_paths=[],
        limitation_note="OS package installations modify package-manager state and are never automatically uninstalled by rollback.",
    )
    return ToolResult(
        True,
        result.message,
        data=data,
        truncated=result.truncated,
        mutated_state=True,
        rollback_id=rb_id,
    )


# --- Phase 9 Voice Terminal Tool Handlers (non-capturing, privacy-gated) ---


def _get_voice_controller(ctx: ToolContext):
    if ctx.voice_controller is not None:
        return ctx.voice_controller
    from voice_terminal.voice_controller import VoiceController

    mm = ctx.memory_manager
    has_real_mm = (
        mm is not None
        and callable(getattr(mm, "get_preference", None))
        and callable(getattr(mm, "set_preference", None))
    )
    return VoiceController(memory_manager=mm if has_real_mm else None)


def _voice_error_result(exc: Exception) -> ToolResult:
    from voice_terminal.models import (
        STTError,
        TTSError,
        VoiceCancelledError,
        VoiceConfigurationError,
        VoiceConsentError,
        VoiceDeviceError,
        VoicePermissionError,
        VoiceProcessingError,
        sanitize_voice_text,
    )

    msg = sanitize_voice_text(str(exc), max_chars=400)
    if isinstance(exc, VoiceCancelledError):
        return ToolResult(False, msg, cancelled=True, error_code="cancelled")
    if isinstance(exc, VoiceConsentError):
        return ToolResult(False, msg, cancelled=True, error_code="consent_denied")
    if isinstance(exc, VoicePermissionError):
        return ToolResult(False, msg, error_code="permission_denied")
    if isinstance(exc, VoiceConfigurationError):
        code = "voice_disabled" if "disabled" in msg.casefold() else "config_error"
        return ToolResult(False, msg, error_code=code)
    if isinstance(exc, VoiceProcessingError):
        return ToolResult(False, msg, error_code="processing_error")
    if isinstance(exc, VoiceDeviceError):
        return ToolResult(False, msg, error_code="device_error")
    if isinstance(exc, STTError):
        return ToolResult(False, msg, error_code="stt_error")
    if isinstance(exc, TTSError):
        return ToolResult(False, msg, error_code="tts_error")
    return ToolResult(False, msg, error_code="voice_error")


def _handle_voice_status(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    ctrl = _get_voice_controller(ctx)
    st = ctrl.get_status()
    summary = (
        f"Voice Enabled: {st.enabled} | State: {st.state.value} | Mode: {st.mode.value} | "
        f"Mic Active: {st.mic_active} | Speaking: {st.speaking} | "
        f"STT: {st.stt_provider} | TTS: {st.tts_provider} | "
        f"Text-Only Fallback: {st.text_only_fallback} | Language: {st.language}"
    )
    data = _sanitize_tool_data(
        {
            "enabled": st.enabled,
            "state": st.state.value,
            "mode": st.mode.value,
            "mic_active": st.mic_active,
            "speaking": st.speaking,
            "active_input_device": st.active_input_device,
            "active_output_device": st.active_output_device,
            "stt_provider": st.stt_provider,
            "tts_provider": st.tts_provider,
            "text_only_fallback": st.text_only_fallback,
            "language": st.language,
            "session_elapsed_seconds": st.session_elapsed_seconds,
            "privacy_summary": dict(st.privacy_summary),
        }
    )
    return ToolResult(True, summary, data=data)


def _handle_voice_list_devices(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    ctrl = _get_voice_controller(ctx)
    inputs, outputs = ctrl.list_devices()
    lines = ["Input devices (passive discovery; microphone not activated):"]
    if not inputs:
        lines.append("  (none detected)")
    for d in inputs:
        mark = "*" if d.is_default else " "
        lines.append(f"  {mark} [{d.device_id}] {d.name} (backend={d.backend or 'os'})")
    lines.append("Output devices:")
    if not outputs:
        lines.append("  (none detected)")
    for d in outputs:
        mark = "*" if d.is_default else " "
        lines.append(f"  {mark} [{d.device_id}] {d.name} (backend={d.backend or 'os'})")
    data = _sanitize_tool_data(
        {
            "input_devices": [
                {
                    "device_id": d.device_id,
                    "name": d.name,
                    "is_default": d.is_default,
                    "supported_sample_rates": list(d.supported_sample_rates),
                    "max_channels": d.max_channels,
                    "backend": d.backend,
                    "available": d.available,
                }
                for d in inputs
            ],
            "output_devices": [
                {
                    "device_id": d.device_id,
                    "name": d.name,
                    "is_default": d.is_default,
                    "supported_sample_rates": list(d.supported_sample_rates),
                    "max_channels": d.max_channels,
                    "backend": d.backend,
                    "available": d.available,
                }
                for d in outputs
            ],
        }
    )
    return ToolResult(True, "\n".join(lines), data=data)


def _handle_voice_session_status(_args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    ctrl = _get_voice_controller(ctx)
    sess = ctrl.session
    st = ctrl.get_status()
    summary = (
        f"Session ID: {sess.session_id} | State: {sess.state.value} | Mode: {sess.mode.value} | "
        f"Mic Active: {sess.mic_active} | Elapsed: {sess.elapsed_seconds:.1f}s / {sess.max_session_seconds:.0f}s"
    )
    if sess.last_error:
        summary += f" | Last error: {sess.last_error}"
    data = _sanitize_tool_data(
        {
            "session_id": sess.session_id,
            "enabled": st.enabled,
            "state": sess.state.value,
            "mode": sess.mode.value,
            "mic_active": sess.mic_active,
            "elapsed_seconds": sess.elapsed_seconds,
            "max_session_seconds": sess.max_session_seconds,
            "last_error": sess.last_error,
        }
    )
    return ToolResult(True, summary, data=data)


def _handle_voice_transcribe(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from voice_terminal.models import VoiceError, sanitize_voice_text

    ctrl = _get_voice_controller(ctx)
    cfg = ctrl.config
    if not cfg.enabled:
        return ToolResult(
            False,
            "Voice mode is disabled (voice.enabled is False). Enable voice mode manually before calling voice_transcribe.",
            error_code="voice_disabled",
        )

    try:
        resolved = resolve_project_path(args["wav_path"], root=ctx.project_root, must_exist=True)
    except ValueError as exc:
        return ToolResult(False, sanitize_voice_text(str(exc), max_chars=400), error_code="path_error")

    if is_credential_path(resolved):
        return ToolResult(
            False,
            "Refusing to read audio from a credential-like path.",
            error_code="permission_denied",
        )
    if not resolved.is_file():
        return ToolResult(False, "WAV audio path must refer to a regular file.", error_code="processing_error")

    limits = ctrl.limits
    max_file_bytes = int(limits.max_audio_buffer_bytes) + 4096
    file_size = resolved.stat().st_size
    if file_size > max_file_bytes:
        return ToolResult(
            False,
            f"WAV file size ({file_size} bytes) exceeds maximum limit ({max_file_bytes} bytes).",
            error_code="size_limit_exceeded",
        )

    allow_cloud = bool(args.get("allow_cloud", False))
    if allow_cloud and not cfg.allow_cloud_audio:
        return ToolResult(
            False,
            "Cloud STT audio upload is disabled (voice.allow_cloud_audio is False).",
            error_code="consent_denied",
        )

    try:
        res = ctrl.transcribe_wav_file(
            resolved,
            allowed_root=ctx.project_root,
            allow_cloud=allow_cloud,
            approve_cloud_fn=lambda tok, disc: ctx.request_approval(tok, disc),
            language=args.get("language") or None,
            cancel_event=ctx.cancel_event,
            require_enabled=True,
        )
    except VoiceError as exc:
        return _voice_error_result(exc)

    if not res.ok:
        return ToolResult(
            False,
            res.error or "Speech transcription failed.",
            data=_sanitize_tool_data(
                {
                    "provider_id": res.provider_id,
                    "is_cloud": res.is_cloud,
                    "language": res.language,
                    "error": res.error,
                }
            ),
            error_code="stt_error",
        )

    conf_str = f"{res.confidence:.2f}" if res.confidence is not None else "n/a"
    summary = (
        f"Transcribed ({res.provider_id}, lang={res.detected_language or res.language}, "
        f"confidence={conf_str}, cloud={res.is_cloud}, uncertain={res.uncertain}): {res.cleaned_text}"
    )
    data = _sanitize_tool_data(
        {
            "raw_text": res.raw_text,
            "cleaned_text": res.cleaned_text,
            "language": res.language,
            "detected_language": res.detected_language,
            "provider_id": res.provider_id,
            "confidence": res.confidence,
            "duration_seconds": res.duration_seconds,
            "processing_time_ms": res.processing_time_ms,
            "is_cloud": res.is_cloud,
            "uncertain": res.uncertain,
            "uncertainty_reason": res.uncertainty_reason,
        }
    )
    return ToolResult(True, summary, data=data)


def _handle_voice_speak(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    from voice_terminal.models import VoiceError

    ctrl = _get_voice_controller(ctx)
    cfg = ctrl.config
    if not cfg.enabled:
        return ToolResult(
            False,
            "Voice mode is disabled (voice.enabled is False). Enable voice mode manually before calling voice_speak.",
            error_code="voice_disabled",
        )

    allow_cloud = bool(args.get("allow_cloud", False))
    if allow_cloud and not cfg.allow_cloud_text:
        return ToolResult(
            False,
            "Cloud TTS text upload is disabled (voice.allow_cloud_text is False).",
            error_code="consent_denied",
        )

    try:
        res = ctrl.speak(
            args["text"],
            allow_cloud=allow_cloud,
            approve_cloud_fn=lambda tok, disc: ctx.request_approval(tok, disc),
            voice=args.get("voice"),
            rate=args.get("rate"),
            volume=args.get("volume"),
            cancel_event=ctx.cancel_event,
            require_enabled=True,
        )
    except VoiceError as exc:
        return _voice_error_result(exc)

    data = _sanitize_tool_data(
        {
            "ok": res.ok,
            "provider_id": res.provider_id,
            "is_cloud": res.is_cloud,
            "spoken_chars": res.spoken_chars,
            "interrupted": res.interrupted,
            "duration_ms": res.duration_ms,
            "error": res.error,
        }
    )
    if not res.ok:
        return ToolResult(
            False,
            res.error or "Speech output failed.",
            data=data,
            cancelled=res.interrupted,
            error_code="cancelled" if res.interrupted else "tts_error",
        )
    return ToolResult(
        True,
        f"Spoken {res.spoken_chars} character(s) via {res.provider_id} (cloud={res.is_cloud}).",
        data=data,
    )


def build_default_tool_registry() -> ToolRegistry:
    """Create NeuroShell's structured Phase 4 tool registry reusing Phases 1-3 safely."""
    registry = ToolRegistry()
    specs = [
        # Project Intelligence
        ToolSpec("project_index", "Build or incrementally update the Phase 3 local project index.", "project_intel", {}, "Index stats", "none", False, RiskClass.LOW, handler=_handle_project_index),
        ToolSpec("project_architecture", "Summarize project languages, entry points, modules, and warnings.", "project_intel", {}, "Architecture report", "none", False, RiskClass.READ_ONLY, handler=_handle_project_architecture),
        ToolSpec("project_search", "Search indexed project symbols/code semantically or by keyword.", "project_intel", {"query": ArgRule(str, True, 200), "top_k": ArgRule(int, False, min_value=1, max_value=20)}, "Ranked matches", "none", False, RiskClass.READ_ONLY, handler=_handle_project_search),
        ToolSpec("project_symbols", "Lookup indexed symbols by name substring with file:line references.", "project_intel", {"name": ArgRule(str, False, 128), "limit": ArgRule(int, False, min_value=1, max_value=50)}, "Symbol list", "none", False, RiskClass.READ_ONLY, handler=_handle_project_symbols),
        ToolSpec("project_dependencies", "Inspect parsed dependency manifests, cycles, and undeclared Python imports.", "project_intel", {}, "Dependency summary", "none", False, RiskClass.READ_ONLY, handler=_handle_project_dependencies),
        ToolSpec("project_graph", "Show resolved internal module import edges.", "project_intel", {}, "Import edge list", "none", False, RiskClass.READ_ONLY, handler=_handle_project_graph),
        ToolSpec("project_circular_deps", "Detect circular internal import cycles with line references.", "project_intel", {}, "Cycle report", "none", False, RiskClass.READ_ONLY, handler=_handle_project_circular),
        ToolSpec("project_find_unused", "Report candidate unused functions, classes, imports, and duplicates.", "project_intel", {}, "Unused candidates", "none", False, RiskClass.READ_ONLY, handler=_handle_project_unused),
        ToolSpec("project_analyze_local", "Analyze redacted project excerpts locally via Ollama (requires LOCAL approval).", "project_intel", {}, "Local AI report", "LOCAL", False, RiskClass.LOW, timeout_seconds=90.0, handler=_handle_analyze_local),
        ToolSpec("project_analyze_cloud", "Analyze redacted project excerpts via Gemini cloud (requires SEND approval).", "project_intel", {}, "Cloud AI report", "SEND", False, RiskClass.MEDIUM, timeout_seconds=60.0, handler=_handle_analyze_cloud),
        # Memory & Context
        ToolSpec("memory_conversations", "Retrieve recent or matching conversation messages.", "memory", {"query": ArgRule(str, False, 200), "limit": ArgRule(int, False, min_value=1, max_value=30)}, "Message snippets", "none", False, RiskClass.READ_ONLY, handler=_handle_memory_conversations),
        ToolSpec("memory_project_list", "List stored memories for the current project.", "memory", {"limit": ArgRule(int, False, min_value=1, max_value=30)}, "Project memories", "none", False, RiskClass.READ_ONLY, handler=_handle_memory_project_list),
        ToolSpec("memory_semantic_search", "Search memories semantically (falls back to keyword when no embedder).", "memory", {"query": ArgRule(str, True, 200), "top_k": ArgRule(int, False, min_value=1, max_value=20)}, "Memory hits", "none", False, RiskClass.READ_ONLY, handler=_handle_memory_semantic_search),
        ToolSpec("memory_similar_tasks", "Retrieve similar historical project tasks.", "memory", {"query": ArgRule(str, True, 200), "top_k": ArgRule(int, False, min_value=1, max_value=20)}, "Task hits", "none", False, RiskClass.READ_ONLY, handler=_handle_memory_similar_tasks),
        ToolSpec("agent_execution_history", "List previous checkpointed agent runs for this project.", "memory", {"limit": ArgRule(int, False, min_value=1, max_value=30)}, "Run history", "none", False, RiskClass.READ_ONLY, handler=_handle_agent_history),
        # System & Filesystem
        ToolSpec("scan_disk", "Run a bounded read-only disk scan for the largest files.", "system", {"top_n": ArgRule(int, False, min_value=1, max_value=25)}, "Disk scan report", "none", False, RiskClass.READ_ONLY, handler=_handle_scan_disk),
        ToolSpec("inspect_project", "List eligible project source files read-only.", "system", {}, "File list", "none", False, RiskClass.READ_ONLY, handler=_handle_inspect_project),
        ToolSpec("organize_project", "Suggest read-only project organization improvements.", "system", {}, "Suggestions", "none", False, RiskClass.READ_ONLY, handler=_handle_organize_project),
        ToolSpec("check_dependencies", "Check Python imports against installed distributions and Gitleaks availability.", "system", {}, "Dependency check", "none", False, RiskClass.READ_ONLY, handler=_handle_check_dependencies),
        ToolSpec("plan_cleanup", "List disposable cache/build directories without deleting anything.", "system", {}, "Candidate list", "none", False, RiskClass.READ_ONLY, handler=_handle_plan_cleanup),
        ToolSpec("cleanup_project", "Delete disposable junk directories after preview, snapshot, and typed DELETE approval.", "system", {}, "Cleanup summary", "DELETE", True, RiskClass.MEDIUM, idempotent=False, handler=_handle_cleanup_project),
        # Git
        ToolSpec("check_git_status", "Show read-only Git working tree status.", "git", {}, "Git status", "none", False, RiskClass.READ_ONLY, handler=_handle_check_git_status),
        ToolSpec("git_staged_diff", "Inspect staged filenames and diff summary without printing credential contents.", "git", {}, "Staged diff stat", "none", False, RiskClass.READ_ONLY, handler=_handle_git_staged_diff),
        ToolSpec("init_git", "Initialize a Git repository after typed INIT GIT approval.", "git", {}, "Init result", "INIT GIT", True, RiskClass.MEDIUM, idempotent=False, handler=_handle_init_git),
        ToolSpec("commit_code", "Commit pre-staged changes after Gitleaks scan and typed REVIEWED COMMIT approval.", "git", {"message": ArgRule(str, True, 256)}, "Commit result", "REVIEWED COMMIT", True, RiskClass.HIGH, timeout_seconds=60.0, idempotent=False, handler=_handle_commit_code),
        # Engineering (read-only visibility; patching & tests stay behind Phase 5 approval gates)
        ToolSpec("code_detect_tests", "Detect supported validation/test tools for the project (read-only).", "project_intel", {}, "Validation tools", "none", False, RiskClass.READ_ONLY, handler=_handle_code_detect_tests),
        ToolSpec("code_task_history", "List recent Phase 5 software engineering tasks for this project.", "memory", {"limit": ArgRule(int, False, min_value=1, max_value=30)}, "Engineering tasks", "none", False, RiskClass.READ_ONLY, handler=_handle_code_task_history),
        # System Intelligence (Phase 6 — strictly read-only, zero privileged actions)
        ToolSpec("system_overview", "Collect a concise read-only system health and hardware overview.", "system", {}, "System overview", "none", False, RiskClass.READ_ONLY, handler=_handle_system_overview),
        ToolSpec("system_cpu", "Inspect CPU model, cores, frequency, and utilization.", "system", {}, "CPU metrics", "none", False, RiskClass.READ_ONLY, handler=_handle_system_cpu),
        ToolSpec("system_memory", "Inspect RAM and swap/page-file utilization.", "system", {}, "Memory metrics", "none", False, RiskClass.READ_ONLY, handler=_handle_system_memory),
        ToolSpec("system_gpu", "Inspect supported GPU hardware and utilization.", "system", {}, "GPU metrics", "none", False, RiskClass.READ_ONLY, handler=_handle_system_gpu),
        ToolSpec("system_temperature", "Inspect readable thermal sensors.", "system", {}, "Temperature metrics", "none", False, RiskClass.READ_ONLY, handler=_handle_system_temperature),
        ToolSpec("system_battery", "Inspect battery charge, AC state, and health where supported.", "system", {}, "Battery metrics", "none", False, RiskClass.READ_ONLY, handler=_handle_system_battery),
        ToolSpec("system_storage", "Inspect disk partition capacity and free space (non-recursive).", "system", {}, "Storage metrics", "none", False, RiskClass.READ_ONLY, handler=_handle_system_storage),
        ToolSpec("system_processes", "List running processes sorted by memory or CPU (no command lines).", "system", {"sort_by": ArgRule(str, False, 16), "pid": ArgRule(int, False, min_value=0, max_value=10_000_000), "limit": ArgRule(int, False, min_value=1, max_value=50)}, "Process list", "none", False, RiskClass.READ_ONLY, handler=_handle_system_processes),
        ToolSpec("system_services", "List OS services read-only where supported.", "system", {"limit": ArgRule(int, False, min_value=1, max_value=50)}, "Service list", "none", False, RiskClass.READ_ONLY, handler=_handle_system_services),
        ToolSpec("system_network", "Inspect network interfaces and cumulative byte/error counters.", "system", {}, "Network metrics", "none", False, RiskClass.READ_ONLY, handler=_handle_system_network),
        ToolSpec("system_health", "Analyze system metrics deterministically for warnings and bottlenecks.", "system", {}, "Health report", "none", False, RiskClass.READ_ONLY, handler=_handle_system_health),
        ToolSpec("system_monitor", "Collect bounded in-memory monitoring samples (no background thread).", "system", {"interval_seconds": ArgRule(float, False, min_value=0.5, max_value=10.0), "duration_seconds": ArgRule(float, False, min_value=0.5, max_value=30.0)}, "Monitor samples", "none", False, RiskClass.READ_ONLY, timeout_seconds=45.0, handler=_handle_system_monitor),
        # Duplicate File Finder (Phase 7 — read-only scan; deletion requires CLI typed DELETE)
        ToolSpec("find_duplicates", "Find exact duplicate regular files via bounded size/partial/full SHA-256 hashing.", "system", {"min_size_bytes": ArgRule(int, False, min_value=0, max_value=1_000_000_000), "include_ignored": ArgRule(bool, False), "limit": ArgRule(int, False, min_value=1, max_value=50)}, "Duplicate scan report", "none", False, RiskClass.READ_ONLY, timeout_seconds=30.0, handler=_handle_find_duplicates),
        # Safe Downloads, Archive Extraction & Package Manager Integration (Phase 8)
        ToolSpec(
            "download_preview",
            "Validate HTTPS URL, DNS/SSRF policy, and destination path read-only with HEAD preview.",
            "downloads",
            {
                "url": ArgRule(str, True, 2048),
                "dest_dir": ArgRule(str, False, 256),
                "filename": ArgRule(str, False, 256),
                "expected_sha256": ArgRule(str, False, 64),
            },
            "Download preview metadata",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=True,
            timeout_seconds=30.0,
            idempotent=True,
            handler=_handle_download_preview,
        ),
        ToolSpec(
            "download_file",
            "Download an HTTPS file with DNS pinning, bounded streaming, SHA-256 check, and typed DOWNLOAD FILE approval.",
            "downloads",
            {
                "url": ArgRule(str, True, 2048),
                "dest_dir": ArgRule(str, False, 256),
                "filename": ArgRule(str, False, 256),
                "expected_sha256": ArgRule(str, False, 64),
            },
            "Completed download record",
            "DOWNLOAD FILE",
            True,
            RiskClass.MEDIUM,
            project_scoped=True,
            timeout_seconds=300.0,
            idempotent=False,
            handler=_handle_download_file,
        ),
        ToolSpec(
            "download_status",
            "Inspect a specific download ID or recent bounded download records.",
            "downloads",
            {
                "download_id": ArgRule(str, False, 64),
                "limit": ArgRule(int, False, min_value=1, max_value=50),
            },
            "Download status records",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=10.0,
            idempotent=True,
            handler=_handle_download_status,
        ),
        ToolSpec(
            "download_verify",
            "Compute local SHA-256 of a project file and optionally verify against an expected SHA-256.",
            "downloads",
            {
                "file_path": ArgRule(str, True, 256),
                "expected_sha256": ArgRule(str, False, 64),
            },
            "Checksum verification report",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=True,
            timeout_seconds=60.0,
            idempotent=True,
            handler=_handle_download_verify,
        ),
        ToolSpec(
            "inspect_archive",
            "Inspect a ZIP/TAR/TGZ/TBZ2/TXZ archive read-only for structure, limits, and traversal/bomb risks.",
            "downloads",
            {"archive_path": ArgRule(str, True, 256)},
            "Archive inspection report",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=True,
            timeout_seconds=30.0,
            idempotent=True,
            handler=_handle_inspect_archive,
        ),
        ToolSpec(
            "extract_archive_preview",
            "Preview safe manual archive extraction into a unique staging directory inside project destination.",
            "downloads",
            {
                "archive_path": ArgRule(str, True, 256),
                "dest_dir": ArgRule(str, False, 256),
            },
            "Extraction preview metadata",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=True,
            timeout_seconds=30.0,
            idempotent=True,
            handler=_handle_extract_archive_preview,
        ),
        ToolSpec(
            "extract_archive",
            "Manually extract an archive entry-by-entry into a controlled staging directory after typed EXTRACT ARCHIVE approval.",
            "downloads",
            {
                "archive_path": ArgRule(str, True, 256),
                "dest_dir": ArgRule(str, False, 256),
            },
            "Extraction result",
            "EXTRACT ARCHIVE",
            True,
            RiskClass.MEDIUM,
            project_scoped=True,
            timeout_seconds=180.0,
            idempotent=False,
            handler=_handle_extract_archive,
        ),
        ToolSpec(
            "package_manager_status",
            "Detect OS package manager availability, version, sources, and privilege scope read-only.",
            "system",
            {"manager": ArgRule(str, False, 32)},
            "Package manager status",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=30.0,
            idempotent=True,
            handler=_handle_package_manager_status,
        ),
        ToolSpec(
            "search_packages",
            "Search packages via the OS package manager using a strict single-line query.",
            "system",
            {
                "query": ArgRule(str, True, 128),
                "manager": ArgRule(str, False, 32),
            },
            "Package search results",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=30.0,
            idempotent=True,
            handler=_handle_search_packages,
        ),
        ToolSpec(
            "inspect_package",
            "Inspect package metadata read-only by strict manager-validated package identifier.",
            "system",
            {
                "package_id": ArgRule(str, True, 128),
                "manager": ArgRule(str, False, 32),
            },
            "Package metadata",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=30.0,
            idempotent=True,
            handler=_handle_inspect_package,
        ),
        ToolSpec(
            "install_package_preview",
            "Preview package installation including exact argv, scope, privileges, and script-execution warnings.",
            "system",
            {
                "package_id": ArgRule(str, True, 128),
                "manager": ArgRule(str, False, 32),
                "scope": ArgRule(str, False, 16),
            },
            "Package install preview",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=30.0,
            idempotent=True,
            handler=_handle_install_package_preview,
        ),
        ToolSpec(
            "install_package",
            "Install a package via fixed adapter argv after typed INSTALL PACKAGE approval without auto-elevation.",
            "system",
            {
                "package_id": ArgRule(str, True, 128),
                "manager": ArgRule(str, False, 32),
                "scope": ArgRule(str, False, 16),
            },
            "Package install result",
            "INSTALL PACKAGE",
            True,
            RiskClass.HIGH,
            project_scoped=False,
            timeout_seconds=150.0,
            idempotent=False,
            handler=_handle_install_package,
        ),
        # Voice Terminal (Phase 9 — non-capturing, privacy-gated; mic capture excluded from ToolRegistry)
        ToolSpec(
            "voice_status",
            "Inspect voice terminal enabled state, session status, active devices, providers, and privacy summary.",
            "voice",
            {},
            "Voice terminal status snapshot",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=10.0,
            idempotent=True,
            handler=_handle_voice_status,
        ),
        ToolSpec(
            "voice_list_devices",
            "Discover audio input and output devices passively without activating the microphone.",
            "voice",
            {},
            "Audio device list",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=10.0,
            idempotent=True,
            handler=_handle_voice_list_devices,
        ),
        ToolSpec(
            "voice_session_status",
            "Inspect current voice session ID, state machine state, interaction mode, and elapsed time.",
            "voice",
            {},
            "Voice session status",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=False,
            timeout_seconds=10.0,
            idempotent=True,
            handler=_handle_voice_session_status,
        ),
        ToolSpec(
            "voice_transcribe",
            "Transcribe an existing project WAV file (local-first; cloud requires voice.allow_cloud_audio and SEND AUDIO approval).",
            "voice",
            {
                "wav_path": ArgRule(str, True, 256),
                "language": ArgRule(str, False, 16),
                "allow_cloud": ArgRule(bool, False),
            },
            "Structured transcription result",
            "none",
            False,
            RiskClass.READ_ONLY,
            project_scoped=True,
            timeout_seconds=60.0,
            idempotent=True,
            handler=_handle_voice_transcribe,
        ),
        ToolSpec(
            "voice_speak",
            "Speak bounded text via TTS (local-first; cloud requires voice.allow_cloud_text and SEND TEXT approval).",
            "voice",
            {
                "text": ArgRule(str, True, 500),
                "voice": ArgRule(str, False, 64),
                "rate": ArgRule(float, False, min_value=0.5, max_value=2.0),
                "volume": ArgRule(float, False, min_value=0.0, max_value=1.0),
                "allow_cloud": ArgRule(bool, False),
            },
            "Speech synthesis result",
            "none",
            False,
            RiskClass.LOW,
            project_scoped=False,
            timeout_seconds=30.0,
            idempotent=False,
            handler=_handle_voice_speak,
        ),
    ]
    for spec in specs:
        registry.register(spec)
    return registry

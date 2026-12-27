"""Structured, validated software engineering planning built on Phase 4 models."""

from __future__ import annotations

from typing import Any, Callable, Protocol

from agent.task_models import AgentValidationError, strict_json_loads
from engineering.code_context import format_untrusted_context


class EngineeringProvider(Protocol):
    """Provider-independent interface for planning, patch generation, and debugging."""

    def complete(self, prompt: str) -> str:
        ...


class CallableEngineeringProvider:
    """Adapts any callable (e.g., local Ollama reasoning) to EngineeringProvider."""

    def __init__(self, fn: Callable[[str], str], *, is_cloud: bool = False) -> None:
        self._fn = fn
        self.is_cloud = is_cloud

    def complete(self, prompt: str) -> str:
        return self._fn(prompt)


def build_coding_plan_prompt(goal: str, context: dict[str, Any]) -> str:
    return (
        "You are NeuroShell's software engineering planner. Return ONE JSON object with keys:\n"
        "  objective (string),\n"
        "  affected_files (list of project-relative paths),\n"
        "  steps (list of objects with step_id, description, dependencies, kind ['analyze'|'patch'|'test'|'review']),\n"
        "  required_tests (list of strings),\n"
        "  optional_improvements (list of strings),\n"
        "  risks (list of strings),\n"
        "  architectural_impact (string).\n"
        "Do not output markdown or claim pre-approved edits/commands.\n\n"
        f"GOAL: {goal}\n\n"
        f"{format_untrusted_context(context)}\n"
    )


def validate_coding_plan(raw_response: str | dict[str, Any]) -> dict[str, Any]:
    """Deterministically validate a structured Phase 5 implementation plan."""
    data = strict_json_loads(raw_response) if isinstance(raw_response, str) else raw_response
    if not isinstance(data, dict):
        raise AgentValidationError("Coding plan must be a JSON object.")
    allowed = {
        "objective", "affected_files", "steps", "required_tests",
        "optional_improvements", "risks", "architectural_impact",
    }
    extra = set(data) - allowed
    if extra:
        raise AgentValidationError(f"Unexpected coding plan field(s): {', '.join(sorted(extra))}.")

    objective = str(data.get("objective", "")).strip()
    if not objective:
        raise AgentValidationError("Coding plan requires a non-empty 'objective'.")
    steps = data.get("steps")
    if not isinstance(steps, list) or not steps or len(steps) > 12:
        raise AgentValidationError("Coding plan 'steps' must contain 1 to 12 items.")

    seen_ids: set[str] = set()
    clean_steps: list[dict[str, Any]] = []
    valid_kinds = {"analyze", "patch", "test", "review"}
    for idx, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            raise AgentValidationError(f"Coding plan step #{idx} must be an object.")
        sid = str(step.get("step_id", "")).strip()
        if not sid or sid in seen_ids:
            raise AgentValidationError(f"Invalid or duplicate step_id {sid!r}.")
        seen_ids.add(sid)
        kind = str(step.get("kind", "analyze")).casefold()
        if kind not in valid_kinds:
            raise AgentValidationError(f"Unsupported coding step kind {kind!r}.")
        deps = step.get("dependencies", [])
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise AgentValidationError(f"Step {sid!r} dependencies must be a list of strings.")
        clean_steps.append(
            {
                "step_id": sid,
                "description": str(step.get("description", ""))[:300],
                "dependencies": list(deps),
                "kind": kind,
            }
        )

    # Check dependency references and cycle freedom.
    for s in clean_steps:
        for dep in s["dependencies"]:
            if dep == s["step_id"] or dep not in seen_ids:
                raise AgentValidationError(f"Invalid dependency {dep!r} in step {s['step_id']!r}.")
    remaining = {s["step_id"]: set(s["dependencies"]) for s in clean_steps}
    while remaining:
        ready = [sid for sid, deps in remaining.items() if not deps]
        if not ready:
            raise AgentValidationError("Coding plan contains circular step dependencies.")
        for sid in ready:
            del remaining[sid]
        for deps in remaining.values():
            deps.difference_update(ready)

    def _str_list(key: str, max_items: int = 20) -> list[str]:
        val = data.get(key, [])
        if not isinstance(val, list):
            return []
        return [str(x)[:200] for x in val[:max_items]]

    return {
        "objective": objective[:300],
        "affected_files": _str_list("affected_files", 20),
        "steps": clean_steps,
        "required_tests": _str_list("required_tests", 15),
        "optional_improvements": _str_list("optional_improvements", 10),
        "risks": _str_list("risks", 10),
        "architectural_impact": str(data.get("architectural_impact", ""))[:400],
    }


def create_coding_plan(goal: str, context: dict[str, Any], provider: EngineeringProvider) -> dict[str, Any]:
    prompt = build_coding_plan_prompt(goal, context)
    return validate_coding_plan(provider.complete(prompt).strip())


def format_coding_plan_preview(plan: dict[str, Any]) -> str:
    lines = [f"Coding Plan Objective: {plan['objective']}"]
    if plan["affected_files"]:
        lines.append("Affected files: " + ", ".join(plan["affected_files"]))
    lines.append("Steps:")
    for step in plan["steps"]:
        deps = f" [depends on: {', '.join(step['dependencies'])}]" if step["dependencies"] else ""
        lines.append(f"  - {step['step_id']} ({step['kind']}): {step['description']}{deps}")
    if plan["required_tests"]:
        lines.append("Required tests: " + ", ".join(plan["required_tests"]))
    if plan["risks"]:
        lines.append("Risks: " + "; ".join(plan["risks"]))
    if plan["architectural_impact"]:
        lines.append("Architectural impact: " + plan["architectural_impact"])
    lines.append("Note: Approving this plan does NOT authorize file patches or test execution.")
    return "\n".join(lines)

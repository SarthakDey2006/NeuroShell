"""Bounded agent loop with per-action authorization and scoped tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

from rich.console import Console

from agent.cleanup_agent import execute_cleanup, plan_cleanup
from agent.dependency_agent import check_dependencies
from agent.git_agent import commit_changes, get_git_status, init_git
from agent.project_analyzer import collect_project_excerpts, collect_project_files, redact_secrets
from agent.agent_brain import organize_project
from agent.planner_agent import plan_task
from core.ai_engine import AIError, analyze_project, analyze_project_local, local_agent_reasoning


console = Console()
AgentReasoner = Callable[[str], str]
InputFunction = Callable[[str], str]

READ_ONLY_ACTIONS = {
    "analyze_project", "organize_project", "optimize_project",
    "check_git_status", "check_dependencies", "finish",
}
MUTATING_ACTIONS = {"cleanup_project", "init_git", "commit_code"}
AVAILABLE_ACTIONS = READ_ONLY_ACTIONS | MUTATING_ACTIONS


def _typed_approval(
    token: str,
    description: str,
    input_fn: InputFunction,
) -> bool:
    console.print(description, markup=False, style="yellow")
    answer = input_fn(f"Type {token} to approve, or anything else to cancel: ")
    return answer.strip() == token


def _parse_decision(response: str) -> tuple[str, str, str]:
    def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate agent response fields are not allowed.")
            result[key] = value
        return result

    parsed = json.loads(response, object_pairs_hook=reject_duplicate_keys)
    if not isinstance(parsed, dict) or not set(parsed).issubset({"thought", "action", "parameter"}):
        raise ValueError("Unexpected agent response fields.")
    thought = parsed.get("thought", "")
    action = parsed.get("action", "")
    parameter = parsed.get("parameter", "")
    if not isinstance(thought, str) or not isinstance(action, str) or not isinstance(parameter, str):
        raise ValueError("Agent response fields must be strings.")
    if action not in AVAILABLE_ACTIONS:
        raise ValueError("Agent selected a tool that is not available.")
    return thought[:1000], action, parameter[:256]


def run_agent(
    goal: str,
    *,
    root: str | Path = ".",
    reasoner: AgentReasoner | None = None,
    input_fn: InputFunction | None = None,
) -> None:
    project_root = Path(root).resolve(strict=True)
    think = reasoner or local_agent_reasoning
    read_input = input_fn or input
    console.print("\nNeuroShell Agent Mode Started", style="bold magenta")
    console.print(f"Goal: {goal}\n", markup=False, style="yellow")

    actions_taken: list[str] = []
    last_result = "None"

    for step in range(8):
        prompt = f"""
You are NeuroShell's tool planner. Select one action to advance this goal.
GOAL: {goal}
PREVIOUS ACTIONS: {actions_taken}
LAST RESULT: {last_result}

Available actions: {sorted(AVAILABLE_ACTIONS)}
Mutating actions always require a separate user approval. Approval must never be assumed.
Project analysis sends selected source files to the configured cloud provider and requires approval.
Return one JSON object with string fields thought, action, and optional parameter.
Do not include markdown or additional fields.
"""
        try:
            response = think(prompt)
            thought, action, parameter = _parse_decision(response.strip())
        except AIError as exc:
            console.print(str(exc), markup=False, style="red")
            break
        except (OSError, ValueError, json.JSONDecodeError):
            console.print("Agent stopped: it could not produce a valid tool decision.", style="red")
            break

        if len(actions_taken) >= 2 and actions_taken[-1] == action and actions_taken[-2] == action:
            console.print("Agent repeated an action; stopping to prevent a loop.", style="yellow")
            break
        actions_taken.append(action)
        if thought:
            console.print(f"Agent thought: {thought}", markup=False, style="cyan")

        if action == "finish":
            console.print("Agent finished.", style="green")
            break

        if action == "analyze_project":
            files, redaction_count = collect_project_excerpts(project_root)
            if not files:
                last_result = "No eligible project files were found."
                continue
            redacted_files: list[tuple[str, str]] = []
            for path, content in files:
                cleaned, count = redact_secrets(content)
                redacted_files.append((path, cleaned))
                redaction_count += count
            total_bytes = sum(len(content.encode("utf-8")) for _path, content in redacted_files)
            file_list = "\n".join(
                f"- {path} ({len(content.encode('utf-8'))} bytes)"
                for path, content in redacted_files
            )
            redaction_note = (
                f"\nRedacted {redaction_count} secret-like pattern(s) before preview."
                if redaction_count
                else ""
            )
            preview = (
                f"Analyze {len(redacted_files)} selected source files ({total_bytes} bytes)?{redaction_note}\n{file_list}"
            )
            console.print(preview, markup=False, style="yellow")
            choice = read_input(
                "Type SEND to approve cloud sharing, LOCAL for Ollama-only local analysis, or anything else to cancel: "
            ).strip()
            if choice not in {"SEND", "LOCAL"}:
                console.print("Cancelled. No project files were sent.", style="yellow")
                break
            try:
                last_result = (
                    analyze_project_local(redacted_files)
                    if choice == "LOCAL"
                    else analyze_project(redacted_files)
                )
                console.print(last_result, markup=False)
            except AIError as exc:
                last_result = str(exc)
                console.print(last_result, markup=False, style="red")

        elif action == "cleanup_project":
            actions = plan_cleanup(project_root)
            if not actions:
                last_result = "No cleanup candidates were found."
                console.print(last_result, markup=False)
                continue
            preview = "Cleanup preview (project-relative paths):\n" + "\n".join(f"- {path}" for path in actions)
            console.print(preview, markup=False, style="yellow")
            result = execute_cleanup(
                actions,
                project_root,
                approve=lambda items: items == actions and _typed_approval(
                    "DELETE", "Delete only the listed cleanup candidates?", read_input
                ),
            )
            if result.cancelled:
                console.print("Cancelled. No files were deleted.", style="yellow")
                break
            last_result = f"Deleted {len(result.deleted)} cleanup candidate(s); {len(result.failed)} failed."
            console.print(last_result, markup=False)

        elif action == "init_git":
            last_result = init_git(
                project_root,
                approve=lambda prompt: _typed_approval("INIT GIT", prompt, read_input),
            )
            console.print(last_result, markup=False)
            if "cancelled" in last_result.casefold():
                break

        elif action == "commit_code":
            last_result = commit_changes(
                parameter,
                project_root,
                approve=lambda preview: _typed_approval("REVIEWED COMMIT", preview, read_input),
            )
            console.print(last_result, markup=False)
            if "cancelled" in last_result.casefold():
                break
            if "Successfully committed" in last_result:
                break

        elif action == "organize_project":
            suggestions = organize_project(project_root)
            last_result = "\n".join(suggestions)
            console.print(last_result, markup=False)

        elif action == "optimize_project":
            plan = plan_task(goal)
            last_result = "\n".join(step[1] for step in plan) if plan else "No optimization steps were suggested."
            console.print(last_result, markup=False)

        elif action == "check_git_status":
            last_result = get_git_status(project_root)
            console.print(last_result, markup=False)

        elif action == "check_dependencies":
            last_result = check_dependencies(project_root)
            console.print(last_result, markup=False)

        if step == 7:
            console.print("Agent reached its eight-step limit.", style="yellow")

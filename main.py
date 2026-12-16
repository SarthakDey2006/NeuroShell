"""NeuroShell's interactive, default-deny terminal assistant."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Callable

from rich.console import Console

from agent.agent_brain import organize_project
from agent.agent_loop import run_agent
from agent.cleanup_agent import CleanupResult, execute_cleanup, plan_cleanup
from agent.disk_scanner import scan_disk, scan_disk_detailed
from agent.planner_agent import plan_task
from agent.project_analyzer import collect_project_excerpts, collect_project_files, redact_secrets
from core.ai_engine import AIError, analyze_project, analyze_project_local, hybrid_ai_router
from core.command_executor import CommandExecution, execute_plan
from core.config import COMMAND_TIMEOUT_SECONDS
from core.intent_detector import detect_intent
from core.memory_engine import MemoryStoreError, get_command, learn_command, suggest
from core.security_validator import (
    CommandPlan,
    RiskLevel,
    analyze_command,
    parse_command_plan,
    parse_legacy_memory_command,
)
from core.shell_adapter import detect_shell_profile, format_command
from core.process_runner import ProcessCancelledError, ProcessTimeoutError


console = Console()
InputFunction = Callable[[str], str]


_DEFAULT_COLLECT_PROJECT_FILES = collect_project_files


def _get_input(prompt: str, input_fn: InputFunction | None) -> str:
    return (input_fn or input)(prompt)


def _parse_analyze_request(user_input: str) -> tuple[Path, bool]:
    """Extract optional target project directory and local-only modifier."""
    text = user_input.strip()
    match = re.match(r"^analyze(?:\s+this)?\s+project(?:\s+(?P<rest>.*))?$", text, re.IGNORECASE)
    if not match:
        tokens = set(re.findall(r"[a-z0-9]+", text.casefold()))
        return Path.cwd(), bool(tokens & {"local", "locally", "offline", "ollama"})

    rest = (match.group("rest") or "").strip()
    local_only = False
    while rest:
        lead = re.match(r"^(?:local|locally|offline|ollama)(?:[,.;:]\s*|\s+|$)(?P<tail>.*)$", rest, re.IGNORECASE)
        if lead:
            local_only = True
            rest = lead.group("tail").strip()
            continue
        trail = re.match(r"^(?P<head>.*?)(?:\s+|[,;]\s*)(?:local|locally|offline|ollama)[.!?:;]*$", rest, re.IGNORECASE)
        if trail:
            local_only = True
            rest = trail.group("head").strip()
            continue
        break

    if len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in {'"', "'"}:
        rest = rest[1:-1].strip()
    target = Path(rest).expanduser() if rest else Path.cwd()
    return target, local_only


def handle_analyze_project(user_input: str, *, input_fn: InputFunction | None = None) -> None:
    target_path, local_only_requested = _parse_analyze_request(user_input)
    console.print("Scanning eligible project files...", style="cyan")
    redaction_count = 0
    try:
        target_root = target_path.resolve(strict=True)
        if not target_root.is_dir():
            raise NotADirectoryError(f"Project path is not a directory: {target_root}")
        if collect_project_files is _DEFAULT_COLLECT_PROJECT_FILES:
            raw_files, redaction_count = collect_project_excerpts(target_root)
        else:
            raw_files = collect_project_files(target_root)
    except (OSError, ValueError) as exc:
        console.print(f"Project analysis failed: {type(exc).__name__}", style="red")
        return
    if not raw_files:
        console.print("No eligible source files were found.", style="yellow")
        return
    files: list[tuple[str, str]] = []
    for path, content in raw_files:
        cleaned, count = redact_secrets(content)
        files.append((path, cleaned))
        redaction_count += count
    total_bytes = sum(len(content.encode("utf-8")) for _path, content in files)

    heading = (
        f"Project excerpts prepared for local-only Ollama analysis ({target_root}):"
        if local_only_requested
        else f"Project excerpts proposed for analysis ({target_root}):"
    )
    console.print(heading, style="bold yellow")
    for path, content in files:
        console.print(f"- {path} ({len(content.encode('utf-8'))} bytes)", markup=False)
    if redaction_count:
        console.print(
            f"Redacted {redaction_count} secret-like pattern(s) from excerpts before preview.",
            markup=False,
            style="yellow",
        )
    if local_only_requested:
        console.print(
            f"Total: {len(files)} files, {total_bytes} bytes. Local-only mode: no cloud provider will be contacted.",
            markup=False,
        )
        choice = _get_input(
            "Type LOCAL to analyze locally with Ollama, or anything else to cancel: ",
            input_fn,
        ).strip()
        if choice != "LOCAL":
            console.print("Project analysis cancelled. No files were sent.", style="yellow")
            return
    else:
        console.print(
            f"Total: {len(files)} files, {total_bytes} bytes. Cloud sharing sends these redacted excerpts externally; LOCAL runs Ollama only.",
            markup=False,
        )
        choice = _get_input(
            "Type SEND to approve cloud sharing, LOCAL for Ollama-only local analysis, or anything else to cancel: ",
            input_fn,
        ).strip()
        if choice not in {"SEND", "LOCAL"}:
            console.print("Project analysis cancelled. No files were sent.", style="yellow")
            return

    try:
        report = analyze_project_local(files) if choice == "LOCAL" else analyze_project(files)
    except AIError as exc:
        console.print(str(exc), markup=False, style="red")
        return
    console.print("\nAI Project Report:\n", style="bold green")
    console.print(report, markup=False)


def handle_scan_disk(user_input: str) -> None:
    parts = user_input.split(maxsplit=2)
    path = parts[2].strip() if len(parts) > 2 else "."
    if len(path) >= 2 and path[0] == path[-1] and path[0] in {'"', "'"}:
        path = path[1:-1]
    console.print(f"\nScanning: {path}", style="bold cyan")
    try:
        report = scan_disk_detailed(path)
    except (OSError, ValueError) as exc:
        console.print(f"Disk scan failed: {type(exc).__name__}", style="red")
        return
    console.print(f"Scan root: {report.root}", markup=False)
    console.print(
        f"Files scanned: {report.files_scanned} | Directories visited: {report.directories_visited} | "
        f"Files skipped: {report.files_skipped} | Errors encountered: {report.errors_encountered}",
        markup=False,
    )
    if report.cancelled:
        console.print("Disk scan was cancelled; showing partial results.", style="yellow")
    elif report.limit_reached:
        console.print(
            f"Resource limit reached ({', '.join(report.limit_reasons)}); results may be partial.",
            markup=False,
            style="yellow",
        )
    console.print("\nLargest Files:", style="bold cyan")
    if not report.largest_files:
        console.print("No regular files found.", style="yellow")
        return
    for size, file in report.largest_files:
        console.print(f"{size / 1024 / 1024:.2f} MB -> {file}", markup=False)


def handle_organize_project(user_input: str) -> None:
    console.print("Agent analyzing project...", style="cyan")
    actions = organize_project(Path.cwd())
    console.print("\nAgent Suggestions:", style="bold green")
    for action in actions:
        console.print(f"- {action}", markup=False)


def _approve_cleanup(actions: list[str], input_fn: InputFunction | None = None) -> bool:
    console.print("Cleanup preview (project-relative paths):", style="bold yellow")
    for action in actions:
        console.print(f"- Delete {action}", markup=False)
    return _get_input("Type DELETE to approve these paths: ", input_fn).strip() == "DELETE"


def handle_clean_project(user_input: str) -> None:
    actions = plan_cleanup(Path.cwd())
    if not actions:
        console.print("No junk folders found.", style="green")
        return
    result = execute_cleanup(actions, Path.cwd(), approve=_approve_cleanup)
    if result.cancelled:
        console.print("Cleanup cancelled. No files were deleted.", style="yellow")
    else:
        console.print(
            f"Cleanup finished: {len(result.deleted)} deleted, {len(result.failed)} failed.",
            markup=False,
            style="green" if not result.failed else "yellow",
        )


def handle_optimize_project(user_input: str) -> None:
    plan = plan_task(user_input)
    if not plan:
        console.print("No optimization needed.", style="green")
        return
    console.print("\nOptimization Plan:", style="bold yellow")
    for _action, description in plan:
        console.print(f"- {description}", markup=False)
    if _get_input("Type EXECUTE to review and run this plan: ", None).strip() != "EXECUTE":
        console.print("Optimization cancelled. No changes were made.", style="yellow")
        return

    for action, _description in plan:
        if action == "cleanup":
            candidates = plan_cleanup(Path.cwd())
            if candidates:
                result = execute_cleanup(candidates, Path.cwd(), approve=_approve_cleanup)
                if result.cancelled:
                    console.print("Remaining optimization steps cancelled.", style="yellow")
                    return
        elif action == "structure":
            logs_path = Path.cwd() / "logs"
            if logs_path.exists():
                console.print("logs directory already exists.", markup=False)
            else:
                if _get_input("Type CREATE to create the project logs directory: ", None).strip() != "CREATE":
                    console.print("Remaining optimization steps cancelled.", style="yellow")
                    return
                try:
                    logs_path.mkdir()
                    console.print("[OK] logs folder created", markup=False)
                except OSError as exc:
                    console.print(f"Could not create logs directory: {type(exc).__name__}", markup=False, style="red")
                    return
        elif action == "report":
            console.print("[OK] Optimization plan completed", markup=False)


def handle_run_agent(user_input: str) -> None:
    goal = user_input[len("agent "):].strip()
    run_agent(goal, root=Path.cwd())


def _display_plan(plan: CommandPlan) -> str:
    return format_command([plan.executable, *plan.args], detect_shell_profile())


def execute_system_command(
    command: str | CommandPlan,
    original_input: str,
    from_memory: bool = False,
    *,
    root: str | os.PathLike[str] = ".",
    input_fn: InputFunction | None = None,
    executor: Callable[..., CommandExecution] = execute_plan,
) -> bool:
    try:
        if isinstance(command, CommandPlan):
            plan = command
        elif from_memory:
            try:
                plan = parse_command_plan(command)
            except ValueError:
                plan = parse_legacy_memory_command(command)
        else:
            plan = parse_command_plan(command)
    except ValueError as exc:
        console.print(f"Command rejected: {exc}", markup=False, style="bold red")
        return False

    decision = analyze_command(plan, root=root)
    if decision.risk is RiskLevel.BLOCKED:
        console.print(f"Command blocked: {decision.reason}", markup=False, style="bold red")
        return False

    profile = detect_shell_profile()
    preview = _display_plan(plan)
    console.print(f"Target: {profile.display_name} direct execution", markup=False, style="cyan")
    console.print(f"Command preview: {preview}", markup=False, style="bold yellow")
    console.print(f"Policy: {decision.reason}", markup=False)

    if decision.approval_token:
        response = _get_input(
            f"Type {decision.approval_token} to authorize this change: ", input_fn
        )
        approved = response.strip() == decision.approval_token
    else:
        approved = _get_input("Execute this exact command? (y/n): ", input_fn).strip().casefold() == "y"
    if not approved:
        console.print("Cancelled. No command was started.", style="yellow")
        return False

    try:
        result = executor(plan, root=root, timeout=COMMAND_TIMEOUT_SECONDS)
    except (PermissionError, ValueError, FileNotFoundError) as exc:
        console.print(f"Command could not be started: {exc}", markup=False, style="red")
        return False
    except ProcessTimeoutError:
        console.print("Command timed out and was stopped.", style="red")
        return False
    except ProcessCancelledError:
        console.print("Command cancelled and stopped.", style="yellow")
        return False
    except OSError as exc:
        console.print(f"Command failed to start: {type(exc).__name__}", markup=False, style="red")
        return False

    if result.output:
        console.print(result.output, markup=False, soft_wrap=True)
    if result.returncode != 0:
        console.print(f"Command exited with status {result.returncode}.", style="yellow")
        return False
    if not from_memory:
        try:
            learn_command(original_input, plan.to_json())
        except MemoryStoreError as exc:
            console.print(f"Command succeeded but was not saved to memory: {exc}", markup=False, style="yellow")
    console.print("Command completed successfully.", style="green")
    return True


def handle_general_ai(user_input: str, intent: str) -> None:
    try:
        remembered = get_command(user_input)
    except MemoryStoreError as exc:
        console.print(str(exc), markup=False, style="yellow")
        remembered = None
    if remembered:
        console.print("Using a remembered command plan.", style="green")
        execute_system_command(remembered, user_input, from_memory=True)
        return

    try:
        ai_output = hybrid_ai_router(user_input, intent)
    except AIError as exc:
        console.print(str(exc), markup=False, style="red")
        return

    if intent == "general_question":
        console.print(f"AI Response: {ai_output}", markup=False, style="yellow")
        return
    execute_system_command(ai_output, user_input)


COMMAND_REGISTRY = {
    "analyze_project": handle_analyze_project,
    "scan_disk": handle_scan_disk,
    "organize_project": handle_organize_project,
    "clean_project": handle_clean_project,
    "optimize_project": handle_optimize_project,
    "run_agent": handle_run_agent,
}


def main() -> None:
    console.print("Welcome to NeuroShell AI Terminal", style="bold green")
    try:
        while True:
            user_input = input("NeuroShell > ").strip()
            if not user_input:
                continue

            try:
                suggestions = suggest(user_input)
            except (OSError, ValueError, MemoryStoreError) as exc:
                console.print(f"Command memory unavailable: {type(exc).__name__}", style="yellow")
                suggestions = []
            if suggestions:
                best = suggestions[0]
                if user_input.casefold() != best and len(user_input) < len(best):
                    console.print(f"Did you mean -> {best}? (y/n)", markup=False, style="dim")
                    if input().strip().casefold() == "y":
                        user_input = best

            intent = detect_intent(user_input)
            if intent == "exit":
                console.print("Exiting NeuroShell...", style="bold red")
                break
            handler = COMMAND_REGISTRY.get(intent)
            if handler:
                handler(user_input)
            else:
                handle_general_ai(user_input, intent)
    except EOFError:
        console.print("Input closed. Exiting NeuroShell.", style="yellow")
    except KeyboardInterrupt:
        console.print("\nCancelled. Exiting NeuroShell.", style="yellow")


if __name__ == "__main__":
    main()

"""Execute reviewed command plans without invoking an implicit shell."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from core.process_runner import (
    ProcessResult,
    build_safe_subprocess_env,
    resolve_safe_executable,
    run_process,
)
from core.security_validator import CommandPlan, analyze_command, resolve_project_path


@dataclass(frozen=True)
class CommandExecution:
    returncode: int
    output: str = ""


def _execute_builtin(plan: CommandPlan, root: Path) -> CommandExecution:
    name = plan.executable.casefold().removesuffix(".exe")
    args = plan.args

    if name == "pwd":
        return CommandExecution(0, str(root))

    if name in {"ls", "dir"}:
        target = resolve_project_path(args[0] if args else ".", root=root, must_exist=True)
        if not target.is_dir():
            return CommandExecution(1, "Path is not a directory.")
        names = sorted(item.name for item in target.iterdir())
        return CommandExecution(0, "\n".join(names))

    if name in {"cat", "type"}:
        target = resolve_project_path(args[0], root=root, must_exist=True)
        try:
            content = target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return CommandExecution(1, "The selected file is not UTF-8 text.")
        return CommandExecution(0, content)

    if name == "mkdir":
        target = resolve_project_path(args[0], root=root)
        target.mkdir(exist_ok=False)
        return CommandExecution(0, f"Created directory: {target.relative_to(root)}")

    raise ValueError("No internal operation is registered for this command.")


def execute_plan(
    plan: CommandPlan,
    *,
    root: str | os.PathLike[str] = ".",
    timeout: float = 120.0,
) -> CommandExecution:
    """Execute an approved plan; policy is checked again at the boundary."""
    project_root = Path(root).resolve(strict=True)
    decision = analyze_command(plan, root=project_root)
    if not decision.allowed:
        raise PermissionError(decision.reason)

    command_name = plan.executable.casefold().removesuffix(".exe")
    if command_name in {"pwd", "ls", "dir", "cat", "type", "mkdir"}:
        return _execute_builtin(plan, project_root)

    executable = resolve_safe_executable(plan.executable, project_root=project_root)
    if executable is None:
        raise FileNotFoundError(f"Required executable was not found: {plan.executable}")

    extra_env = (
        {"GIT_PAGER": "cat", "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"}
        if command_name == "git"
        else None
    )
    env = build_safe_subprocess_env(extra_env)
    result: ProcessResult = run_process(
        [executable, *plan.args],
        cwd=project_root,
        env=env,
        timeout=timeout,
    )
    return CommandExecution(result.returncode)

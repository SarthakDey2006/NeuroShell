"""Git helpers with explicit authorization and staged-only secret scanning."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

from agent.security_scanner import scan_for_secrets
from core.process_runner import (
    ProcessTimeoutError,
    build_safe_subprocess_env,
    resolve_safe_executable,
    run_process,
)
from core.security_validator import is_credential_path


ApprovalCallback = Callable[[str], bool]


def _git(args: list[str], root: Path, *, timeout: float = 20.0):
    executable = resolve_safe_executable("git", project_root=root)
    if executable is None:
        raise FileNotFoundError("Git executable was not found on a safe PATH.")
    return run_process(
        [executable, *args],
        cwd=root,
        env=build_safe_subprocess_env({"GIT_PAGER": "cat", "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"}),
        timeout=timeout,
        capture_output=True,
    )


def init_git(
    root: str | os.PathLike[str] = ".",
    *,
    approve: ApprovalCallback | None = None,
) -> str:
    """Initialize Git only after a caller provides a separate approval."""
    project_root = Path(root).resolve(strict=True)
    if (project_root / ".git").exists():
        return "A Git repository already exists here. No changes were made."
    if approve is None or not approve(f"Initialize Git in {project_root}? Type INIT GIT to approve."):
        return "Git initialization cancelled. No changes were made."
    try:
        result = _git(["init"], project_root)
    except (OSError, ProcessTimeoutError):
        return "Git initialization failed or timed out. No repository was created."
    if result.returncode != 0:
        return "Git initialization failed. No repository was created."
    return "Git repository initialized after explicit approval."


def get_git_status(root: str | os.PathLike[str] = ".") -> str:
    project_root = Path(root).resolve(strict=True)
    try:
        result = _git(["status", "--short", "--untracked-files=all"], project_root)
    except FileNotFoundError:
        return "Git is not installed or could not be found."
    except (OSError, ProcessTimeoutError):
        return "Git status failed or timed out."
    if result.returncode != 0:
        return "This directory is not a Git repository or Git status failed."
    return result.stdout.strip() or "Working directory is clean."


def _contains_protected_file(paths: list[str]) -> str | None:
    for path in paths:
        if is_credential_path(path):
            return path
    return None


def commit_changes(
    message: str,
    root: str | os.PathLike[str] = ".",
    *,
    approve: ApprovalCallback | None = None,
) -> str:
    """Commit only changes already staged and inspected by the user.

    NeuroShell never stages files here. The caller must inspect the full staged
    patch with ``git diff --cached`` and explicitly approve this commit.
    """
    project_root = Path(root).resolve(strict=True)
    if (
        not isinstance(message, str)
        or not message.strip()
        or len(message) > 256
        or "\n" in message
        or "\r" in message
        or "\x00" in message
    ):
        return "Commit message must be a nonempty single line of at most 256 characters."

    try:
        staged = _git(["diff", "--cached", "--name-only", "-z"], project_root)
        if staged.returncode != 0:
            return "Commit blocked: Could not inspect the Git index."
        paths = [path for path in staged.stdout.split("\x00") if path]
        if not paths:
            return "No staged changes. Stage only the files you intend to commit, then review them."

        protected = _contains_protected_file(paths)
        if protected:
            return "Commit blocked: A protected credential path is staged. Unstage it before committing."

        whitespace = _git(["diff", "--cached", "--check"], project_root)
        if whitespace.returncode != 0:
            return "Commit blocked: The staged diff failed Git's whitespace check."

        summary = _git(["diff", "--cached", "--stat"], project_root)
        if summary.returncode != 0:
            return "Commit blocked: Could not summarize the Git index."

        tree_before = _git(["write-tree"], project_root)
        if tree_before.returncode != 0 or not tree_before.stdout.strip():
            return "Commit blocked: Could not snapshot the Git index."
    except FileNotFoundError:
        return "Commit blocked: Git is not installed or could not be found."
    except (OSError, ProcessTimeoutError):
        return "Commit blocked: Git inspection failed or timed out."

    scan = scan_for_secrets(project_root)
    if not scan.clean:
        return f"Commit blocked: {scan.status} No scanner output or secret values were displayed."

    preview = (
        "Staged files:\n"
        + "\n".join(f"- {path}" for path in paths)
        + "\n\nStaged change summary:\n"
        + (summary.stdout.strip() or "(no diff summary)")
        + "\n\nInspect the full patch with `git diff --cached` in your terminal before approval. "
        "Type REVIEWED COMMIT only after inspecting the patch."
    )
    if approve is None or not approve(preview):
        return "Commit cancelled. The index and working tree were not changed."

    try:
        tree_after = _git(["write-tree"], project_root)
        if tree_after.returncode != 0 or tree_after.stdout.strip() != tree_before.stdout.strip():
            return "Commit blocked: Staged changes were modified after scan/approval."
        result = _git(["commit", "-m", message], project_root, timeout=60.0)
    except (OSError, ProcessTimeoutError):
        return "Commit blocked: Git commit failed or timed out. Review the repository status before retrying."
    if result.returncode != 0:
        return "Commit blocked: Git commit failed. Review the staged diff and repository status before retrying."
    return "Successfully committed the previously staged and reviewed changes."

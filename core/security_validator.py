"""Strict command-plan parsing and default-deny execution policy."""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from core.shell_adapter import ShellProfile, detect_shell_profile


class RiskLevel(str, Enum):
    SAFE = "SAFE"
    CONFIRM = "CONFIRM"
    BLOCKED = "BLOCKED"


@dataclass(frozen=True)
class CommandPlan:
    executable: str
    args: tuple[str, ...]

    def to_json(self) -> str:
        return json.dumps(
            {"executable": self.executable, "args": list(self.args)},
            ensure_ascii=False,
            separators=(",", ":"),
        )


@dataclass(frozen=True)
class PolicyDecision:
    risk: RiskLevel
    reason: str
    approval_token: str | None = None

    @property
    def allowed(self) -> bool:
        return self.risk is not RiskLevel.BLOCKED


MAX_PLAN_BYTES = 16_384
MAX_ARGUMENTS = 64
MAX_ARGUMENT_BYTES = 4_096

_SHELLS_AND_INTERPRETERS = {
    "bash", "sh", "zsh", "dash", "fish", "cmd", "powershell", "pwsh",
    "wscript", "cscript", "node", "ruby", "perl", "php",
}
_ALWAYS_DENIED = {
    "sudo", "su", "doas", "runas", "rm", "rmdir", "del", "erase",
    "format", "shutdown", "reboot", "poweroff", "diskpart", "reg",
    "regedit", "takeown", "icacls", "chmod", "chown", "mkfs",
}
_PROCESS_COMMANDS = {
    "git", "python", "python3", "ollama", "ipconfig", "where", "whoami",
    "which", "hostname", "uname", "find", "rg",
}
_SAFE_GIT_SUBCOMMANDS = {
    "status", "diff", "log", "show", "rev-parse", "ls-files",
}
_DANGEROUS_GIT_ARGS = {
    "-c", "--config-env", "--exec-path", "--git-dir", "--work-tree", "--resolve-git-dir",
    "--ext-diff", "--textconv", "--output", "--no-index", "--exec",
    "--upload-pack", "--receive-pack", "--paginate",
}
_FORBIDDEN_SCRIPT_ARGS = {
    "-c", "-e", "-exec", "--exec", "--eval", "--execute",
    "--pre", "--pre-glob",
}
_SHELL_OPERATOR_TOKENS = {"|", "||", "&", "&&", ";", ">", ">>", "<", "<<", "2>&1"}
_CREDENTIAL_FILENAMES = {
    ".env", ".env.local", ".env.production", "credentials",
    "neuroshell-key.json", "id_rsa", "id_ed25519",
}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON fields are not allowed.")
        result[key] = value
    return result


def parse_command_plan(
    response: str,
    *,
    profile: ShellProfile | None = None,
) -> CommandPlan:
    """Accept only the documented JSON argv shape; reject raw shell text."""
    if not isinstance(response, str) or len(response.encode("utf-8", errors="replace")) > MAX_PLAN_BYTES:
        raise ValueError("AI response is empty or exceeds the command-plan limit.")
    try:
        value = json.loads(response, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError("Expected one JSON command plan; shell text is not accepted.") from exc

    if not isinstance(value, dict) or set(value) != {"executable", "args"}:
        raise ValueError("Command plan must contain only 'executable' and 'args'.")
    executable = value["executable"]
    args = value["args"]
    if not isinstance(executable, str) or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", executable):
        raise ValueError("Command executable must be a simple executable name.")
    if not isinstance(args, list) or len(args) > MAX_ARGUMENTS:
        raise ValueError("Command arguments must be an array of at most 64 strings.")
    if any(
        not isinstance(arg, str)
        or len(arg.encode("utf-8", errors="replace")) > MAX_ARGUMENT_BYTES
        or "\x00" in arg
        or "\n" in arg
        or "\r" in arg
        for arg in args
    ):
        raise ValueError("Command arguments must be bounded single-line strings.")

    return CommandPlan(executable=executable, args=tuple(args))


def parse_legacy_memory_command(command: str) -> CommandPlan:
    """Translate only simple old memory entries; shell syntax remains rejected."""
    if not isinstance(command, str) or not command.strip() or len(command) > MAX_PLAN_BYTES:
        raise ValueError("Legacy memory entry is empty or too large.")
    if any(char in command for char in "'\"`$\\\n\r"):
        raise ValueError("Legacy memory entries with quoting or expansion must be regenerated.")
    tokens = command.split()
    if len(tokens) > MAX_ARGUMENTS + 1 or any(token in _SHELL_OPERATOR_TOKENS for token in tokens):
        raise ValueError("Legacy memory entry contains unsupported shell syntax.")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", tokens[0]):
        raise ValueError("Legacy memory entry is not a simple executable name.")
    return CommandPlan(tokens[0], tuple(tokens[1:]))


def is_credential_path(path: str | os.PathLike[str]) -> bool:
    candidate = Path(path)
    # Strip trailing spaces/dots to match Windows NT path normalization rules.
    normalized_parts = [part.rstrip(" .").casefold() for part in candidate.parts]
    name = (normalized_parts[-1] if normalized_parts else "").strip()
    suffix = Path(name).suffix.casefold() if name else ""
    parts = set(normalized_parts)
    return (
        name in _CREDENTIAL_FILENAMES
        or name.startswith("credentials.")
        or name.startswith(".env.")
        or suffix in {".pem", ".key", ".p12", ".pfx", ".secret"}
        or ".aws" in parts
        or ".ssh" in parts
        or ".secrets" in parts
    )


def resolve_project_path(
    path: str,
    *,
    root: str | os.PathLike[str] = ".",
    must_exist: bool = False,
) -> Path:
    """Resolve an operation path under root, rejecting traversal and symlinks."""
    project_root = Path(root).resolve(strict=True)
    raw = Path(path)
    if os.name == "nt":
        for part in raw.parts:
            if part not in {".", "..", "\\", "/"} and (part.endswith(" ") or part.endswith(".")):
                raise ValueError("Ambiguous trailing spaces or dots in path are not allowed.")
    candidate = raw if raw.is_absolute() else project_root / raw
    lexical = Path(os.path.abspath(candidate))
    try:
        relative = lexical.relative_to(project_root)
    except ValueError as exc:
        raise ValueError("Path must stay inside the project directory.") from exc

    current = project_root
    for part in relative.parts:
        current = current / part
        try:
            is_junction = current.is_junction()
        except (AttributeError, OSError):
            is_junction = False
        if current.is_symlink() or is_junction:
            raise ValueError("Project operations do not follow symlinks or junctions.")

    try:
        resolved = lexical.resolve(strict=must_exist)
        resolved.relative_to(project_root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError("Path must stay inside the project directory.") from exc

    if must_exist and not resolved.exists():
        raise ValueError("The requested project path does not exist.")
    return resolved


def _normalized_executable(name: str) -> str:
    return Path(name.replace("\\", "/")).name.casefold().removesuffix(".exe")


def analyze_command(
    plan: CommandPlan | str,
    *,
    profile: ShellProfile | None = None,
    root: str | os.PathLike[str] = ".",
) -> PolicyDecision:
    """Validate a parsed argv plan. Unknown commands are denied by default."""
    try:
        parsed = plan if isinstance(plan, CommandPlan) else parse_command_plan(plan, profile=profile)
    except ValueError as exc:
        return PolicyDecision(RiskLevel.BLOCKED, str(exc))

    executable = _normalized_executable(parsed.executable)
    args = parsed.args
    selected = profile or detect_shell_profile()
    if any(arg.strip() in _SHELL_OPERATOR_TOKENS for arg in args):
        return PolicyDecision(RiskLevel.BLOCKED, "Shell operators are not supported in direct command plans.")
    if executable in _ALWAYS_DENIED or executable in _SHELLS_AND_INTERPRETERS:
        return PolicyDecision(RiskLevel.BLOCKED, "Destructive commands, privilege tools, and shell interpreters are blocked.")

    if executable in {"ls", "dir"}:
        if len(args) > 1 or any(arg.startswith("-") for arg in args):
            return PolicyDecision(RiskLevel.BLOCKED, "Directory listing accepts at most one project-relative path.")
        try:
            resolve_project_path(args[0] if args else ".", root=root)
        except ValueError as exc:
            return PolicyDecision(RiskLevel.BLOCKED, str(exc))
        return PolicyDecision(RiskLevel.SAFE, "Read-only project directory listing.")

    if executable == "pwd":
        if args:
            return PolicyDecision(RiskLevel.BLOCKED, "pwd does not accept arguments in NeuroShell.")
        return PolicyDecision(RiskLevel.SAFE, "Read-only working-directory query.")

    if executable in {"cat", "type"}:
        if len(args) != 1:
            return PolicyDecision(RiskLevel.BLOCKED, "File display accepts exactly one project-relative path.")
        if is_credential_path(args[0]):
            return PolicyDecision(RiskLevel.BLOCKED, "Credential and environment files cannot be displayed by AI commands.")
        try:
            target = resolve_project_path(args[0], root=root, must_exist=True)
        except ValueError as exc:
            return PolicyDecision(RiskLevel.BLOCKED, str(exc))
        if not target.is_file() or target.stat().st_size > 128 * 1024:
            return PolicyDecision(RiskLevel.BLOCKED, "File display is limited to regular files no larger than 128 KiB.")
        return PolicyDecision(RiskLevel.SAFE, "Read-only project file display.")

    if executable == "mkdir":
        if len(args) != 1 or args[0].startswith("-"):
            return PolicyDecision(RiskLevel.BLOCKED, "Directory creation accepts exactly one project-relative path.")
        try:
            target = resolve_project_path(args[0], root=root)
        except ValueError as exc:
            return PolicyDecision(RiskLevel.BLOCKED, str(exc))
        if target.exists():
            return PolicyDecision(RiskLevel.BLOCKED, "The target already exists; no change was made.")
        return PolicyDecision(RiskLevel.CONFIRM, "Creates one directory inside the project.", "CREATE")

    if executable == "git":
        if not args or args[0].casefold() not in _SAFE_GIT_SUBCOMMANDS:
            return PolicyDecision(RiskLevel.BLOCKED, "Only read-only Git subcommands are available through AI command execution.")
        if any(arg.casefold().split("=", 1)[0] in _DANGEROUS_GIT_ARGS for arg in args[1:]):
            return PolicyDecision(RiskLevel.BLOCKED, "Git options that execute external tools or write files are blocked.")
        return PolicyDecision(RiskLevel.SAFE, "Read-only Git command.")

    if executable in {"python", "python3"}:
        if len(args) == 1 and args[0] in {"--version", "-V"}:
            return PolicyDecision(RiskLevel.SAFE, "Python version query.")
        return PolicyDecision(RiskLevel.BLOCKED, "Python execution is limited to a version query; scripts and code evaluation are blocked.")

    if executable == "ollama":
        if args and args[0].casefold() in {"list", "show"} and len(args) <= 2:
            return PolicyDecision(RiskLevel.SAFE, "Read-only Ollama model query.")
        return PolicyDecision(RiskLevel.BLOCKED, "Only read-only Ollama model queries are available through command execution.")

    if executable in _PROCESS_COMMANDS:
        if any(arg.casefold().split("=", 1)[0] in _FORBIDDEN_SCRIPT_ARGS for arg in args):
            return PolicyDecision(RiskLevel.BLOCKED, "Arguments that invoke scripts or external commands are blocked.")
        if executable in {"hostname", "whoami"} and args:
            return PolicyDecision(RiskLevel.BLOCKED, f"{executable} does not accept arguments in NeuroShell.")
        if executable == "uname" and (
            selected.platform_name != "posix"
            or len(args) > 1
            or (len(args) == 1 and args[0] not in {"-a", "-s", "-r", "-m"})
        ):
            return PolicyDecision(RiskLevel.BLOCKED, "uname accepts only basic POSIX read-only flags.")
        if executable == "rg" and (len(args) != 1 or args[0].startswith("-")):
            return PolicyDecision(RiskLevel.BLOCKED, "ripgrep is limited to one search pattern in the current project.")
        if executable == "find" and args not in {(), (".",)}:
            return PolicyDecision(RiskLevel.BLOCKED, "find is limited to listing the current project; expressions and paths are blocked.")
        if executable == "where" and (
            selected.platform_name != "windows"
            or len(args) != 1
            or args[0].startswith(("/", "-"))
            or "/" in args[0]
            or "\\" in args[0]
        ):
            return PolicyDecision(RiskLevel.BLOCKED, "where accepts one executable name only.")
        if executable == "which" and (
            selected.platform_name != "posix"
            or len(args) != 1
            or args[0].startswith("-")
            or "/" in args[0]
            or "\\" in args[0]
        ):
            return PolicyDecision(RiskLevel.BLOCKED, "which accepts one executable name on POSIX hosts only.")
        if executable == "ipconfig" and selected.platform_name != "windows":
            return PolicyDecision(RiskLevel.BLOCKED, "ipconfig is available only on Windows hosts.")
        if executable == "ipconfig" and args not in {(), ("/all",)}:
            return PolicyDecision(RiskLevel.BLOCKED, "Only read-only ipconfig queries are allowed.")
        return PolicyDecision(RiskLevel.SAFE, "Read-only allowlisted executable.")

    return PolicyDecision(RiskLevel.BLOCKED, "Executable is not on NeuroShell's reviewed command allowlist.")

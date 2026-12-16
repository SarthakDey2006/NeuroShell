"""Host detection and preview formatting for direct, shell-free commands."""

from __future__ import annotations

import os
import platform
import shlex
import subprocess
from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class ShellProfile:
    platform_name: str
    display_name: str
    command_style: str


def detect_shell_profile(platform_name: str | None = None) -> ShellProfile:
    value = (platform_name or os.name).lower()
    if value in {"nt", "win32", "windows"}:
        return ShellProfile("windows", "Windows", "Windows executable arguments")
    if value in {"posix", "linux", "darwin", "macos"}:
        system = platform.system() if platform_name is None else value
        label = "Linux" if system.lower() == "linux" else "POSIX"
        return ShellProfile("posix", label, "POSIX executable arguments")
    return ShellProfile("unknown", "Unknown platform", "direct executable arguments")


def format_command(argv: Sequence[str], profile: ShellProfile | None = None) -> str:
    if not argv:
        return ""
    selected = profile or detect_shell_profile()
    if selected.platform_name == "windows":
        return subprocess.list2cmdline(list(argv))
    return shlex.join(list(argv))


def model_command_contract(profile: ShellProfile | None = None) -> str:
    selected = profile or detect_shell_profile()
    return (
        f"Host platform: {selected.display_name}. Use {selected.command_style}. "
        "Return one direct executable and an array of literal arguments. "
        "Do not return shell scripts, pipelines, redirections, command chains, "
        "PowerShell/cmd/Bash invocation, or interpreter code."
    )

"""Fail-closed Gitleaks integration for the Git index's staged diff."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from core.process_runner import (
    ProcessTimeoutError,
    build_safe_subprocess_env,
    resolve_safe_executable,
    run_process,
)


@dataclass(frozen=True)
class SecretScanResult:
    clean: bool
    status: str


def scan_for_secrets(repo_root: str | os.PathLike[str] = ".") -> SecretScanResult:
    """Scan staged Git content only. Never return Gitleaks output or secret data."""
    try:
        root = Path(repo_root).resolve(strict=True)
    except OSError:
        return SecretScanResult(False, "Repository root could not be resolved; the commit was blocked.")
    if not root.is_dir():
        return SecretScanResult(False, "Repository root is not a directory; the commit was blocked.")
    explicit = os.environ.get("GITLEAKS_PATH", "").strip().strip('"')
    if explicit:
        executable = resolve_safe_executable(
            explicit,
            project_root=root,
            allow_explicit_path=True,
            which_fn=shutil.which,
        )
    else:
        executable = resolve_safe_executable(
            "gitleaks",
            project_root=root,
            which_fn=shutil.which,
        )
    if not executable:
        return SecretScanResult(False, "Gitleaks is not installed or could not be found.")

    try:
        result = run_process(
            [
                executable,
                "git",
                "--staged",
                "--no-banner",
                "--redact",
                "--timeout",
                "60",
                "--exit-code",
                "1",
                str(root),
            ],
            cwd=root,
            env=build_safe_subprocess_env(),
            timeout=70,
            capture_output=True,
        )
    except ProcessTimeoutError:
        return SecretScanResult(False, "Gitleaks timed out; the commit was blocked.")
    except OSError:
        return SecretScanResult(False, "Gitleaks could not be started; the commit was blocked.")

    if result.returncode == 0:
        return SecretScanResult(True, "Staged changes passed the Gitleaks scan.")
    if result.returncode == 1:
        return SecretScanResult(False, "Gitleaks found a possible secret in staged changes.")
    return SecretScanResult(False, "Gitleaks failed; the commit was blocked.")

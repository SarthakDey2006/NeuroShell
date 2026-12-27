"""Bounded subprocess execution with cancellation and no implicit shell."""

from __future__ import annotations

import math
import os
import re
import shutil
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence


_WINDOWS_SCRIPT_SUFFIXES = {
    ".bat", ".cmd", ".com", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1",
}
_APP_ROOT = Path(__file__).resolve().parents[1]

_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:api_?keys?|access_?keys?|secret_?keys?|private_?keys?|"
    r"auth_?(?:tokens?|headers?|keys?)|secrets?|tokens?|passwords?|passwds?|credentials?)(?:$|_)"
)
_EXPLICIT_SENSITIVE_ENV_KEYS = frozenset(
    {
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "HF_TOKEN",
        "HUGGINGFACE_HUB_TOKEN",
        "PYPI_TOKEN",
        "SLACK_TOKEN",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "AZURE_CLIENT_SECRET",
        "STRIPE_API_KEY",
        "TWILIO_AUTH_TOKEN",
        "DOCKER_PASSWORD",
    }
)


def build_safe_subprocess_env(
    extra: Mapping[str, str] | None = None,
    *,
    base: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a sanitized subprocess environment stripped of secret-like variables."""
    source = os.environ if base is None else base
    env_dict: dict[str, str] = {}
    for key, value in source.items():
        if key.upper() in _EXPLICIT_SENSITIVE_ENV_KEYS or _SENSITIVE_ENV_KEY_RE.search(key):
            continue
        env_dict[key] = value
    if os.name == "nt":
        env_dict["NoDefaultCurrentDirectoryInExePath"] = "1"
    if extra:
        env_dict.update(extra)
    return env_dict


def _is_within_directory(candidate: Path, directory: Path) -> bool:
    try:
        candidate.relative_to(directory)
        return True
    except ValueError:
        return False


def _sanitized_search_path(*excluded_roots: Path | None) -> str:
    entries: list[str] = []
    for raw in os.environ.get("PATH", "").split(os.pathsep):
        cleaned = raw.strip().strip('"')
        if not cleaned or cleaned in {".", ".."} or not os.path.isabs(cleaned):
            continue
        try:
            resolved = Path(cleaned).resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_dir():
            continue
        if any(root is not None and _is_within_directory(resolved, root) for root in excluded_roots):
            continue
        entries.append(str(resolved))
    return os.pathsep.join(entries)


def resolve_safe_executable(
    name: str,
    *,
    project_root: str | os.PathLike[str] | None = None,
    allow_explicit_path: bool = False,
    which_fn: Callable[..., str | None] = shutil.which,
) -> str | None:
    """Resolve an executable safely without executing binaries from cwd/project_root."""
    if not isinstance(name, str) or not name.strip() or "\x00" in name:
        return None

    roots: list[Path | None] = [_APP_ROOT]
    try:
        roots.append(Path.cwd().resolve(strict=True))
    except OSError:
        pass
    if project_root is not None:
        try:
            roots.append(Path(project_root).resolve(strict=True))
        except OSError:
            return None

    has_separator = "/" in name or "\\" in name or Path(name).is_absolute()
    if has_separator:
        if not allow_explicit_path:
            return None
        candidate = Path(name)
        if not candidate.is_absolute():
            return None
        lexical = Path(os.path.abspath(candidate))
        if any(root is not None and _is_within_directory(lexical, root) for root in roots):
            return None
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            return None
        if not resolved.is_file():
            return None
        if any(root is not None and _is_within_directory(resolved, root) for root in roots):
            return None
        if os.name == "nt" and resolved.suffix.casefold() in _WINDOWS_SCRIPT_SUFFIXES:
            return None
        return str(resolved)

    search_path = _sanitized_search_path(*roots)
    if not search_path:
        # Still allow injected test stubs of which_fn when PATH is empty.
        if which_fn is shutil.which:
            return None

    found = which_fn(name, path=search_path) if which_fn is shutil.which else which_fn(name)
    if not found:
        return None

    candidate = Path(found)
    # If a real filesystem entry was found, verify it is not from cwd/project_root or a script wrapper.
    if candidate.exists() or "/" in found or "\\" in found or Path(found).is_absolute():
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            return None
        if not resolved.is_file():
            return None
        if any(root is not None and _is_within_directory(resolved, root) for root in roots):
            return None
        if os.name == "nt" and resolved.suffix.casefold() in _WINDOWS_SCRIPT_SUFFIXES:
            return None
        return str(resolved)

    return found


class ProcessTimeoutError(TimeoutError):
    """Raised after a child exceeds its configured runtime limit."""


class ProcessCancelledError(InterruptedError):
    """Raised after the user interrupts a running child process."""


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


def _stop_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return

    try:
        if os.name == "nt":
            process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=1.0)
        return
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass

    try:
        process.terminate()
        process.wait(timeout=1.0)
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
            process.wait(timeout=1.0)
        except (OSError, subprocess.TimeoutExpired):
            pass


def run_process(
    argv: Sequence[str],
    *,
    timeout: float,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    capture_output: bool = False,
    input_text: str | None = None,
) -> ProcessResult:
    """Run a fixed argument vector, terminating the child on timeout/Ctrl+C."""
    if not argv or any(not isinstance(part, str) or "\x00" in part for part in argv):
        raise ValueError("Process arguments must be nonempty strings without NUL bytes.")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Process timeout must be finite and greater than zero.")

    env_dict = dict(env) if env is not None else build_safe_subprocess_env()
    if os.name == "nt":
        env_dict.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

    kwargs: dict[str, object] = {
        "args": list(argv),
        "shell": False,
        "cwd": cwd,
        "env": env_dict,
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE if capture_output else None,
        "stderr": subprocess.PIPE if capture_output else None,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True

    process = subprocess.Popen(**kwargs)  # type: ignore[arg-type]
    try:
        stdout, stderr = process.communicate(input=input_text, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _stop_process(process)
        raise ProcessTimeoutError(
            f"Process exceeded the {timeout:g}s time limit."
        ) from exc
    except KeyboardInterrupt as exc:
        _stop_process(process)
        raise ProcessCancelledError("Process cancelled by user.") from exc

    return ProcessResult(
        returncode=process.returncode if process.returncode is not None else -1,
        stdout=stdout or "",
        stderr=stderr or "",
    )

"""Controlled validation and test command runner (shell=False, explicit approval, sanitized env)."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from agent.project_analyzer import redact_secrets
from core.config import IGNORE_DIRS
from core.process_runner import ProcessCancelledError, ProcessTimeoutError, resolve_safe_executable, run_process
from engineering.models import EngineeringLimits, TestExecutionError, TestRunRecord, ValidationCommand
from engineering.path_guard import is_reparse_point
from engineering.store import EngineeringStore


TokenApprovalFn = Callable[[str, str], bool]

_SAFE_ENV_KEYS = (
    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
    "HOMEDRIVE", "HOMEPATH", "LANG", "LC_ALL", "PYTHONIOENCODING",
    "VIRTUAL_ENV", "COMSPEC", "NUMBER_OF_PROCESSORS",
)

_UNITTEST_RAN_RE = re.compile(r"Ran\s+(\d+)\s+test")
_UNITTEST_FAIL_RE = re.compile(r"failures=(\d+)")
_UNITTEST_ERR_RE = re.compile(r"errors=(\d+)")
_UNITTEST_SKIP_RE = re.compile(r"skipped=(\d+)")
_PYTEST_PASS_RE = re.compile(r"(\d+)\s+passed")
_PYTEST_FAIL_RE = re.compile(r"(\d+)\s+failed")
_PYTEST_ERR_RE = re.compile(r"(\d+)\s+error")
_PYTEST_SKIP_RE = re.compile(r"(\d+)\s+skipped")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sanitized_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if os.name == "nt":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _safe_python_executable(project_root: Path) -> str | None:
    """Use the active Python interpreter only if it is outside the untrusted project root."""
    try:
        exe = Path(sys.executable).resolve(strict=True)
        root = project_root.resolve(strict=True)
        try:
            exe.relative_to(root)
            # Only allow sys.executable inside root when running from an isolated venv inside the workspace.
            in_venv = sys.prefix != sys.base_prefix and any(p.casefold() in {".venv", "venv"} for p in exe.parts)
            if not in_venv or exe.name.casefold() not in {"python.exe", "python", "python3"}:
                return None
        except ValueError:
            pass
        if exe.is_file():
            return str(exe)
    except OSError:
        pass
    return resolve_safe_executable("python", project_root=project_root)


def detect_validation_commands(project_root: str | os.PathLike[str]) -> list[ValidationCommand]:
    """Detect supported read-only/validation tools grounded in the project's actual config."""
    root = Path(project_root).resolve(strict=True)
    cmds: list[ValidationCommand] = []

    has_py = any(root.glob("*.py")) or (root / "tests").is_dir()
    py_exe = _safe_python_executable(root)
    if has_py:
        # Pure in-process AST syntax check (zero subprocess, zero .pyc writes)
        cmds.append(
            ValidationCommand(
                command_id="python_syntax",
                label="Python AST syntax check",
                executable="<in-process-ast>",
                args=(),
                language="python",
                executes_project_code=False,
                description="Parses .py files with stdlib ast.parse without executing project code.",
            )
        )
        if py_exe and (root / "tests").is_dir():
            cmds.append(
                ValidationCommand(
                    command_id="python_unittest",
                    label="Python unittest discovery",
                    executable=py_exe,
                    args=("-B", "-m", "unittest", "discover", "-s", "tests"),
                    language="python",
                    executes_project_code=True,
                    description="Runs project unit tests (executes project and test code).",
                )
            )
        ruff_exe = resolve_safe_executable("ruff", project_root=root)
        if ruff_exe:
            cmds.append(
                ValidationCommand(
                    command_id="python_ruff",
                    label="Ruff lint check",
                    executable=ruff_exe,
                    args=("check", "."),
                    language="python",
                    executes_project_code=False,
                    description="Runs static lint checks with ruff.",
                )
            )
        mypy_exe = resolve_safe_executable("mypy", project_root=root)
        if mypy_exe:
            cmds.append(
                ValidationCommand(
                    command_id="python_mypy",
                    label="Mypy type check",
                    executable=mypy_exe,
                    args=(".",),
                    language="python",
                    executes_project_code=False,
                    description="Runs static type checking with mypy.",
                )
            )

    pkg_json = root / "package.json"
    if pkg_json.is_file() and not is_reparse_point(pkg_json):
        try:
            pkg_data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            scripts = pkg_data.get("scripts", {}) if isinstance(pkg_data, dict) else {}
        except (OSError, json.JSONDecodeError):
            scripts = {}
        npm_exe = resolve_safe_executable("npm", project_root=root)
        if npm_exe and isinstance(scripts, dict) and isinstance(scripts.get("test"), str):
            cmds.append(
                ValidationCommand(
                    command_id="npm_test",
                    label="npm test",
                    executable=npm_exe,
                    args=("test",),
                    language="javascript",
                    executes_project_code=True,
                    description="Runs package.json 'test' script (executes project-controlled scripts).",
                )
            )

    if (root / "tsconfig.json").is_file():
        tsc_exe = resolve_safe_executable("tsc", project_root=root)
        if tsc_exe:
            cmds.append(
                ValidationCommand(
                    command_id="tsc_check",
                    label="TypeScript check (noEmit)",
                    executable=tsc_exe,
                    args=("--noEmit",),
                    language="typescript",
                    executes_project_code=False,
                    description="Runs TypeScript compiler type checking without emitting files.",
                )
            )

    if (root / "CMakeLists.txt").is_file():
        ctest_exe = resolve_safe_executable("ctest", project_root=root)
        if ctest_exe:
            cmds.append(
                ValidationCommand(
                    command_id="ctest",
                    label="CMake CTest",
                    executable=ctest_exe,
                    args=("--output-on-failure",),
                    language="cpp",
                    executes_project_code=True,
                    description="Runs configured CTest suite (executes project binaries).",
                )
            )

    if (root / "pom.xml").is_file():
        mvn_exe = resolve_safe_executable("mvn", project_root=root)
        if mvn_exe:
            cmds.append(
                ValidationCommand(
                    command_id="maven_test",
                    label="Maven test",
                    executable=mvn_exe,
                    args=("test", "-B"),
                    language="java",
                    executes_project_code=True,
                    description="Runs Maven tests (executes project build and test code).",
                )
            )

    if (root / "build.gradle").is_file() or (root / "build.gradle.kts").is_file():
        gradle_exe = resolve_safe_executable("gradle", project_root=root)
        if gradle_exe:
            cmds.append(
                ValidationCommand(
                    command_id="gradle_test",
                    label="Gradle test",
                    executable=gradle_exe,
                    args=("test", "--no-daemon"),
                    language="java",
                    executes_project_code=True,
                    description="Runs Gradle tests (executes project build and test code).",
                )
            )

    return cmds


def parse_test_counts(command_id: str, output: str) -> tuple[int | None, int | None, int | None]:
    """Extract (passed, failed, skipped) counts honestly; returns None where indeterminate."""
    if command_id == "python_unittest":
        ran_m = _UNITTEST_RAN_RE.search(output)
        if not ran_m:
            return None, None, None
        ran = int(ran_m.group(1))
        fails = int(_UNITTEST_FAIL_RE.search(output).group(1)) if _UNITTEST_FAIL_RE.search(output) else 0
        errs = int(_UNITTEST_ERR_RE.search(output).group(1)) if _UNITTEST_ERR_RE.search(output) else 0
        skips = int(_UNITTEST_SKIP_RE.search(output).group(1)) if _UNITTEST_SKIP_RE.search(output) else 0
        total_fail = fails + errs
        passed = max(0, ran - total_fail - skips)
        return passed, total_fail, skips

    if command_id == "python_pytest":
        p_m = _PYTEST_PASS_RE.search(output)
        f_m = _PYTEST_FAIL_RE.search(output)
        e_m = _PYTEST_ERR_RE.search(output)
        s_m = _PYTEST_SKIP_RE.search(output)
        if not any((p_m, f_m, e_m, s_m)):
            return None, None, None
        passed = int(p_m.group(1)) if p_m else 0
        failed = (int(f_m.group(1)) if f_m else 0) + (int(e_m.group(1)) if e_m else 0)
        skipped = int(s_m.group(1)) if s_m else 0
        return passed, failed, skipped

    return None, None, None


def _run_python_syntax_check(root: Path) -> tuple[int, str, int, int]:
    ignored = {name.casefold() for name in IGNORE_DIRS}
    checked = 0
    errors: list[str] = []
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        cur = Path(current)
        dirs[:] = [
            d for d in sorted(dirs, key=str.casefold)
            if d.casefold() not in ignored and not is_reparse_point(cur / d)
        ]
        for fname in sorted(files, key=str.casefold):
            if not fname.endswith(".py"):
                continue
            fpath = cur / fname
            if is_reparse_point(fpath):
                continue
            rel = fpath.relative_to(root).as_posix()
            try:
                ast.parse(fpath.read_text(encoding="utf-8"), filename=rel)
                checked += 1
            except (SyntaxError, UnicodeDecodeError, OSError) as exc:
                errors.append(f"{rel}: {type(exc).__name__} ({exc})")
    if errors:
        return 1, f"Syntax check failed ({len(errors)} error(s) in {checked + len(errors)} files):\n" + "\n".join(errors), checked, len(errors)
    return 0, f"Syntax OK: parsed {checked} Python file(s) with 0 errors.", checked, 0


def run_validation_command(
    command: ValidationCommand,
    project_root: str | os.PathLike[str],
    eng_store: EngineeringStore,
    *,
    task_id: str,
    patch_id: str = "",
    approve_token: TokenApprovalFn | None = None,
    timeout_seconds: float | None = None,
    limits: EngineeringLimits | None = None,
) -> TestRunRecord:
    """Execute one validated command with shell=False, disclosure, RUN TESTS approval, and logging."""
    cfg = limits or EngineeringLimits()
    root = Path(project_root).resolve(strict=True)
    # Only execute commands matching currently detected allowlisted validation tools.
    available = {c.command_id: c for c in detect_validation_commands(root)}
    if command.command_id not in available:
        raise TestExecutionError(f"Validation command {command.command_id!r} is unavailable or not allowed for this project.")
    verified = available[command.command_id]
    timeout = min(cfg.max_test_timeout_seconds, timeout_seconds or cfg.max_test_timeout_seconds)

    disclosure = (
        "WARNING: This command executes project-controlled code/scripts on your host without OS sandboxing."
        if verified.executes_project_code
        else "Static validation (does not execute project code)."
    )
    preview = (
        f"Validation command: {verified.label} ({verified.command_id})\n"
        f"Project root: {root}\n"
        f"Argv: {verified.executable} {' '.join(verified.args)}\n"
        f"Timeout: {timeout:.0f}s\n"
        f"{disclosure}"
    )
    if approve_token is None or not approve_token("RUN TESTS", preview):
        now = _utc_now()
        return eng_store.record_test_run(
            task_id=task_id,
            patch_id=patch_id,
            command_id=verified.command_id,
            project_root=str(root),
            argv=[verified.executable, *verified.args],
            started_at=now,
            ended_at=now,
            duration_ms=0.0,
            exit_code=-1,
            passed_count=None,
            failed_count=None,
            skipped_count=None,
            timed_out=False,
            cancelled=True,
            output_summary="Test execution cancelled by user.",
        )

    started_at = _utc_now()
    t0 = time.monotonic()
    timed_out = False
    cancelled = False
    passed: int | None = None
    failed: int | None = None
    skipped: int | None = None

    if verified.command_id == "python_syntax":
        exit_code, output, passed, failed = _run_python_syntax_check(root)
        skipped = 0
    else:
        try:
            res = run_process(
                [verified.executable, *verified.args],
                cwd=root,
                env=_sanitized_env(),
                timeout=timeout,
                capture_output=True,
            )
            exit_code = res.returncode
            output = "\n".join(part for part in (res.stdout, res.stderr) if part).strip()
            passed, failed, skipped = parse_test_counts(verified.command_id, output)
        except ProcessTimeoutError:
            exit_code = -1
            timed_out = True
            output = f"Validation command timed out after {timeout:.0f}s."
        except ProcessCancelledError:
            exit_code = -1
            cancelled = True
            output = "Validation command cancelled by user."
        except OSError as exc:
            raise TestExecutionError(f"Failed to start {verified.command_id}: {type(exc).__name__}") from exc

    duration_ms = (time.monotonic() - t0) * 1000.0
    ended_at = _utc_now()
    redacted_out, _ = redact_secrets(output)
    if len(redacted_out) > cfg.max_test_output_chars:
        redacted_out = redacted_out[: cfg.max_test_output_chars] + "\n[OUTPUT TRUNCATED]"

    return eng_store.record_test_run(
        task_id=task_id,
        patch_id=patch_id,
        command_id=verified.command_id,
        project_root=str(root),
        argv=[verified.executable, *verified.args],
        started_at=started_at,
        ended_at=ended_at,
        duration_ms=duration_ms,
        exit_code=exit_code,
        passed_count=passed,
        failed_count=failed,
        skipped_count=skipped,
        timed_out=timed_out,
        cancelled=cancelled,
        output_summary=redacted_out,
    )

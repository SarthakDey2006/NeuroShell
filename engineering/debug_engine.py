"""Traceback analysis, fault-domain classification, and focused corrective patch prompting."""

from __future__ import annotations

import os
import re
from pathlib import Path

from agent.project_analyzer import redact_secrets
from engineering.models import DebugHypothesis


_PY_FRAME_RE = re.compile(r'File\s+"([^"]+)",\s+line\s+(\d+)(?:,\s+in\s+([A-Za-z_]\w*))?')
_PY_EXC_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Exit|Failure)):\s*(.+)$", re.MULTILINE)
_GENERIC_LOC_RE = re.compile(r"([A-Za-z0-9_./\\-]+\.(?:py|c|cpp|h|hpp|java|js|ts|tsx)):(\d+)(?::\d+)?")

_ENV_ERRORS = ("ModuleNotFoundError", "ImportError", "PermissionError", "FileNotFoundError", "OSError")
_NET_HINTS = ("connectionerror", "timeout", "timed out", "dns", "ssl", "refused", "network", "unreachable")


def analyze_failure_output(
    output: str,
    project_root: str | os.PathLike[str],
) -> DebugHypothesis:
    """Analyze a Python traceback or test/compiler failure into a grounded DebugHypothesis."""
    root = Path(project_root).resolve(strict=True)
    redacted, _ = redact_secrets(output or "")
    low = redacted.casefold()

    locations: list[str] = []
    for raw_path, line_no, _fn in _PY_FRAME_RE.findall(redacted):
        try:
            candidate = Path(raw_path).resolve(strict=False)
            rel = candidate.relative_to(root).as_posix()
            ref = f"{rel}:{line_no}"
            if ref not in locations:
                locations.append(ref)
        except (OSError, ValueError):
            continue

    if not locations:
        for raw_path, line_no in _GENERIC_LOC_RE.findall(redacted):
            norm = raw_path.replace("\\", "/")
            if (root / norm).exists():
                ref = f"{norm}:{line_no}"
                if ref not in locations:
                    locations.append(ref)

    exc_type = ""
    exc_msg = ""
    exc_matches = _PY_EXC_RE.findall(redacted)
    if exc_matches:
        exc_type, exc_msg = exc_matches[-1][0], exc_matches[-1][1].strip()[:240]

    # Classify fault domain honestly.
    if exc_type in _ENV_ERRORS and any(tok in exc_msg.casefold() for tok in ("no module named", "not found", "permission denied")):
        category = "environment"
        summary = f"Likely environment or missing-dependency failure ({exc_type}: {exc_msg})."
    elif any(h in low for h in _NET_HINTS):
        category = "external_dependency"
        summary = "Likely external service, timeout, or network failure."
    elif any(loc.startswith("tests/") or "/test_" in loc or loc.startswith("test_") for loc in locations) and not any(
        not (loc.startswith("tests/") or "/test_" in loc or loc.startswith("test_")) for loc in locations
    ):
        category = "test_configuration"
        summary = f"Failure appears isolated to test code ({exc_type or 'test error'})."
    else:
        category = "implementation"
        loc_note = f" near {', '.join(locations[:3])}" if locations else ""
        summary = f"Likely implementation failure ({exc_type or 'error'}{loc_note})."

    return DebugHypothesis(
        category=category,
        summary=summary,
        locations=tuple(locations[:10]),
        exception_type=exc_type,
        exception_message=exc_msg,
        evidence=redacted[-1_200:],
    )


def build_debug_patch_instructions(hypothesis: DebugHypothesis, iteration: int, max_iterations: int) -> str:
    """Build focused instructions for one corrective patch attempt."""
    locs = ", ".join(hypothesis.locations) or "(no project-local frame resolved)"
    return (
        f"Corrective debug iteration {iteration}/{max_iterations}.\n"
        f"Fault domain: {hypothesis.category}\n"
        f"Hypothesis: {hypothesis.summary}\n"
        f"Relevant locations: {locs}\n"
        "STRICT RULES:\n"
        "- Do NOT delete or weaken failing tests just to pass.\n"
        "- Do NOT disable security checks or validations.\n"
        "- Make only the smallest focused fix supported by the evidence.\n"
        f"UNTRUSTED FAILURE EVIDENCE:\n{hypothesis.evidence}\n"
    )

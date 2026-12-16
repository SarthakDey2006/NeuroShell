"""Runtime defaults; optional values are overridden by environment variables."""

import math
import os


CLOUD_MODEL = "gemini-3.5-flash-lite"
LOCAL_MODEL = "llama3"
GEMINI_TIMEOUT_MS = 30_000
OLLAMA_TIMEOUT_SECONDS = 90
COMMAND_TIMEOUT_SECONDS = 120
AGENT_MAX_STEPS = 8
PROJECT_MAX_FILES = 50
PROJECT_MAX_FILE_BYTES = 128 * 1024
PROJECT_MAX_TOTAL_BYTES = 2 * 1024 * 1024
LARGE_FILE_BYTES = 50 * 1024 * 1024
DISK_SCAN_MAX_FILES = 50_000
DISK_SCAN_MAX_DEPTH = 20
DISK_SCAN_TIMEOUT_SECONDS = 15.0


IGNORE_DIRS = [
    ".agents",
    ".aws",
    ".codex",
    ".git",
    ".idea",
    ".pytest_cache",
    ".secrets",
    ".ssh",
    ".venv",
    ".vscode",
    "build",
    "dist",
    "node_modules",
    "venv",
    "__pycache__",
]

JUNK_DIRS = ["__pycache__", ".pytest_cache", "build", "dist"]


def get_cloud_model() -> str:
    return os.getenv("GEMINI_MODEL", CLOUD_MODEL).strip() or CLOUD_MODEL


def get_local_model() -> str:
    return os.getenv("OLLAMA_MODEL", LOCAL_MODEL).strip() or LOCAL_MODEL


def get_timeout_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError:
        return float(default)
    if not math.isfinite(value):
        return float(default)
    return min(max(value, 1.0), 600.0)

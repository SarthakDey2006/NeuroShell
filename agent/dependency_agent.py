"""Compare parsed source imports with exact import specs/distributions."""

from __future__ import annotations

import ast
import importlib.machinery
import os
import shutil
import sys
from pathlib import Path

from core.config import IGNORE_DIRS
from core.process_runner import resolve_safe_executable


IMPORT_TO_DISTRIBUTION = {
    "dotenv": "python-dotenv",
    "google.genai": "google-genai",
    "rich": "rich",
}
LOCAL_PACKAGES = {
    "agent",
    "core",
    "memory",
    "intelligence",
    "engineering",
    "system_intelligence",
    "download_manager",
    "voice_terminal",
    "navigation",
    "utils",
    "voice",
    "tests",
}


def _module_exists(module_name: str) -> bool:
    """Check each module path without importing package initialization code."""
    try:
        parent_path = None
        parts = module_name.split(".")
        for index in range(len(parts)):
            qualified = ".".join(parts[: index + 1])
            spec = importlib.machinery.PathFinder.find_spec(qualified, parent_path)
            if spec is None:
                return False
            if index < len(parts) - 1:
                if spec.submodule_search_locations is None:
                    return False
                parent_path = list(spec.submodule_search_locations)
        return True
    except (ImportError, ModuleNotFoundError, ValueError, OSError):
        return False


def _distribution_name(module_name: str) -> str:
    for import_name, distribution in IMPORT_TO_DISTRIBUTION.items():
        if module_name == import_name or module_name.startswith(import_name + "."):
            return distribution
    return module_name.split(".", 1)[0].replace("_", "-")


def check_dependencies(project_root: str | os.PathLike[str] = ".") -> str:
    """Inspect imports without importing project dependencies as a side effect."""
    root = Path(project_root).resolve(strict=True)
    ignored = {name.casefold() for name in IGNORE_DIRS} | {".git", "node_modules"}
    imported: set[str] = set()

    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept_dirs: list[str] = []
        for name in sorted(dirs, key=str.casefold):
            candidate = current_path / name
            try:
                is_junction = candidate.is_junction()
            except (AttributeError, OSError):
                is_junction = False
            if name.casefold() not in ignored and not candidate.is_symlink() and not is_junction:
                kept_dirs.append(name)
        dirs[:] = kept_dirs
        for filename in sorted(files, key=str.casefold):
            if not filename.endswith(".py"):
                continue
            source = current_path / filename
            try:
                is_junction = source.is_junction()
            except (AttributeError, OSError):
                is_junction = False
            if source.is_symlink() or is_junction:
                continue
            try:
                tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
            except (OSError, UnicodeError, SyntaxError) as exc:
                return f"Dependency scan failed for {source.relative_to(root)} ({type(exc).__name__})."

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "google" and any(alias.name == "genai" for alias in node.names):
                        imported.add("google.genai")
                    else:
                        imported.add(node.module)

    missing: set[str] = set()
    for module_name in imported:
        top_level = module_name.split(".", 1)[0]
        if top_level in sys.stdlib_module_names or top_level in LOCAL_PACKAGES:
            continue
        if _module_exists(module_name):
            continue
        missing.add(_distribution_name(module_name))

    external_tools = []
    explicit_gitleaks = os.environ.get("GITLEAKS_PATH", "").strip().strip('"')
    if explicit_gitleaks:
        gitleaks_exe = resolve_safe_executable(
            explicit_gitleaks,
            project_root=root,
            allow_explicit_path=True,
            which_fn=shutil.which,
        )
    else:
        gitleaks_exe = resolve_safe_executable(
            "gitleaks",
            project_root=root,
            which_fn=shutil.which,
        )
    if gitleaks_exe is None:
        external_tools.append("Gitleaks (required for Git commits)")

    issues = sorted(missing) + external_tools
    if issues:
        return "Missing runtime dependencies/tools: " + ", ".join(issues)
    return "All source imports and required external tools are available."

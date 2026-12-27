"""Token-aware routing for NeuroShell's built-in intents."""

from __future__ import annotations

import re


COMMAND_WORDS = {
    "list", "create", "delete", "remove", "scan", "cd", "dir", "mkdir",
    "file", "folder", "update", "upgrade", "download", "install", "get",
    "fetch", "run", "execute", "start", "stop", "apt", "pacman", "dnf",
    "wget", "curl", "git",
}


def detect_intent(query: str) -> str:
    normalized = re.sub(r"\s+", " ", query.casefold().strip())

    if re.match(r"^analyze(?:\s+this)?\s+project(?:\b|$)", normalized) or re.search(
        r"\banalyze\s+this\s+project\b", normalized
    ):
        return "analyze_project"
    if re.match(r"^scan\s+disk(?:\b|$)", normalized):
        return "scan_disk"
    if re.search(r"\borganize project\b", normalized):
        return "organize_project"
    if re.search(r"\bclean project\b", normalized):
        return "clean_project"
    if re.search(r"\boptimize project\b", normalized):
        return "optimize_project"
    if re.match(r"^agent\s+\S", normalized):
        return "run_agent"
    if re.match(r"^memory(?:\b|$)", normalized):
        return "memory"
    if re.match(r"^project(?:\b|$)", normalized):
        return "project_intel"
    if re.match(r"^system(?:\b|$)", normalized):
        return "system_intel"
    if re.match(r"^duplicates?(?:\b|$)", normalized) or re.search(
        r"\bfind\s+duplicates?\b", normalized
    ):
        return "find_duplicates"
    if normalized == "exit":
        return "exit"
    if re.match(r"^help$", normalized):
        return "help"
    if re.match(r"^doctor(?:\b|$)", normalized):
        return "doctor"
    if re.match(r"^downloads?(?:\b|$)", normalized):
        return "downloads"
    if re.match(r"^archives?(?:\b|$)", normalized):
        return "archives"
    if re.match(r"^install(?:\b|$)", normalized):
        return "install"
    if re.match(r"^voice(?:\b|$)", normalized):
        return "voice"

    tokens = set(re.findall(r"[a-z0-9]+", normalized))
    if tokens & COMMAND_WORDS:
        return "general_command"
    return "general_question"

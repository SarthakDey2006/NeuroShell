"""Validated, atomic local command-plan memory."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any


MEMORY_FILE: str | os.PathLike[str] = Path(__file__).resolve().parents[1] / "command_memory.json"
MAX_MEMORY_ENTRIES = 5_000
MAX_MEMORY_TEXT_LENGTH = 4_096
_LOCK = threading.RLock()


class MemoryStoreError(RuntimeError):
    """Raised when memory is malformed or cannot be safely persisted."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate keys")
        result[key] = value
    return result


def load_memory() -> dict[str, str]:
    path = Path(MEMORY_FILE)
    with _LOCK:
        if not path.exists():
            return {}
        try:
            with path.open("r", encoding="utf-8") as file_handle:
                value = json.load(file_handle, object_pairs_hook=_unique_object)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise MemoryStoreError(
                f"Command memory at {path} is invalid or unreadable; the file was left unchanged."
            ) from exc
        if not isinstance(value, dict) or len(value) > MAX_MEMORY_ENTRIES:
            raise MemoryStoreError("Command memory has an invalid top-level structure or too many entries.")
        if any(
            not isinstance(key, str)
            or not isinstance(command, str)
            or len(key) > MAX_MEMORY_TEXT_LENGTH
            or len(command) > MAX_MEMORY_TEXT_LENGTH
            for key, command in value.items()
        ):
            raise MemoryStoreError("Command memory entries must be bounded strings.")
        return value


def save_memory(memory: dict[str, str]) -> None:
    if not isinstance(memory, dict) or len(memory) > MAX_MEMORY_ENTRIES:
        raise MemoryStoreError("Command memory is too large or has an invalid structure.")
    if any(
        not isinstance(key, str)
        or not isinstance(command, str)
        or len(key) > MAX_MEMORY_TEXT_LENGTH
        or len(command) > MAX_MEMORY_TEXT_LENGTH
        for key, command in memory.items()
    ):
        raise MemoryStoreError("Command memory entries must be bounded strings.")

    path = Path(MEMORY_FILE)
    temporary_path: Path | None = None
    with _LOCK:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="\n",
                prefix=f".{path.name}.",
                suffix=".tmp",
                dir=path.parent,
                delete=False,
            ) as file_handle:
                temporary_path = Path(file_handle.name)
                json.dump(memory, file_handle, indent=2, ensure_ascii=False)
                file_handle.write("\n")
                file_handle.flush()
                os.fsync(file_handle.fileno())
            os.replace(temporary_path, path)
        except (OSError, TypeError, ValueError) as exc:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise MemoryStoreError("Command memory could not be saved atomically.") from exc


def get_command(query: str) -> str | None:
    memory = load_memory()
    return memory.get(query.casefold().strip())


def learn_command(query: str, command: str) -> None:
    if not isinstance(query, str) or not isinstance(command, str):
        raise MemoryStoreError("Memory keys and plans must be strings.")
    key = query.casefold().strip()
    if not key or len(key) > MAX_MEMORY_TEXT_LENGTH or len(command) > MAX_MEMORY_TEXT_LENGTH:
        raise MemoryStoreError("Memory key or command plan is empty or too large.")
    memory = load_memory()
    memory[key] = command
    while len(memory) > MAX_MEMORY_ENTRIES:
        memory.pop(next(iter(memory)))
    save_memory(memory)


def suggest(prefix: str) -> list[str]:
    normalized = prefix.casefold()
    memory = load_memory()
    return [key for key in memory if key.startswith(normalized)][:3]

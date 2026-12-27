"""Controlled snapshot capture and approval-gated rollback for supported mutations."""

from __future__ import annotations

import hashlib
import os
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from agent.checkpoint_store import AgentCheckpointStore
from agent.task_models import RollbackRecord
from core.config import JUNK_DIRS
from core.security_validator import resolve_project_path


MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024
ApprovalCallback = Callable[[str], bool]


@dataclass(frozen=True)
class RollbackResult:
    ok: bool
    message: str
    restored_paths: tuple[str, ...] = ()
    cancelled: bool = False


def _is_link_or_junction(path: Path) -> bool:
    try:
        junction = path.is_junction()
    except (AttributeError, OSError):
        junction = False
    try:
        symlink = path.is_symlink()
    except OSError:
        symlink = False
    return symlink or junction


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


def _dir_manifest(target: Path, project_root: Path) -> tuple[dict[str, dict[str, Any]], int]:
    """Return relative file manifest (size + sha256) and total byte count without following links."""
    manifest: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    for current, dirs, files in os.walk(target, topdown=True, followlinks=False):
        current_path = Path(current)
        dirs[:] = [d for d in sorted(dirs, key=str.casefold) if not _is_link_or_junction(current_path / d)]
        for filename in sorted(files, key=str.casefold):
            fpath = current_path / filename
            if _is_link_or_junction(fpath):
                continue
            try:
                size = fpath.stat().st_size
                rel = fpath.relative_to(project_root).as_posix()
                manifest[rel] = {"size": size, "sha256": _sha256_file(fpath)}
                total_bytes += size
            except OSError:
                continue
    return manifest, total_bytes


class RollbackManager:
    """Snapshots small disposable directories before cleanup and restores only after ROLLBACK approval."""

    def __init__(self, checkpoint_store: AgentCheckpointStore, snapshot_root: Path | None = None) -> None:
        self.checkpoint_store = checkpoint_store
        self.snapshot_root = snapshot_root or (checkpoint_store.store.db_path.parent / "agent_snapshots")

    def snapshot_cleanup_targets(
        self,
        *,
        run_id: str,
        task_id: str,
        project_root: Path,
        rel_paths: list[str],
        max_bytes: int = MAX_SNAPSHOT_BYTES,
    ) -> RollbackRecord:
        root = project_root.resolve(strict=True)
        junk_names = {name.casefold() for name in JUNK_DIRS}
        before_files: dict[str, dict[str, Any]] = {}
        total_bytes = 0
        valid_targets: list[tuple[str, Path]] = []

        for rel in rel_paths:
            try:
                target = resolve_project_path(rel, root=root, must_exist=True)
                if target == root or target.name.casefold() not in junk_names or _is_link_or_junction(target) or not target.is_dir():
                    continue
                sub_manifest, sub_bytes = _dir_manifest(target, root)
                total_bytes += sub_bytes
                before_files.update(sub_manifest)
                valid_targets.append((target.relative_to(root).as_posix(), target))
            except (OSError, ValueError, RuntimeError):
                continue

        if not valid_targets or total_bytes > max_bytes:
            note = (
                f"Snapshot skipped: cleanup targets exceed {max_bytes} byte snapshot limit ({total_bytes} bytes)."
                if total_bytes > max_bytes
                else "No eligible regular cleanup directories found to snapshot."
            )
            return self.checkpoint_store.create_rollback_record(
                run_id=run_id,
                task_id=task_id,
                action_type="cleanup_project",
                target_paths=list(rel_paths),
                snapshot_dir="",
                before_state={"files": before_files, "total_bytes": total_bytes},
                after_state={},
                reversible=False,
                limitation_note=note,
            )

        rb_id = f"rb-{uuid.uuid4().hex[:10]}"
        snap_dir = self.snapshot_root / rb_id
        snap_dir.mkdir(parents=True, exist_ok=True)
        copied_paths: list[str] = []
        try:
            for rel, src in valid_targets:
                dest = snap_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src, dest, symlinks=False, ignore=lambda _d, names: [n for n in names if _is_link_or_junction(Path(_d) / n)])
                copied_paths.append(rel)
        except OSError as exc:
            shutil.rmtree(snap_dir, ignore_errors=True)
            return self.checkpoint_store.create_rollback_record(
                run_id=run_id,
                task_id=task_id,
                action_type="cleanup_project",
                target_paths=list(rel_paths),
                snapshot_dir="",
                before_state={"files": before_files, "total_bytes": total_bytes},
                after_state={},
                reversible=False,
                limitation_note=f"Snapshot copy failed ({type(exc).__name__}); operation is not reversible.",
            )

        return self.checkpoint_store.create_rollback_record(
            run_id=run_id,
            task_id=task_id,
            action_type="cleanup_project",
            target_paths=copied_paths,
            snapshot_dir=str(snap_dir.resolve()),
            before_state={"files": before_files, "total_bytes": total_bytes},
            after_state={},
            reversible=True,
            limitation_note="Restores snapshotted junk directories only if paths were not subsequently modified.",
        )

    def record_after_cleanup(self, rollback_id: str, project_root: Path, deleted: tuple[str, ...]) -> None:
        root = project_root.resolve(strict=True)
        still_present = [rel for rel in deleted if (root / rel).exists()]
        self.checkpoint_store.update_rollback_state(
            rollback_id,
            after_state={"deleted": list(deleted), "still_present": still_present},
        )

    def record_non_reversible(
        self,
        *,
        run_id: str,
        task_id: str,
        action_type: str,
        target_paths: list[str],
        limitation_note: str,
    ) -> RollbackRecord:
        return self.checkpoint_store.create_rollback_record(
            run_id=run_id,
            task_id=task_id,
            action_type=action_type,
            target_paths=target_paths,
            snapshot_dir="",
            before_state={},
            after_state={},
            reversible=False,
            limitation_note=limitation_note,
        )

    def execute_rollback(
        self,
        rollback_id: str,
        project_root: str | os.PathLike[str],
        *,
        approve: ApprovalCallback | None = None,
    ) -> RollbackResult:
        record = self.checkpoint_store.get_rollback(rollback_id)
        if record is None:
            return RollbackResult(False, f"Rollback record {rollback_id!r} was not found.")
        if not record.reversible or not record.snapshot_dir:
            return RollbackResult(False, f"Action {record.action_type} is not reversible: {record.limitation_note}")
        if record.status == "rolled_back":
            return RollbackResult(False, f"Rollback {rollback_id} has already been applied.")

        root = Path(project_root).resolve(strict=True)
        snap_root = Path(record.snapshot_dir).resolve(strict=False)
        if not snap_root.is_dir():
            return RollbackResult(False, "Snapshot directory is missing; rollback cannot proceed.")
        allowed_snap_parent = self.snapshot_root.resolve(strict=False)
        try:
            snap_root.relative_to(allowed_snap_parent)
        except ValueError:
            return RollbackResult(False, "Snapshot directory is outside NeuroShell's managed snapshot storage.")

        # Detect unexpected post-operation conflicts before asking for approval.
        conflicts: list[str] = []
        for rel in record.target_paths:
            try:
                target = resolve_project_path(rel, root=root, must_exist=False)
            except (ValueError, RuntimeError):
                return RollbackResult(False, f"Rollback target {rel!r} escapes the project root.")
            if target.exists():
                conflicts.append(rel)
        if conflicts:
            return RollbackResult(
                False,
                "Unexpected changes detected at target path(s); refusing to overwrite: " + ", ".join(conflicts),
            )

        preview = (
            f"Rollback {rollback_id} ({record.action_type})\n"
            f"Project root: {root}\n"
            "Directories to restore:\n"
            + "\n".join(f"- {p}" for p in record.target_paths)
            + "\nType ROLLBACK to restore these directories."
        )
        if approve is None or not approve(preview):
            return RollbackResult(False, "Rollback cancelled. No files were restored.", cancelled=True)

        restored: list[str] = []
        try:
            for rel in record.target_paths:
                src = snap_root / rel
                dest = resolve_project_path(rel, root=root, must_exist=False)
                if not src.is_dir() or _is_link_or_junction(src):
                    continue
                if dest.exists():
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src, dest, symlinks=False)
                restored.append(rel)
        except (OSError, ValueError, RuntimeError) as exc:
            self.checkpoint_store.append_ledger(
                record.run_id,
                task_id=record.task_id,
                event_type="rollback",
                status="failed",
                summary=f"Rollback {rollback_id} failed: {type(exc).__name__}",
            )
            return RollbackResult(False, f"Rollback failed ({type(exc).__name__}).", tuple(restored))

        self.checkpoint_store.update_rollback_state(rollback_id, status="rolled_back")
        self.checkpoint_store.append_ledger(
            record.run_id,
            task_id=record.task_id,
            event_type="rollback",
            status="completed",
            summary=f"Restored {len(restored)} path(s) from {rollback_id}.",
        )
        return RollbackResult(True, f"Restored {len(restored)} path(s) from rollback {rollback_id}.", tuple(restored))

"""Transcription tracking, raw vs cleaned separation, and opt-in Phase 1 memory persistence."""

from __future__ import annotations

import threading
import uuid
from collections import deque
from pathlib import Path
from typing import Any

from agent.project_analyzer import redact_secrets
from voice_terminal.config import VoiceConfig
from voice_terminal.models import (
    TranscriptionResult,
    VoiceHistoryEntry,
    VoiceLimits,
    sanitize_voice_text,
    utc_now_iso,
)
from voice_terminal.permissions import VoicePermissionGuard


class TranscriptionManager:
    """Tracks voice transcriptions without storing raw audio bytes."""

    def __init__(self, config: VoiceConfig, limits: VoiceLimits) -> None:
        self._config = config
        self._limits = limits
        self._lock = threading.RLock()
        self._history: deque[VoiceHistoryEntry] = deque(maxlen=limits.max_history_entries)

    def update_config(self, config: VoiceConfig, limits: VoiceLimits) -> None:
        with self._lock:
            self._config = config
            self._limits = limits
            existing = list(self._history)[-limits.max_history_entries :]
            self._history = deque(existing, maxlen=limits.max_history_entries)

    def process_result(
        self,
        result: TranscriptionResult,
        *,
        confirmed: bool = False,
    ) -> tuple[TranscriptionResult, VoiceHistoryEntry]:
        """Sanitize transcription text while preserving raw_text separately."""
        is_valid, validation_msg = VoicePermissionGuard.validate_transcription_text(result.raw_text)
        base_cleaned = result.cleaned_text or result.raw_text
        redacted_cleaned, redactions = redact_secrets(
            sanitize_voice_text(base_cleaned, max_chars=self._limits.max_transcription_chars)
        )

        uncertain = result.uncertain
        uncertainty_reason = result.uncertainty_reason
        if not is_valid:
            uncertain = True
            uncertainty_reason = validation_msg
        elif result.ok and not redacted_cleaned.strip():
            uncertain = True
            uncertainty_reason = uncertainty_reason or "Transcription is empty."
        elif (
            result.ok
            and result.confidence is not None
            and result.confidence < float(self._config.min_confidence)
        ):
            uncertain = True
            uncertainty_reason = uncertainty_reason or (
                f"Confidence ({result.confidence:.2f}) is below threshold "
                f"({self._config.min_confidence:.2f})."
            )

        updated = TranscriptionResult(
            raw_text=result.raw_text,
            cleaned_text=redacted_cleaned,
            language=result.language,
            detected_language=result.detected_language,
            provider_id=result.provider_id,
            confidence=result.confidence,
            duration_seconds=result.duration_seconds,
            processing_time_ms=result.processing_time_ms,
            is_cloud=result.is_cloud,
            ok=result.ok,
            error=result.error,
            uncertain=uncertain,
            uncertainty_reason=uncertainty_reason,
        )

        entry = VoiceHistoryEntry(
            entry_id=uuid.uuid4().hex[:12],
            created_at=utc_now_iso(),
            raw_text=updated.raw_text,
            cleaned_text=updated.cleaned_text,
            language=updated.detected_language or updated.language,
            provider_id=updated.provider_id,
            is_cloud=updated.is_cloud,
            confidence=updated.confidence,
            confirmed=bool(confirmed),
            redaction_count=redactions,
        )
        with self._lock:
            self._history.append(entry)
        return updated, entry

    @staticmethod
    def _is_real_memory_manager(memory_manager: Any | None) -> bool:
        return (
            memory_manager is not None
            and callable(getattr(memory_manager, "is_enabled", None))
            and callable(getattr(memory_manager, "record_message", None))
        )

    def record_transcription(
        self,
        entry: VoiceHistoryEntry,
        memory_manager: Any | None,
        *,
        project_root: Path | None = None,
    ) -> bool:
        """Persist sanitized transcription text ONLY when opt-in config & memory are enabled."""
        if not self._config.store_transcriptions:
            return False
        if not self._is_real_memory_manager(memory_manager):
            return False
        try:
            if not memory_manager.is_enabled():
                return False
        except Exception:
            return False

        safe_text, _ = redact_secrets(
            sanitize_voice_text(entry.cleaned_text, max_chars=self._limits.max_transcription_chars)
        )
        if not safe_text:
            return False
        provider_tag = f"voice:{sanitize_voice_text(entry.provider_id, max_chars=64) or 'unknown'}"
        record = memory_manager.record_message(
            "user",
            safe_text,
            provider=provider_tag,
            project_root=project_root,
        )
        return record is not None

    def get_history(
        self,
        memory_manager: Any | None = None,
        *,
        limit: int = 20,
    ) -> list[VoiceHistoryEntry]:
        safe_limit = max(1, min(int(limit), self._limits.max_history_entries))
        with self._lock:
            entries = list(self._history)
        if entries:
            return entries[-safe_limit:]

        if (
            self._config.store_transcriptions
            and memory_manager is not None
            and callable(getattr(memory_manager, "get_history", None))
        ):
            try:
                records = memory_manager.get_history(limit=max(safe_limit * 2, 50))
            except Exception:
                return []
            voice_entries: list[VoiceHistoryEntry] = []
            for rec in records:
                provider = str(getattr(rec, "provider", "") or "")
                if not provider.startswith("voice:"):
                    continue
                content = sanitize_voice_text(str(getattr(rec, "content", "") or ""), max_chars=8_000)
                prov_id = provider[6:] or "voice"
                voice_entries.append(
                    VoiceHistoryEntry(
                        entry_id=str(getattr(rec, "id", "")),
                        created_at=str(getattr(rec, "created_at", "") or ""),
                        raw_text=content,
                        cleaned_text=content,
                        language="auto",
                        provider_id=prov_id,
                        is_cloud=prov_id.startswith("cloud:"),
                        confidence=None,
                        confirmed=True,
                        redaction_count=0,
                    )
                )
            return voice_entries[-safe_limit:]
        return []

    def clear_history(
        self,
        memory_manager: Any | None = None,
        *,
        authorized_by_user: bool,
    ) -> int:
        """Clear in-memory voice history and only 'voice:*' entries in Phase 1 memory."""
        VoicePermissionGuard.assert_user_initiated(authorized_by_user, "clear_voice_history")

        with self._lock:
            cleared_mem = len(self._history)
            self._history.clear()

        cleared_db = 0
        if (
            memory_manager is not None
            and callable(getattr(memory_manager, "get_history", None))
            and callable(getattr(memory_manager, "delete_message", None))
        ):
            try:
                records = memory_manager.get_history(limit=1000)
            except Exception:
                records = []
            for rec in records:
                provider = str(getattr(rec, "provider", "") or "")
                if provider.startswith("voice:"):
                    msg_id = getattr(rec, "id", None)
                    if msg_id is not None:
                        try:
                            if memory_manager.delete_message(msg_id):
                                cleared_db += 1
                        except Exception:
                            continue

        return max(cleared_mem, cleared_db)

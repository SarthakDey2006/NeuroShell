"""Provider-independent STT and TTS protocol definitions."""

from __future__ import annotations

import threading
from typing import Protocol, runtime_checkable

from voice_terminal.models import (
    AudioBuffer,
    ProviderInfo,
    SpeechRequest,
    SpeechResult,
    TranscriptionResult,
)


@runtime_checkable
class STTProvider(Protocol):
    """Provider-independent Speech-to-Text interface."""

    def transcribe(
        self,
        audio: AudioBuffer,
        *,
        language: str = "auto",
        timeout_seconds: float = 30.0,
        cancel_event: threading.Event | None = None,
    ) -> TranscriptionResult: ...

    def supported_languages(self) -> tuple[str, ...]: ...

    def is_available(self) -> bool: ...

    def provider_info(self) -> ProviderInfo: ...


@runtime_checkable
class TTSProvider(Protocol):
    """Provider-independent Text-to-Speech interface."""

    def speak(
        self,
        request: SpeechRequest,
        *,
        cancel_event: threading.Event | None = None,
    ) -> SpeechResult: ...

    def stop(self) -> None: ...

    def supported_voices(self) -> tuple[str, ...]: ...

    def is_available(self) -> bool: ...

    def provider_info(self) -> ProviderInfo: ...

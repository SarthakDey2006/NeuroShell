"""Thread-safe, bounded-queue Text-to-Speech manager (local-first, no cloud fallback)."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable

from agent.project_analyzer import redact_secrets
from voice_terminal.config import VoiceConfig
from voice_terminal.models import (
    ProviderKind,
    SpeechRequest,
    SpeechResult,
    TTSError,
    VoiceLimits,
)
from voice_terminal.privacy import ConsentManager
from voice_terminal.providers.base import TTSProvider


class _CompositeCancelEvent:
    """Thread-safe Event-like wrapper combining multiple cancel/stop events."""

    def __init__(self, *events: threading.Event | None) -> None:
        self._events = tuple(ev for ev in events if ev is not None)

    def is_set(self) -> bool:
        return any(ev.is_set() for ev in self._events)

    def wait(self, timeout: float | None = None) -> bool:
        if self.is_set():
            return True
        deadline = None if timeout is None else time.monotonic() + max(0.0, float(timeout))
        while not self.is_set():
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return self.is_set()
                time.sleep(min(0.01, remaining))
            else:
                time.sleep(0.01)
        return True


def _compose_cancel_events(
    external: threading.Event | None,
    internal: threading.Event,
) -> threading.Event:
    if external is None:
        return internal
    return _CompositeCancelEvent(external, internal)  # type: ignore[return-value]


class SpeechSynthesizer:
    """Manages bounded TTS speech queue, cloud SEND TEXT consent, and immediate stop()."""

    def __init__(
        self,
        local_provider: TTSProvider,
        cloud_provider: TTSProvider | None,
        consent_manager: ConsentManager,
        config: VoiceConfig,
        limits: VoiceLimits,
    ) -> None:
        self._local_provider = local_provider
        self._cloud_provider = cloud_provider
        self._consent_manager = consent_manager
        self._config = config
        self._limits = limits
        self._lock = threading.RLock()
        self._queue: deque[SpeechRequest] = deque(maxlen=limits.max_tts_queue_size)
        self._stop_event = threading.Event()
        self._speaking = False

    def update_config(self, config: VoiceConfig, limits: VoiceLimits) -> None:
        with self._lock:
            self._config = config
            self._limits = limits
            existing = list(self._queue)[: limits.max_tts_queue_size]
            self._queue = deque(existing, maxlen=limits.max_tts_queue_size)

    @property
    def local_provider(self) -> TTSProvider:
        return self._local_provider

    @property
    def cloud_provider(self) -> TTSProvider | None:
        return self._cloud_provider

    @property
    def is_speaking(self) -> bool:
        with self._lock:
            return self._speaking

    @property
    def queue_size(self) -> int:
        with self._lock:
            return len(self._queue)

    def select_provider(self, *, allow_cloud: bool | None = None) -> TTSProvider | None:
        if allow_cloud is not True and self._config.tts_provider == "none":
            return None

        wants_cloud = (
            bool(allow_cloud)
            if allow_cloud is not None
            else (self._config.tts_provider == "cloud")
        )
        if wants_cloud:
            if self._cloud_provider is None or not self._cloud_provider.is_available():
                reason = (
                    self._cloud_provider.provider_info().reason
                    if self._cloud_provider is not None
                    else "Cloud TTS provider is not configured."
                )
                raise TTSError(f"Cloud TTS provider is unavailable: {reason}")
            return self._cloud_provider

        if not self._local_provider.is_available():
            reason = self._local_provider.provider_info().reason
            raise TTSError(
                f"Local TTS provider is unavailable ({reason}). "
                "Automatic cloud fallback is forbidden."
            )
        return self._local_provider

    def enqueue(self, request: SpeechRequest) -> int:
        with self._lock:
            if len(self._queue) >= self._limits.max_tts_queue_size:
                raise TTSError(
                    f"TTS speech queue is full (max_tts_queue_size={self._limits.max_tts_queue_size})."
                )
            self._queue.append(request)
            return len(self._queue)

    def enqueue_or_speak(
        self,
        text: str,
        *,
        voice: str | None = None,
        rate: float | None = None,
        volume: float | None = None,
        language: str | None = None,
        allow_cloud: bool | None = None,
        approve_fn: Callable[[str, str], bool] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> SpeechResult:
        with self._lock:
            self._stop_event.clear()
            cfg = self._config
            limits = self._limits

        request = SpeechRequest(
            text=text,
            voice=voice if voice is not None else cfg.tts_voice,
            rate=float(rate) if rate is not None else float(cfg.tts_rate),
            volume=float(volume) if volume is not None else float(cfg.tts_volume),
            language=language if language is not None else cfg.language,
            max_chars=limits.max_tts_text_chars,
        )

        provider = self.select_provider(allow_cloud=allow_cloud)
        if provider is None:
            return SpeechResult(
                ok=False,
                provider_id="none",
                is_cloud=False,
                spoken_chars=0,
                interrupted=False,
                error="TTS output is disabled (voice.tts_provider='none').",
            )

        info = provider.provider_info()
        if info.kind == ProviderKind.CLOUD:
            redacted_text, _ = redact_secrets(request.text)
            request = SpeechRequest(
                text=redacted_text,
                voice=request.voice,
                rate=request.rate,
                volume=request.volume,
                language=request.language,
                max_chars=request.max_chars,
            )
            self._consent_manager.require_cloud_text_consent(
                cfg,
                info,
                len(request.text),
                approve_fn,
            )

        with self._lock:
            if len(self._queue) >= limits.max_tts_queue_size:
                raise TTSError(
                    f"TTS speech queue is full (max_tts_queue_size={limits.max_tts_queue_size})."
                )
            self._queue.append(request)

        # Drain queue outside self._lock so stop() never deadlocks.
        effective_cancel = _compose_cancel_events(cancel_event, self._stop_event)
        last_result: SpeechResult | None = None
        while True:
            if effective_cancel.is_set():
                with self._lock:
                    self._queue.clear()
                    self._speaking = False
                return SpeechResult(
                    ok=False,
                    provider_id=info.provider_id,
                    is_cloud=(info.kind == ProviderKind.CLOUD),
                    spoken_chars=0,
                    interrupted=True,
                    error="Speech playback interrupted.",
                )

            with self._lock:
                if not self._queue:
                    self._speaking = False
                    break
                next_req = self._queue.popleft()
                self._speaking = True

            try:
                last_result = provider.speak(next_req, cancel_event=effective_cancel)
            finally:
                with self._lock:
                    if not self._queue:
                        self._speaking = False

            if last_result.interrupted or effective_cancel.is_set():
                with self._lock:
                    self._queue.clear()
                    self._speaking = False
                return last_result

        return last_result or SpeechResult(
            ok=True,
            provider_id=info.provider_id,
            is_cloud=(info.kind == ProviderKind.CLOUD),
            spoken_chars=0,
        )

    def stop(self) -> None:
        """Clear pending queue and stop active playback immediately."""
        self._stop_event.set()
        with self._lock:
            self._queue.clear()
            self._speaking = False

        for prov in (self._local_provider, self._cloud_provider):
            if prov is not None:
                try:
                    prov.stop()
                except Exception:
                    pass

"""Optional Cloud Text-to-Speech provider gated behind SEND TEXT consent."""

from __future__ import annotations

import inspect
import threading
import time
from typing import Any, Callable

from agent.project_analyzer import redact_secrets
from voice_terminal.models import (
    ProviderInfo,
    ProviderKind,
    SpeechRequest,
    SpeechResult,
)
from voice_terminal.platform_adapters.base import AudioPlatformAdapter


class CloudTTSProvider:
    """Optional Cloud TTS provider accepting injected HTTPS/TLS transport or speak_fn.

    Returns is_available() == False unless explicitly configured; never reuses
    SEND AUDIO consent and always redacts secrets from outbound text & errors.
    """

    def __init__(
        self,
        *,
        speak_fn: Callable[..., Any] | None = None,
        transport: Any | None = None,
        platform_adapter: AudioPlatformAdapter | None = None,
        output_device_id: str | None = None,
        provider_id: str = "cloud:tts",
        model_name: str = "",
    ) -> None:
        self._speak_fn = speak_fn
        self._transport = transport
        self._adapter = platform_adapter
        self._output_device_id = output_device_id
        self._provider_id = provider_id
        self._model_name = model_name
        self._stop_event = threading.Event()

    def supported_voices(self) -> tuple[str, ...]:
        return ("default",)

    def is_available(self) -> bool:
        return self._speak_fn is not None or self._transport is not None

    def provider_info(self) -> ProviderInfo:
        available = self.is_available()
        reason = (
            "Cloud TTS transport configured (requires explicit SEND TEXT consent per operation)."
            if available
            else "Cloud TTS is not configured; provide an explicit TLS cloud TTS transport."
        )
        return ProviderInfo(
            provider_id=self._provider_id,
            display_name="Cloud Text-to-Speech",
            kind=ProviderKind.CLOUD,
            available=available,
            model_name=self._model_name,
            languages=("auto", "en", "hi", "bn"),
            voices=self.supported_voices(),
            reason=reason,
            privacy_note="Sends secret-redacted text over TLS ONLY with explicit SEND TEXT consent.",
        )

    def _invoke_speak_fn(
        self,
        redacted_request: SpeechRequest,
        cancel_event: threading.Event | None,
    ) -> Any:
        assert self._speak_fn is not None
        sig = inspect.signature(self._speak_fn)
        params = sig.parameters
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        kwargs: dict[str, Any] = {}
        if accepts_kwargs or "cancel_event" in params:
            kwargs["cancel_event"] = cancel_event
        return self._speak_fn(redacted_request, **kwargs)

    def speak(
        self,
        request: SpeechRequest,
        *,
        cancel_event: threading.Event | None = None,
    ) -> SpeechResult:
        self._stop_event.clear()
        start = time.monotonic()

        if cancel_event is not None and cancel_event.is_set():
            return SpeechResult(
                ok=False,
                provider_id=self._provider_id,
                is_cloud=True,
                spoken_chars=0,
                interrupted=True,
                duration_ms=0.0,
                error="Cloud TTS cancelled before start.",
            )

        if not self.is_available():
            return SpeechResult(
                ok=False,
                provider_id=self._provider_id,
                is_cloud=True,
                spoken_chars=0,
                interrupted=False,
                duration_ms=(time.monotonic() - start) * 1000.0,
                error="Cloud TTS is not configured; no cloud TTS transport is available.",
            )

        redacted_text, _ = redact_secrets(request.text)
        outbound_request = SpeechRequest(
            text=redacted_text,
            voice=request.voice,
            rate=request.rate,
            volume=request.volume,
            language=request.language,
            max_chars=request.max_chars,
        )

        try:
            if self._speak_fn is not None:
                res = self._invoke_speak_fn(outbound_request, cancel_event)
                elapsed_ms = (time.monotonic() - start) * 1000.0
                if isinstance(res, SpeechResult):
                    return SpeechResult(
                        ok=res.ok,
                        provider_id=res.provider_id or self._provider_id,
                        is_cloud=True,
                        spoken_chars=res.spoken_chars,
                        interrupted=res.interrupted,
                        duration_ms=res.duration_ms or elapsed_ms,
                        error=res.error,
                    )
                if isinstance(res, (bytes, bytearray)):
                    if self._adapter is None:
                        return SpeechResult(
                            ok=False,
                            provider_id=self._provider_id,
                            is_cloud=True,
                            spoken_chars=0,
                            duration_ms=elapsed_ms,
                            error="Cloud TTS returned WAV audio, but no playback adapter is configured.",
                        )
                    played = self._adapter.play_wav_bytes(
                        bytes(res),
                        device_id=self._output_device_id,
                        cancel_event=cancel_event,
                    )
                    return SpeechResult(
                        ok=bool(played),
                        provider_id=self._provider_id,
                        is_cloud=True,
                        spoken_chars=len(redacted_text) if played else 0,
                        interrupted=not played,
                        duration_ms=(time.monotonic() - start) * 1000.0,
                    )
                if res is False:
                    return SpeechResult(
                        ok=False,
                        provider_id=self._provider_id,
                        is_cloud=True,
                        spoken_chars=0,
                        interrupted=self._stop_event.is_set()
                        or (cancel_event is not None and cancel_event.is_set()),
                        duration_ms=elapsed_ms,
                        error="Cloud TTS playback failed or was stopped.",
                    )
                return SpeechResult(
                    ok=True,
                    provider_id=self._provider_id,
                    is_cloud=True,
                    spoken_chars=len(redacted_text),
                    interrupted=False,
                    duration_ms=elapsed_ms,
                )

            assert self._transport is not None
            audio_or_result = self._transport.synthesize(outbound_request, cancel_event=cancel_event)
            elapsed_ms = (time.monotonic() - start) * 1000.0
            if isinstance(audio_or_result, SpeechResult):
                return SpeechResult(
                    ok=audio_or_result.ok,
                    provider_id=audio_or_result.provider_id or self._provider_id,
                    is_cloud=True,
                    spoken_chars=audio_or_result.spoken_chars,
                    interrupted=audio_or_result.interrupted,
                    duration_ms=audio_or_result.duration_ms or elapsed_ms,
                    error=audio_or_result.error,
                )
            if isinstance(audio_or_result, (bytes, bytearray)) and self._adapter is not None:
                played = self._adapter.play_wav_bytes(
                    bytes(audio_or_result),
                    device_id=self._output_device_id,
                    cancel_event=cancel_event,
                )
                return SpeechResult(
                    ok=bool(played),
                    provider_id=self._provider_id,
                    is_cloud=True,
                    spoken_chars=len(redacted_text) if played else 0,
                    interrupted=not played,
                    duration_ms=(time.monotonic() - start) * 1000.0,
                )
            return SpeechResult(
                ok=True,
                provider_id=self._provider_id,
                is_cloud=True,
                spoken_chars=len(redacted_text),
                interrupted=False,
                duration_ms=elapsed_ms,
            )
        except Exception as exc:
            safe_err, _ = redact_secrets(str(exc))
            return SpeechResult(
                ok=False,
                provider_id=self._provider_id,
                is_cloud=True,
                spoken_chars=0,
                interrupted=self._stop_event.is_set()
                or (cancel_event is not None and cancel_event.is_set()),
                duration_ms=(time.monotonic() - start) * 1000.0,
                error=f"Cloud TTS error: {safe_err}",
            )

    def stop(self) -> None:
        self._stop_event.set()
        if self._transport is not None and callable(getattr(self._transport, "stop", None)):
            try:
                self._transport.stop()
            except Exception:
                pass
        if self._adapter is not None:
            try:
                self._adapter.stop_playback()
            except Exception:
                pass

"""Unified Speech-to-Text router (legacy local-first + AUTO/CLOUD/LOCAL modes)."""

from __future__ import annotations

import socket
import threading
from typing import Callable

from voice_terminal.config import VoiceConfig
from voice_terminal.models import (
    AudioBuffer,
    CloudAudioAuthorization,
    ProviderInfo,
    ProviderKind,
    ProviderSelection,
    STTError,
    STTErrorKind,
    STTMode,
    TranscriptionResult,
    VoiceConsentError,
    VoiceLimits,
)
from voice_terminal.privacy import ConsentManager
from voice_terminal.providers.base import STTProvider


_DEFAULT_CONNECTIVITY_HOST = "generativelanguage.googleapis.com"
_DEFAULT_CONNECTIVITY_PORT = 443


def check_internet_connectivity(
    timeout_seconds: float = 1.5,
    *,
    host: str = _DEFAULT_CONNECTIVITY_HOST,
    port: int = _DEFAULT_CONNECTIVITY_PORT,
) -> bool:
    """Bounded TCP reachability probe without sending HTTP traffic or API keys."""
    try:
        timeout = max(0.2, min(float(timeout_seconds), 10.0))
        sock = socket.create_connection((host, int(port)), timeout=timeout)
        try:
            return True
        finally:
            try:
                sock.close()
            except OSError:
                pass
    except (OSError, ValueError):
        return False


def _is_garbled_or_empty(text: str) -> tuple[bool, str]:
    stripped = (text or "").strip()
    if not stripped:
        return True, "Transcription is empty."
    if not any(ch.isalpha() or ch.isdigit() for ch in stripped):
        return True, "Transcription contains no recognizable words or characters."
    return False, ""


def _with_fallback_metadata(
    result: TranscriptionResult,
    *,
    fallback_used: bool,
    fallback_reason: str,
) -> TranscriptionResult:
    if not fallback_used and not fallback_reason:
        return result
    return TranscriptionResult(
        raw_text=result.raw_text,
        cleaned_text=result.cleaned_text,
        language=result.language,
        detected_language=result.detected_language,
        provider_id=result.provider_id,
        confidence=result.confidence,
        duration_seconds=result.duration_seconds,
        processing_time_ms=result.processing_time_ms,
        is_cloud=result.is_cloud,
        ok=result.ok,
        error=result.error,
        uncertain=result.uncertain,
        uncertainty_reason=result.uncertainty_reason,
        error_kind=result.error_kind,
        fallback_used=fallback_used,
        fallback_reason=fallback_reason,
    )


class SpeechRecognizer:
    """Coordinates STT selection, explicit cloud consent, unified mode routing, and uncertainty checks."""

    def __init__(
        self,
        local_provider: STTProvider,
        cloud_provider: STTProvider | None,
        consent_manager: ConsentManager,
        config: VoiceConfig,
        limits: VoiceLimits,
        *,
        faster_whisper_stt: STTProvider | None = None,
        connectivity_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._local_provider = local_provider
        self._cloud_provider = cloud_provider
        self._consent_manager = consent_manager
        self._config = config
        self._limits = limits
        self._faster_whisper_stt = faster_whisper_stt
        self._connectivity_fn = connectivity_fn or check_internet_connectivity

    def update_config(self, config: VoiceConfig, limits: VoiceLimits) -> None:
        self._config = config
        self._limits = limits

    @property
    def local_provider(self) -> STTProvider:
        return self._local_provider

    @property
    def faster_whisper_stt(self) -> STTProvider | None:
        return self._faster_whisper_stt

    @property
    def cloud_provider(self) -> STTProvider | None:
        return self._cloud_provider

    def _mode_local_provider(self) -> STTProvider:
        return self._faster_whisper_stt if self._faster_whisper_stt is not None else self._local_provider

    def select_provider(self, *, allow_cloud: bool | None = None) -> STTProvider:
        """Select STT provider without ever falling back from unavailable local to cloud."""
        wants_cloud = (
            bool(allow_cloud)
            if allow_cloud is not None
            else (self._config.stt_provider == "cloud")
        )
        if wants_cloud:
            if self._cloud_provider is None or not self._cloud_provider.is_available():
                reason = (
                    self._cloud_provider.provider_info().reason
                    if self._cloud_provider is not None
                    else "Cloud STT provider is not configured."
                )
                raise STTError(f"Cloud STT provider is unavailable: {reason}")
            return self._cloud_provider

        if not self._local_provider.is_available():
            reason = self._local_provider.provider_info().reason
            raise STTError(
                f"Local STT provider is unavailable ({reason}). "
                "Automatic cloud fallback is forbidden; enable cloud STT explicitly with SEND AUDIO consent if desired."
            )
        return self._local_provider

    def transcribe(
        self,
        audio: AudioBuffer,
        *,
        language: str | None = None,
        allow_cloud: bool | None = None,
        approve_fn: Callable[[str, str], bool] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> TranscriptionResult:
        if len(audio.pcm_bytes) > self._limits.max_audio_buffer_bytes:
            raise STTError(
                f"Audio buffer ({len(audio.pcm_bytes)} bytes) exceeds configured limit "
                f"({self._limits.max_audio_buffer_bytes} bytes)."
            )

        provider = self.select_provider(allow_cloud=allow_cloud)
        info = provider.provider_info()
        if info.kind == ProviderKind.CLOUD:
            self._consent_manager.require_cloud_audio_consent(
                self._config,
                info,
                audio.duration_seconds,
                len(audio.pcm_bytes),
                approve_fn,
            )

        effective_lang = (language if language is not None else self._config.language).strip() or "auto"
        result = provider.transcribe(
            audio,
            language=effective_lang,
            timeout_seconds=self._limits.provider_timeout_seconds,
            cancel_event=cancel_event,
        )
        return self.evaluate_uncertainty(result)

    def evaluate_uncertainty(self, result: TranscriptionResult) -> TranscriptionResult:
        """Flag low-confidence or empty/garbled transcriptions without inventing confidence."""
        if not result.ok:
            return result

        uncertain = result.uncertain
        reason = result.uncertainty_reason

        is_empty_or_garbled, empty_reason = _is_garbled_or_empty(result.cleaned_text)
        if is_empty_or_garbled:
            uncertain = True
            if not reason:
                reason = empty_reason
        elif (
            result.confidence is not None
            and result.confidence < float(self._config.min_confidence)
        ):
            uncertain = True
            if not reason:
                reason = (
                    f"Transcription confidence ({result.confidence:.2f}) is below "
                    f"threshold ({self._config.min_confidence:.2f})."
                )

        return TranscriptionResult(
            raw_text=result.raw_text,
            cleaned_text=result.cleaned_text,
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
            uncertainty_reason=reason,
            error_kind=result.error_kind,
            fallback_used=result.fallback_used,
            fallback_reason=result.fallback_reason,
        )

    @staticmethod
    def _coerce_mode(mode: STTMode | str | None, cfg: VoiceConfig) -> STTMode:
        if mode is None:
            return STTMode(str(cfg.stt_mode).strip().casefold())
        if isinstance(mode, STTMode):
            return mode
        return STTMode(str(mode).strip().casefold())

    def resolve_provider_for_mode(
        self,
        cfg: VoiceConfig | None = None,
        *,
        mode: STTMode | str | None = None,
        probe_network: bool = True,
        cached_online: bool | None = None,
    ) -> ProviderSelection:
        """Determine the active provider for AUTO | CLOUD | LOCAL without invoking STT."""
        effective_cfg = cfg if cfg is not None else self._config
        target_mode = self._coerce_mode(mode, effective_cfg)

        local_prov = self._mode_local_provider()
        local_info = local_prov.provider_info()
        local_ready = bool(local_prov.is_available())
        local_display = local_info.display_name or "Faster-Whisper Local (small, CPU INT8)"

        cloud_info: ProviderInfo | None = (
            self._cloud_provider.provider_info() if self._cloud_provider is not None else None
        )
        cloud_configured = self._cloud_provider is not None and bool(self._cloud_provider.is_available())
        cloud_model = cloud_info.model_name if (cloud_info is not None and cloud_info.model_name) else ""
        cloud_display = f"Gemini Cloud ({cloud_model})" if cloud_model else "Gemini Cloud"

        if target_mode == STTMode.LOCAL:
            return ProviderSelection(
                mode=STTMode.LOCAL,
                provider_id=local_info.provider_id if local_ready else "local:unavailable",
                display_name=local_display,
                is_cloud=False,
                ready=local_ready,
                fallback_active=False,
                reason=local_info.reason
                or ("Faster-Whisper Local is ready." if local_ready else "Faster-Whisper Local model is unavailable."),
            )

        if target_mode == STTMode.CLOUD:
            if not effective_cfg.cloud_stt_enabled:
                return ProviderSelection(
                    mode=STTMode.CLOUD,
                    provider_id="cloud:disabled",
                    display_name=cloud_display,
                    is_cloud=True,
                    ready=False,
                    fallback_active=False,
                    reason="Cloud recognition is disabled in voice settings.",
                )
            if not cloud_configured or cloud_info is None:
                reason = (
                    cloud_info.reason
                    if cloud_info is not None
                    else "GEMINI_API_KEY is not configured or Gemini client unavailable."
                )
                return ProviderSelection(
                    mode=STTMode.CLOUD,
                    provider_id="cloud:unavailable",
                    display_name=cloud_display,
                    is_cloud=True,
                    ready=False,
                    fallback_active=False,
                    reason=reason,
                )
            return ProviderSelection(
                mode=STTMode.CLOUD,
                provider_id=cloud_info.provider_id,
                display_name=cloud_display,
                is_cloud=True,
                ready=True,
                fallback_active=False,
                reason=cloud_info.reason,
            )

        # STTMode.AUTO
        if not effective_cfg.cloud_stt_enabled:
            if local_ready:
                return ProviderSelection(
                    mode=STTMode.AUTO,
                    provider_id=local_info.provider_id,
                    display_name=local_display,
                    is_cloud=False,
                    ready=True,
                    fallback_active=True,
                    reason="Cloud recognition disabled by user — using Faster-Whisper Local.",
                )
            return ProviderSelection(
                mode=STTMode.AUTO,
                provider_id="none",
                display_name="No STT provider ready",
                is_cloud=False,
                ready=False,
                fallback_active=False,
                reason=(
                    f"Cloud recognition is disabled and Faster-Whisper Local is unavailable ({local_info.reason})."
                ),
            )

        if not cloud_configured or cloud_info is None:
            if local_ready:
                return ProviderSelection(
                    mode=STTMode.AUTO,
                    provider_id=local_info.provider_id,
                    display_name=local_display,
                    is_cloud=False,
                    ready=True,
                    fallback_active=True,
                    reason="Gemini API key not configured — falling back to Faster-Whisper Local.",
                )
            cloud_reason = (
                cloud_info.reason
                if cloud_info is not None
                else "GEMINI_API_KEY is not configured."
            )
            return ProviderSelection(
                mode=STTMode.AUTO,
                provider_id="none",
                display_name="No STT provider ready",
                is_cloud=False,
                ready=False,
                fallback_active=False,
                reason=(
                    f"Gemini Cloud is not configured ({cloud_reason}) and "
                    f"Faster-Whisper Local is unavailable ({local_info.reason})."
                ),
            )

        if cached_online is not None:
            is_online = bool(cached_online)
        elif probe_network:
            is_online = bool(self._connectivity_fn())
        else:
            is_online = True

        if is_online:
            return ProviderSelection(
                mode=STTMode.AUTO,
                provider_id=cloud_info.provider_id,
                display_name=cloud_display,
                is_cloud=True,
                ready=True,
                fallback_active=False,
                reason=(
                    cloud_info.reason
                    if (probe_network or cached_online is not None)
                    else "Gemini Cloud candidate (network probe pending)."
                ),
            )

        if local_ready:
            return ProviderSelection(
                mode=STTMode.AUTO,
                provider_id=local_info.provider_id,
                display_name=local_display,
                is_cloud=False,
                ready=True,
                fallback_active=True,
                reason="Offline — automatically fell back to Faster-Whisper Local.",
            )

        return ProviderSelection(
            mode=STTMode.AUTO,
            provider_id="none",
            display_name="No STT provider ready",
            is_cloud=False,
            ready=False,
            fallback_active=False,
            reason=f"Offline and Faster-Whisper Local model is unavailable ({local_info.reason}).",
        )

    def _authorize_cloud_upload(
        self,
        cloud_info: ProviderInfo,
        audio: AudioBuffer,
        *,
        ui_cloud_auth: CloudAudioAuthorization | None,
        recording_id: str,
        approve_fn: Callable[[str, str], bool] | None,
    ) -> None:
        if not self._config.cloud_stt_enabled:
            raise VoiceConsentError(
                "Cloud recognition is disabled in voice settings (voice.cloud_stt_enabled is False)."
            )
        if ui_cloud_auth is not None:
            self._consent_manager.consume_ui_audio_authorization(
                ui_cloud_auth,
                recording_id,
                cloud_info.provider_id,
            )
        else:
            self._consent_manager.require_cloud_audio_consent(
                self._config,
                cloud_info,
                audio.duration_seconds,
                len(audio.pcm_bytes),
                approve_fn,
            )

    def transcribe_with_mode(
        self,
        audio: AudioBuffer,
        *,
        mode: STTMode | str | None = None,
        language: str | None = None,
        ui_cloud_auth: CloudAudioAuthorization | None = None,
        recording_id: str = "",
        approve_fn: Callable[[str, str], bool] | None = None,
        cancel_event: threading.Event | None = None,
        notify_cb: Callable[[str], None] | None = None,
    ) -> TranscriptionResult:
        """Transcribe audio strictly following AUTO | CLOUD | LOCAL rules and fallback policy."""
        if len(audio.pcm_bytes) > self._limits.max_audio_buffer_bytes:
            raise STTError(
                f"Audio buffer ({len(audio.pcm_bytes)} bytes) exceeds configured limit "
                f"({self._limits.max_audio_buffer_bytes} bytes)."
            )

        target_mode = self._coerce_mode(mode, self._config)
        effective_lang = (language if language is not None else self._config.language).strip() or "auto"
        local_prov = self._mode_local_provider()

        def _notify(msg: str) -> None:
            if notify_cb is not None and msg:
                try:
                    notify_cb(msg)
                except Exception:
                    pass

        if target_mode == STTMode.LOCAL:
            if not local_prov.is_available():
                info = local_prov.provider_info()
                return TranscriptionResult(
                    raw_text="",
                    cleaned_text="",
                    language=effective_lang,
                    detected_language=None,
                    provider_id=info.provider_id,
                    confidence=None,
                    duration_seconds=audio.duration_seconds,
                    processing_time_ms=0.0,
                    is_cloud=False,
                    ok=False,
                    error=info.reason or "Faster-Whisper Local model is unavailable.",
                    error_kind=STTErrorKind.MODEL_UNAVAILABLE.value,
                )
            local_res = local_prov.transcribe(
                audio,
                language=effective_lang,
                timeout_seconds=self._limits.provider_timeout_seconds,
                cancel_event=cancel_event,
            )
            return self.evaluate_uncertainty(local_res)

        if target_mode == STTMode.CLOUD:
            if not self._config.cloud_stt_enabled:
                return TranscriptionResult(
                    raw_text="",
                    cleaned_text="",
                    language=effective_lang,
                    detected_language=None,
                    provider_id="cloud:gemini_stt",
                    confidence=None,
                    duration_seconds=audio.duration_seconds,
                    processing_time_ms=0.0,
                    is_cloud=True,
                    ok=False,
                    error="Cloud recognition is disabled in voice settings.",
                    error_kind=STTErrorKind.CONFIG.value,
                )
            if self._cloud_provider is None or not self._cloud_provider.is_available():
                reason = (
                    self._cloud_provider.provider_info().reason
                    if self._cloud_provider is not None
                    else "GEMINI_API_KEY is not configured or Gemini client unavailable."
                )
                return TranscriptionResult(
                    raw_text="",
                    cleaned_text="",
                    language=effective_lang,
                    detected_language=None,
                    provider_id="cloud:gemini_stt",
                    confidence=None,
                    duration_seconds=audio.duration_seconds,
                    processing_time_ms=0.0,
                    is_cloud=True,
                    ok=False,
                    error=reason,
                    error_kind=STTErrorKind.CONFIG.value,
                )
            cloud_info = self._cloud_provider.provider_info()
            self._authorize_cloud_upload(
                cloud_info,
                audio,
                ui_cloud_auth=ui_cloud_auth,
                recording_id=recording_id,
                approve_fn=approve_fn,
            )
            cloud_res = self._cloud_provider.transcribe(
                audio,
                language=effective_lang,
                timeout_seconds=self._limits.provider_timeout_seconds,
                cancel_event=cancel_event,
            )
            return self.evaluate_uncertainty(cloud_res)

        # STTMode.AUTO
        selection = self.resolve_provider_for_mode(self._config, mode=STTMode.AUTO, probe_network=True)
        if not selection.ready:
            err_kind = (
                STTErrorKind.NETWORK.value
                if selection.reason.startswith("Offline")
                else STTErrorKind.MODEL_UNAVAILABLE.value
            )
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=effective_lang,
                detected_language=None,
                provider_id=selection.provider_id or "none",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=0.0,
                is_cloud=False,
                ok=False,
                error=selection.reason,
                error_kind=err_kind,
            )

        if not selection.is_cloud:
            if selection.fallback_active and selection.reason:
                _notify(selection.reason)
            local_res = local_prov.transcribe(
                audio,
                language=effective_lang,
                timeout_seconds=self._limits.provider_timeout_seconds,
                cancel_event=cancel_event,
            )
            evaluated = self.evaluate_uncertainty(local_res)
            return _with_fallback_metadata(
                evaluated,
                fallback_used=selection.fallback_active,
                fallback_reason=selection.reason if selection.fallback_active else "",
            )

        # AUTO selected Gemini Cloud; handle non-UI allow_cloud_audio=False fallback cleanly.
        if ui_cloud_auth is None and not self._config.allow_cloud_audio:
            if local_prov.is_available():
                fb_reason = "Cloud audio consent is off for CLI mode — using Faster-Whisper Local."
                _notify(fb_reason)
                local_res = local_prov.transcribe(
                    audio,
                    language=effective_lang,
                    timeout_seconds=self._limits.provider_timeout_seconds,
                    cancel_event=cancel_event,
                )
                evaluated = self.evaluate_uncertainty(local_res)
                return _with_fallback_metadata(
                    evaluated,
                    fallback_used=True,
                    fallback_reason=fb_reason,
                )
            raise VoiceConsentError(
                "Cloud STT audio upload is disabled (voice.allow_cloud_audio is False) "
                "and Faster-Whisper Local is unavailable."
            )

        assert self._cloud_provider is not None
        cloud_info = self._cloud_provider.provider_info()
        self._authorize_cloud_upload(
            cloud_info,
            audio,
            ui_cloud_auth=ui_cloud_auth,
            recording_id=recording_id,
            approve_fn=approve_fn,
        )
        cloud_res = self._cloud_provider.transcribe(
            audio,
            language=effective_lang,
            timeout_seconds=self._limits.provider_timeout_seconds,
            cancel_event=cancel_event,
        )
        if cloud_res.ok:
            return self.evaluate_uncertainty(cloud_res)

        is_network_drop = (cloud_res.error_kind == STTErrorKind.NETWORK.value) or (
            cloud_res.error_kind == STTErrorKind.TIMEOUT.value and not self._connectivity_fn()
        )
        if is_network_drop:
            if local_prov.is_available():
                fb_reason = (
                    "Network connection dropped during Gemini request — "
                    "automatically fell back to Faster-Whisper Local."
                )
                _notify(fb_reason)
                local_res = local_prov.transcribe(
                    audio,
                    language=effective_lang,
                    timeout_seconds=self._limits.provider_timeout_seconds,
                    cancel_event=cancel_event,
                )
                evaluated = self.evaluate_uncertainty(local_res)
                return _with_fallback_metadata(
                    evaluated,
                    fallback_used=True,
                    fallback_reason=fb_reason,
                )
            local_reason = local_prov.provider_info().reason
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=effective_lang,
                detected_language=None,
                provider_id=cloud_res.provider_id,
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=cloud_res.processing_time_ms,
                is_cloud=True,
                ok=False,
                error=(
                    "Network connection dropped during Gemini request and "
                    f"Faster-Whisper Local is unavailable: {local_reason}"
                ),
                error_kind=STTErrorKind.NETWORK.value,
            )

        # AUTH / QUOTA / CONFIG / RESPONSE_INVALID / UNKNOWN: never silently fall back.
        return self.evaluate_uncertainty(cloud_res)

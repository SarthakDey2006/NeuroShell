"""Thread-safe VoiceController coordinating capture, STT, routing, TTS, and privacy."""

from __future__ import annotations

import importlib.util
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from core.config import get_cloud_model
from core.security_validator import is_credential_path, resolve_project_path
from voice_terminal.audio_capture import AudioCapturer
from voice_terminal.audio_devices import AudioDeviceManager
from voice_terminal.audio_processing import AudioProcessor
from voice_terminal.config import VoiceConfig, VoiceConfigStore
from voice_terminal.conversation import DispatchFn, VoiceConversationBridge
from voice_terminal.mode_switch import parse_voice_mode_switch
from voice_terminal.models import (
    AudioBuffer,
    AudioDeviceInfo,
    CloudAudioAuthorization,
    ConsentRecord,
    ConsentScope,
    InteractionMode,
    ProviderSelection,
    STTErrorKind,
    STTMode,
    SpeechResult,
    TranscriptionResult,
    VoiceCancelledError,
    VoiceCommandOutcome,
    VoiceConfigurationError,
    VoiceConsentError,
    VoiceError,
    VoiceHistoryEntry,
    VoiceLimits,
    VoicePermissionError,
    VoiceProcessingError,
    VoiceSessionError,
    VoiceSessionState,
    VoiceStatusSnapshot,
    VoiceUIState,
    sanitize_voice_text,
    utc_now_iso,
)
from voice_terminal.permissions import VoicePermissionGuard
from voice_terminal.platform_adapters import AudioPlatformAdapter, get_audio_platform_adapter
from voice_terminal.privacy import ConsentManager, redact_diagnostic_dict
from voice_terminal.providers import (
    CloudSTTProvider,
    CloudTTSProvider,
    FasterWhisperSTTProvider,
    LocalSTTProvider,
    LocalTTSProvider,
    STTProvider,
    TTSProvider,
)
from voice_terminal.speech_recognition import SpeechRecognizer
from voice_terminal.speech_synthesis import SpeechSynthesizer
from voice_terminal.transcription import TranscriptionManager
from voice_terminal.voice_session import VALID_TRANSITIONS, VoiceSession


class _CompositeCancelEvent:
    """Thread-safe Event-like wrapper combining multiple cancel events."""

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


class VoiceController:
    """Thread-safe facade for Phase 9 Voice Terminal lifecycle and operations.

    Locking invariant: self._lock is held ONLY for short atomic state/metadata
    updates, NEVER across blocking I/O (capture, STT, AI routing, TTS playback),
    ensuring interrupt() and stop_session() never deadlock.
    """

    def __init__(
        self,
        *,
        config_store: VoiceConfigStore | None = None,
        config: VoiceConfig | None = None,
        memory_manager: Any | None = None,
        platform_adapter: AudioPlatformAdapter | None = None,
        device_manager: AudioDeviceManager | None = None,
        processor: AudioProcessor | None = None,
        capturer: AudioCapturer | None = None,
        local_stt: STTProvider | None = None,
        cloud_stt: STTProvider | None = None,
        faster_whisper_stt: STTProvider | None = None,
        connectivity_fn: Callable[[], bool] | None = None,
        local_tts: TTSProvider | None = None,
        cloud_tts: TTSProvider | None = None,
        consent_manager: ConsentManager | None = None,
        permission_guard: VoicePermissionGuard | None = None,
        recognizer: SpeechRecognizer | None = None,
        synthesizer: SpeechSynthesizer | None = None,
        transcription_manager: TranscriptionManager | None = None,
        conversation_bridge: VoiceConversationBridge | None = None,
        session: VoiceSession | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._memory_manager = memory_manager
        self._config_store = config_store or VoiceConfigStore(memory_manager=memory_manager)

        if config is not None:
            self._limits = config.validate()
            self._config = config
        else:
            self._config = self._config_store.load()
            self._limits = self._config.validate()

        self._platform_adapter = platform_adapter or get_audio_platform_adapter()
        self._device_manager = device_manager or AudioDeviceManager(self._platform_adapter)
        self._processor = processor or AudioProcessor()
        self._capturer = capturer or AudioCapturer(self._device_manager, self._processor, self._limits)
        self._consent_manager = consent_manager or ConsentManager()
        self._permission_guard = permission_guard or VoicePermissionGuard()

        self._local_stt = local_stt or LocalSTTProvider(processor=self._processor)
        self._cloud_stt = cloud_stt or CloudSTTProvider(processor=self._processor)
        self._faster_whisper_stt = faster_whisper_stt or FasterWhisperSTTProvider(
            model_path=self._config.local_stt_model_path,
            beam_size=self._config.stt_beam_size,
            vad_filter=self._config.stt_vad_filter,
            temperature=self._config.stt_temperature,
            condition_on_previous_text=self._config.stt_condition_on_previous_text,
            initial_prompt=self._config.stt_initial_prompt,
            processor=self._processor,
        )
        self._connectivity_fn = connectivity_fn
        self._local_tts = local_tts or LocalTTSProvider(
            platform_adapter=self._platform_adapter,
            output_device_id=self._config.output_device_id or None,
        )
        self._cloud_tts = cloud_tts or CloudTTSProvider(
            platform_adapter=self._platform_adapter,
            output_device_id=self._config.output_device_id or None,
        )

        self._recognizer = recognizer or SpeechRecognizer(
            self._local_stt,
            self._cloud_stt,
            self._consent_manager,
            self._config,
            self._limits,
            faster_whisper_stt=self._faster_whisper_stt,
            connectivity_fn=connectivity_fn,
        )
        self._synthesizer = synthesizer or SpeechSynthesizer(
            self._local_tts,
            self._cloud_tts,
            self._consent_manager,
            self._config,
            self._limits,
        )
        self._transcription_manager = transcription_manager or TranscriptionManager(
            self._config, self._limits
        )
        self._conversation_bridge = conversation_bridge or VoiceConversationBridge(
            self._config, self._permission_guard
        )
        self._session = session or VoiceSession(
            mode=self._config.interaction_mode,
            max_session_seconds=self._limits.max_session_seconds,
        )

    @property
    def config(self) -> VoiceConfig:
        with self._lock:
            return VoiceConfig.from_dotted_dict(self._config.to_dotted_dict())

    @property
    def limits(self) -> VoiceLimits:
        with self._lock:
            return self._limits

    @property
    def session(self) -> VoiceSession:
        return self._session

    @property
    def consent_manager(self) -> ConsentManager:
        return self._consent_manager

    @property
    def recognizer(self) -> SpeechRecognizer:
        return self._recognizer

    @property
    def synthesizer(self) -> SpeechSynthesizer:
        return self._synthesizer

    @property
    def transcription_manager(self) -> TranscriptionManager:
        return self._transcription_manager

    @property
    def faster_whisper_stt(self) -> STTProvider:
        return self._faster_whisper_stt

    def _apply_updated_config(self, updated: VoiceConfig) -> VoiceConfig:
        limits = updated.validate()
        with self._lock:
            self._config = updated
            self._limits = limits
            self._session.mode = updated.interaction_mode
            self._session.max_session_seconds = limits.max_session_seconds
        setter = getattr(self._faster_whisper_stt, "set_model_path", None)
        if callable(setter):
            setter(updated.local_stt_model_path)
        tune_setter = getattr(self._faster_whisper_stt, "update_transcription_settings", None)
        if callable(tune_setter):
            tune_setter(
                beam_size=updated.stt_beam_size,
                vad_filter=updated.stt_vad_filter,
                temperature=updated.stt_temperature,
                condition_on_previous_text=updated.stt_condition_on_previous_text,
                initial_prompt=updated.stt_initial_prompt,
            )
        self._recognizer.update_config(updated, limits)
        self._synthesizer.update_config(updated, limits)
        self._transcription_manager.update_config(updated, limits)
        self._conversation_bridge.update_config(updated)
        self._capturer.update_limits(limits)
        return updated

    def update_config(
        self,
        key: str,
        value: Any,
        *,
        initiated_by_user: bool = True,
    ) -> VoiceConfig:
        self._permission_guard.assert_user_initiated(initiated_by_user, "update_voice_config")
        norm_key = key[6:] if key.startswith("voice.") else key
        current = self.config
        data = {k[6:]: v for k, v in current.to_dotted_dict().items()}
        if norm_key not in data:
            raise VoiceConfigurationError(f"Unknown voice configuration key: '{key}'.")
        data[norm_key] = value
        updated = VoiceConfig.from_dotted_dict(data)
        self._config_store.save(updated)
        return self._apply_updated_config(updated)

    def reset_config(self, *, initiated_by_user: bool = True) -> VoiceConfig:
        self._permission_guard.assert_user_initiated(initiated_by_user, "reset_voice_config")
        defaults = VoiceConfig.from_core_defaults()
        self._config_store.save(defaults)
        return self._apply_updated_config(defaults)

    def list_devices(self) -> tuple[list[AudioDeviceInfo], list[AudioDeviceInfo]]:
        """Discover input/output devices passively without activating the microphone."""
        return self._device_manager.discover_devices()

    def _active_provider_ids(self, cfg: VoiceConfig) -> tuple[str, str]:
        stt_prov = self._cloud_stt if cfg.stt_provider == "cloud" else self._local_stt
        if cfg.tts_provider == "none":
            tts_id = "none"
        elif cfg.tts_provider == "cloud":
            tts_id = self._cloud_tts.provider_info().provider_id
        else:
            tts_id = self._local_tts.provider_info().provider_id
        return stt_prov.provider_info().provider_id, tts_id

    def get_status(self) -> VoiceStatusSnapshot:
        inputs, outputs = self.list_devices()
        with self._lock:
            cfg = self._config
            state = self._session.state
            mode = self._session.mode
            mic_active = self._session.mic_active
            elapsed = self._session.elapsed_seconds

        input_label = "none (text-only fallback)"
        if inputs:
            chosen = next((d for d in inputs if cfg.input_device_id and d.device_id == cfg.input_device_id), None)
            if chosen is None:
                chosen = next((d for d in inputs if d.is_default), inputs[0])
            input_label = f"{chosen.name} [{chosen.device_id}]"

        output_label = "none"
        if outputs:
            chosen_out = next((d for d in outputs if cfg.output_device_id and d.device_id == cfg.output_device_id), None)
            if chosen_out is None:
                chosen_out = next((d for d in outputs if d.is_default), outputs[0])
            output_label = f"{chosen_out.name} [{chosen_out.device_id}]"

        stt_id, tts_id = self._active_provider_ids(cfg)
        stt_target = self._cloud_stt if cfg.stt_provider == "cloud" else self._local_stt
        text_only_fallback = (
            mode == InteractionMode.TEXT_ONLY
            or not inputs
            or not stt_target.is_available()
        )
        privacy_summary = redact_diagnostic_dict(
            {
                "store_audio": False,
                "store_transcriptions": cfg.store_transcriptions,
                "allow_cloud_audio": cfg.allow_cloud_audio,
                "allow_cloud_text": cfg.allow_cloud_text,
                "require_transcription_confirmation": cfg.require_transcription_confirmation,
                **self._consent_manager.summary(),
            }
        )
        return VoiceStatusSnapshot(
            enabled=cfg.enabled,
            state=state,
            mode=mode,
            mic_active=mic_active,
            speaking=self._synthesizer.is_speaking or state == VoiceSessionState.SPEAKING,
            active_input_device=input_label,
            active_output_device=output_label,
            stt_provider=stt_id,
            tts_provider=tts_id,
            text_only_fallback=text_only_fallback,
            language=cfg.language,
            session_elapsed_seconds=elapsed,
            privacy_summary=privacy_summary,
        )

    def get_next_provider(
        self,
        *,
        probe_network: bool = False,
        cached_online: bool | None = None,
    ) -> ProviderSelection:
        """Resolve which STT provider the next recording will use without blocking UI by default."""
        cfg = self.config
        return self._recognizer.resolve_provider_for_mode(
            cfg,
            probe_network=probe_network,
            cached_online=cached_online,
        )

    def set_stt_mode(
        self,
        mode: STTMode | str,
        *,
        initiated_by_user: bool = True,
    ) -> VoiceConfig:
        self._permission_guard.assert_user_initiated(initiated_by_user, "set_stt_mode")
        if isinstance(mode, STTMode):
            norm = mode.value
        else:
            raw = str(mode).strip().casefold()
            try:
                norm = STTMode(raw).value
            except ValueError as exc:
                raise VoiceConfigurationError(
                    f"Invalid STT mode '{mode}'. Expected 'auto', 'cloud', or 'local'."
                ) from exc
        return self.update_config("stt_mode", norm, initiated_by_user=True)

    def set_cloud_stt_enabled(
        self,
        enabled: bool,
        *,
        initiated_by_user: bool = True,
    ) -> VoiceConfig:
        self._permission_guard.assert_user_initiated(initiated_by_user, "set_cloud_stt_enabled")
        if not isinstance(enabled, bool):
            raise VoiceConfigurationError("cloud_stt_enabled must be a boolean.")
        current = self.config
        data = {k[6:]: v for k, v in current.to_dotted_dict().items()}
        data["cloud_stt_enabled"] = enabled
        if not enabled:
            data["allow_cloud_audio"] = False
        updated = VoiceConfig.from_dotted_dict(data)
        self._config_store.save(updated)
        return self._apply_updated_config(updated)

    def acknowledge_cloud_privacy(self, *, initiated_by_user: bool = True) -> VoiceConfig:
        self._permission_guard.assert_user_initiated(initiated_by_user, "acknowledge_cloud_privacy")
        return self.update_config("cloud_privacy_acknowledged", True, initiated_by_user=True)

    def begin_ui_recording_authorization(
        self,
        recording_id: str,
        provider_id: str,
        *,
        initiated_by_user: bool = True,
    ) -> CloudAudioAuthorization:
        self._permission_guard.assert_user_initiated(
            initiated_by_user, "begin_ui_recording_authorization"
        )
        return self._consent_manager.mint_ui_audio_authorization(
            recording_id,
            provider_id,
            initiated_by_user=initiated_by_user,
        )

    def prepare_local_model(
        self,
        target_dir: str | Path | None = None,
        *,
        initiated_by_user: bool = True,
    ) -> dict[str, Any]:
        """Explicitly download/verify Faster-Whisper Small model on user request."""
        self._permission_guard.assert_user_initiated(initiated_by_user, "prepare_local_model")
        prep_fn = getattr(self._faster_whisper_stt, "prepare_model", None)
        if not callable(prep_fn):
            raise VoiceConfigurationError(
                "Configured Faster-Whisper provider does not support model preparation."
            )
        dest = target_dir if target_dir is not None else self.config.local_stt_model_path
        result = prep_fn(dest)
        if target_dir is not None and result.get("model_path"):
            self.update_config(
                "local_stt_model_path", str(result["model_path"]), initiated_by_user=True
            )
        return redact_diagnostic_dict(result)

    def _faster_whisper_diagnostics(self) -> dict[str, Any]:
        diag_fn = getattr(self._faster_whisper_stt, "diagnostics", None)
        if callable(diag_fn):
            raw = dict(diag_fn())
            ready = bool(raw.get("ready"))
            dep_ok = bool(raw.get("dependency_available"))
            model_ok = bool(raw.get("model_available", False))
            raw["model_available"] = model_ok
            raw.setdefault("model_name", "small")
            raw.setdefault("device", "cpu")
            raw.setdefault("quantization", "int8")
            raw.setdefault("language", self.config.language)
            raw["readiness"] = (
                "AVAILABLE"
                if ready
                else ("NOT_CONFIGURED" if dep_ok and not model_ok else "UNAVAILABLE")
            )
            return raw

        info = self._faster_whisper_stt.provider_info()
        ready = bool(info.available)
        return {
            "model_name": info.model_name or "small",
            "device": "cpu",
            "quantization": "int8",
            "dependency_available": ready,
            "ctranslate2_available": ready,
            "configured_model_path": str(self.config.local_stt_model_path),
            "model_available": ready,
            "cpu_int8_compatible": ready,
            "initialized": False,
            "model_storage_bytes": 0,
            "model_storage_human": "0 B",
            "beam_size": self.config.stt_beam_size,
            "vad_filter": self.config.stt_vad_filter,
            "temperature": self.config.stt_temperature,
            "condition_on_previous_text": self.config.stt_condition_on_previous_text,
            "initial_prompt_configured": bool(self.config.stt_initial_prompt),
            "language": self.config.language,
            "ready": ready,
            "reason": info.reason,
            "readiness": "AVAILABLE" if ready else "UNAVAILABLE",
        }

    def _build_dual_stt_diagnostics(
        self,
        cfg: VoiceConfig,
        inputs: list[AudioDeviceInfo],
        *,
        audio_perm_denied: bool = False,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        sdk_ok = importlib.util.find_spec("google.genai") is not None
        cloud_stt_info = self._cloud_stt.provider_info()
        api_key_present = bool(os.getenv("GEMINI_API_KEY", "").strip()) or bool(
            cloud_stt_info.available
        )
        configured_model = cloud_stt_info.model_name or get_cloud_model()
        if not cfg.cloud_stt_enabled:
            gemini_readiness = "DISABLED"
        elif not sdk_ok and not cloud_stt_info.available:
            gemini_readiness = "UNAVAILABLE"
        elif not cloud_stt_info.available:
            gemini_readiness = "NOT_CONFIGURED"
        else:
            gemini_readiness = "AVAILABLE"

        gemini_diag = {
            "client_available": bool(cloud_stt_info.available),
            "sdk_available": sdk_ok,
            "configured_model": configured_model,
            "api_key_configured": api_key_present,
            "audio_input_capability": bool(inputs) and not audio_perm_denied,
            "model_audio_input_supported": True,
            "cloud_connectivity": "not_probed_offline",
            "cloud_enabled": cfg.cloud_stt_enabled,
            "privacy_acknowledged": cfg.cloud_privacy_acknowledged,
            "readiness": gemini_readiness,
        }

        fw_diag = self._faster_whisper_diagnostics()
        selection = self.get_next_provider(probe_network=False)

        if audio_perm_denied:
            mic_status = "permission_denied"
            current_error = "Audio device inspection denied OS permission."
        elif not inputs:
            mic_status = "unavailable"
            current_error = "No microphone input device detected."
        else:
            mic_status = "available"
            current_error = "" if selection.ready else selection.reason

        with self._lock:
            recording_status = "listening" if self._session.mic_active else "idle"

        unified_diag = {
            "stt_mode": cfg.stt_mode,
            "next_recording_provider": selection.provider_id,
            "next_recording_display_name": selection.display_name,
            "mic_status": mic_status,
            "recording_status": recording_status,
            "stt_readiness": "AVAILABLE" if selection.ready else "UNAVAILABLE",
            "current_error": current_error,
        }
        return gemini_diag, fw_diag, unified_diag

    def get_voice_diagnostics(self) -> dict[str, Any]:
        """Return read-only, secret-redacted diagnostics without network calls or mic activation."""
        cfg = self.config
        audio_perm_denied = False
        inputs: list[AudioDeviceInfo] = []
        outputs: list[AudioDeviceInfo] = []
        try:
            inputs, outputs = self.list_devices()
        except PermissionError:
            audio_perm_denied = True
        gemini_diag, fw_diag, unified_diag = self._build_dual_stt_diagnostics(
            cfg, inputs, audio_perm_denied=audio_perm_denied
        )
        return redact_diagnostic_dict(
            {
                "enabled": cfg.enabled,
                "platform": self._platform_adapter.platform_name,
                "input_device_count": len(inputs),
                "output_device_count": len(outputs),
                "gemini_cloud_stt": gemini_diag,
                "faster_whisper_local": fw_diag,
                "unified_voice": unified_diag,
                "privacy": {
                    "store_audio": False,
                    "store_transcriptions": cfg.store_transcriptions,
                    "allow_cloud_audio": cfg.allow_cloud_audio,
                    "cloud_stt_enabled": cfg.cloud_stt_enabled,
                    "cloud_privacy_acknowledged": cfg.cloud_privacy_acknowledged,
                    **self._consent_manager.summary(),
                },
            }
        )

    def setup_check(self) -> dict[str, Any]:
        """Passive readiness check without activating microphone or mutating voice.enabled."""
        inputs, outputs = self.list_devices()
        cfg = self.config
        local_stt_info = self._local_stt.provider_info()
        cloud_stt_info = self._cloud_stt.provider_info()
        fw_info = self._faster_whisper_stt.provider_info()
        local_tts_info = self._local_tts.provider_info()
        cloud_tts_info = self._cloud_tts.provider_info()
        gemini_diag, fw_diag, unified_diag = self._build_dual_stt_diagnostics(cfg, inputs)

        text_only_reason = ""
        if not inputs:
            text_only_reason = "No microphone input devices detected."
        elif (
            not local_stt_info.available
            and not fw_diag.get("ready", False)
            and not (cfg.stt_mode in {"auto", "cloud"} and cfg.cloud_stt_enabled and cloud_stt_info.available)
        ):
            text_only_reason = fw_diag.get("reason") or local_stt_info.reason or "No active STT provider is available."

        return redact_diagnostic_dict(
            {
                "enabled": cfg.enabled,
                "platform": self._platform_adapter.platform_name,
                "input_devices": [
                    {
                        "device_id": d.device_id,
                        "name": d.name,
                        "is_default": d.is_default,
                        "backend": d.backend,
                    }
                    for d in inputs
                ],
                "output_devices": [
                    {
                        "device_id": d.device_id,
                        "name": d.name,
                        "is_default": d.is_default,
                        "backend": d.backend,
                    }
                    for d in outputs
                ],
                "providers": {
                    "local_stt": {
                        "provider_id": local_stt_info.provider_id,
                        "available": local_stt_info.available,
                        "reason": local_stt_info.reason,
                        "languages": list(local_stt_info.languages),
                    },
                    "faster_whisper_local": {
                        "provider_id": fw_info.provider_id,
                        "available": bool(fw_diag.get("ready", False)),
                        "reason": str(fw_diag.get("reason", fw_info.reason)),
                        "languages": list(fw_info.languages),
                        "model_storage_bytes": int(fw_diag.get("model_storage_bytes", 0)),
                        "model_storage_human": str(fw_diag.get("model_storage_human", "0 B")),
                    },
                    "cloud_stt": {
                        "provider_id": cloud_stt_info.provider_id,
                        "available": cloud_stt_info.available,
                        "reason": cloud_stt_info.reason,
                        "requires_consent": "SEND AUDIO",
                    },
                    "local_tts": {
                        "provider_id": local_tts_info.provider_id,
                        "available": local_tts_info.available,
                        "reason": local_tts_info.reason,
                    },
                    "cloud_tts": {
                        "provider_id": cloud_tts_info.provider_id,
                        "available": cloud_tts_info.available,
                        "reason": cloud_tts_info.reason,
                        "requires_consent": "SEND TEXT",
                    },
                },
                "gemini_cloud_stt": gemini_diag,
                "faster_whisper_local": fw_diag,
                "unified_voice": unified_diag,
                "text_only_fallback": bool(text_only_reason),
                "text_only_reason": text_only_reason,
                "privacy": {
                    "store_audio": False,
                    "store_transcriptions": cfg.store_transcriptions,
                    "allow_cloud_audio": cfg.allow_cloud_audio,
                    "allow_cloud_text": cfg.allow_cloud_text,
                    "cloud_stt_enabled": cfg.cloud_stt_enabled,
                    "cloud_privacy_acknowledged": cfg.cloud_privacy_acknowledged,
                    "require_transcription_confirmation": cfg.require_transcription_confirmation,
                },
            }
        )

    def start_session(
        self,
        mode: InteractionMode | None = None,
        *,
        initiated_by_user: bool = True,
        enable_if_user: bool = False,
    ) -> VoiceStatusSnapshot:
        """Initialize session into READY state (never auto-starts recording)."""
        self._permission_guard.assert_user_initiated(initiated_by_user, "start_voice_session")

        cfg = self.config
        if not cfg.enabled:
            if enable_if_user:
                cfg = self.update_config("enabled", True, initiated_by_user=True)
            else:
                raise VoiceConfigurationError(
                    "Voice mode is disabled (voice.enabled is False). "
                    "Run 'voice start' or 'voice settings set enabled true' to enable it."
                )

        if mode is not None:
            if not isinstance(mode, InteractionMode):
                mode = InteractionMode(str(mode).strip().casefold())
            if mode != cfg.interaction_mode:
                cfg = self.update_config("interaction_mode", mode.value, initiated_by_user=True)

        with self._lock:
            self._cancel_event.clear()
            state = self._session.state
            if state == VoiceSessionState.READY:
                pass
            elif state in {VoiceSessionState.ERROR, VoiceSessionState.INTERRUPTED}:
                self._session.transition(VoiceSessionState.READY)
            elif state == VoiceSessionState.IDLE:
                self._session.transition(VoiceSessionState.INITIALIZING)
                self._session.transition(VoiceSessionState.READY)
            else:
                raise VoiceSessionError(
                    f"Cannot start voice session while in state '{state.value}'."
                )

        return self.get_status()

    def _prepare_turn_ready(self, *, initiated_by_user: bool, action: str) -> VoiceConfig:
        self._permission_guard.assert_user_initiated(initiated_by_user, action)
        cfg = self.config
        if not cfg.enabled:
            raise VoiceConfigurationError(
                "Voice mode is disabled (voice.enabled is False). "
                "Run 'voice start' or 'voice settings set enabled true' first."
            )

        with self._lock:
            state = self._session.state
            if state in {VoiceSessionState.ERROR, VoiceSessionState.INTERRUPTED}:
                self._session.transition(VoiceSessionState.READY)
                state = self._session.state
            if state != VoiceSessionState.READY:
                raise VoiceSessionError(
                    f"Voice session must be READY before '{action}' (current state: '{state.value}')."
                )
            try:
                self._session.check_timeout()
            except VoiceSessionError:
                if self._session.can_transition(VoiceSessionState.STOPPING):
                    self._session.transition(VoiceSessionState.STOPPING)
                    self._session.transition(VoiceSessionState.IDLE)
                raise
            self._cancel_event.clear()
        return cfg

    def _safe_transition(self, to_state: VoiceSessionState, *, error: str = "") -> None:
        with self._lock:
            if to_state in VALID_TRANSITIONS[self._session.state]:
                self._session.transition(to_state, error=error)

    def _is_turn_cancelled(self, external_cancel: threading.Event | None) -> bool:
        return self._cancel_event.is_set() or (
            external_cancel is not None and external_cancel.is_set()
        )

    def _execute_capture_turn(
        self,
        *,
        mode_name: str,
        capture_fn: Callable[[threading.Event], AudioBuffer],
        cancel_event: threading.Event | None = None,
        approve_cloud_fn: Callable[[str, str], bool] | None = None,
        confirm_text_fn: Callable[[TranscriptionResult, str], tuple[bool, str | None]] | None = None,
        input_fn: Callable[[str], str] | None = None,
        dispatch_fn: DispatchFn | None = None,
        speak_response: bool | None = None,
        language: str | None = None,
        allow_cloud: bool | None = None,
    ) -> VoiceCommandOutcome:
        effective_cancel = _compose_cancel_events(cancel_event, self._cancel_event)
        cfg = self.config
        processed_tr: TranscriptionResult | None = None

        try:
            with self._lock:
                if self._is_turn_cancelled(cancel_event):
                    raise VoiceCancelledError(f"{mode_name} cancelled.")
                self._session.transition(VoiceSessionState.LISTENING)

            raw_buf = capture_fn(effective_cancel)
            if self._is_turn_cancelled(cancel_event):
                raise VoiceCancelledError(f"{mode_name} cancelled.")

            with self._lock:
                self._session.transition(VoiceSessionState.PROCESSING_AUDIO)

            processed = self._processor.process_buffer(raw_buf)
            proc_buf = AudioBuffer(
                pcm_bytes=processed.pcm_bytes,
                sample_rate_hz=processed.sample_rate_hz,
                channels=processed.channels,
                sample_width_bytes=processed.sample_width_bytes,
                duration_seconds=processed.duration_seconds,
                device_id=raw_buf.device_id,
                truncated=raw_buf.truncated,
                truncation_reason=raw_buf.truncation_reason,
            )

            if self._is_turn_cancelled(cancel_event):
                raise VoiceCancelledError(f"{mode_name} cancelled.")

            with self._lock:
                self._session.transition(VoiceSessionState.TRANSCRIBING)

            raw_tr = self._recognizer.transcribe(
                proc_buf,
                language=language,
                allow_cloud=allow_cloud,
                approve_fn=approve_cloud_fn,
                cancel_event=effective_cancel,
            )
            processed_tr, entry = self._transcription_manager.process_result(raw_tr, confirmed=False)
            if not processed_tr.ok:
                self._safe_transition(VoiceSessionState.ERROR, error=processed_tr.error)
                return VoiceCommandOutcome(
                    ok=False,
                    cancelled=False,
                    state=self._session.state,
                    transcription=processed_tr,
                    submitted_text="",
                    intent="",
                    response_text="",
                    error=processed_tr.error,
                )

            with self._lock:
                self._session.transition(VoiceSessionState.AWAITING_CONFIRMATION)

            confirmed, final_text, confirm_msg = self._conversation_bridge.prepare_submission(
                processed_tr,
                confirm_fn=confirm_text_fn,
                input_fn=input_fn,
            )
            if not confirmed:
                self._safe_transition(VoiceSessionState.READY)
                return VoiceCommandOutcome(
                    ok=False,
                    cancelled=True,
                    state=self._session.state,
                    transcription=processed_tr,
                    submitted_text="",
                    intent="",
                    response_text="",
                    error=confirm_msg,
                )

            confirmed_entry = VoiceHistoryEntry(
                entry_id=entry.entry_id,
                created_at=entry.created_at,
                raw_text=processed_tr.raw_text,
                cleaned_text=final_text,
                language=entry.language,
                provider_id=entry.provider_id,
                is_cloud=entry.is_cloud,
                confidence=entry.confidence,
                confirmed=True,
                redaction_count=entry.redaction_count,
            )
            self._transcription_manager.record_transcription(
                confirmed_entry,
                self._memory_manager,
            )

            with self._lock:
                self._session.transition(VoiceSessionState.THINKING)

            intent, response_text = self._conversation_bridge.route_text(
                final_text,
                dispatch_fn=dispatch_fn,
                input_fn=input_fn,
            )

            should_speak = (
                bool(speak_response)
                if speak_response is not None
                else bool(cfg.auto_speak_responses)
            )
            speech_result: SpeechResult | None = None
            if should_speak and response_text.strip():
                with self._lock:
                    self._session.transition(VoiceSessionState.SPEAKING)
                try:
                    speech_result = self._synthesizer.enqueue_or_speak(
                        response_text,
                        approve_fn=approve_cloud_fn,
                        cancel_event=effective_cancel,
                    )
                except VoiceError as exc:
                    speech_result = SpeechResult(
                        ok=False,
                        provider_id="tts:error",
                        is_cloud=False,
                        spoken_chars=0,
                        error=str(exc),
                    )
                if speech_result.interrupted or self._is_turn_cancelled(cancel_event):
                    self._safe_transition(VoiceSessionState.INTERRUPTED)
                    self._safe_transition(VoiceSessionState.READY)
                else:
                    self._safe_transition(VoiceSessionState.READY)
            else:
                self._safe_transition(VoiceSessionState.READY)

            return VoiceCommandOutcome(
                ok=True,
                cancelled=False,
                state=self._session.state,
                transcription=processed_tr,
                submitted_text=final_text,
                intent=intent,
                response_text=response_text,
                speech_result=speech_result,
            )
        except VoiceCancelledError as exc:
            self._capturer.shutdown()
            self._synthesizer.stop()
            self._safe_transition(VoiceSessionState.INTERRUPTED)
            self._safe_transition(VoiceSessionState.READY)
            return VoiceCommandOutcome(
                ok=False,
                cancelled=True,
                state=self._session.state,
                transcription=processed_tr,
                submitted_text="",
                intent="",
                response_text="",
                error=str(exc),
            )
        except VoiceError as exc:
            self._capturer.shutdown()
            self._safe_transition(VoiceSessionState.ERROR, error=str(exc))
            return VoiceCommandOutcome(
                ok=False,
                cancelled=False,
                state=self._session.state,
                transcription=processed_tr,
                submitted_text="",
                intent="",
                response_text="",
                error=sanitize_voice_text(str(exc), max_chars=400),
            )

    def run_push_to_talk(
        self,
        *,
        release_event: threading.Event,
        cancel_event: threading.Event | None = None,
        approve_cloud_fn: Callable[[str, str], bool] | None = None,
        confirm_text_fn: Callable[[TranscriptionResult, str], tuple[bool, str | None]] | None = None,
        input_fn: Callable[[str], str] | None = None,
        dispatch_fn: DispatchFn | None = None,
        speak_response: bool = False,
        language: str | None = None,
        allow_cloud: bool | None = None,
        initiated_by_user: bool = True,
    ) -> VoiceCommandOutcome:
        cfg = self._prepare_turn_ready(
            initiated_by_user=initiated_by_user, action="push_to_talk"
        )
        return self._execute_capture_turn(
            mode_name="Push-to-talk",
            capture_fn=lambda ev: self._capturer.capture_push_to_talk(
                device_id=cfg.input_device_id or None,
                release_event=release_event,
                cancel_event=ev,
                max_seconds=cfg.max_ptt_seconds,
            ),
            cancel_event=cancel_event,
            approve_cloud_fn=approve_cloud_fn,
            confirm_text_fn=confirm_text_fn,
            input_fn=input_fn,
            dispatch_fn=dispatch_fn,
            speak_response=speak_response,
            language=language,
            allow_cloud=allow_cloud,
        )

    def run_continuous_turn(
        self,
        *,
        stop_event: threading.Event,
        cancel_event: threading.Event | None = None,
        approve_cloud_fn: Callable[[str, str], bool] | None = None,
        confirm_text_fn: Callable[[TranscriptionResult, str], tuple[bool, str | None]] | None = None,
        input_fn: Callable[[str], str] | None = None,
        dispatch_fn: DispatchFn | None = None,
        speak_response: bool = False,
        language: str | None = None,
        allow_cloud: bool | None = None,
        initiated_by_user: bool = True,
    ) -> VoiceCommandOutcome:
        cfg = self._prepare_turn_ready(
            initiated_by_user=initiated_by_user, action="continuous_capture"
        )
        return self._execute_capture_turn(
            mode_name="Continuous capture",
            capture_fn=lambda ev: self._capturer.capture_continuous_utterance(
                device_id=cfg.input_device_id or None,
                stop_event=stop_event,
                cancel_event=ev,
                silence_timeout=cfg.silence_timeout_seconds,
                max_seconds=cfg.max_continuous_seconds,
            ),
            cancel_event=cancel_event,
            approve_cloud_fn=approve_cloud_fn,
            confirm_text_fn=confirm_text_fn,
            input_fn=input_fn,
            dispatch_fn=dispatch_fn,
            speak_response=speak_response,
            language=language,
            allow_cloud=allow_cloud,
        )

    def _ensure_ui_session_ready(self) -> VoiceConfig:
        """Transparently initialize or renew the voice session for one-click UI turns."""
        cfg = self.config
        if not cfg.enabled:
            cfg = self.update_config("enabled", True, initiated_by_user=True)

        with self._lock:
            state = self._session.state
            if state == VoiceSessionState.READY:
                try:
                    self._session.check_timeout()
                except VoiceSessionError:
                    self._session.transition(VoiceSessionState.STOPPING)
                    self._session.transition(VoiceSessionState.IDLE)
                    self._session.transition(VoiceSessionState.INITIALIZING)
                    self._session.transition(VoiceSessionState.READY)
            elif state == VoiceSessionState.IDLE:
                self._session.transition(VoiceSessionState.INITIALIZING)
                self._session.transition(VoiceSessionState.READY)
            elif state in {VoiceSessionState.ERROR, VoiceSessionState.INTERRUPTED}:
                self._session.transition(VoiceSessionState.READY)
            elif state == VoiceSessionState.STOPPING:
                self._session.transition(VoiceSessionState.IDLE)
                self._session.transition(VoiceSessionState.INITIALIZING)
                self._session.transition(VoiceSessionState.READY)
            else:
                raise VoiceSessionError(
                    f"Voice turn already in progress (state: '{state.value}')."
                )
            self._cancel_event.clear()
        return cfg

    def _invalidate_unused_cloud_auth(
        self,
        cloud_auth: CloudAudioAuthorization | None,
        *,
        prior_cloud_record: ConsentRecord | None,
    ) -> None:
        if cloud_auth is None:
            return
        try:
            self._consent_manager.consume_ui_audio_authorization(
                cloud_auth,
                cloud_auth.recording_id,
                cloud_auth.provider_id,
            )
        except VoiceConsentError:
            return
        # Token was never consumed for a cloud upload (cancelled or fell back to local);
        # keep session consent summary accurate while keeping token permanently revoked.
        with self._consent_manager._lock:
            if prior_cloud_record is None:
                self._consent_manager._records.pop(ConsentScope.CLOUD_STT_AUDIO, None)
            else:
                self._consent_manager._records[ConsentScope.CLOUD_STT_AUDIO] = prior_cloud_record

    def run_one_click_turn(
        self,
        *,
        stop_event: threading.Event,
        cancel_event: threading.Event | None = None,
        recording_id: str = "",
        cloud_auth: CloudAudioAuthorization | None = None,
        ui_state_cb: Callable[[VoiceUIState, str], None] | None = None,
        progress_cb: Callable[[float, float], None] | None = None,
        notify_cb: Callable[[str], None] | None = None,
        input_fn: Callable[[str], str] | None = None,
        dispatch_fn: DispatchFn | None = None,
        language: str | None = None,
        no_speech_timeout: float = 8.0,
        initiated_by_user: bool = True,
    ) -> VoiceCommandOutcome:
        """Execute a complete one-click UI voice turn without TTS or ordinary confirmation."""
        self._permission_guard.assert_user_initiated(initiated_by_user, "one_click_voice_turn")

        def _emit_ui(state: VoiceUIState, detail: str = "") -> None:
            if ui_state_cb is not None:
                try:
                    ui_state_cb(state, detail)
                except Exception:
                    pass

        def _notify(msg: str) -> None:
            if notify_cb is not None and msg:
                try:
                    notify_cb(msg)
                except Exception:
                    pass

        prior_cloud_record = self._consent_manager.get_last_consent(ConsentScope.CLOUD_STT_AUDIO)
        cfg = self._ensure_ui_session_ready()
        effective_cancel = _compose_cancel_events(cancel_event, self._cancel_event)
        eff_recording_id = recording_id.strip() if recording_id else f"rec-{uuid.uuid4().hex[:12]}"
        processed_tr: TranscriptionResult | None = None

        try:
            initial_selection = self._recognizer.resolve_provider_for_mode(
                cfg,
                probe_network=True,
            )
            if not initial_selection.ready:
                self._safe_transition(VoiceSessionState.ERROR, error=initial_selection.reason)
                _emit_ui(VoiceUIState.ERROR, initial_selection.reason)
                return VoiceCommandOutcome(
                    ok=False,
                    cancelled=False,
                    state=self._session.state,
                    transcription=None,
                    submitted_text="",
                    intent="",
                    response_text="",
                    error=initial_selection.reason,
                )

            with self._lock:
                if self._is_turn_cancelled(cancel_event):
                    raise VoiceCancelledError("One-click recording cancelled.")
                self._session.transition(VoiceSessionState.LISTENING)
            _emit_ui(VoiceUIState.LISTENING, initial_selection.display_name)

            raw_buf = self._capturer.capture_continuous_utterance(
                device_id=cfg.input_device_id or None,
                stop_event=stop_event,
                cancel_event=effective_cancel,
                silence_timeout=cfg.silence_timeout_seconds,
                max_seconds=cfg.max_continuous_seconds,
                no_speech_timeout=no_speech_timeout,
                progress_cb=progress_cb,
            )
            if self._is_turn_cancelled(cancel_event):
                raise VoiceCancelledError("One-click recording cancelled.")

            with self._lock:
                self._session.transition(VoiceSessionState.PROCESSING_AUDIO)

            if len(raw_buf.pcm_bytes) == 0:
                msg = "No audio captured; please click the microphone and speak again."
                self._safe_transition(VoiceSessionState.ERROR, error=msg)
                _emit_ui(VoiceUIState.ERROR, msg)
                return VoiceCommandOutcome(
                    ok=False,
                    cancelled=False,
                    state=self._session.state,
                    transcription=None,
                    submitted_text="",
                    intent="",
                    response_text="",
                    error=msg,
                )

            processed = self._processor.process_buffer(raw_buf)
            proc_buf = AudioBuffer(
                pcm_bytes=processed.pcm_bytes,
                sample_rate_hz=processed.sample_rate_hz,
                channels=processed.channels,
                sample_width_bytes=processed.sample_width_bytes,
                duration_seconds=processed.duration_seconds,
                device_id=raw_buf.device_id,
                truncated=raw_buf.truncated,
                truncation_reason=raw_buf.truncation_reason,
            )

            if self._is_turn_cancelled(cancel_event):
                raise VoiceCancelledError("One-click recording cancelled.")

            with self._lock:
                self._session.transition(VoiceSessionState.TRANSCRIBING)

            _emit_ui(
                VoiceUIState.TRANSCRIBING_CLOUD
                if initial_selection.is_cloud
                else VoiceUIState.TRANSCRIBING_LOCAL,
                initial_selection.display_name,
            )

            def _notify_and_sync_ui(msg: str) -> None:
                _notify(msg)
                if initial_selection.is_cloud and "Faster-Whisper Local" in msg:
                    _emit_ui(VoiceUIState.TRANSCRIBING_LOCAL, msg)

            raw_tr = self._recognizer.transcribe_with_mode(
                proc_buf,
                mode=STTMode(cfg.stt_mode),
                language=language,
                ui_cloud_auth=cloud_auth,
                recording_id=eff_recording_id,
                cancel_event=effective_cancel,
                notify_cb=_notify_and_sync_ui,
            )
            if self._is_turn_cancelled(cancel_event):
                raise VoiceCancelledError("One-click turn cancelled during transcription.")

            processed_tr, entry = self._transcription_manager.process_result(raw_tr, confirmed=False)
            if raw_tr.error_kind or raw_tr.fallback_used or raw_tr.fallback_reason:
                processed_tr = TranscriptionResult(
                    raw_text=processed_tr.raw_text,
                    cleaned_text=processed_tr.cleaned_text,
                    language=processed_tr.language,
                    detected_language=processed_tr.detected_language,
                    provider_id=processed_tr.provider_id,
                    confidence=processed_tr.confidence,
                    duration_seconds=processed_tr.duration_seconds,
                    processing_time_ms=processed_tr.processing_time_ms,
                    is_cloud=processed_tr.is_cloud,
                    ok=processed_tr.ok,
                    error=processed_tr.error,
                    uncertain=processed_tr.uncertain,
                    uncertainty_reason=processed_tr.uncertainty_reason,
                    error_kind=raw_tr.error_kind,
                    fallback_used=raw_tr.fallback_used,
                    fallback_reason=raw_tr.fallback_reason,
                )

            if not processed_tr.ok:
                self._safe_transition(VoiceSessionState.ERROR, error=processed_tr.error)
                _emit_ui(VoiceUIState.ERROR, processed_tr.error)
                return VoiceCommandOutcome(
                    ok=False,
                    cancelled=False,
                    state=self._session.state,
                    transcription=processed_tr,
                    submitted_text="",
                    intent="",
                    response_text="",
                    error=processed_tr.error,
                )

            candidate = processed_tr.cleaned_text or processed_tr.raw_text
            is_valid, warn_or_err = self._permission_guard.validate_transcription_text(candidate)
            if not is_valid:
                self._safe_transition(VoiceSessionState.ERROR, error=warn_or_err)
                _emit_ui(VoiceUIState.ERROR, warn_or_err)
                return VoiceCommandOutcome(
                    ok=False,
                    cancelled=False,
                    state=self._session.state,
                    transcription=processed_tr,
                    submitted_text="",
                    intent="",
                    response_text="",
                    error=warn_or_err,
                )

            final_text = processed_tr.cleaned_text.strip()
            if processed_tr.uncertain or not final_text:
                err_msg = (
                    processed_tr.uncertainty_reason
                    or "Transcription was empty or uncertain; please speak again."
                )
                self._safe_transition(VoiceSessionState.ERROR, error=err_msg)
                _emit_ui(VoiceUIState.ERROR, err_msg)
                return VoiceCommandOutcome(
                    ok=False,
                    cancelled=False,
                    state=self._session.state,
                    transcription=processed_tr,
                    submitted_text="",
                    intent="",
                    response_text="",
                    error=err_msg,
                )

            if warn_or_err:
                _notify(warn_or_err)

            confirmed_entry = VoiceHistoryEntry(
                entry_id=entry.entry_id,
                created_at=entry.created_at,
                raw_text=processed_tr.raw_text,
                cleaned_text=final_text,
                language=entry.language,
                provider_id=entry.provider_id,
                is_cloud=entry.is_cloud,
                confidence=entry.confidence,
                confirmed=True,
                redaction_count=entry.redaction_count,
            )
            self._transcription_manager.record_transcription(
                confirmed_entry,
                self._memory_manager,
            )

            # Check voice mode-switching phrases before general command dispatch.
            switched_mode = parse_voice_mode_switch(final_text)
            if switched_mode is not None:
                if self._is_turn_cancelled(cancel_event):
                    raise VoiceCancelledError("One-click turn cancelled.")
                updated_cfg = self.update_config(
                    "stt_mode", switched_mode.value, initiated_by_user=True
                )
                if switched_mode == STTMode.CLOUD and not updated_cfg.cloud_stt_enabled:
                    switch_msg = (
                        "Mode set to CLOUD, but cloud recognition remains disabled in voice settings."
                    )
                else:
                    switch_msg = (
                        f"Switched recognition mode to {switched_mode.value.upper()} "
                        "for subsequent recordings."
                    )
                _notify(switch_msg)
                self._safe_transition(VoiceSessionState.READY)
                _emit_ui(VoiceUIState.COMPLETED, switch_msg)
                return VoiceCommandOutcome(
                    ok=True,
                    cancelled=False,
                    state=self._session.state,
                    transcription=processed_tr,
                    submitted_text=final_text,
                    intent="voice_mode_switch",
                    response_text=switch_msg,
                    speech_result=None,
                )

            with self._lock:
                if self._is_turn_cancelled(cancel_event):
                    raise VoiceCancelledError("One-click turn cancelled before command processing.")
                self._session.transition(VoiceSessionState.THINKING)
            _emit_ui(VoiceUIState.PROCESSING_COMMAND, final_text)

            base_input_fn: Callable[[str], str] = input_fn if input_fn is not None else input

            def _wrapped_approval_input_fn(prompt: str) -> str:
                if self._is_turn_cancelled(cancel_event):
                    raise VoiceCancelledError("One-click turn cancelled.")
                _emit_ui(VoiceUIState.AWAITING_APPROVAL, prompt)
                try:
                    reply = base_input_fn(prompt)
                finally:
                    if not self._is_turn_cancelled(cancel_event):
                        _emit_ui(VoiceUIState.PROCESSING_COMMAND, final_text)
                if self._is_turn_cancelled(cancel_event):
                    raise VoiceCancelledError("One-click turn cancelled.")
                return reply

            intent, response_text = self._conversation_bridge.route_text(
                final_text,
                dispatch_fn=dispatch_fn,
                input_fn=_wrapped_approval_input_fn,
            )
            if self._is_turn_cancelled(cancel_event):
                raise VoiceCancelledError("One-click turn cancelled during command processing.")

            self._safe_transition(VoiceSessionState.READY)
            _emit_ui(VoiceUIState.COMPLETED, intent)
            return VoiceCommandOutcome(
                ok=True,
                cancelled=False,
                state=self._session.state,
                transcription=processed_tr,
                submitted_text=final_text,
                intent=intent,
                response_text=response_text,
                speech_result=None,
            )
        except VoiceCancelledError as exc:
            self._capturer.shutdown()
            with self._lock:
                st = self._session.state
                if st not in {VoiceSessionState.IDLE, VoiceSessionState.READY}:
                    if VoiceSessionState.INTERRUPTED in VALID_TRANSITIONS[st]:
                        self._session.transition(VoiceSessionState.INTERRUPTED)
                    if VoiceSessionState.READY in VALID_TRANSITIONS[self._session.state]:
                        self._session.transition(VoiceSessionState.READY)
            _emit_ui(VoiceUIState.IDLE, str(exc))
            return VoiceCommandOutcome(
                ok=False,
                cancelled=True,
                state=self._session.state,
                transcription=processed_tr,
                submitted_text="",
                intent="",
                response_text="",
                error=str(exc),
            )
        except VoiceError as exc:
            self._capturer.shutdown()
            safe_err = sanitize_voice_text(str(exc), max_chars=400)
            self._safe_transition(VoiceSessionState.ERROR, error=safe_err)
            _emit_ui(VoiceUIState.ERROR, safe_err)
            return VoiceCommandOutcome(
                ok=False,
                cancelled=False,
                state=self._session.state,
                transcription=processed_tr,
                submitted_text="",
                intent="",
                response_text="",
                error=safe_err,
            )
        except Exception as exc:
            self._capturer.shutdown()
            safe_err = sanitize_voice_text(str(exc) or type(exc).__name__, max_chars=400)
            with self._lock:
                st = self._session.state
                if st not in {VoiceSessionState.IDLE, VoiceSessionState.ERROR}:
                    if VoiceSessionState.ERROR in VALID_TRANSITIONS[st]:
                        self._session.transition(VoiceSessionState.ERROR, error=safe_err)
                    elif VoiceSessionState.IDLE in VALID_TRANSITIONS[st]:
                        self._session.transition(VoiceSessionState.IDLE)
            _emit_ui(VoiceUIState.ERROR, safe_err)
            return VoiceCommandOutcome(
                ok=False,
                cancelled=False,
                state=self._session.state,
                transcription=processed_tr,
                submitted_text="",
                intent="",
                response_text="",
                error=safe_err,
            )
        finally:
            self._capturer.shutdown()
            self._invalidate_unused_cloud_auth(
                cloud_auth,
                prior_cloud_record=prior_cloud_record,
            )
            with self._lock:
                st = self._session.state
                if st not in {
                    VoiceSessionState.IDLE,
                    VoiceSessionState.READY,
                    VoiceSessionState.ERROR,
                }:
                    if VoiceSessionState.ERROR in VALID_TRANSITIONS[st]:
                        self._session.transition(
                            VoiceSessionState.ERROR, error="Voice turn ended unexpectedly."
                        )
                    elif VoiceSessionState.IDLE in VALID_TRANSITIONS[st]:
                        self._session.transition(VoiceSessionState.IDLE)

    def transcribe_wav_file(
        self,
        wav_path: str | Path,
        *,
        allowed_root: Path,
        allow_cloud: bool = False,
        approve_cloud_fn: Callable[[str, str], bool] | None = None,
        language: str | None = None,
        cancel_event: threading.Event | None = None,
        require_enabled: bool = False,
    ) -> TranscriptionResult:
        """Statelessly transcribe a validated project WAV file without opening the microphone."""
        cfg = self.config
        limits = self.limits
        if require_enabled and not cfg.enabled:
            raise VoiceConfigurationError(
                "Voice mode is disabled (voice.enabled is False). "
                "Enable voice mode before calling voice_transcribe."
            )

        try:
            resolved = resolve_project_path(str(wav_path), root=allowed_root, must_exist=True)
        except ValueError as exc:
            raise VoicePermissionError(str(exc)) from exc

        if is_credential_path(resolved):
            raise VoicePermissionError("Refusing to read audio from a credential-like path.")
        if not resolved.is_file():
            raise VoiceProcessingError("WAV audio path must refer to a regular file.")

        file_size = resolved.stat().st_size
        max_file_bytes = limits.max_audio_buffer_bytes + 4096
        if file_size > max_file_bytes:
            raise VoiceProcessingError(
                f"WAV file size ({file_size} bytes) exceeds maximum limit ({max_file_bytes} bytes)."
            )

        raw_bytes = resolved.read_bytes()
        pcm_bytes, src_rate, src_channels, src_width = self._processor.wav_to_pcm(
            raw_bytes, max_bytes=limits.max_audio_buffer_bytes
        )
        mono_pcm = self._processor.convert_to_mono_16khz_pcm16(
            pcm_bytes,
            src_rate=src_rate,
            src_channels=src_channels,
            src_width=src_width,
            max_output_bytes=limits.max_audio_buffer_bytes,
        )
        duration_seconds = len(mono_pcm) / (16_000 * 2) if mono_pcm else 0.0
        audio_buf = AudioBuffer(
            pcm_bytes=mono_pcm,
            sample_rate_hz=16_000,
            channels=1,
            sample_width_bytes=2,
            duration_seconds=duration_seconds,
            device_id=f"file:{resolved.name}",
        )

        result = self._recognizer.transcribe(
            audio_buf,
            language=language,
            allow_cloud=allow_cloud,
            approve_fn=approve_cloud_fn,
            cancel_event=cancel_event,
        )
        processed_tr, entry = self._transcription_manager.process_result(result, confirmed=False)
        if processed_tr.ok:
            self._transcription_manager.record_transcription(entry, self._memory_manager)
        return processed_tr

    def speak(
        self,
        text: str,
        *,
        allow_cloud: bool = False,
        approve_cloud_fn: Callable[[str, str], bool] | None = None,
        voice: str | None = None,
        rate: float | None = None,
        volume: float | None = None,
        language: str | None = None,
        cancel_event: threading.Event | None = None,
        require_enabled: bool = False,
    ) -> SpeechResult:
        """Speak text from IDLE or READY without opening the microphone."""
        cfg = self.config
        if require_enabled and not cfg.enabled:
            raise VoiceConfigurationError(
                "Voice mode is disabled (voice.enabled is False). "
                "Enable voice mode before calling voice_speak."
            )

        entered_speaking = False
        with self._lock:
            if self._session.state in {VoiceSessionState.IDLE, VoiceSessionState.READY}:
                self._cancel_event.clear()
            if self._session.state == VoiceSessionState.READY:
                self._session.transition(VoiceSessionState.SPEAKING)
                entered_speaking = True

        try:
            effective_cancel = _compose_cancel_events(cancel_event, self._cancel_event)
            return self._synthesizer.enqueue_or_speak(
                text,
                voice=voice,
                rate=rate,
                volume=volume,
                language=language,
                allow_cloud=allow_cloud,
                approve_fn=approve_cloud_fn,
                cancel_event=effective_cancel,
            )
        finally:
            if entered_speaking:
                with self._lock:
                    if self._session.state == VoiceSessionState.SPEAKING:
                        if self._cancel_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
                            self._session.transition(VoiceSessionState.INTERRUPTED)
                            self._session.transition(VoiceSessionState.READY)
                        else:
                            self._session.transition(VoiceSessionState.READY)

    def interrupt(self) -> None:
        """Immediately interrupt active capture or speech playback without lock inversion."""
        self._cancel_event.set()
        self._capturer.shutdown()
        self._synthesizer.stop()

        with self._lock:
            state = self._session.state
            if state == VoiceSessionState.IDLE:
                return
            if VoiceSessionState.INTERRUPTED in VALID_TRANSITIONS[state]:
                self._session.transition(VoiceSessionState.INTERRUPTED)
                self._session.transition(VoiceSessionState.READY)

    def stop_session(self) -> None:
        """Idempotently stop the voice session, clear session consents, and guarantee zero mic capture."""
        self._cancel_event.set()
        self._capturer.shutdown()
        self._synthesizer.stop()
        self._consent_manager.clear()

        with self._lock:
            state = self._session.state
            if state == VoiceSessionState.IDLE:
                return
            if state == VoiceSessionState.STOPPING:
                self._session.transition(VoiceSessionState.IDLE)
                return
            if VoiceSessionState.STOPPING in VALID_TRANSITIONS[state]:
                self._session.transition(VoiceSessionState.STOPPING)
                self._session.transition(VoiceSessionState.IDLE)
                return
            if VoiceSessionState.IDLE in VALID_TRANSITIONS[state]:
                self._session.transition(VoiceSessionState.IDLE)

    def disable(self, *, initiated_by_user: bool = True) -> None:
        """Stop any active voice session, disable voice.enabled, and clear consents."""
        self._permission_guard.assert_user_initiated(initiated_by_user, "disable_voice")
        self.stop_session()
        self.update_config("enabled", False, initiated_by_user=True)
        self._consent_manager.clear()

    def get_history(self, *, limit: int = 20) -> list[VoiceHistoryEntry]:
        return self._transcription_manager.get_history(self._memory_manager, limit=limit)

    def clear_history(self, *, authorized_by_user: bool) -> int:
        return self._transcription_manager.clear_history(
            self._memory_manager, authorized_by_user=authorized_by_user
        )

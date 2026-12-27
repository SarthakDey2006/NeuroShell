"""Validated configuration and duck-typed preference store for Voice Terminal."""

from __future__ import annotations

import math
import os
import re
from dataclasses import asdict, dataclass, fields
from typing import Any, Mapping

from agent.project_analyzer import redact_secrets
from core import config as core_config
from core.security_validator import is_credential_path
from voice_terminal.models import (
    InteractionMode,
    MAX_BUFFER_HARD_CAP,
    STTMode,
    VoiceConfigurationError,
    VoiceLimits,
    strip_unsafe_controls,
)


_LANGUAGE_TAG_RE = re.compile(r"^(?:[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*|auto)$")
_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|credential|private[_-]?key|auth[_-]?header)"
)

_ALLOWED_STT_MODES = frozenset({"auto", "cloud", "local"})
_ALLOWED_STT_PROVIDERS = frozenset({"local", "cloud"})
_ALLOWED_TTS_PROVIDERS = frozenset({"local", "cloud", "none"})


def _default_from_core(attr: str, fallback: Any) -> Any:
    return getattr(core_config, attr, fallback)


def _coerce_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        norm = value.strip().casefold()
        if norm in {"1", "true", "yes", "on"}:
            return True
        if norm in {"0", "false", "no", "off"}:
            return False
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise VoiceConfigurationError(f"Configuration '{name}' must be a boolean.")


def _coerce_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise VoiceConfigurationError(f"Configuration '{name}' must be an integer, not bool.")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError as exc:
            raise VoiceConfigurationError(f"Configuration '{name}' must be an integer.") from exc
    raise VoiceConfigurationError(f"Configuration '{name}' must be an integer.")


def _coerce_float(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise VoiceConfigurationError(f"Configuration '{name}' must be a float, not bool.")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise VoiceConfigurationError(f"Configuration '{name}' must be a finite number.") from exc
    if not math.isfinite(parsed):
        raise VoiceConfigurationError(f"Configuration '{name}' must be finite (not NaN/inf).")
    return parsed


def _coerce_str(value: Any, name: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str):
        raise VoiceConfigurationError(f"Configuration '{name}' must be a string.")
    if "\x00" in value:
        raise VoiceConfigurationError(f"Configuration '{name}' must not contain NUL bytes.")
    cleaned = strip_unsafe_controls(value, max_chars=max_len).strip()
    redacted, redactions = redact_secrets(cleaned)
    if redactions > 0 or redacted != cleaned:
        raise VoiceConfigurationError(
            f"Configuration '{name}' cannot contain secret/credential material."
        )
    return cleaned


@dataclass
class VoiceConfig:
    enabled: bool = False
    interaction_mode: InteractionMode = InteractionMode.PUSH_TO_TALK
    sample_rate_hz: int = 16_000
    channels: int = 1
    max_ptt_seconds: float = 60.0
    silence_timeout_seconds: float = 1.5
    max_continuous_seconds: float = 120.0
    max_session_seconds: float = 1_800.0
    max_audio_buffer_bytes: int = MAX_BUFFER_HARD_CAP
    require_transcription_confirmation: bool = True
    store_audio: bool = False
    store_transcriptions: bool = False
    allow_cloud_audio: bool = False
    allow_cloud_text: bool = False
    language: str = "auto"
    stt_provider: str = "local"
    tts_provider: str = "local"
    tts_voice: str = "default"
    tts_rate: float = 1.0
    tts_volume: float = 1.0
    input_device_id: str = ""
    output_device_id: str = ""
    min_confidence: float = 0.55
    auto_speak_responses: bool = False
    stt_mode: str = "auto"
    local_stt_model_path: str = _default_from_core(
        "VOICE_LOCAL_STT_MODEL_PATH", r"C:\AI-Models\faster-whisper\small"
    )
    stt_beam_size: int = int(_default_from_core("VOICE_LOCAL_STT_BEAM_SIZE", 5))
    stt_vad_filter: bool = bool(_default_from_core("VOICE_LOCAL_STT_VAD_FILTER", True))
    stt_temperature: float = float(_default_from_core("VOICE_LOCAL_STT_TEMPERATURE", 0.0))
    stt_condition_on_previous_text: bool = bool(
        _default_from_core("VOICE_LOCAL_STT_CONDITION_ON_PREVIOUS_TEXT", False)
    )
    stt_initial_prompt: str = str(_default_from_core("VOICE_LOCAL_STT_INITIAL_PROMPT", ""))
    cloud_stt_enabled: bool = True
    cloud_privacy_acknowledged: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.interaction_mode, str) and not isinstance(self.interaction_mode, InteractionMode):
            try:
                self.interaction_mode = InteractionMode(self.interaction_mode.strip().casefold())
            except ValueError as exc:
                raise VoiceConfigurationError(
                    f"Invalid interaction_mode '{self.interaction_mode}'."
                ) from exc
        if isinstance(self.stt_mode, STTMode):
            self.stt_mode = self.stt_mode.value

    def validate(self) -> VoiceLimits:
        """Validate all configuration fields and return frozen VoiceLimits."""
        if not isinstance(self.enabled, bool):
            raise VoiceConfigurationError("enabled must be a boolean.")
        if not isinstance(self.interaction_mode, InteractionMode):
            try:
                self.interaction_mode = InteractionMode(str(self.interaction_mode).strip().casefold())
            except ValueError as exc:
                raise VoiceConfigurationError(
                    f"Invalid interaction_mode '{self.interaction_mode}'."
                ) from exc

        for bool_field in (
            "require_transcription_confirmation",
            "store_audio",
            "store_transcriptions",
            "allow_cloud_audio",
            "allow_cloud_text",
            "auto_speak_responses",
            "stt_vad_filter",
            "stt_condition_on_previous_text",
            "cloud_stt_enabled",
            "cloud_privacy_acknowledged",
        ):
            if not isinstance(getattr(self, bool_field), bool):
                raise VoiceConfigurationError(f"{bool_field} must be a boolean.")

        # Fail-closed privacy invariant: raw audio persistence is never allowed.
        if self.store_audio:
            raise VoiceConfigurationError(
                "voice.store_audio=True is rejected by privacy policy; raw audio persistence is disabled."
            )

        if not isinstance(self.language, str) or "\x00" in self.language:
            raise VoiceConfigurationError("language must be a valid BCP-47/ISO-639-1 tag or 'auto'.")
        lang_clean = self.language.strip()
        if not _LANGUAGE_TAG_RE.fullmatch(lang_clean):
            raise VoiceConfigurationError(
                f"Invalid voice.language '{self.language}'. Expected 'auto' or BCP-47 tag (e.g. 'en', 'hi', 'bn')."
            )
        self.language = "auto" if lang_clean.casefold() == "auto" else lang_clean

        if isinstance(self.stt_mode, STTMode):
            mode_clean = self.stt_mode.value
        elif isinstance(self.stt_mode, str):
            mode_clean = self.stt_mode.strip().casefold()
        else:
            raise VoiceConfigurationError("stt_mode must be 'auto', 'cloud', or 'local'.")
        if mode_clean not in _ALLOWED_STT_MODES:
            raise VoiceConfigurationError("stt_mode must be 'auto', 'cloud', or 'local'.")
        self.stt_mode = mode_clean

        model_path = _coerce_str(self.local_stt_model_path, "local_stt_model_path", max_len=512)
        if not model_path:
            raise VoiceConfigurationError("local_stt_model_path must not be empty.")
        if is_credential_path(model_path):
            raise VoiceConfigurationError("local_stt_model_path cannot point to a credential path.")
        self.local_stt_model_path = model_path

        beam_size = _coerce_int(self.stt_beam_size, "stt_beam_size")
        if not (1 <= beam_size <= 10):
            raise VoiceConfigurationError("stt_beam_size must be an integer within 1..10.")
        self.stt_beam_size = beam_size

        temp = _coerce_float(self.stt_temperature, "stt_temperature")
        if not (0.0 <= temp <= 1.0):
            raise VoiceConfigurationError("stt_temperature must be finite and within 0.0..1.0.")
        self.stt_temperature = temp

        self.stt_initial_prompt = _coerce_str(
            self.stt_initial_prompt, "stt_initial_prompt", max_len=300
        )

        if not isinstance(self.stt_provider, str) or self.stt_provider.strip().casefold() not in _ALLOWED_STT_PROVIDERS:
            raise VoiceConfigurationError("stt_provider must be 'local' or 'cloud'.")
        self.stt_provider = self.stt_provider.strip().casefold()

        if not isinstance(self.tts_provider, str) or self.tts_provider.strip().casefold() not in _ALLOWED_TTS_PROVIDERS:
            raise VoiceConfigurationError("tts_provider must be 'local', 'cloud', or 'none'.")
        self.tts_provider = self.tts_provider.strip().casefold()

        self.tts_voice = _coerce_str(self.tts_voice, "tts_voice", max_len=64) or "default"
        self.input_device_id = _coerce_str(self.input_device_id, "input_device_id", max_len=128)
        self.output_device_id = _coerce_str(self.output_device_id, "output_device_id", max_len=128)

        rate = _coerce_float(self.tts_rate, "tts_rate")
        if not (0.5 <= rate <= 2.0):
            raise VoiceConfigurationError("tts_rate must be finite and within 0.5..2.0.")
        self.tts_rate = rate

        vol = _coerce_float(self.tts_volume, "tts_volume")
        if not (0.0 <= vol <= 1.0):
            raise VoiceConfigurationError("tts_volume must be finite and within 0.0..1.0.")
        self.tts_volume = vol

        return VoiceLimits(
            sample_rate_hz=self.sample_rate_hz,
            channels=self.channels,
            sample_width_bytes=2,
            max_ptt_seconds=self.max_ptt_seconds,
            silence_timeout_seconds=self.silence_timeout_seconds,
            max_continuous_seconds=self.max_continuous_seconds,
            max_session_seconds=self.max_session_seconds,
            max_audio_buffer_bytes=self.max_audio_buffer_bytes,
            min_confidence_threshold=self.min_confidence,
        )

    def to_dotted_dict(self) -> dict[str, Any]:
        """Return configuration as a flat dict with 'voice.' prefixed keys."""
        raw = asdict(self)
        out: dict[str, Any] = {}
        for key, value in raw.items():
            if isinstance(value, (InteractionMode, STTMode)):
                out[f"voice.{key}"] = value.value
            else:
                out[f"voice.{key}"] = value
        return out

    def export_safe_dict(self) -> dict[str, Any]:
        """Return a guaranteed secret-free dictionary suitable for display/export."""
        safe: dict[str, Any] = {}
        for key, value in self.to_dotted_dict().items():
            if _SENSITIVE_FIELD_RE.search(key):
                continue
            if isinstance(value, str):
                max_chars = (
                    512
                    if key == "voice.local_stt_model_path"
                    else (300 if key == "voice.stt_initial_prompt" else 256)
                )
                redacted, _ = redact_secrets(strip_unsafe_controls(value, max_chars=max_chars))
                safe[key] = redacted
            else:
                safe[key] = value
        return safe

    @classmethod
    def from_core_defaults(cls) -> VoiceConfig:
        """Build a VoiceConfig initialized from core.config VOICE_* defaults."""
        cfg = cls(
            enabled=bool(_default_from_core("VOICE_ENABLED", False)),
            interaction_mode=InteractionMode(
                str(_default_from_core("VOICE_INTERACTION_MODE", "push_to_talk"))
            ),
            sample_rate_hz=int(_default_from_core("VOICE_SAMPLE_RATE_HZ", 16_000)),
            channels=int(_default_from_core("VOICE_CHANNELS", 1)),
            max_ptt_seconds=float(_default_from_core("VOICE_MAX_PTT_SECONDS", 60.0)),
            silence_timeout_seconds=float(_default_from_core("VOICE_SILENCE_TIMEOUT_SECONDS", 1.5)),
            max_continuous_seconds=float(_default_from_core("VOICE_MAX_CONTINUOUS_SECONDS", 120.0)),
            max_session_seconds=float(_default_from_core("VOICE_MAX_SESSION_SECONDS", 1_800.0)),
            max_audio_buffer_bytes=int(_default_from_core("VOICE_MAX_AUDIO_BUFFER_BYTES", MAX_BUFFER_HARD_CAP)),
            require_transcription_confirmation=bool(
                _default_from_core("VOICE_REQUIRE_TRANSCRIPTION_CONFIRMATION", True)
            ),
            store_audio=False,
            store_transcriptions=bool(_default_from_core("VOICE_STORE_TRANSCRIPTIONS", False)),
            allow_cloud_audio=bool(_default_from_core("VOICE_ALLOW_CLOUD_AUDIO", False)),
            allow_cloud_text=bool(_default_from_core("VOICE_ALLOW_CLOUD_TEXT", False)),
            language=str(_default_from_core("VOICE_DEFAULT_LANGUAGE", "auto")),
            min_confidence=float(_default_from_core("VOICE_MIN_CONFIDENCE", 0.55)),
            stt_mode=str(_default_from_core("VOICE_STT_MODE", "auto")),
            local_stt_model_path=str(
                _default_from_core("VOICE_LOCAL_STT_MODEL_PATH", r"C:\AI-Models\faster-whisper\small")
            ),
            stt_beam_size=int(_default_from_core("VOICE_LOCAL_STT_BEAM_SIZE", 5)),
            stt_vad_filter=bool(_default_from_core("VOICE_LOCAL_STT_VAD_FILTER", True)),
            stt_temperature=float(_default_from_core("VOICE_LOCAL_STT_TEMPERATURE", 0.0)),
            stt_condition_on_previous_text=bool(
                _default_from_core("VOICE_LOCAL_STT_CONDITION_ON_PREVIOUS_TEXT", False)
            ),
            stt_initial_prompt=str(_default_from_core("VOICE_LOCAL_STT_INITIAL_PROMPT", "")),
            cloud_stt_enabled=bool(_default_from_core("VOICE_CLOUD_STT_ENABLED", True)),
            cloud_privacy_acknowledged=bool(_default_from_core("VOICE_CLOUD_PRIVACY_ACKNOWLEDGED", False)),
        )
        cfg.validate()
        return cfg

    @classmethod
    def from_dotted_dict(cls, data: Mapping[str, Any]) -> VoiceConfig:
        """Construct and validate a VoiceConfig from dotted ('voice.*') or plain keys."""
        if not isinstance(data, Mapping):
            raise VoiceConfigurationError("Configuration data must be a mapping.")

        valid_fields = {f.name for f in fields(cls)}
        kwargs: dict[str, Any] = {}
        for raw_key, raw_val in data.items():
            if not isinstance(raw_key, str):
                raise VoiceConfigurationError("Configuration keys must be strings.")
            key = raw_key[6:] if raw_key.startswith("voice.") else raw_key
            if key not in valid_fields:
                raise VoiceConfigurationError(f"Unknown voice configuration key: '{raw_key}'.")

            if key in {
                "enabled",
                "require_transcription_confirmation",
                "store_audio",
                "store_transcriptions",
                "allow_cloud_audio",
                "allow_cloud_text",
                "auto_speak_responses",
                "stt_vad_filter",
                "stt_condition_on_previous_text",
                "cloud_stt_enabled",
                "cloud_privacy_acknowledged",
            }:
                kwargs[key] = _coerce_bool(raw_val, key)
            elif key in {"sample_rate_hz", "channels", "max_audio_buffer_bytes", "stt_beam_size"}:
                kwargs[key] = _coerce_int(raw_val, key)
            elif key in {
                "max_ptt_seconds",
                "silence_timeout_seconds",
                "max_continuous_seconds",
                "max_session_seconds",
                "tts_rate",
                "tts_volume",
                "min_confidence",
                "stt_temperature",
            }:
                kwargs[key] = _coerce_float(raw_val, key)
            elif key == "interaction_mode":
                if isinstance(raw_val, InteractionMode):
                    kwargs[key] = raw_val
                elif isinstance(raw_val, str):
                    try:
                        kwargs[key] = InteractionMode(raw_val.strip().casefold())
                    except ValueError as exc:
                        raise VoiceConfigurationError(
                            f"Invalid interaction_mode '{raw_val}'."
                        ) from exc
                else:
                    raise VoiceConfigurationError("interaction_mode must be a valid mode string.")
            elif key == "stt_mode":
                if isinstance(raw_val, STTMode):
                    kwargs[key] = raw_val.value
                else:
                    kwargs[key] = _coerce_str(raw_val, key, max_len=32).casefold()
            elif key == "local_stt_model_path":
                kwargs[key] = _coerce_str(raw_val, key, max_len=512)
            elif key == "stt_initial_prompt":
                kwargs[key] = _coerce_str(raw_val, key, max_len=300)
            else:
                kwargs[key] = _coerce_str(raw_val, key, max_len=128)

        cfg = cls(**kwargs)
        cfg.validate()
        return cfg


def _has_preference_methods(obj: Any) -> bool:
    return (
        obj is not None
        and callable(getattr(obj, "get_preference", None))
        and callable(getattr(obj, "set_preference", None))
    )


class VoiceConfigStore:
    """Loads/saves non-secret VoiceConfig without creating repo-root SQLite files."""

    _ENV_MAP: dict[str, str] = {
        "NEUROSHELL_VOICE_ENABLED": "enabled",
        "NEUROSHELL_VOICE_MODE": "interaction_mode",
        "NEUROSHELL_VOICE_SAMPLE_RATE_HZ": "sample_rate_hz",
        "NEUROSHELL_VOICE_CHANNELS": "channels",
        "NEUROSHELL_VOICE_MAX_PTT_SECONDS": "max_ptt_seconds",
        "NEUROSHELL_VOICE_SILENCE_TIMEOUT_SECONDS": "silence_timeout_seconds",
        "NEUROSHELL_VOICE_MAX_CONTINUOUS_SECONDS": "max_continuous_seconds",
        "NEUROSHELL_VOICE_MAX_SESSION_SECONDS": "max_session_seconds",
        "NEUROSHELL_VOICE_MAX_AUDIO_BUFFER_BYTES": "max_audio_buffer_bytes",
        "NEUROSHELL_VOICE_REQUIRE_CONFIRMATION": "require_transcription_confirmation",
        "NEUROSHELL_VOICE_STORE_AUDIO": "store_audio",
        "NEUROSHELL_VOICE_STORE_TRANSCRIPTIONS": "store_transcriptions",
        "NEUROSHELL_VOICE_ALLOW_CLOUD_AUDIO": "allow_cloud_audio",
        "NEUROSHELL_VOICE_ALLOW_CLOUD_TEXT": "allow_cloud_text",
        "NEUROSHELL_VOICE_LANGUAGE": "language",
        "NEUROSHELL_VOICE_STT_PROVIDER": "stt_provider",
        "NEUROSHELL_VOICE_TTS_PROVIDER": "tts_provider",
        "NEUROSHELL_VOICE_TTS_VOICE": "tts_voice",
        "NEUROSHELL_VOICE_TTS_RATE": "tts_rate",
        "NEUROSHELL_VOICE_TTS_VOLUME": "tts_volume",
        "NEUROSHELL_VOICE_INPUT_DEVICE_ID": "input_device_id",
        "NEUROSHELL_VOICE_OUTPUT_DEVICE_ID": "output_device_id",
        "NEUROSHELL_VOICE_MIN_CONFIDENCE": "min_confidence",
        "NEUROSHELL_VOICE_AUTO_SPEAK": "auto_speak_responses",
        "NEUROSHELL_VOICE_STT_MODE": "stt_mode",
        "NEUROSHELL_VOICE_LOCAL_MODEL_PATH": "local_stt_model_path",
        "NEUROSHELL_VOICE_BEAM_SIZE": "stt_beam_size",
        "NEUROSHELL_VOICE_VAD_FILTER": "stt_vad_filter",
        "NEUROSHELL_VOICE_TEMPERATURE": "stt_temperature",
        "NEUROSHELL_VOICE_CONDITION_ON_PREVIOUS_TEXT": "stt_condition_on_previous_text",
        "NEUROSHELL_VOICE_INITIAL_PROMPT": "stt_initial_prompt",
        "NEUROSHELL_VOICE_CLOUD_STT_ENABLED": "cloud_stt_enabled",
        "NEUROSHELL_VOICE_CLOUD_PRIVACY_ACKNOWLEDGED": "cloud_privacy_acknowledged",
    }

    def __init__(
        self,
        memory_manager: Any | None = None,
        *,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._memory_manager = memory_manager if _has_preference_methods(memory_manager) else None
        self._env = env
        self._in_memory_cache: VoiceConfig | None = None

    def load(self) -> VoiceConfig:
        base = VoiceConfig.from_core_defaults()
        merged = {k[6:]: v for k, v in base.to_dotted_dict().items()}

        if self._memory_manager is not None:
            for field_name in list(merged.keys()):
                pref_key = f"voice.{field_name}"
                try:
                    val = self._memory_manager.get_preference(pref_key, None)
                except Exception:
                    val = None
                if val is not None:
                    if field_name == "store_audio":
                        # Fail-closed: never allow persisted preferences to enable raw audio persistence.
                        merged[field_name] = False
                    else:
                        merged[field_name] = val
        elif self._in_memory_cache is not None:
            for dotted_key, cached_val in self._in_memory_cache.to_dotted_dict().items():
                field_name = dotted_key[6:]
                if field_name == "store_audio":
                    merged[field_name] = False
                else:
                    merged[field_name] = cached_val

        env_source = self._env if self._env is not None else os.environ
        for env_name, field_name in self._ENV_MAP.items():
            raw = env_source.get(env_name)
            if raw is not None and str(raw).strip() != "":
                if field_name == "store_audio":
                    # Fail-closed: never allow env to enable raw audio persistence.
                    merged[field_name] = False
                else:
                    merged[field_name] = raw

        merged["store_audio"] = False
        cfg = VoiceConfig.from_dotted_dict(merged)
        self._in_memory_cache = cfg
        return cfg

    def save(self, config: VoiceConfig) -> VoiceConfig:
        config.validate()
        if self._memory_manager is not None:
            for key, value in config.export_safe_dict().items():
                self._memory_manager.set_preference(key, value)
        self._in_memory_cache = VoiceConfig.from_dotted_dict(config.to_dotted_dict())
        return self._in_memory_cache

    def update_setting(self, key: str, raw_value: Any) -> VoiceConfig:
        if not isinstance(key, str) or not key.strip():
            raise VoiceConfigurationError("Setting key must be a non-empty string.")
        norm_key = key.strip()
        if norm_key.startswith("voice."):
            norm_key = norm_key[6:]
        current = self.load()
        data = {k[6:]: v for k, v in current.to_dotted_dict().items()}
        if norm_key not in data:
            raise VoiceConfigurationError(f"Unknown voice configuration key: '{key}'.")
        data[norm_key] = raw_value
        updated = VoiceConfig.from_dotted_dict(data)
        return self.save(updated)

    def reset(self) -> VoiceConfig:
        defaults = VoiceConfig.from_core_defaults()
        return self.save(defaults)

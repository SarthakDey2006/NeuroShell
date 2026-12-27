"""Typed models, limits, exceptions, and text sanitizers for Phase 9 Voice Terminal."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from agent.project_analyzer import redact_secrets


MAX_BUFFER_HARD_CAP: int = 20 * 1024 * 1024  # 20 MiB hard ceiling
MAX_TTS_TEXT_HARD_CAP: int = 10_000

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_BIDI_CHARS_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def strip_unsafe_controls(value: str, *, max_chars: int = 8_000) -> str:
    """Strip NUL/ANSI/control/bidi chars while preserving Unicode script and spacing."""
    if max_chars <= 0:
        return ""
    text = "" if value is None else str(value)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _BIDI_CHARS_RE.sub("", text)
    text = _CONTROL_CHARS_RE.sub("", text)
    if len(text) > max_chars:
        return text[:max_chars]
    return text


def sanitize_voice_text(value: str, max_chars: int = 500) -> str:
    """Sanitize untrusted voice text/metadata without mangling multilingual Unicode.

    Strips ANSI escapes, control/bidi characters, normalizes whitespace, runs
    secret redaction, and enforces a character length bound while preserving
    Latin, Hindi Devanagari (U+0900-U+097F), Bengali (U+0980-U+09FF), and
    other legitimate Unicode text.
    """
    if max_chars <= 0:
        return ""
    text = "" if value is None else str(value)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _BIDI_CHARS_RE.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL_CHARS_RE.sub("", text)
    text = " ".join(text.split())
    redacted, _ = redact_secrets(text)
    if len(redacted) > max_chars:
        if max_chars <= 3:
            return redacted[:max_chars]
        return redacted[: max_chars - 3] + "..."
    return redacted


def _is_real_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class VoiceError(RuntimeError):
    """Base exception for all Phase 9 Voice Terminal errors."""


class VoiceConfigurationError(VoiceError):
    """Raised when voice configuration, limits, or speech parameters are invalid."""


class VoiceDeviceError(VoiceError):
    """Raised on audio device discovery, selection, disconnection, or adapter failure."""


class VoiceCaptureError(VoiceError):
    """Raised when microphone capture fails or violates capture limits."""


class VoiceProcessingError(VoiceError):
    """Raised when PCM/WAV validation, conversion, or buffer processing fails."""


class STTError(VoiceError):
    """Raised when speech-to-text transcription fails or no valid provider is available."""


class TTSError(VoiceError):
    """Raised when text-to-speech synthesis/playback fails or no provider is available."""


class VoicePermissionError(VoiceError):
    """Raised when a voice action violates permission, initiation, or approval policy."""


class VoiceConsentError(VoiceError):
    """Raised when required cloud audio/text disclosure or typed consent is missing."""


class VoiceSessionError(VoiceError):
    """Raised on invalid voice session state transitions or expired sessions."""


class VoiceCancelledError(VoiceError):
    """Raised when an active voice capture, transcription, or playback is cancelled."""


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class InteractionMode(str, Enum):
    PUSH_TO_TALK = "push_to_talk"
    CONTINUOUS = "continuous"
    TEXT_ONLY = "text_only"


class VoiceSessionState(str, Enum):
    IDLE = "idle"
    INITIALIZING = "initializing"
    READY = "ready"
    LISTENING = "listening"
    PROCESSING_AUDIO = "processing_audio"
    TRANSCRIBING = "transcribing"
    AWAITING_CONFIRMATION = "awaiting_confirmation"
    THINKING = "thinking"
    SPEAKING = "speaking"
    INTERRUPTED = "interrupted"
    ERROR = "error"
    STOPPING = "stopping"


class AudioDeviceKind(str, Enum):
    INPUT = "input"
    OUTPUT = "output"


class ConsentScope(str, Enum):
    CLOUD_STT_AUDIO = "SEND AUDIO"
    CLOUD_TTS_TEXT = "SEND TEXT"


class ProviderKind(str, Enum):
    LOCAL = "local"
    CLOUD = "cloud"
    NONE = "none"


class STTMode(str, Enum):
    AUTO = "auto"
    CLOUD = "cloud"
    LOCAL = "local"


class VoiceUIState(str, Enum):
    IDLE = "Idle"
    LISTENING = "Listening"
    TRANSCRIBING_CLOUD = "Transcribing — Gemini Cloud"
    TRANSCRIBING_LOCAL = "Transcribing — Faster-Whisper Local"
    PROCESSING_COMMAND = "Processing command"
    AWAITING_APPROVAL = "Awaiting security approval"
    COMPLETED = "Completed"
    ERROR = "Error"


class STTErrorKind(str, Enum):
    NONE = ""
    NETWORK = "network"
    AUTH = "auth"
    QUOTA = "quota"
    CONFIG = "config"
    TIMEOUT = "timeout"
    MODEL_UNAVAILABLE = "model_unavailable"
    RESPONSE_INVALID = "response_invalid"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Limits & Core Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VoiceLimits:
    sample_rate_hz: int = 16_000
    channels: int = 1
    sample_width_bytes: int = 2
    max_ptt_seconds: float = 60.0
    silence_timeout_seconds: float = 1.5
    max_continuous_seconds: float = 120.0
    max_session_seconds: float = 1_800.0
    max_audio_buffer_bytes: int = MAX_BUFFER_HARD_CAP
    min_confidence_threshold: float = 0.55
    max_tts_text_chars: int = 2_000
    max_tts_queue_size: int = 10
    max_transcription_chars: int = 8_000
    max_history_entries: int = 100
    provider_timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not _is_real_int(self.sample_rate_hz) or not (8_000 <= self.sample_rate_hz <= 48_000):
            raise VoiceConfigurationError("sample_rate_hz must be an integer between 8000 and 48000.")
        if not _is_real_int(self.channels) or not (1 <= self.channels <= 2):
            raise VoiceConfigurationError("channels must be 1 or 2.")
        if not _is_real_int(self.sample_width_bytes) or self.sample_width_bytes != 2:
            raise VoiceConfigurationError("sample_width_bytes must be 2 (16-bit PCM).")

        if not _is_finite_number(self.max_ptt_seconds) or not (1.0 <= float(self.max_ptt_seconds) <= 120.0):
            raise VoiceConfigurationError("max_ptt_seconds must be finite and within 1.0..120.0.")
        if not _is_finite_number(self.silence_timeout_seconds) or not (
            0.3 <= float(self.silence_timeout_seconds) <= 10.0
        ):
            raise VoiceConfigurationError("silence_timeout_seconds must be finite and within 0.3..10.0.")
        if not _is_finite_number(self.max_continuous_seconds) or not (
            5.0 <= float(self.max_continuous_seconds) <= 300.0
        ):
            raise VoiceConfigurationError("max_continuous_seconds must be finite and within 5.0..300.0.")
        if not _is_finite_number(self.max_session_seconds) or not (
            60.0 <= float(self.max_session_seconds) <= 7_200.0
        ):
            raise VoiceConfigurationError("max_session_seconds must be finite and within 60.0..7200.0.")

        if not _is_real_int(self.max_audio_buffer_bytes) or not (
            1 <= self.max_audio_buffer_bytes <= MAX_BUFFER_HARD_CAP
        ):
            raise VoiceConfigurationError(
                f"max_audio_buffer_bytes must be an integer in 1..{MAX_BUFFER_HARD_CAP}."
            )
        if not _is_finite_number(self.min_confidence_threshold) or not (
            0.0 <= float(self.min_confidence_threshold) <= 1.0
        ):
            raise VoiceConfigurationError("min_confidence_threshold must be finite and within 0.0..1.0.")

        if not _is_real_int(self.max_tts_text_chars) or not (
            1 <= self.max_tts_text_chars <= MAX_TTS_TEXT_HARD_CAP
        ):
            raise VoiceConfigurationError(
                f"max_tts_text_chars must be an integer in 1..{MAX_TTS_TEXT_HARD_CAP}."
            )
        if not _is_real_int(self.max_tts_queue_size) or not (1 <= self.max_tts_queue_size <= 50):
            raise VoiceConfigurationError("max_tts_queue_size must be an integer in 1..50.")
        if not _is_real_int(self.max_transcription_chars) or not (1 <= self.max_transcription_chars <= 32_000):
            raise VoiceConfigurationError("max_transcription_chars must be an integer in 1..32000.")
        if not _is_real_int(self.max_history_entries) or not (1 <= self.max_history_entries <= 1_000):
            raise VoiceConfigurationError("max_history_entries must be an integer in 1..1000.")
        if not _is_finite_number(self.provider_timeout_seconds) or not (
            1.0 <= float(self.provider_timeout_seconds) <= 300.0
        ):
            raise VoiceConfigurationError("provider_timeout_seconds must be finite and within 1.0..300.0.")


@dataclass(frozen=True)
class AudioDeviceInfo:
    device_id: str
    name: str
    kind: AudioDeviceKind
    is_default: bool = False
    supported_sample_rates: tuple[int, ...] = (16_000,)
    max_channels: int = 1
    backend: str = ""
    available: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.device_id, str) or "\x00" in self.device_id:
            raise VoiceDeviceError("device_id must be a string without NUL bytes.")
        object.__setattr__(self, "name", sanitize_voice_text(self.name, max_chars=200) or "Unknown Audio Device")
        object.__setattr__(self, "backend", sanitize_voice_text(self.backend, max_chars=64))
        if not isinstance(self.kind, AudioDeviceKind):
            object.__setattr__(self, "kind", AudioDeviceKind(self.kind))


@dataclass(frozen=True)
class AudioBuffer:
    pcm_bytes: bytes
    sample_rate_hz: int = 16_000
    channels: int = 1
    sample_width_bytes: int = 2
    duration_seconds: float = 0.0
    device_id: str = ""
    truncated: bool = False
    truncation_reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.pcm_bytes, (bytes, bytearray)):
            raise VoiceProcessingError("pcm_bytes must be bytes.")
        if isinstance(self.pcm_bytes, bytearray):
            object.__setattr__(self, "pcm_bytes", bytes(self.pcm_bytes))
        if len(self.pcm_bytes) > MAX_BUFFER_HARD_CAP:
            raise VoiceCaptureError(
                f"Audio buffer ({len(self.pcm_bytes)} bytes) exceeds hard cap of {MAX_BUFFER_HARD_CAP} bytes."
            )
        if not _is_real_int(self.sample_rate_hz) or not (8_000 <= self.sample_rate_hz <= 48_000):
            raise VoiceProcessingError("sample_rate_hz must be an integer between 8000 and 48000.")
        if not _is_real_int(self.channels) or self.channels not in (1, 2):
            raise VoiceProcessingError("channels must be 1 or 2.")
        if not _is_real_int(self.sample_width_bytes) or self.sample_width_bytes not in (1, 2):
            raise VoiceProcessingError("sample_width_bytes must be 1 or 2.")
        frame_bytes = self.channels * self.sample_width_bytes
        if len(self.pcm_bytes) % frame_bytes != 0:
            raise VoiceProcessingError(
                f"pcm_bytes length ({len(self.pcm_bytes)}) is not aligned to {frame_bytes}-byte PCM frames."
            )
        if not _is_finite_number(self.duration_seconds) or float(self.duration_seconds) < 0.0:
            raise VoiceProcessingError("duration_seconds must be finite and non-negative.")
        if self.device_id:
            object.__setattr__(self, "device_id", sanitize_voice_text(self.device_id, max_chars=128))
        if self.truncation_reason:
            object.__setattr__(self, "truncation_reason", sanitize_voice_text(self.truncation_reason, max_chars=200))


@dataclass(frozen=True)
class ProcessedAudio:
    wav_bytes: bytes
    pcm_bytes: bytes
    sample_rate_hz: int
    channels: int
    sample_width_bytes: int
    duration_seconds: float
    rms_level: float
    peak_level: float
    speech_detected: bool
    silence_trimmed: bool = False


@dataclass(frozen=True)
class ProviderInfo:
    provider_id: str
    display_name: str
    kind: ProviderKind
    available: bool
    model_name: str = ""
    languages: tuple[str, ...] = ()
    voices: tuple[str, ...] = ()
    reason: str = ""
    privacy_note: str = ""


@dataclass(frozen=True)
class TranscriptionResult:
    raw_text: str
    cleaned_text: str
    language: str
    detected_language: str | None
    provider_id: str
    confidence: float | None
    duration_seconds: float
    processing_time_ms: float
    is_cloud: bool
    ok: bool
    error: str = ""
    uncertain: bool = False
    uncertainty_reason: str = ""
    error_kind: str = ""
    fallback_used: bool = False
    fallback_reason: str = ""

    def __post_init__(self) -> None:
        raw = strip_unsafe_controls("" if self.raw_text is None else str(self.raw_text), max_chars=16_000)
        object.__setattr__(self, "raw_text", raw)
        cleaned = sanitize_voice_text(
            "" if self.cleaned_text is None else str(self.cleaned_text),
            max_chars=8_000,
        )
        object.__setattr__(self, "cleaned_text", cleaned)
        if self.confidence is not None:
            if not _is_finite_number(self.confidence) or not (0.0 <= float(self.confidence) <= 1.0):
                raise VoiceProcessingError("confidence must be None or a finite float in 0.0..1.0.")
            object.__setattr__(self, "confidence", float(self.confidence))
        if not _is_finite_number(self.duration_seconds) or float(self.duration_seconds) < 0.0:
            raise VoiceProcessingError("duration_seconds must be finite and non-negative.")
        if not _is_finite_number(self.processing_time_ms) or float(self.processing_time_ms) < 0.0:
            raise VoiceProcessingError("processing_time_ms must be finite and non-negative.")
        if self.error:
            object.__setattr__(self, "error", sanitize_voice_text(self.error, max_chars=400))
        if self.uncertainty_reason:
            object.__setattr__(
                self,
                "uncertainty_reason",
                sanitize_voice_text(self.uncertainty_reason, max_chars=240),
            )
        if isinstance(self.error_kind, STTErrorKind):
            object.__setattr__(self, "error_kind", self.error_kind.value)
        elif self.error_kind:
            object.__setattr__(
                self,
                "error_kind",
                sanitize_voice_text(str(self.error_kind), max_chars=64).casefold(),
            )
        if self.fallback_reason:
            object.__setattr__(
                self,
                "fallback_reason",
                sanitize_voice_text(self.fallback_reason, max_chars=240),
            )


@dataclass(frozen=True)
class ProviderSelection:
    mode: STTMode
    provider_id: str
    display_name: str
    is_cloud: bool
    ready: bool
    fallback_active: bool = False
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.mode, STTMode):
            object.__setattr__(self, "mode", STTMode(str(self.mode).strip().casefold()))
        object.__setattr__(self, "provider_id", sanitize_voice_text(self.provider_id, max_chars=80))
        object.__setattr__(self, "display_name", sanitize_voice_text(self.display_name, max_chars=120))
        if self.reason:
            object.__setattr__(self, "reason", sanitize_voice_text(self.reason, max_chars=300))


@dataclass(frozen=True)
class CloudAudioAuthorization:
    auth_id: str
    recording_id: str
    provider_id: str
    granted_at: str
    initiated_by_user: bool = True


@dataclass(frozen=True)
class SpeechRequest:
    text: str
    voice: str = "default"
    rate: float = 1.0
    volume: float = 1.0
    language: str = "auto"
    max_chars: int = 2_000

    def __post_init__(self) -> None:
        if not isinstance(self.text, str):
            raise VoiceConfigurationError("SpeechRequest text must be a string.")
        if "\x00" in self.text:
            raise VoiceConfigurationError("SpeechRequest text must not contain NUL bytes.")
        if not _is_real_int(self.max_chars) or not (1 <= self.max_chars <= MAX_TTS_TEXT_HARD_CAP):
            raise VoiceConfigurationError(
                f"SpeechRequest max_chars must be an integer in 1..{MAX_TTS_TEXT_HARD_CAP}."
            )
        if len(self.text) > self.max_chars:
            raise VoiceConfigurationError(
                f"SpeechRequest text length ({len(self.text)}) exceeds max_chars ({self.max_chars})."
            )
        if not _is_finite_number(self.rate) or not (0.5 <= float(self.rate) <= 2.0):
            raise VoiceConfigurationError("SpeechRequest rate must be finite and within 0.5..2.0.")
        if not _is_finite_number(self.volume) or not (0.0 <= float(self.volume) <= 1.0):
            raise VoiceConfigurationError("SpeechRequest volume must be finite and within 0.0..1.0.")
        object.__setattr__(self, "rate", float(self.rate))
        object.__setattr__(self, "volume", float(self.volume))
        cleaned_voice = sanitize_voice_text(self.voice, max_chars=64) or "default"
        cleaned_lang = sanitize_voice_text(self.language, max_chars=16) or "auto"
        object.__setattr__(self, "voice", cleaned_voice)
        object.__setattr__(self, "language", cleaned_lang)


@dataclass(frozen=True)
class SpeechResult:
    ok: bool
    provider_id: str
    is_cloud: bool
    spoken_chars: int
    interrupted: bool = False
    duration_ms: float = 0.0
    error: str = ""

    def __post_init__(self) -> None:
        if self.error:
            object.__setattr__(self, "error", sanitize_voice_text(self.error, max_chars=400))


@dataclass(frozen=True)
class ConsentRecord:
    scope: ConsentScope
    provider_id: str
    granted: bool
    granted_at: str
    disclosure_shown: str


@dataclass(frozen=True)
class VoiceHistoryEntry:
    entry_id: str
    created_at: str
    raw_text: str
    cleaned_text: str
    language: str
    provider_id: str
    is_cloud: bool
    confidence: float | None
    confirmed: bool
    redaction_count: int = 0


@dataclass(frozen=True)
class VoiceCommandOutcome:
    ok: bool
    cancelled: bool
    state: VoiceSessionState
    transcription: TranscriptionResult | None
    submitted_text: str
    intent: str
    response_text: str
    speech_result: SpeechResult | None = None
    error: str = ""


@dataclass(frozen=True)
class VoiceStatusSnapshot:
    enabled: bool
    state: VoiceSessionState
    mode: InteractionMode
    mic_active: bool
    speaking: bool
    active_input_device: str
    active_output_device: str
    stt_provider: str
    tts_provider: str
    text_only_fallback: bool
    language: str
    session_elapsed_seconds: float
    privacy_summary: dict[str, Any] = field(default_factory=dict)

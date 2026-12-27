"""Local Faster-Whisper Small multilingual Speech-to-Text provider (CPU INT8, lazy-loaded)."""

from __future__ import annotations

import importlib
import importlib.util
import io
import logging
import math
import os
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from agent.project_analyzer import redact_secrets
from core import config as core_config
from core.config import get_voice_local_model_path
from core.security_validator import is_credential_path
from voice_terminal.audio_processing import AudioProcessor
from voice_terminal.models import (
    AudioBuffer,
    MAX_BUFFER_HARD_CAP,
    ProviderInfo,
    ProviderKind,
    STTError,
    STTErrorKind,
    TranscriptionResult,
    VoiceCancelledError,
    sanitize_voice_text,
    strip_unsafe_controls,
)


_LOGGER = logging.getLogger(__name__)
_DEFAULT_FW_LANGUAGES: tuple[str, ...] = ("auto", "en", "hi", "bn")
_LANG_TAG_RE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})?$")
_DEFAULT_REPO_ID = "Systran/faster-whisper-small"
_DEFAULT_MODEL_NAME = "small"
_REQUIRED_MODEL_FILES: tuple[str, ...] = (
    "config.json",
    "model.bin",
    "tokenizer.json",
    "vocabulary.txt",
)


def _format_storage_bytes(num_bytes: int) -> str:
    size = max(0, int(num_bytes))
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    return f"{size / (1024 * 1024 * 1024):.2f} GB"


def _normalize_fw_language(language: str) -> tuple[str | None, str]:
    raw = (language or "auto").strip()
    if not raw or "\x00" in raw:
        return None, "Language tag must be a non-empty string."
    if raw.casefold() == "auto":
        return "auto", ""
    if not _LANG_TAG_RE.fullmatch(raw):
        return None, (
            f"Unsupported language '{sanitize_voice_text(raw, max_chars=24)}'. "
            "Use 'auto' or an ISO-639 / BCP-47 language code (e.g. 'en', 'hi', 'bn')."
        )
    return raw.casefold(), ""


def _sanitize_initial_prompt(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = strip_unsafe_controls(str(raw), max_chars=300).strip()
    if not cleaned:
        return ""
    redacted, redactions = redact_secrets(cleaned)
    if redactions > 0 or redacted != cleaned:
        raise ValueError("initial_prompt cannot contain secret/credential material.")
    return cleaned


class FasterWhisperSTTProvider:
    """Local Faster-Whisper Small multilingual STT provider running on CPU INT8.

    All optional dependencies (faster_whisper, ctranslate2, huggingface_hub) are
    imported lazily via ``importlib.import_module`` so AST dependency scans do
    not flag them as mandatory core dependencies.
    """

    def __init__(
        self,
        *,
        model_path: str | os.PathLike[str] | None = None,
        model_name: str | None = None,
        device: str = "cpu",
        compute_type: str = "int8",
        languages: Sequence[str] = _DEFAULT_FW_LANGUAGES,
        beam_size: int | None = None,
        vad_filter: bool | None = None,
        vad_min_silence_ms: int | None = None,
        vad_speech_pad_ms: int | None = None,
        temperature: float | None = None,
        condition_on_previous_text: bool | None = None,
        initial_prompt: str | None = None,
        trim_silence: bool | None = None,
        trim_pad_frames: int = 10,
        normalize_peak: bool | None = None,
        noise_floor_peak: float | None = None,
        target_peak: float | None = None,
        max_gain: float | None = None,
        processor: AudioProcessor | None = None,
        find_spec_fn: Callable[[str], Any] | None = None,
        import_module_fn: Callable[[str], Any] | None = None,
    ) -> None:
        raw_path = os.fspath(model_path) if model_path is not None else get_voice_local_model_path()
        self._model_path = Path(str(raw_path).strip() or get_voice_local_model_path())
        self._model_name = (
            str(model_name).strip()
            if model_name is not None and str(model_name).strip()
            else str(getattr(core_config, "VOICE_LOCAL_STT_MODEL_NAME", _DEFAULT_MODEL_NAME))
        )
        self._device = (device or "cpu").strip() or "cpu"
        self._compute_type = (compute_type or "int8").strip() or "int8"
        self._languages = tuple(
            dict.fromkeys(str(lang).strip() for lang in languages if str(lang).strip())
        ) or _DEFAULT_FW_LANGUAGES

        raw_beam = (
            beam_size
            if beam_size is not None
            else int(getattr(core_config, "VOICE_LOCAL_STT_BEAM_SIZE", 5))
        )
        if isinstance(raw_beam, bool) or not (1 <= int(raw_beam) <= 10):
            raise ValueError("beam_size must be an integer within 1..10.")
        self._beam_size = int(raw_beam)

        self._vad_filter = (
            bool(vad_filter)
            if vad_filter is not None
            else bool(getattr(core_config, "VOICE_LOCAL_STT_VAD_FILTER", True))
        )
        self._vad_min_silence_ms = max(
            100,
            int(
                vad_min_silence_ms
                if vad_min_silence_ms is not None
                else getattr(core_config, "VOICE_LOCAL_STT_VAD_MIN_SILENCE_MS", 500)
            ),
        )
        self._vad_speech_pad_ms = max(
            0,
            int(
                vad_speech_pad_ms
                if vad_speech_pad_ms is not None
                else getattr(core_config, "VOICE_LOCAL_STT_VAD_SPEECH_PAD_MS", 250)
            ),
        )

        raw_temp = (
            temperature
            if temperature is not None
            else float(getattr(core_config, "VOICE_LOCAL_STT_TEMPERATURE", 0.0))
        )
        if isinstance(raw_temp, bool) or not math.isfinite(float(raw_temp)) or not (0.0 <= float(raw_temp) <= 1.0):
            raise ValueError("temperature must be finite and within 0.0..1.0.")
        self._temperature = float(raw_temp)

        self._condition_on_previous_text = (
            bool(condition_on_previous_text)
            if condition_on_previous_text is not None
            else bool(getattr(core_config, "VOICE_LOCAL_STT_CONDITION_ON_PREVIOUS_TEXT", False))
        )
        self._initial_prompt = _sanitize_initial_prompt(
            initial_prompt
            if initial_prompt is not None
            else str(getattr(core_config, "VOICE_LOCAL_STT_INITIAL_PROMPT", ""))
        )

        self._trim_silence = (
            bool(trim_silence)
            if trim_silence is not None
            else bool(getattr(core_config, "VOICE_LOCAL_STT_TRIM_SILENCE", True))
        )
        self._trim_pad_frames = max(0, int(trim_pad_frames))
        self._normalize_peak = (
            bool(normalize_peak)
            if normalize_peak is not None
            else bool(getattr(core_config, "VOICE_LOCAL_STT_NORMALIZE_PEAK", True))
        )
        self._noise_floor_peak = float(
            noise_floor_peak
            if noise_floor_peak is not None
            else getattr(core_config, "VOICE_LOCAL_STT_NOISE_FLOOR_PEAK", 0.015)
        )
        self._target_peak = float(
            target_peak
            if target_peak is not None
            else getattr(core_config, "VOICE_LOCAL_STT_TARGET_PEAK", 0.75)
        )
        self._max_gain = float(
            max_gain
            if max_gain is not None
            else getattr(core_config, "VOICE_LOCAL_STT_MAX_GAIN", 6.0)
        )

        self._processor = processor or AudioProcessor()
        self._find_spec_fn = find_spec_fn
        self._import_module_fn = import_module_fn
        self._model: Any | None = None
        self._loaded_model_path: Path | None = None
        self._model_lock = threading.Lock()

    @property
    def model_path(self) -> Path:
        return self._model_path

    @property
    def model_name(self) -> str:
        return self._model_name

    def update_transcription_settings(
        self,
        *,
        beam_size: int | None = None,
        vad_filter: bool | None = None,
        temperature: float | None = None,
        condition_on_previous_text: bool | None = None,
        initial_prompt: str | None = None,
    ) -> None:
        """Update decoding settings in place without reloading model weights."""
        with self._model_lock:
            if beam_size is not None:
                if isinstance(beam_size, bool) or not (1 <= int(beam_size) <= 10):
                    raise ValueError("beam_size must be an integer within 1..10.")
                self._beam_size = int(beam_size)
            if vad_filter is not None:
                self._vad_filter = bool(vad_filter)
            if temperature is not None:
                if (
                    isinstance(temperature, bool)
                    or not math.isfinite(float(temperature))
                    or not (0.0 <= float(temperature) <= 1.0)
                ):
                    raise ValueError("temperature must be finite and within 0.0..1.0.")
                self._temperature = float(temperature)
            if condition_on_previous_text is not None:
                self._condition_on_previous_text = bool(condition_on_previous_text)
            if initial_prompt is not None:
                self._initial_prompt = _sanitize_initial_prompt(initial_prompt)

    def set_model_path(self, model_path: str | os.PathLike[str] | None) -> None:
        raw_path = os.fspath(model_path) if model_path is not None else get_voice_local_model_path()
        new_path = Path(str(raw_path).strip() or get_voice_local_model_path())
        with self._model_lock:
            if new_path != self._model_path:
                self._model_path = new_path
                self._model = None
                self._loaded_model_path = None

    def unload(self) -> None:
        with self._model_lock:
            self._model = None
            self._loaded_model_path = None

    def supported_languages(self) -> tuple[str, ...]:
        return self._languages

    def _is_package_available(self, name: str) -> bool:
        try:
            lookup = self._find_spec_fn if self._find_spec_fn is not None else importlib.util.find_spec
            return lookup(name) is not None
        except Exception:
            return False

    def _check_cpu_int8_compatible(self, ctranslate2_available: bool) -> bool:
        if self._device.casefold() != "cpu" or self._compute_type.casefold() != "int8":
            return False
        if not ctranslate2_available:
            return False
        try:
            importer = self._import_module_fn if self._import_module_fn is not None else importlib.import_module
            ct2 = importer("ctranslate2")
        except Exception:
            return False
        getter = getattr(ct2, "get_supported_compute_types", None)
        if callable(getter):
            try:
                supported = getter("cpu")
                return "int8" in {str(item).casefold() for item in supported}
            except Exception:
                return False
        return True

    def _measure_dir_bytes(self, directory: Path) -> int:
        total = 0
        try:
            for current, dirs, files in os.walk(directory, topdown=True, followlinks=False):
                curr_path = Path(current)
                kept_dirs: list[str] = []
                for name in dirs:
                    candidate = curr_path / name
                    try:
                        is_junction = candidate.is_junction()
                    except (AttributeError, OSError):
                        is_junction = False
                    if not candidate.is_symlink() and not is_junction:
                        kept_dirs.append(name)
                dirs[:] = kept_dirs
                for filename in files:
                    file_path = curr_path / filename
                    try:
                        if not file_path.is_symlink():
                            total += int(file_path.stat().st_size)
                    except OSError:
                        continue
        except OSError:
            return 0
        return total

    def _inspect_model_dir(
        self,
        path: Path | None = None,
    ) -> tuple[bool, Path | None, int, str]:
        target = Path(path) if path is not None else self._model_path
        raw_str = str(target).strip()
        if not raw_str or "\x00" in raw_str:
            return False, None, 0, "Local Faster-Whisper model path is not configured."
        if is_credential_path(target):
            return False, None, 0, "Faster-Whisper model path cannot reference a credential location."

        try:
            resolved = target.resolve(strict=True)
        except OSError:
            return (
                False,
                None,
                0,
                f"Faster-Whisper {self._model_name} model directory not found at '{target}'.",
            )

        if not resolved.is_dir():
            return (
                False,
                None,
                0,
                f"Faster-Whisper model path '{resolved}' is not a directory.",
            )

        storage_bytes = self._measure_dir_bytes(resolved)

        model_bin = resolved / "model.bin"
        try:
            if not model_bin.is_file() or model_bin.stat().st_size <= 0:
                return (
                    False,
                    None,
                    storage_bytes,
                    f"Faster-Whisper model weight file 'model.bin' is missing or empty in '{resolved}'.",
                )
        except OSError:
            return (
                False,
                None,
                storage_bytes,
                f"Unable to inspect 'model.bin' in '{resolved}'.",
            )

        for required_name in ("config.json", "tokenizer.json"):
            req_file = resolved / required_name
            try:
                if not req_file.is_file() or req_file.stat().st_size <= 0:
                    return (
                        False,
                        None,
                        storage_bytes,
                        f"Faster-Whisper required file '{required_name}' is missing or empty in '{resolved}'.",
                    )
            except OSError:
                return (
                    False,
                    None,
                    storage_bytes,
                    f"Unable to inspect '{required_name}' in '{resolved}'.",
                )

        vocab_txt = resolved / "vocabulary.txt"
        vocab_json = resolved / "vocabulary.json"
        has_vocab = False
        for vf in (vocab_txt, vocab_json):
            try:
                if vf.is_file() and vf.stat().st_size > 0:
                    has_vocab = True
                    break
            except OSError:
                continue
        if not has_vocab:
            return (
                False,
                None,
                storage_bytes,
                f"Faster-Whisper vocabulary file ('vocabulary.txt' or 'vocabulary.json') is missing in '{resolved}'.",
            )

        return True, resolved, storage_bytes, ""

    def diagnostics(self) -> dict[str, Any]:
        dep_ok = self._is_package_available("faster_whisper")
        ct2_ok = self._is_package_available("ctranslate2")
        cpu_int8_ok = self._check_cpu_int8_compatible(ct2_ok)
        model_ok, resolved_dir, storage_bytes, model_err = self._inspect_model_dir()

        with self._model_lock:
            initialized = self._model is not None and (
                resolved_dir is not None and self._loaded_model_path == resolved_dir
            )

        ready = bool(dep_ok and ct2_ok and cpu_int8_ok and model_ok)
        if not dep_ok:
            reason = (
                "Optional dependency 'faster_whisper' is not installed. "
                "Install requirements-voice-local.txt to enable local Faster-Whisper STT."
            )
        elif not ct2_ok:
            reason = "Required runtime 'ctranslate2' is not installed."
        elif not cpu_int8_ok:
            reason = (
                f"CPU INT8 execution is unavailable (device={self._device}, "
                f"compute_type={self._compute_type})."
            )
        elif not model_ok:
            reason = model_err
        else:
            reason = (
                f"Faster-Whisper {self._model_name.title()} ({self._device.upper()} {self._compute_type.upper()}) "
                f"ready at '{resolved_dir}' ({_format_storage_bytes(storage_bytes)})."
            )

        return {
            "model_name": self._model_name,
            "device": self._device,
            "quantization": self._compute_type,
            "dependency_available": dep_ok,
            "ctranslate2_available": ct2_ok,
            "configured_model_path": str(self._model_path),
            "model_available": model_ok,
            "cpu_int8_compatible": cpu_int8_ok,
            "initialized": initialized,
            "model_storage_bytes": storage_bytes,
            "model_storage_human": _format_storage_bytes(storage_bytes),
            "beam_size": self._beam_size,
            "vad_filter": self._vad_filter,
            "vad_parameters": {
                "min_silence_duration_ms": self._vad_min_silence_ms,
                "speech_pad_ms": self._vad_speech_pad_ms,
            },
            "temperature": self._temperature,
            "condition_on_previous_text": self._condition_on_previous_text,
            "initial_prompt_configured": bool(self._initial_prompt),
            "trim_silence": self._trim_silence,
            "normalize_peak": self._normalize_peak,
            "ready": ready,
            "reason": reason,
        }

    def is_available(self) -> bool:
        return bool(self.diagnostics()["ready"])

    def provider_info(self) -> ProviderInfo:
        diag = self.diagnostics()
        ready = bool(diag["ready"])
        return ProviderInfo(
            provider_id="local:faster_whisper" if ready else "local:unavailable",
            display_name=(
                f"Faster-Whisper Local ({self._model_name}, "
                f"{self._device.upper()} {self._compute_type.upper()})"
            ),
            kind=ProviderKind.LOCAL,
            available=ready,
            model_name=self._model_name,
            languages=self._languages,
            voices=(),
            reason=str(diag["reason"]),
            privacy_note="Audio stays 100% on this device; no cloud transmission.",
        )

    def _ensure_model_loaded(self) -> Any:
        diag = self.diagnostics()
        if not diag["ready"]:
            raise STTError(str(diag["reason"]))

        model_ok, resolved_dir, _bytes, model_err = self._inspect_model_dir()
        if not model_ok or resolved_dir is None:
            raise STTError(model_err or "Faster-Whisper model directory is not ready.")

        with self._model_lock:
            if self._model is not None and self._loaded_model_path == resolved_dir:
                return self._model
            importer = self._import_module_fn if self._import_module_fn is not None else importlib.import_module
            fw = importer("faster_whisper")
            self._model = fw.WhisperModel(
                str(resolved_dir),
                device=self._device,
                compute_type=self._compute_type,
                local_files_only=True,
            )
            self._loaded_model_path = resolved_dir
            return self._model

    def warm_up(self) -> None:
        """Explicitly load the Faster-Whisper model into memory (never called on startup)."""
        self._ensure_model_loaded()

    def prepare_model(
        self,
        target_dir: str | os.PathLike[str] | None = None,
        *,
        repo_id: str = _DEFAULT_REPO_ID,
    ) -> dict[str, Any]:
        """Explicitly download Systran/faster-whisper-small directly to target_dir and clean caches."""
        dest = Path(os.fspath(target_dir)) if target_dir is not None else self._model_path
        raw_dest = str(dest).strip()
        if not raw_dest or "\x00" in raw_dest:
            raise ValueError("Target model directory cannot be empty.")
        if is_credential_path(dest):
            raise ValueError("Target model directory cannot point to a credential location.")

        importer = self._import_module_fn if self._import_module_fn is not None else importlib.import_module
        hf_hub = importer("huggingface_hub")
        dest.mkdir(parents=True, exist_ok=True)

        snapshot_download = getattr(hf_hub, "snapshot_download")
        snapshot_download(
            repo_id=repo_id,
            local_dir=str(dest),
            allow_patterns=list(_REQUIRED_MODEL_FILES),
        )

        # Remove .cache/huggingface/ and any lock/temp artifacts inside target_dir
        # so only one clean copy of the weights and metadata remains.
        cache_root = dest / ".cache"
        if cache_root.exists():
            shutil.rmtree(cache_root, ignore_errors=True)
        for current, _dirs, files in os.walk(dest, topdown=True, followlinks=False):
            curr_path = Path(current)
            for fname in files:
                lower = fname.casefold()
                if lower.endswith((".lock", ".incomplete", ".tmp")):
                    try:
                        (curr_path / fname).unlink(missing_ok=True)
                    except OSError:
                        pass

        self.set_model_path(dest)
        valid, resolved_dir, storage_bytes, reason = self._inspect_model_dir(dest)
        return {
            "ok": valid,
            "model_path": str(resolved_dir or dest),
            "model_storage_bytes": storage_bytes,
            "model_storage_human": _format_storage_bytes(storage_bytes),
            "reason": reason or f"Prepared {repo_id} in '{resolved_dir or dest}'.",
        }

    def transcribe(
        self,
        audio: AudioBuffer,
        *,
        language: str = "auto",
        timeout_seconds: float = 30.0,
        cancel_event: threading.Event | None = None,
    ) -> TranscriptionResult:
        if cancel_event is not None and cancel_event.is_set():
            raise VoiceCancelledError("Faster-Whisper transcription cancelled.")

        start = time.monotonic()
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=language or "auto",
                detected_language=None,
                provider_id="local:faster_whisper",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=0.0,
                is_cloud=False,
                ok=False,
                error="Faster-Whisper timeout_seconds must be finite and positive.",
                error_kind=STTErrorKind.CONFIG.value,
            )

        norm_lang, lang_err = _normalize_fw_language(language)
        if norm_lang is None:
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=(language or "").strip() or "unknown",
                detected_language=None,
                provider_id="local:faster_whisper",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=False,
                ok=False,
                error=lang_err,
                error_kind=STTErrorKind.CONFIG.value,
            )

        if len(audio.pcm_bytes) > MAX_BUFFER_HARD_CAP:
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id="local:faster_whisper",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=False,
                ok=False,
                error=f"Audio exceeds {MAX_BUFFER_HARD_CAP} byte (20 MiB) limit.",
                error_kind=STTErrorKind.CONFIG.value,
            )

        diag = self.diagnostics()
        if not diag["ready"]:
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id="local:unavailable",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=False,
                ok=False,
                error=str(diag["reason"]),
                error_kind=STTErrorKind.MODEL_UNAVAILABLE.value,
            )

        try:
            # Local-only preprocessing: trim outer silence with generous padding and apply
            # bounded, noise-floor-gated peak normalization for quiet laptop microphones.
            # Cloud STT (Gemini) is completely unaffected by these local-only steps.
            processed = self._processor.process_buffer(
                audio,
                trim_silence=self._trim_silence,
                trim_pad_frames=self._trim_pad_frames,
                normalize_peak=self._normalize_peak,
                noise_floor_peak=self._noise_floor_peak,
                target_peak=self._target_peak,
                max_gain=self._max_gain,
            )
            wav_bytes = processed.wav_bytes

            if cancel_event is not None and cancel_event.is_set():
                raise VoiceCancelledError("Faster-Whisper transcription cancelled.")

            model = self._ensure_model_loaded()

            if cancel_event is not None and cancel_event.is_set():
                raise VoiceCancelledError("Faster-Whisper transcription cancelled.")

            lang_arg = None if norm_lang == "auto" else norm_lang.split("-", 1)[0]
            with self._model_lock:
                beam_size = self._beam_size
                vad_filter = self._vad_filter
                vad_min_silence = self._vad_min_silence_ms
                vad_speech_pad = self._vad_speech_pad_ms
                temperature = self._temperature
                cond_prev = self._condition_on_previous_text
                init_prompt = self._initial_prompt

            transcribe_kwargs: dict[str, Any] = {
                "language": lang_arg,
                "task": "transcribe",
                "beam_size": beam_size,
                "temperature": temperature,
                "condition_on_previous_text": cond_prev,
                "vad_filter": vad_filter,
            }
            if vad_filter:
                transcribe_kwargs["vad_parameters"] = {
                    "min_silence_duration_ms": vad_min_silence,
                    "speech_pad_ms": vad_speech_pad,
                }
            if init_prompt:
                transcribe_kwargs["initial_prompt"] = init_prompt

            try:
                segments, info = model.transcribe(io.BytesIO(wav_bytes), **transcribe_kwargs)
            except Exception as vad_exc:
                if not vad_filter:
                    raise
                safe_vad_err, _ = redact_secrets(str(vad_exc))
                _LOGGER.warning(
                    "Faster-Whisper VAD filter failed (%s); retrying once with vad_filter=False.",
                    safe_vad_err,
                )
                fallback_kwargs = dict(transcribe_kwargs)
                fallback_kwargs["vad_filter"] = False
                fallback_kwargs.pop("vad_parameters", None)
                segments, info = model.transcribe(io.BytesIO(wav_bytes), **fallback_kwargs)

            parts: list[str] = []
            for seg in segments:
                if cancel_event is not None and cancel_event.is_set():
                    raise VoiceCancelledError("Faster-Whisper transcription cancelled.")
                if (time.monotonic() - start) > float(timeout_seconds):
                    return TranscriptionResult(
                        raw_text="",
                        cleaned_text="",
                        language=norm_lang,
                        detected_language=None,
                        provider_id="local:faster_whisper",
                        confidence=None,
                        duration_seconds=audio.duration_seconds,
                        processing_time_ms=(time.monotonic() - start) * 1000.0,
                        is_cloud=False,
                        ok=False,
                        error=f"Faster-Whisper transcription timed out after {timeout_seconds:g}s.",
                        error_kind=STTErrorKind.TIMEOUT.value,
                    )
                seg_text = str(getattr(seg, "text", "") or "").strip()
                if seg_text:
                    parts.append(seg_text)

            if cancel_event is not None and cancel_event.is_set():
                raise VoiceCancelledError("Faster-Whisper transcription cancelled.")

            raw_text = " ".join(parts).strip()
            detected_raw = getattr(info, "language", None)
            detected_lang = (
                sanitize_voice_text(str(detected_raw), max_chars=24) or None
                if detected_raw is not None
                else None
            )
            elapsed_ms = (time.monotonic() - start) * 1000.0
            return TranscriptionResult(
                raw_text=raw_text,
                cleaned_text=sanitize_voice_text(raw_text, max_chars=8_000),
                language=norm_lang,
                detected_language=detected_lang,
                provider_id="local:faster_whisper",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=elapsed_ms,
                is_cloud=False,
                ok=True,
            )
        except VoiceCancelledError:
            raise
        except TimeoutError as exc:
            safe_err, _ = redact_secrets(str(exc))
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id="local:faster_whisper",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=False,
                ok=False,
                error=f"Faster-Whisper timed out: {safe_err}",
                error_kind=STTErrorKind.TIMEOUT.value,
            )
        except Exception as exc:
            safe_err, _ = redact_secrets(str(exc))
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id="local:faster_whisper",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=False,
                ok=False,
                error=f"Faster-Whisper STT failed: {safe_err}",
                error_kind=STTErrorKind.UNKNOWN.value,
            )

"""Local-first Speech-to-Text provider (no auto-downloads, no cloud fallback)."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import io
import json
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from agent.project_analyzer import redact_secrets
from core.process_runner import (
    ProcessCancelledError,
    ProcessTimeoutError,
    resolve_safe_executable,
    run_process,
)
from core.security_validator import is_credential_path
from voice_terminal.audio_processing import AudioProcessor
from voice_terminal.models import (
    AudioBuffer,
    ProviderInfo,
    ProviderKind,
    TranscriptionResult,
    VoiceCancelledError,
    sanitize_voice_text,
)


_DEFAULT_SUPPORTED_LANGUAGES: tuple[str, ...] = ("auto", "en", "hi", "bn")
_FORBIDDEN_SHELL_NAMES = frozenset(
    {"powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe", "bash", "sh", "zsh"}
)
_ALLOWED_STT_CLI_STEMS = frozenset({"whisper", "whisper-cli"})


def _is_forbidden_executable(name: str) -> bool:
    leaf = Path(name.replace("\\", "/")).name.casefold()
    return leaf in _FORBIDDEN_SHELL_NAMES


def _normalize_language(language: str, supported: tuple[str, ...]) -> tuple[str | None, str]:
    raw = (language or "auto").strip()
    if not raw or "\x00" in raw:
        return None, "Language tag must be a non-empty string."
    if raw.casefold() == "auto":
        if "auto" in supported:
            return "auto", ""
        return None, f"Language 'auto' is not supported. Supported: {', '.join(supported)}."

    lower_map = {code.casefold(): code for code in supported if code.casefold() != "auto"}
    if raw.casefold() in lower_map:
        return lower_map[raw.casefold()], ""
    base = raw.split("-", 1)[0].casefold()
    if base in lower_map:
        return lower_map[base], ""
    return None, (
        f"Unsupported language '{sanitize_voice_text(raw, max_chars=24)}'. "
        f"Supported languages: {', '.join(supported)}."
    )


class LocalSTTProvider:
    """Local STT provider supporting injected callables or already-installed local engines.

    Never downloads models from the internet, never installs packages, and never
    falls back to any cloud service.
    """

    def __init__(
        self,
        *,
        transcribe_fn: Callable[..., Any] | None = None,
        model_path: str | os.PathLike[str] | None = None,
        cli_executable: str | None = None,
        languages: Sequence[str] = _DEFAULT_SUPPORTED_LANGUAGES,
        which_fn: Callable[..., str | None] = shutil.which,
        find_spec_fn: Callable[[str], Any] = importlib.util.find_spec,
        processor: AudioProcessor | None = None,
    ) -> None:
        self._transcribe_fn = transcribe_fn
        self._model_path = Path(model_path) if model_path else None
        if cli_executable and _is_forbidden_executable(cli_executable):
            raise ValueError(
                f"Shell/interpreter executable '{cli_executable}' is strictly forbidden for STT."
            )
        self._cli_executable = cli_executable
        self._languages = tuple(dict.fromkeys(str(lang).strip() for lang in languages if str(lang).strip()))
        if not self._languages:
            self._languages = _DEFAULT_SUPPORTED_LANGUAGES
        self._which_fn = which_fn
        self._find_spec_fn = find_spec_fn
        self._processor = processor or AudioProcessor()
        self._loaded_model: Any | None = None
        self._loaded_backend: str = ""
        self._lock = threading.Lock()

    def _validated_local_model(self) -> Path | None:
        if self._model_path is None:
            return None
        if is_credential_path(self._model_path):
            return None
        try:
            resolved = self._model_path.resolve(strict=True)
        except OSError:
            return None
        if not (resolved.is_file() or resolved.is_dir()):
            return None
        return resolved

    def _resolve_cli_binary(self) -> str | None:
        candidates = (
            [self._cli_executable]
            if self._cli_executable
            else ["whisper-cli", "whisper"]
        )
        for name in candidates:
            if not name or _is_forbidden_executable(name):
                continue
            resolved = resolve_safe_executable(
                name,
                allow_explicit_path=bool(self._cli_executable),
                which_fn=self._which_fn,
            )
            if not resolved or _is_forbidden_executable(resolved):
                continue
            stem = Path(resolved.replace("\\", "/")).stem.casefold()
            if stem not in _ALLOWED_STT_CLI_STEMS:
                continue
            return resolved
        return None

    def _detect_backend(self) -> tuple[str, str]:
        """Return (backend_id, unavailability_reason)."""
        if self._transcribe_fn is not None:
            return "injected_local_stt", ""

        model = self._validated_local_model()
        if model is None:
            return (
                "",
                "No local STT backend/model is configured. Provide a pre-downloaded local model path "
                "(auto-downloading models is disabled) or inject a local STT backend.",
            )

        for pkg in ("faster_whisper", "vosk", "whisper"):
            try:
                if self._find_spec_fn(pkg) is not None:
                    return pkg, ""
            except Exception:
                continue

        cli_bin = self._resolve_cli_binary()
        if cli_bin is not None and model.is_file():
            return f"cli:{cli_bin}", ""

        return (
            "",
            "Local STT model path exists, but no installed local STT engine "
            "(faster_whisper, vosk, whisper, or whisper-cli) was found.",
        )

    def supported_languages(self) -> tuple[str, ...]:
        return self._languages

    def is_available(self) -> bool:
        backend, _ = self._detect_backend()
        return bool(backend)

    def provider_info(self) -> ProviderInfo:
        backend, reason = self._detect_backend()
        model_label = self._model_path.name if self._model_path else ("injected" if self._transcribe_fn else "")
        provider_id = f"local:{backend}" if backend else "local:unavailable"
        return ProviderInfo(
            provider_id=provider_id,
            display_name="Local Speech-to-Text",
            kind=ProviderKind.LOCAL,
            available=bool(backend),
            model_name=model_label,
            languages=self._languages,
            voices=(),
            reason=reason or f"Active local STT backend: {backend}",
            privacy_note="Audio stays 100% on this device; no cloud transmission.",
        )

    def _invoke_injected(
        self,
        audio: AudioBuffer,
        language: str,
        timeout_seconds: float,
        cancel_event: threading.Event | None,
    ) -> Any:
        assert self._transcribe_fn is not None
        sig = inspect.signature(self._transcribe_fn)
        params = sig.parameters
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        kwargs: dict[str, Any] = {}
        if accepts_kwargs or "language" in params:
            kwargs["language"] = language
        if accepts_kwargs or "timeout_seconds" in params:
            kwargs["timeout_seconds"] = timeout_seconds
        if accepts_kwargs or "cancel_event" in params:
            kwargs["cancel_event"] = cancel_event
        return self._transcribe_fn(audio, **kwargs)

    def _normalize_backend_output(
        self,
        output: Any,
        *,
        language: str,
        provider_id: str,
        duration_seconds: float,
        elapsed_ms: float,
    ) -> TranscriptionResult:
        if isinstance(output, TranscriptionResult):
            return TranscriptionResult(
                raw_text=output.raw_text,
                cleaned_text=output.cleaned_text,
                language=output.language or language,
                detected_language=output.detected_language,
                provider_id=output.provider_id or provider_id,
                confidence=output.confidence,
                duration_seconds=output.duration_seconds or duration_seconds,
                processing_time_ms=output.processing_time_ms or elapsed_ms,
                is_cloud=False,
                ok=output.ok,
                error=output.error,
                uncertain=output.uncertain,
                uncertainty_reason=output.uncertainty_reason,
            )

        if isinstance(output, dict):
            raw_text = str(output.get("raw_text", output.get("text", "")))
            cleaned_raw = output.get("cleaned_text", raw_text)
            cleaned_text = sanitize_voice_text(str(cleaned_raw), max_chars=8_000)
            detected_lang = output.get("detected_language")
            if detected_lang is not None:
                detected_lang = sanitize_voice_text(str(detected_lang), max_chars=24) or None
            conf_raw = output.get("confidence", None)
            confidence = float(conf_raw) if conf_raw is not None else None
            ok = bool(output.get("ok", True))
            err = str(output.get("error", ""))
            return TranscriptionResult(
                raw_text=raw_text,
                cleaned_text=cleaned_text,
                language=language,
                detected_language=detected_lang,
                provider_id=provider_id,
                confidence=confidence,
                duration_seconds=duration_seconds,
                processing_time_ms=elapsed_ms,
                is_cloud=False,
                ok=ok,
                error=err,
            )

        raw_text = "" if output is None else str(output)
        return TranscriptionResult(
            raw_text=raw_text,
            cleaned_text=sanitize_voice_text(raw_text, max_chars=8_000),
            language=language,
            detected_language=None if language == "auto" else language,
            provider_id=provider_id,
            confidence=None,
            duration_seconds=duration_seconds,
            processing_time_ms=elapsed_ms,
            is_cloud=False,
            ok=True,
        )

    def _transcribe_faster_whisper(
        self,
        wav_bytes: bytes,
        model_path: Path,
        language: str,
    ) -> dict[str, Any]:
        fw = importlib.import_module("faster_whisper")
        with self._lock:
            if self._loaded_model is None or self._loaded_backend != "faster_whisper":
                self._loaded_model = fw.WhisperModel(str(model_path), local_files_only=True)
                self._loaded_backend = "faster_whisper"
            model = self._loaded_model
        lang_arg = None if language == "auto" else language.split("-", 1)[0]
        segments, info = model.transcribe(
            io.BytesIO(wav_bytes),
            language=lang_arg,
            task="transcribe",
        )
        text = " ".join(getattr(seg, "text", "").strip() for seg in segments if getattr(seg, "text", "").strip())
        detected = getattr(info, "language", None)
        return {
            "raw_text": text,
            "cleaned_text": text,
            "detected_language": detected,
            "confidence": None,
        }

    def _transcribe_vosk(
        self,
        audio: AudioBuffer,
        model_path: Path,
        language: str,
    ) -> dict[str, Any]:
        vosk = importlib.import_module("vosk")
        with self._lock:
            if self._loaded_model is None or self._loaded_backend != "vosk":
                self._loaded_model = vosk.Model(str(model_path))
                self._loaded_backend = "vosk"
            model = self._loaded_model
        rec = vosk.KaldiRecognizer(model, audio.sample_rate_hz)
        rec.AcceptWaveform(audio.pcm_bytes)
        payload = json.loads(rec.FinalResult())
        text = str(payload.get("text", "")).strip()
        return {
            "raw_text": text,
            "cleaned_text": text,
            "detected_language": None if language == "auto" else language,
            "confidence": None,
        }

    def _transcribe_openai_whisper(
        self,
        wav_bytes: bytes,
        model_path: Path,
        language: str,
    ) -> dict[str, Any]:
        whisper_mod = importlib.import_module("whisper")
        with self._lock:
            if self._loaded_model is None or self._loaded_backend != "whisper":
                self._loaded_model = whisper_mod.load_model(str(model_path))
                self._loaded_backend = "whisper"
            model = self._loaded_model

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as handle:
                tmp_path = Path(handle.name)
                handle.write(wav_bytes)
                handle.flush()
            lang_arg = None if language == "auto" else language.split("-", 1)[0]
            result = model.transcribe(str(tmp_path), language=lang_arg, task="transcribe")
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
        text = str(result.get("text", "")).strip()
        detected = result.get("language")
        return {
            "raw_text": text,
            "cleaned_text": text,
            "detected_language": detected,
            "confidence": None,
        }

    def _transcribe_cli(
        self,
        cli_bin: str,
        wav_bytes: bytes,
        model_path: Path,
        language: str,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as handle:
                tmp_path = Path(handle.name)
                handle.write(wav_bytes)
                handle.flush()
            lang_arg = "auto" if language == "auto" else language.split("-", 1)[0]
            argv = [
                cli_bin,
                "-m",
                str(model_path),
                "-f",
                str(tmp_path),
                "-l",
                lang_arg,
                "-nt",
            ]
            res = run_process(argv, timeout=timeout_seconds, capture_output=True)
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

        if res.returncode != 0:
            err, _ = redact_secrets(res.stderr.strip() or f"exit code {res.returncode}")
            raise RuntimeError(f"Local whisper CLI failed: {err}")
        text = res.stdout.strip()
        return {
            "raw_text": text,
            "cleaned_text": text,
            "detected_language": None if language == "auto" else language,
            "confidence": None,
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
            raise VoiceCancelledError("Local STT transcription cancelled.")

        start = time.monotonic()
        norm_lang, lang_err = _normalize_language(language, self._languages)
        if norm_lang is None:
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=(language or "").strip() or "unknown",
                detected_language=None,
                provider_id="local:stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=False,
                ok=False,
                error=lang_err,
            )

        backend, reason = self._detect_backend()
        if not backend:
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
                error=reason,
            )

        provider_id = f"local:{backend}"
        try:
            if self._transcribe_fn is not None:
                output = self._invoke_injected(audio, norm_lang, timeout_seconds, cancel_event)
            else:
                model = self._validated_local_model()
                assert model is not None
                wav_bytes = self._processor.pcm_to_wav(
                    audio.pcm_bytes,
                    sample_rate_hz=audio.sample_rate_hz,
                    channels=audio.channels,
                    sample_width_bytes=audio.sample_width_bytes,
                )
                if backend == "faster_whisper":
                    output = self._transcribe_faster_whisper(wav_bytes, model, norm_lang)
                elif backend == "vosk":
                    output = self._transcribe_vosk(audio, model, norm_lang)
                elif backend == "whisper":
                    output = self._transcribe_openai_whisper(wav_bytes, model, norm_lang)
                elif backend.startswith("cli:"):
                    output = self._transcribe_cli(
                        backend[4:], wav_bytes, model, norm_lang, timeout_seconds
                    )
                else:
                    raise RuntimeError(f"Unsupported local STT backend '{backend}'.")

            if cancel_event is not None and cancel_event.is_set():
                raise VoiceCancelledError("Local STT transcription cancelled.")

            elapsed_ms = (time.monotonic() - start) * 1000.0
            return self._normalize_backend_output(
                output,
                language=norm_lang,
                provider_id=provider_id,
                duration_seconds=audio.duration_seconds,
                elapsed_ms=elapsed_ms,
            )
        except VoiceCancelledError:
            raise
        except (ProcessCancelledError,) as exc:
            raise VoiceCancelledError("Local STT transcription cancelled.") from exc
        except (ProcessTimeoutError, TimeoutError) as exc:
            elapsed_ms = (time.monotonic() - start) * 1000.0
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id=provider_id,
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=elapsed_ms,
                is_cloud=False,
                ok=False,
                error=f"Local STT timed out after {timeout_seconds:g}s: {exc}",
            )
        except Exception as exc:
            elapsed_ms = (time.monotonic() - start) * 1000.0
            safe_err, _ = redact_secrets(str(exc))
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id=provider_id,
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=elapsed_ms,
                is_cloud=False,
                ok=False,
                error=f"Local STT failed: {safe_err}",
            )

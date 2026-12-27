"""Optional Cloud Speech-to-Text provider reusing NeuroShell Gemini infrastructure."""

from __future__ import annotations

import inspect
import json
import math
import os
import re
import socket
import threading
import time
from typing import Any, Callable, Sequence

from google import genai

from agent.project_analyzer import redact_secrets
from core import ai_engine
from core.config import get_cloud_model
from voice_terminal.audio_processing import AudioProcessor
from voice_terminal.models import (
    AudioBuffer,
    MAX_BUFFER_HARD_CAP,
    ProviderInfo,
    ProviderKind,
    STTErrorKind,
    TranscriptionResult,
    VoiceCancelledError,
    sanitize_voice_text,
)


_DEFAULT_CLOUD_LANGUAGES: tuple[str, ...] = ("auto", "en", "hi", "bn")
_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*([\s\S]*?)\s*```\s*$", re.IGNORECASE)
_AUTH_STATUS_RE = re.compile(r"(?<![\d.:])(?:401|403)(?!\d|\.\d)")
_QUOTA_STATUS_RE = re.compile(r"(?<![\d.:])429(?!\d|\.\d)")
_CONFIG_STATUS_RE = re.compile(r"(?<![\d.:])(?:400|404)(?!\d|\.\d)")

_NETWORK_MRO_NAMES = frozenset(
    {
        "ConnectError",
        "NetworkError",
        "RemoteProtocolError",
        "ReadError",
        "WriteError",
        "ProxyError",
        "ConnectionError",
        "BrokenPipeError",
        "ConnectionAbortedError",
        "ConnectionRefusedError",
        "ConnectionResetError",
    }
)
_TIMEOUT_MRO_NAMES = frozenset(
    {
        "TimeoutError",
        "TimeoutException",
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
        "AIProviderTimeout",
    }
)


def _iter_exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    queue: list[BaseException] = [exc]
    while queue:
        curr = queue.pop(0)
        if id(curr) in seen:
            continue
        seen.add(id(curr))
        chain.append(curr)
        if curr.__cause__ is not None:
            queue.append(curr.__cause__)
        if curr.__context__ is not None:
            queue.append(curr.__context__)
    return chain


def _extract_http_status(item: BaseException) -> int | None:
    for attr in ("status_code", "code", "http_status"):
        val = getattr(item, attr, None)
        if isinstance(val, int) and not isinstance(val, bool) and 100 <= val <= 599:
            return val
        if isinstance(val, str) and val.isdigit():
            parsed = int(val)
            if 100 <= parsed <= 599:
                return parsed
    resp = getattr(item, "response", None)
    if resp is not None:
        for attr in ("status_code", "code"):
            val = getattr(resp, attr, None)
            if isinstance(val, int) and not isinstance(val, bool) and 100 <= val <= 599:
                return val
    return None


def _mro_names(item: BaseException) -> set[str]:
    return {cls.__name__ for cls in type(item).__mro__}


def classify_gemini_error(exc: Exception) -> tuple[STTErrorKind, str]:
    """Classify a raw Gemini/HTTP/transport exception before generic AIError wrapping."""
    chain = _iter_exception_chain(exc)
    raw_primary = str(exc).strip() or type(exc).__name__
    safe_primary, _ = redact_secrets(raw_primary)

    # Phase 1: Explicit exception types & structured HTTP status/code attributes
    # (runs before any message-text heuristics so ports/IPs in OSError never false-match).
    for item in chain:
        if isinstance(item, (VoiceCancelledError, ai_engine.AIProviderCancelled)):
            msg, _ = redact_secrets(str(item).strip() or "Cloud STT transcription cancelled.")
            return STTErrorKind.CANCELLED, msg

    for item in chain:
        status_code = _extract_http_status(item)
        status_str = str(getattr(item, "status", "") or "").casefold()
        if (
            isinstance(item, ai_engine.AIAuthenticationError)
            or status_code in (401, 403)
            or status_str in ("unauthenticated", "permission_denied")
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.AUTH, f"Gemini authentication or permission error: {safe_detail}"

    for item in chain:
        status_code = _extract_http_status(item)
        status_str = str(getattr(item, "status", "") or "").casefold()
        if status_code == 429 or status_str == "resource_exhausted":
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.QUOTA, f"Gemini quota or rate limit exceeded: {safe_detail}"

    for item in chain:
        status_code = _extract_http_status(item)
        status_str = str(getattr(item, "status", "") or "").casefold()
        if (
            isinstance(item, ai_engine.AIConfigurationError)
            or status_code in (400, 404)
            or status_str in ("invalid_argument", "not_found")
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.CONFIG, f"Gemini configuration or request error: {safe_detail}"

    # Timeout types must precede OSError because TimeoutError subclasses OSError.
    for item in chain:
        mro = _mro_names(item)
        if (
            isinstance(item, (TimeoutError, ai_engine.AIProviderTimeout))
            or bool(mro & _TIMEOUT_MRO_NAMES)
            or "timeout" in type(item).__name__.casefold()
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.TIMEOUT, f"Gemini request timed out: {safe_detail}"

    for item in chain:
        mro = _mro_names(item)
        if isinstance(item, (OSError, socket.gaierror, ConnectionError)) or bool(mro & _NETWORK_MRO_NAMES):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.NETWORK, f"Gemini network error: {safe_detail}"

    for item in chain:
        if isinstance(item, json.JSONDecodeError):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.RESPONSE_INVALID, f"Cloud STT returned an invalid response: {safe_detail}"

    # Phase 2: Message-text heuristics with strict HTTP status boundary matching.
    for item in chain:
        msg_lower = (str(item) + " " + str(getattr(item, "message", "") or "")).casefold()
        if _AUTH_STATUS_RE.search(msg_lower) or any(
            tok in msg_lower
            for tok in (
                "api_key_invalid",
                "api key not valid",
                "invalid api key",
                "permission_denied",
                "unauthenticated",
                "unauthorized",
            )
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.AUTH, f"Gemini authentication or permission error: {safe_detail}"

    for item in chain:
        msg_lower = (str(item) + " " + str(getattr(item, "message", "") or "")).casefold()
        if _QUOTA_STATUS_RE.search(msg_lower) or any(
            tok in msg_lower
            for tok in ("resource_exhausted", "quota", "rate limit", "ratelimit", "too many requests")
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.QUOTA, f"Gemini quota or rate limit exceeded: {safe_detail}"

    for item in chain:
        msg_lower = (str(item) + " " + str(getattr(item, "message", "") or "")).casefold()
        if _CONFIG_STATUS_RE.search(msg_lower) or any(
            tok in msg_lower
            for tok in ("invalid_argument", "not_found", "model not found", "is not found for api version")
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.CONFIG, f"Gemini configuration or request error: {safe_detail}"

    for item in chain:
        msg_lower = str(item).casefold()
        if "timed out" in msg_lower:
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.TIMEOUT, f"Gemini request timed out: {safe_detail}"

    for item in chain:
        msg_lower = str(item).casefold()
        if any(
            tok in msg_lower
            for tok in (
                "network",
                "connection",
                "dns",
                "getaddrinfo",
                "name or service not known",
                "temporary failure in name resolution",
                "nodename nor servname",
                "eof",
                "unreachable",
                "reset by peer",
                "broken pipe",
                "offline",
            )
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.NETWORK, f"Gemini network error: {safe_detail}"

    for item in chain:
        msg_lower = str(item).casefold()
        if isinstance(item, ValueError) and any(
            tok in msg_lower
            for tok in ("json", "duplicate", "empty or non-text", "response", "text", "object")
        ):
            safe_detail, _ = redact_secrets(str(item).strip() or safe_primary)
            return STTErrorKind.RESPONSE_INVALID, f"Cloud STT returned an invalid response: {safe_detail}"

    return STTErrorKind.UNKNOWN, f"Cloud STT failed: {safe_primary}"


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key '{key}' is not allowed.")
        result[key] = value
    return result


def _strip_code_fences(raw_text: str) -> str:
    text = (raw_text or "").strip()
    match = _CODE_FENCE_RE.match(text)
    if match:
        return match.group(1).strip()
    return text


def _normalize_cloud_language(language: str, supported: tuple[str, ...]) -> tuple[str | None, str]:
    raw = (language or "auto").strip()
    if not raw or "\x00" in raw:
        return None, "Language tag must be a non-empty string."
    if raw.casefold() == "auto":
        return "auto", ""
    lower_map = {code.casefold(): code for code in supported if code.casefold() != "auto"}
    if raw.casefold() in lower_map:
        return lower_map[raw.casefold()], ""
    base = raw.split("-", 1)[0].casefold()
    if base in lower_map:
        return lower_map[base], ""
    return None, (
        f"Unsupported cloud STT language '{sanitize_voice_text(raw, max_chars=24)}'. "
        f"Supported languages: {', '.join(supported)}."
    )


class CloudSTTProvider:
    """Optional Cloud STT backed by NeuroShell's google-genai Gemini client or injected test double."""

    def __init__(
        self,
        *,
        client: Any | None = None,
        transcribe_fn: Callable[..., str] | None = None,
        model_name: str | None = None,
        languages: Sequence[str] = _DEFAULT_CLOUD_LANGUAGES,
        processor: AudioProcessor | None = None,
    ) -> None:
        self._client = client
        self._transcribe_fn = transcribe_fn
        self._model_name = model_name
        self._languages = tuple(dict.fromkeys(str(lang).strip() for lang in languages if str(lang).strip()))
        if not self._languages:
            self._languages = _DEFAULT_CLOUD_LANGUAGES
        self._processor = processor or AudioProcessor()

    def _effective_model(self) -> str:
        return (self._model_name or get_cloud_model()).strip()

    def supported_languages(self) -> tuple[str, ...]:
        return self._languages

    def is_available(self) -> bool:
        if self._transcribe_fn is not None or self._client is not None:
            return True
        if getattr(ai_engine, "client", None) is not None:
            return True
        return bool(os.getenv("GEMINI_API_KEY", "").strip())

    def provider_info(self) -> ProviderInfo:
        available = self.is_available()
        model = self._effective_model()
        reason = (
            "Cloud STT ready via Gemini (requires explicit SEND AUDIO consent per operation)."
            if available
            else "GEMINI_API_KEY is not configured; cloud STT is unavailable."
        )
        return ProviderInfo(
            provider_id="cloud:gemini_stt",
            display_name="Gemini Cloud Speech-to-Text",
            kind=ProviderKind.CLOUD,
            available=available,
            model_name=model,
            languages=self._languages,
            voices=(),
            reason=reason,
            privacy_note="Sends audio directly over TLS to Google Gemini ONLY with explicit SEND AUDIO consent.",
        )

    @staticmethod
    def _build_prompt(language: str) -> str:
        lang_instruction = (
            "Auto-detect the spoken language (e.g., 'en', 'hi', 'bn')."
            if language == "auto"
            else f"The expected spoken language is '{language}'."
        )
        return (
            "Transcribe the spoken audio verbatim in its original language and script. "
            "Do NOT translate non-English speech into English. "
            f"{lang_instruction} "
            'Return ONLY a single JSON object with exact schema: '
            '{"text": "<verbatim transcription>", "detected_language": "<ISO-639-1 code>"}.'
        )

    def _invoke_transcribe_fn(
        self,
        wav_bytes: bytes,
        language: str,
        timeout_seconds: float,
    ) -> str:
        assert self._transcribe_fn is not None
        sig = inspect.signature(self._transcribe_fn)
        params = sig.parameters
        if len(params) >= 3 or any(
            p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
            for p in params.values()
        ):
            return str(self._transcribe_fn(wav_bytes, language, timeout_seconds))
        return str(self._transcribe_fn(wav_bytes, language))

    def _call_gemini(
        self,
        wav_bytes: bytes,
        language: str,
        timeout_seconds: float,
    ) -> str:
        client = self._client if self._client is not None else ai_engine._gemini_client()
        part_cls = getattr(getattr(genai, "types", None), "Part", None)
        if part_cls is not None and callable(getattr(part_cls, "from_bytes", None)):
            audio_part: Any = part_cls.from_bytes(data=wav_bytes, mime_type="audio/wav")
        else:
            audio_part = {"mime_type": "audio/wav", "data": wav_bytes}

        prompt = self._build_prompt(language)
        response = client.models.generate_content(
            model=self._effective_model(),
            contents=[prompt, audio_part],
        )
        text = getattr(response, "text", None)
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Cloud STT returned an empty or non-text response.")
        return text

    @staticmethod
    def _parse_stt_json(raw_response: str) -> tuple[str, str | None]:
        cleaned_json = _strip_code_fences(raw_response)
        parsed = json.loads(cleaned_json, object_pairs_hook=_reject_duplicate_keys)
        if not isinstance(parsed, dict):
            raise ValueError("Cloud STT JSON output must be an object.")
        text = parsed.get("text")
        if not isinstance(text, str):
            raise ValueError("Cloud STT JSON output must contain a string 'text' field.")
        detected = parsed.get("detected_language")
        if detected is not None:
            detected_str = sanitize_voice_text(str(detected), max_chars=24) or None
        else:
            detected_str = None
        return text, detected_str

    def transcribe(
        self,
        audio: AudioBuffer,
        *,
        language: str = "auto",
        timeout_seconds: float = 30.0,
        cancel_event: threading.Event | None = None,
    ) -> TranscriptionResult:
        if cancel_event is not None and cancel_event.is_set():
            raise VoiceCancelledError("Cloud STT transcription cancelled.")

        start = time.monotonic()
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=language or "auto",
                detected_language=None,
                provider_id="cloud:gemini_stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=0.0,
                is_cloud=True,
                ok=False,
                error="Cloud STT timeout_seconds must be finite and positive.",
                error_kind=STTErrorKind.CONFIG.value,
            )

        norm_lang, lang_err = _normalize_cloud_language(language, self._languages)
        if norm_lang is None:
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=(language or "").strip() or "unknown",
                detected_language=None,
                provider_id="cloud:gemini_stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=True,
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
                provider_id="cloud:gemini_stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=True,
                ok=False,
                error=f"Audio exceeds {MAX_BUFFER_HARD_CAP} byte (20 MiB) cloud STT limit.",
                error_kind=STTErrorKind.CONFIG.value,
            )

        if not self.is_available():
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id="cloud:gemini_stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=True,
                ok=False,
                error="Cloud STT is unavailable: GEMINI_API_KEY is not configured.",
                error_kind=STTErrorKind.CONFIG.value,
            )

        try:
            wav_bytes = self._processor.pcm_to_wav(
                audio.pcm_bytes,
                sample_rate_hz=audio.sample_rate_hz,
                channels=audio.channels,
                sample_width_bytes=audio.sample_width_bytes,
            )
            if len(wav_bytes) > MAX_BUFFER_HARD_CAP:
                return TranscriptionResult(
                    raw_text="",
                    cleaned_text="",
                    language=norm_lang,
                    detected_language=None,
                    provider_id="cloud:gemini_stt",
                    confidence=None,
                    duration_seconds=audio.duration_seconds,
                    processing_time_ms=(time.monotonic() - start) * 1000.0,
                    is_cloud=True,
                    ok=False,
                    error=f"Encoded WAV payload ({len(wav_bytes)} bytes) exceeds 20 MiB cloud STT limit.",
                    error_kind=STTErrorKind.CONFIG.value,
                )

            if self._transcribe_fn is not None:
                raw_response = self._invoke_transcribe_fn(wav_bytes, norm_lang, float(timeout_seconds))
            else:
                raw_response = self._call_gemini(wav_bytes, norm_lang, float(timeout_seconds))

            if cancel_event is not None and cancel_event.is_set():
                raise VoiceCancelledError("Cloud STT transcription cancelled.")

            elapsed_sec = time.monotonic() - start
            if elapsed_sec > float(timeout_seconds):
                return TranscriptionResult(
                    raw_text="",
                    cleaned_text="",
                    language=norm_lang,
                    detected_language=None,
                    provider_id="cloud:gemini_stt",
                    confidence=None,
                    duration_seconds=audio.duration_seconds,
                    processing_time_ms=elapsed_sec * 1000.0,
                    is_cloud=True,
                    ok=False,
                    error=f"Cloud STT exceeded timeout of {timeout_seconds:g}s.",
                    error_kind=STTErrorKind.TIMEOUT.value,
                )

            text, detected_lang = self._parse_stt_json(raw_response)
            return TranscriptionResult(
                raw_text=text,
                cleaned_text=sanitize_voice_text(text, max_chars=8_000),
                language=norm_lang,
                detected_language=detected_lang,
                provider_id="cloud:gemini_stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=elapsed_sec * 1000.0,
                is_cloud=True,
                ok=True,
            )
        except VoiceCancelledError:
            raise
        except ai_engine.AIError as exc:
            kind, classified_msg = classify_gemini_error(exc)
            safe_err, _ = redact_secrets(classified_msg)
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id="cloud:gemini_stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=True,
                ok=False,
                error=safe_err,
                error_kind=kind.value,
            )
        except Exception as exc:
            # Classify the raw exception BEFORE ai_engine._provider_error() wraps it.
            kind, classified_msg = classify_gemini_error(exc)
            if kind is STTErrorKind.UNKNOWN and self._client is None and self._transcribe_fn is None:
                mapped = ai_engine._provider_error(exc)
                safe_err, _ = redact_secrets(str(mapped))
                err_msg = f"Cloud STT failed: {safe_err}"
            else:
                safe_err, _ = redact_secrets(classified_msg)
                err_msg = safe_err
            return TranscriptionResult(
                raw_text="",
                cleaned_text="",
                language=norm_lang,
                detected_language=None,
                provider_id="cloud:gemini_stt",
                confidence=None,
                duration_seconds=audio.duration_seconds,
                processing_time_ms=(time.monotonic() - start) * 1000.0,
                is_cloud=True,
                ok=False,
                error=err_msg,
                error_kind=kind.value,
            )

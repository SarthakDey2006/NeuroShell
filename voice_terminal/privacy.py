"""Privacy disclosures, per-operation typed consent, and diagnostic redaction."""

from __future__ import annotations

import re
import secrets
import threading
from typing import Any, Callable, Mapping

from agent.project_analyzer import redact_secrets
from voice_terminal.config import VoiceConfig
from voice_terminal.models import (
    CloudAudioAuthorization,
    ConsentRecord,
    ConsentScope,
    ProviderInfo,
    VoiceConsentError,
    sanitize_voice_text,
    strip_unsafe_controls,
    utc_now_iso,
)


_SENSITIVE_DIAGNOSTIC_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|credential|private[_-]?key|auth[_-]?header)"
)
_AUDIO_BINARY_KEY_RE = re.compile(r"(?i)(?:pcm_bytes|wav_bytes|raw_audio|audio_bytes)")


def build_audio_disclosure(
    provider_info: ProviderInfo,
    duration_seconds: float,
    byte_count: int,
) -> str:
    """Build explicit user disclosure before sending audio to a cloud STT provider."""
    provider_label = sanitize_voice_text(
        f"{provider_info.display_name} ({provider_info.provider_id})", max_chars=120
    )
    model_note = (
        f" using model '{sanitize_voice_text(provider_info.model_name, max_chars=80)}'"
        if provider_info.model_name
        else ""
    )
    return (
        f"Cloud Speech-to-Text Disclosure:\n"
        f"- Receiving provider: {provider_label}{model_note}\n"
        f"- Transmission: Direct HTTPS/TLS upload from your machine (no local audio persisted by NeuroShell)\n"
        f"- Data sent: {max(0, int(byte_count))} bytes (~{max(0.0, float(duration_seconds)):.2f}s) of PCM/WAV audio "
        f"and language hint\n"
        f"- Retention: Governed by the external provider's retention policy; NeuroShell stores zero raw audio.\n"
        f"- Required confirmation: Type exact token '{ConsentScope.CLOUD_STT_AUDIO.value}' to authorize this upload."
    )


def build_text_disclosure(provider_info: ProviderInfo, char_count: int) -> str:
    """Build explicit user disclosure before sending text to a cloud TTS provider."""
    provider_label = sanitize_voice_text(
        f"{provider_info.display_name} ({provider_info.provider_id})", max_chars=120
    )
    model_note = (
        f" using model '{sanitize_voice_text(provider_info.model_name, max_chars=80)}'"
        if provider_info.model_name
        else ""
    )
    return (
        f"Cloud Text-to-Speech Disclosure:\n"
        f"- Receiving provider: {provider_label}{model_note}\n"
        f"- Transmission: Direct HTTPS/TLS request from your machine\n"
        f"- Data sent: {max(0, int(char_count))} characters of secret-redacted text plus voice/language settings\n"
        f"- Retention: Governed by the external provider's retention policy; NeuroShell does not store audio.\n"
        f"- Required confirmation: Type exact token '{ConsentScope.CLOUD_TTS_TEXT.value}' to authorize this request."
    )


def _redact_value(value: Any, *, key_name: str = "") -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<redacted_audio_bytes:{len(value)}>"
    if key_name and _SENSITIVE_DIAGNOSTIC_KEY_RE.search(key_name):
        return "[REDACTED]"
    if key_name and _AUDIO_BINARY_KEY_RE.search(key_name):
        if isinstance(value, str):
            return f"<redacted_audio_bytes:{len(value.encode('utf-8', errors='replace'))}>"
        return "<redacted_audio_bytes:0>"
    if isinstance(value, Mapping):
        return {
            str(k): _redact_value(v, key_name=str(k))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_value(item) for item in value]
    if isinstance(value, str):
        redacted, _ = redact_secrets(value)
        return redacted
    return value


def redact_diagnostic_dict(data: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively redact secrets and replace raw audio byte payloads in diagnostics."""
    if not isinstance(data, Mapping):
        return {}
    return {
        str(key): _redact_value(value, key_name=str(key))
        for key, value in data.items()
    }


class ConsentManager:
    """Enforces separate, per-operation typed consent for Cloud STT vs Cloud TTS."""

    _MAX_MINTED_UI_TOKENS: int = 1_024

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ui_token_lock = threading.Lock()
        self._records: dict[ConsentScope, ConsentRecord] = {}
        self._minted_ui_tokens: dict[str, tuple[CloudAudioAuthorization, bool]] = {}

    @staticmethod
    def build_audio_disclosure(
        provider_info: ProviderInfo,
        duration_seconds: float,
        byte_count: int,
    ) -> str:
        return build_audio_disclosure(provider_info, duration_seconds, byte_count)

    @staticmethod
    def build_text_disclosure(provider_info: ProviderInfo, char_count: int) -> str:
        return build_text_disclosure(provider_info, char_count)

    def clear(self) -> None:
        """Clear any recorded session consent metadata (called on stop_session/disable)."""
        with self._lock:
            self._records.clear()
        with self._ui_token_lock:
            self._minted_ui_tokens.clear()

    def _prune_minted_ui_tokens_locked(self) -> None:
        if len(self._minted_ui_tokens) < self._MAX_MINTED_UI_TOKENS:
            return
        consumed_keys = [
            token_id
            for token_id, (_auth, consumed) in self._minted_ui_tokens.items()
            if consumed
        ]
        for token_id in consumed_keys:
            self._minted_ui_tokens.pop(token_id, None)
            if len(self._minted_ui_tokens) < self._MAX_MINTED_UI_TOKENS:
                return
        while len(self._minted_ui_tokens) >= self._MAX_MINTED_UI_TOKENS:
            oldest_key = next(iter(self._minted_ui_tokens))
            self._minted_ui_tokens.pop(oldest_key, None)

    def mint_ui_audio_authorization(
        self,
        recording_id: str,
        provider_id: str,
        *,
        initiated_by_user: bool = True,
    ) -> CloudAudioAuthorization:
        """Mint a non-forgable, single-use authorization token for a UI mic click."""
        if not initiated_by_user:
            raise VoiceConsentError(
                "Cloud STT UI audio authorization requires direct user initiation."
            )
        if not isinstance(recording_id, str) or "\x00" in recording_id:
            raise VoiceConsentError("recording_id must be a non-empty string without NUL bytes.")
        if not isinstance(provider_id, str) or "\x00" in provider_id:
            raise VoiceConsentError("provider_id must be a non-empty string without NUL bytes.")

        clean_recording_id = strip_unsafe_controls(recording_id, max_chars=128).strip()
        clean_provider_id = strip_unsafe_controls(provider_id, max_chars=128).strip()
        if not clean_recording_id or clean_recording_id != recording_id.strip():
            raise VoiceConsentError("recording_id must be a valid non-empty identifier.")
        if not clean_provider_id or clean_provider_id != provider_id.strip():
            raise VoiceConsentError("provider_id must be a valid non-empty identifier.")

        auth = CloudAudioAuthorization(
            auth_id=secrets.token_urlsafe(24),
            recording_id=clean_recording_id,
            provider_id=clean_provider_id,
            granted_at=utc_now_iso(),
            initiated_by_user=True,
        )
        with self._ui_token_lock:
            self._prune_minted_ui_tokens_locked()
            self._minted_ui_tokens[auth.auth_id] = (auth, False)
        return auth

    def consume_ui_audio_authorization(
        self,
        auth: CloudAudioAuthorization | None,
        recording_id: str,
        provider_id: str,
    ) -> ConsentRecord:
        """Atomically validate and consume a minted single-use UI audio authorization."""
        if auth is None or not isinstance(auth, CloudAudioAuthorization):
            raise VoiceConsentError(
                "Cloud STT UI audio authorization is missing or invalid."
            )
        if not auth.initiated_by_user:
            raise VoiceConsentError(
                "Cloud STT UI audio authorization denied: not initiated by user."
            )
        if not isinstance(auth.auth_id, str) or not auth.auth_id:
            raise VoiceConsentError(
                "Cloud STT UI audio authorization token is malformed."
            )

        with self._ui_token_lock:
            entry = self._minted_ui_tokens.get(auth.auth_id)
            if entry is None:
                raise VoiceConsentError(
                    "Cloud STT UI audio authorization token is unrecognized or forged."
                )
            minted_auth, consumed = entry
            if consumed:
                raise VoiceConsentError(
                    "Cloud STT UI audio authorization token has already been used."
                )
            if auth != minted_auth:
                raise VoiceConsentError(
                    "Cloud STT UI audio authorization token does not match minted record."
                )
            if recording_id != minted_auth.recording_id:
                raise VoiceConsentError(
                    "Cloud STT UI audio authorization does not match the active recording."
                )
            if provider_id != minted_auth.provider_id:
                raise VoiceConsentError(
                    "Cloud STT UI audio authorization does not match the target provider."
                )
            self._minted_ui_tokens[auth.auth_id] = (minted_auth, True)

        disclosure = (
            f"Single-use UI microphone authorization granted by user click for "
            f"recording '{sanitize_voice_text(recording_id, max_chars=64)}' "
            f"to provider '{sanitize_voice_text(provider_id, max_chars=64)}'."
        )
        record = ConsentRecord(
            scope=ConsentScope.CLOUD_STT_AUDIO,
            provider_id=provider_id,
            granted=True,
            granted_at=utc_now_iso(),
            disclosure_shown=disclosure,
        )
        with self._lock:
            self._records[ConsentScope.CLOUD_STT_AUDIO] = record
        return record

    def get_last_consent(self, scope: ConsentScope) -> ConsentRecord | None:
        with self._lock:
            return self._records.get(scope)

    def has_recorded_consent(self, scope: ConsentScope) -> bool:
        with self._lock:
            record = self._records.get(scope)
            return bool(record is not None and record.granted)

    def require_cloud_audio_consent(
        self,
        config: VoiceConfig,
        provider_info: ProviderInfo,
        duration_s: float,
        byte_count: int,
        approve_fn: Callable[[str, str], bool] | None,
    ) -> ConsentRecord:
        """Require config.allow_cloud_audio AND fresh typed 'SEND AUDIO' approval."""
        if not config.allow_cloud_audio:
            raise VoiceConsentError(
                "Cloud STT audio upload is disabled (voice.allow_cloud_audio is False). "
                "Local STT failed or is unavailable; automatic cloud fallback is forbidden."
            )
        disclosure = build_audio_disclosure(provider_info, duration_s, byte_count)
        if approve_fn is None:
            raise VoiceConsentError(
                f"Cloud STT requires explicit typed '{ConsentScope.CLOUD_STT_AUDIO.value}' confirmation."
            )
        approved = bool(approve_fn(ConsentScope.CLOUD_STT_AUDIO.value, disclosure))
        if not approved:
            raise VoiceConsentError(
                f"Cloud STT audio upload denied: '{ConsentScope.CLOUD_STT_AUDIO.value}' confirmation was not granted."
            )
        record = ConsentRecord(
            scope=ConsentScope.CLOUD_STT_AUDIO,
            provider_id=provider_info.provider_id,
            granted=True,
            granted_at=utc_now_iso(),
            disclosure_shown=disclosure,
        )
        with self._lock:
            self._records[ConsentScope.CLOUD_STT_AUDIO] = record
        return record

    def require_cloud_text_consent(
        self,
        config: VoiceConfig,
        provider_info: ProviderInfo,
        char_count: int,
        approve_fn: Callable[[str, str], bool] | None,
    ) -> ConsentRecord:
        """Require config.allow_cloud_text AND fresh typed 'SEND TEXT' approval."""
        if not config.allow_cloud_text:
            raise VoiceConsentError(
                "Cloud TTS text upload is disabled (voice.allow_cloud_text is False). "
                "Local TTS failed or is unavailable; automatic cloud fallback is forbidden."
            )
        disclosure = build_text_disclosure(provider_info, char_count)
        if approve_fn is None:
            raise VoiceConsentError(
                f"Cloud TTS requires explicit typed '{ConsentScope.CLOUD_TTS_TEXT.value}' confirmation."
            )
        approved = bool(approve_fn(ConsentScope.CLOUD_TTS_TEXT.value, disclosure))
        if not approved:
            raise VoiceConsentError(
                f"Cloud TTS text upload denied: '{ConsentScope.CLOUD_TTS_TEXT.value}' confirmation was not granted."
            )
        record = ConsentRecord(
            scope=ConsentScope.CLOUD_TTS_TEXT,
            provider_id=provider_info.provider_id,
            granted=True,
            granted_at=utc_now_iso(),
            disclosure_shown=disclosure,
        )
        with self._lock:
            self._records[ConsentScope.CLOUD_TTS_TEXT] = record
        return record

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cloud_audio_consented_in_session": ConsentScope.CLOUD_STT_AUDIO in self._records,
                "cloud_text_consented_in_session": ConsentScope.CLOUD_TTS_TEXT in self._records,
                "store_audio": False,
            }

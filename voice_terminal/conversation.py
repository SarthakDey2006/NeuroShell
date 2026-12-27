"""Safe bridge between confirmed voice transcriptions and NeuroShell intent/AI routing."""

from __future__ import annotations

import re
from typing import Callable

from agent.project_analyzer import redact_secrets
from core.ai_engine import hybrid_ai_router
from core.intent_detector import detect_intent
from voice_terminal.config import VoiceConfig
from voice_terminal.models import (
    TranscriptionResult,
    VoicePermissionError,
    sanitize_voice_text,
    strip_unsafe_controls,
)
from voice_terminal.permissions import VoicePermissionGuard


DispatchFn = Callable[[str, str, Callable[[str], str]], str]

_BLOCKED_SPOKEN_INTENTS = frozenset({"voice", "exit"})


class VoiceConversationBridge:
    """Routes confirmed, sanitized voice text through NeuroShell's intent & command pipeline.

    Security invariants:
    - Never substitutes spoken voice input for keyboard input_fn or typed approvals.
    - Explicitly blocks spoken 'voice' and 'exit' intents.
    - Prompts for confirmation/repeat/correction when transcription is uncertain
      or when require_transcription_confirmation is enabled.
    """

    def __init__(
        self,
        config: VoiceConfig,
        permission_guard: VoicePermissionGuard | None = None,
    ) -> None:
        self._config = config
        self._guard = permission_guard or VoicePermissionGuard()

    def update_config(self, config: VoiceConfig) -> None:
        self._config = config

    def prepare_submission(
        self,
        transcription: TranscriptionResult,
        *,
        confirm_fn: Callable[[TranscriptionResult, str], tuple[bool, str | None]] | None = None,
        input_fn: Callable[[str], str] | None = None,
    ) -> tuple[bool, str, str]:
        """Validate, confirm, or edit a transcription before submitting to NeuroShell."""
        if not transcription.ok:
            return False, "", transcription.error or "Transcription failed."

        candidate = transcription.cleaned_text or transcription.raw_text
        valid, warning_or_err = self._guard.validate_transcription_text(candidate)
        if not valid:
            return False, "", warning_or_err

        needs_confirmation = (
            bool(self._config.require_transcription_confirmation)
            or bool(transcription.uncertain)
            or bool(warning_or_err)
        )

        final_text = sanitize_voice_text(candidate, max_chars=8_000)
        if needs_confirmation:
            if confirm_fn is not None:
                approved, edited = confirm_fn(transcription, warning_or_err)
                if not approved:
                    return False, "", "Transcription was cancelled or declined by user."
                if edited is not None and edited.strip():
                    final_text = edited.strip()
            elif input_fn is not None:
                if transcription.uncertain:
                    prompt = (
                        f"Uncertain transcription ({transcription.uncertainty_reason or 'low confidence'}): "
                        f"\"{final_text}\"\nType corrected command, 'y' to run as shown, or 'n' to repeat/cancel: "
                    )
                else:
                    prompt = f"Heard: \"{final_text}\"\nSubmit? [y/N or type corrected text]: "
                reply = input_fn(prompt).strip()
                if not reply or reply.casefold() in {"n", "no", "cancel", "repeat"}:
                    return False, "", "Transcription declined; please repeat or type your command."
                if reply.casefold() not in {"y", "yes"}:
                    final_text = reply
            else:
                reason = (
                    f"Transcription is uncertain ({transcription.uncertainty_reason}); "
                    if transcription.uncertain
                    else "Explicit transcription confirmation is required; "
                )
                return False, "", reason + "please confirm or correct via keyboard input."

        valid_final, final_warning = self._guard.validate_transcription_text(final_text)
        if not valid_final:
            return False, "", final_warning

        sanitized_final = sanitize_voice_text(final_text, max_chars=8_000)
        if not sanitized_final:
            return False, "", "Confirmed transcription is empty."

        return True, sanitized_final, final_warning or warning_or_err

    def route_text(
        self,
        text: str,
        *,
        dispatch_fn: DispatchFn | None = None,
        input_fn: Callable[[str], str] | None = None,
    ) -> tuple[str, str]:
        """Detect intent and route confirmed text via NeuroShell's pipeline."""
        valid, msg = self._guard.validate_transcription_text(text)
        if not valid:
            raise VoicePermissionError(msg)

        cleaned = sanitize_voice_text(text, max_chars=8_000)
        if not cleaned:
            raise VoicePermissionError("Cannot route an empty voice transcription.")

        intent = detect_intent(cleaned)
        norm_cleaned = re.sub(r"\s+", " ", cleaned.casefold().strip())
        if intent in _BLOCKED_SPOKEN_INTENTS or re.match(r"^voice(?:\b|$)", norm_cleaned):
            blocked_label = intent if intent in _BLOCKED_SPOKEN_INTENTS else "voice"
            raise VoicePermissionError(
                f"Spoken intent '{blocked_label}' is blocked for safety. "
                f"Type '{blocked_label}' commands directly on the keyboard."
            )

        # Keyboard-only input function for any downstream confirmations/approvals.
        keyboard_input_fn: Callable[[str], str] = input_fn if input_fn is not None else input

        if dispatch_fn is not None:
            raw_response = dispatch_fn(cleaned, intent, keyboard_input_fn)
        elif intent == "general_question":
            raw_response = hybrid_ai_router(cleaned, intent)
        else:
            raw_response = (
                f"Detected intent '{intent}'. Use the NeuroShell CLI dispatcher to execute "
                f"'{cleaned}' with typed approvals where required."
            )

        response_str = "" if raw_response is None else str(raw_response)
        lines = response_str.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        safe_lines = [strip_unsafe_controls(line, max_chars=4_000) for line in lines]
        safe_response = "\n".join(safe_lines)[:16_000]
        redacted_response, _ = redact_secrets(safe_response)
        return intent, redacted_response

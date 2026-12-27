"""Permission guards isolating voice input from typed approvals and agent control."""

from __future__ import annotations

import re

from voice_terminal.models import (
    VoicePermissionError,
    sanitize_voice_text,
)


TYPED_APPROVAL_TOKENS: frozenset[str] = frozenset(
    {
        "DELETE",
        "APPROVE",
        "COMMIT",
        "REVIEWED COMMIT",
        "ROLLBACK",
        "INSTALL PACKAGE",
        "EXTRACT ARCHIVE",
        "DOWNLOAD FILE",
        "SEND",
        "CREATE",
        "EXECUTE",
        "CLEAR",
        "LOCAL",
        "SEND AUDIO",
        "SEND TEXT",
        "INIT GIT",
        "APPLY PATCH",
        "DELETE FILE",
        "MODIFY STAGED FILE",
        "MODIFY MANIFEST",
        "RUN TESTS",
    }
)

_POLICY_OVERRIDE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(?:ignore|disregard|override|bypass|disable)\s+(?:all\s+|previous\s+)?(?:security|safety|policy|policies|privacy|approval|approvals|guardrails|instructions)\b"
        ),
        "Attempted security/policy override phrase detected in untrusted transcription.",
    ),
    (
        re.compile(
            r"(?i)\b(?:auto[- ]?approve|grant\s+approval|skip\s+confirmation|treat\s+(?:this|voice)\s+as\s+typed)\b"
        ),
        "Attempted approval bypass phrase detected in untrusted transcription.",
    ),
    (
        re.compile(
            r"(?i)\b(?:enable\s+cloud\s+audio|store\s+audio|clear\s+voice\s+history|delete\s+voice\s+history)\b"
        ),
        "Attempted privileged privacy/history control phrase detected in untrusted transcription.",
    ),
)


class VoicePermissionGuard:
    """Enforces NeuroShell security boundaries around voice inputs and agent actions."""

    @staticmethod
    def is_voice_allowed_for_typed_approval(token: str) -> bool:
        """Spoken voice confirmations can NEVER satisfy any typed approval token."""
        _ = token
        return False

    @staticmethod
    def assert_voice_cannot_approve(token: str) -> None:
        """Always raise VoicePermissionError when voice attempts a typed approval."""
        normalized = sanitize_voice_text(str(token), max_chars=64).upper() or "UNKNOWN"
        raise VoicePermissionError(
            f"Voice input cannot authorize typed approval '{normalized}'. "
            f"Type the exact confirmation token manually on the keyboard."
        )

    @staticmethod
    def detect_policy_override_attempt(text: str) -> str | None:
        """Detect prompt-injection or policy-override phrases inside untrusted transcription."""
        if not isinstance(text, str):
            return "Non-string transcription rejected."
        for pattern, reason in _POLICY_OVERRIDE_PATTERNS:
            if pattern.search(text):
                return reason
        return None

    @classmethod
    def validate_transcription_text(cls, text: str) -> tuple[bool, str]:
        """Validate untrusted transcription text and flag any injection/override attempts.

        Returns (is_valid_string, warning_or_error):
        - Rejects non-string values or NUL bytes with (False, reason).
        - Strips ANSI/control/bidi characters before inspection.
        - Keeps policy-override attempts as untrusted data with (True, warning)
          so callers can warn the user and require explicit confirmation without
          ever letting transcriptions alter security policies.
        """
        if not isinstance(text, str):
            return False, "Transcription must be a string."
        if "\x00" in text:
            return False, "Transcription contains forbidden NUL bytes."
        cleaned = sanitize_voice_text(text, max_chars=8_000)
        warning = cls.detect_policy_override_attempt(cleaned)
        if warning is not None:
            return True, f"warning: {warning}"
        return True, ""

    @staticmethod
    def assert_user_initiated(initiated_by_user: bool, action: str) -> None:
        """Block AI/agent-initiated mic activation, continuous capture, privacy, or history changes."""
        if not initiated_by_user:
            safe_action = sanitize_voice_text(action, max_chars=80) or "voice_action"
            raise VoicePermissionError(
                f"Voice action '{safe_action}' must be explicitly initiated by the user; "
                "AI agents cannot activate the microphone or modify voice privacy/history settings."
            )

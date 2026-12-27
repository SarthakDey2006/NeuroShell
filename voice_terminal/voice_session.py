"""Thread-safe 12-state voice session lifecycle machine."""

from __future__ import annotations

import threading
import uuid
import time

from voice_terminal.models import (
    InteractionMode,
    VoiceSessionError,
    VoiceSessionState,
    sanitize_voice_text,
    utc_now_iso,
)


VALID_TRANSITIONS: dict[VoiceSessionState, frozenset[VoiceSessionState]] = {
    VoiceSessionState.IDLE: frozenset(
        {
            VoiceSessionState.INITIALIZING,
            VoiceSessionState.ERROR,
        }
    ),
    VoiceSessionState.INITIALIZING: frozenset(
        {
            VoiceSessionState.READY,
            VoiceSessionState.ERROR,
            VoiceSessionState.STOPPING,
        }
    ),
    VoiceSessionState.READY: frozenset(
        {
            VoiceSessionState.LISTENING,
            VoiceSessionState.PROCESSING_AUDIO,
            VoiceSessionState.SPEAKING,
            VoiceSessionState.INTERRUPTED,
            VoiceSessionState.STOPPING,
            VoiceSessionState.ERROR,
        }
    ),
    VoiceSessionState.LISTENING: frozenset(
        {
            VoiceSessionState.PROCESSING_AUDIO,
            VoiceSessionState.INTERRUPTED,
            VoiceSessionState.STOPPING,
            VoiceSessionState.ERROR,
            VoiceSessionState.READY,
        }
    ),
    VoiceSessionState.PROCESSING_AUDIO: frozenset(
        {
            VoiceSessionState.TRANSCRIBING,
            VoiceSessionState.INTERRUPTED,
            VoiceSessionState.STOPPING,
            VoiceSessionState.ERROR,
            VoiceSessionState.READY,
        }
    ),
    VoiceSessionState.TRANSCRIBING: frozenset(
        {
            VoiceSessionState.AWAITING_CONFIRMATION,
            VoiceSessionState.THINKING,
            VoiceSessionState.INTERRUPTED,
            VoiceSessionState.STOPPING,
            VoiceSessionState.ERROR,
            VoiceSessionState.READY,
        }
    ),
    VoiceSessionState.AWAITING_CONFIRMATION: frozenset(
        {
            VoiceSessionState.THINKING,
            VoiceSessionState.LISTENING,
            VoiceSessionState.READY,
            VoiceSessionState.INTERRUPTED,
            VoiceSessionState.STOPPING,
            VoiceSessionState.ERROR,
        }
    ),
    VoiceSessionState.THINKING: frozenset(
        {
            VoiceSessionState.SPEAKING,
            VoiceSessionState.READY,
            VoiceSessionState.INTERRUPTED,
            VoiceSessionState.STOPPING,
            VoiceSessionState.ERROR,
        }
    ),
    VoiceSessionState.SPEAKING: frozenset(
        {
            VoiceSessionState.READY,
            VoiceSessionState.INTERRUPTED,
            VoiceSessionState.STOPPING,
            VoiceSessionState.ERROR,
        }
    ),
    VoiceSessionState.INTERRUPTED: frozenset(
        {
            VoiceSessionState.READY,
            VoiceSessionState.STOPPING,
            VoiceSessionState.IDLE,
            VoiceSessionState.ERROR,
        }
    ),
    VoiceSessionState.ERROR: frozenset(
        {
            VoiceSessionState.READY,
            VoiceSessionState.STOPPING,
            VoiceSessionState.IDLE,
        }
    ),
    VoiceSessionState.STOPPING: frozenset(
        {
            VoiceSessionState.IDLE,
        }
    ),
}


class VoiceSession:
    """Enforces valid 12-state transitions, session duration limits, and mic_active invariant."""

    def __init__(
        self,
        *,
        mode: InteractionMode = InteractionMode.PUSH_TO_TALK,
        max_session_seconds: float = 1_800.0,
    ) -> None:
        self._lock = threading.RLock()
        self._state: VoiceSessionState = VoiceSessionState.IDLE
        self._mode: InteractionMode = mode
        self._max_session_seconds: float = float(max_session_seconds)
        self._session_id: str = ""
        self._started_at_monotonic: float | None = None
        self._started_at_iso: str | None = None
        self._last_error: str = ""

    @property
    def state(self) -> VoiceSessionState:
        with self._lock:
            return self._state

    @property
    def mode(self) -> InteractionMode:
        with self._lock:
            return self._mode

    @mode.setter
    def mode(self, value: InteractionMode) -> None:
        with self._lock:
            self._mode = value

    @property
    def max_session_seconds(self) -> float:
        with self._lock:
            return self._max_session_seconds

    @max_session_seconds.setter
    def max_session_seconds(self, value: float) -> None:
        with self._lock:
            self._max_session_seconds = float(value)

    @property
    def session_id(self) -> str:
        with self._lock:
            return self._session_id

    @property
    def started_at(self) -> str | None:
        with self._lock:
            return self._started_at_iso

    @property
    def last_error(self) -> str:
        with self._lock:
            return self._last_error

    @property
    def mic_active(self) -> bool:
        """True ONLY while actively capturing microphone input in LISTENING state."""
        with self._lock:
            return self._state == VoiceSessionState.LISTENING

    @property
    def elapsed_seconds(self) -> float:
        with self._lock:
            if self._state == VoiceSessionState.IDLE or self._started_at_monotonic is None:
                return 0.0
            return max(0.0, time.monotonic() - self._started_at_monotonic)

    def can_transition(self, to_state: VoiceSessionState) -> bool:
        with self._lock:
            return to_state in VALID_TRANSITIONS[self._state]

    def transition(
        self,
        to_state: VoiceSessionState,
        *,
        error: str = "",
    ) -> VoiceSessionState:
        with self._lock:
            allowed = VALID_TRANSITIONS[self._state]
            if to_state not in allowed:
                raise VoiceSessionError(
                    f"Invalid voice session transition: {self._state.value} -> {to_state.value}."
                )
            self._state = to_state
            if to_state == VoiceSessionState.INITIALIZING:
                self._session_id = uuid.uuid4().hex[:12]
                self._started_at_monotonic = time.monotonic()
                self._started_at_iso = utc_now_iso()
                self._last_error = ""
            elif to_state == VoiceSessionState.READY:
                if self._started_at_monotonic is None:
                    self._started_at_monotonic = time.monotonic()
                    self._started_at_iso = utc_now_iso()
                self._last_error = ""
            elif to_state == VoiceSessionState.IDLE:
                self._session_id = ""
                self._started_at_monotonic = None
                self._started_at_iso = None
            elif to_state == VoiceSessionState.ERROR:
                self._last_error = sanitize_voice_text(error or "Unknown voice error.", max_chars=400)
            return self._state

    def check_timeout(self) -> None:
        with self._lock:
            if self._state == VoiceSessionState.IDLE or self._started_at_monotonic is None:
                return
            elapsed = time.monotonic() - self._started_at_monotonic
            if elapsed > self._max_session_seconds:
                raise VoiceSessionError(
                    f"Voice session expired after {elapsed:.1f}s "
                    f"(limit {self._max_session_seconds:.0f}s)."
                )

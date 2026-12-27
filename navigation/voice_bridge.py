"""Thin, privacy-preserving bridge integrating NeuroShell's existing VoiceController into the Home Menu.

Preserves existing Cloud STT (Gemini), Local STT (Faster-Whisper Small, CPU INT8),
AUTO/CLOUD/LOCAL provider selection, store_audio=False, first-use cloud disclosure,
and keyboard-only typed approvals. Introduces zero TTS and zero background recording.
"""

from __future__ import annotations

import select
import sys
import threading
import uuid
from typing import Any, Callable

from core.config import get_cloud_model
from voice_terminal.models import (
    ProviderSelection,
    STTMode,
    VoiceCommandOutcome,
    VoiceUIState,
    sanitize_voice_text,
)


InputFn = Callable[[str], str]
PrintFn = Callable[[str], None]
DispatchFn = Callable[[str, str, InputFn], str]


def _default_print(text: str) -> None:
    print(text)


def _normalize_mode(raw: Any) -> str:
    val = str(raw.value if isinstance(raw, STTMode) else raw or "auto").strip().casefold()
    return val if val in {"auto", "cloud", "local"} else "auto"


def _resolve_next_provider(controller: Any, *, probe_network: bool = True) -> ProviderSelection:
    getter = getattr(controller, "get_next_provider", None)
    if callable(getter):
        sel = getter(probe_network=probe_network)
        if isinstance(sel, ProviderSelection):
            return sel
    cfg = getattr(controller, "config", None)
    mode_str = _normalize_mode(getattr(cfg, "stt_mode", "auto"))
    mode = STTMode(mode_str)
    if mode == STTMode.LOCAL:
        return ProviderSelection(
            mode=mode,
            provider_id="local:faster_whisper",
            display_name="Faster-Whisper Local (small, CPU INT8)",
            is_cloud=False,
            ready=True,
        )
    return ProviderSelection(
        mode=mode,
        provider_id="cloud:gemini_stt",
        display_name=f"Gemini Cloud ({get_cloud_model()})",
        is_cloud=True,
        ready=bool(getattr(cfg, "cloud_stt_enabled", True)),
    )


def _ensure_first_use_cloud_consent(
    controller: Any,
    selection: ProviderSelection,
    *,
    input_fn: InputFn,
    print_fn: PrintFn,
) -> tuple[bool, ProviderSelection]:
    """Ensure first-use Gemini cloud disclosure is acknowledged before uploading audio."""
    cfg = getattr(controller, "config", None)
    cloud_enabled = bool(getattr(cfg, "cloud_stt_enabled", True))
    if not selection.is_cloud or not cloud_enabled:
        return True, selection
    if bool(getattr(cfg, "cloud_privacy_acknowledged", False)):
        return True, selection

    model_name = get_cloud_model()
    print_fn(
        "\n--- Cloud Speech Recognition Privacy Disclosure ---\n"
        f"Recorded voice audio will be sent over HTTPS/TLS to Google Gemini ({model_name})\n"
        "for transcription when cloud recognition is used.\n"
        "- NeuroShell stores zero raw audio locally (store_audio=False).\n"
        "- Cloud audio is subject to Google's privacy and retention policies.\n"
        "- You can switch to LOCAL (Faster-Whisper Small) at any time via 'voice mode local'.\n"
        "---------------------------------------------------"
    )
    reply = input_fn(
        "Type ENABLE to acknowledge & continue with cloud STT, "
        "LOCAL to disable cloud & use Faster-Whisper, or anything else to cancel: "
    ).strip().casefold()

    if reply == "enable":
        ack_fn = getattr(controller, "acknowledge_cloud_privacy", None)
        if callable(ack_fn):
            ack_fn(initiated_by_user=True)
        else:
            controller.update_config("cloud_privacy_acknowledged", True, initiated_by_user=True)
        en_fn = getattr(controller, "set_cloud_stt_enabled", None)
        if callable(en_fn):
            en_fn(True, initiated_by_user=True)
        else:
            controller.update_config("cloud_stt_enabled", True, initiated_by_user=True)
        return True, _resolve_next_provider(controller, probe_network=False)

    if reply == "local":
        en_fn = getattr(controller, "set_cloud_stt_enabled", None)
        if callable(en_fn):
            en_fn(False, initiated_by_user=True)
        else:
            controller.update_config("cloud_stt_enabled", False, initiated_by_user=True)
            controller.update_config("allow_cloud_audio", False, initiated_by_user=True)
        updated_sel = _resolve_next_provider(controller, probe_network=False)
        if updated_sel.mode == STTMode.CLOUD:
            print_fn("Cloud recognition disabled. Switch to AUTO or LOCAL to use Faster-Whisper Local.")
            return False, updated_sel
        if not updated_sel.ready:
            print_fn(f"Faster-Whisper Local is unavailable: {updated_sel.reason}")
            return False, updated_sel
        print_fn("Cloud recognition disabled — continuing with Faster-Whisper Local (no cloud upload).")
        return True, updated_sel

    print_fn("Microphone recording cancelled. No audio was recorded or sent.")
    return False, selection


def _stdin_is_interactive() -> bool:
    try:
        return bool(sys.stdin is not None and sys.stdin.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _start_enter_stop_watcher(
    *,
    stop_event: threading.Event,
    cancel_event: threading.Event,
    done_event: threading.Event,
    recording_id: str,
) -> threading.Thread | None:
    """Watch for Enter (stop) or Ctrl+C (cancel) without blocking or stealing later input() calls."""

    def _watch_windows() -> None:
        try:
            import msvcrt
        except ImportError:
            return
        while not done_event.is_set() and not stop_event.is_set():
            try:
                if msvcrt.kbhit():
                    ch = msvcrt.getwch()
                    if ch in ("\r", "\n"):
                        stop_event.set()
                        return
                    if ch == "\x03":
                        cancel_event.set()
                        stop_event.set()
                        return
                    if ch in ("\x00", "\xe0"):
                        # Consume extended key scan code so it does not leak to later prompts.
                        if msvcrt.kbhit():
                            msvcrt.getwch()
                        continue
            except (OSError, ValueError):
                return
            done_event.wait(0.05)

    def _watch_posix() -> None:
        while not done_event.is_set() and not stop_event.is_set():
            try:
                readable, _w, _e = select.select([sys.stdin], [], [], 0.05)
            except (OSError, ValueError):
                return
            if readable:
                try:
                    line = sys.stdin.readline()
                    if line == "":
                        cancel_event.set()
                except (EOFError, KeyboardInterrupt, OSError, ValueError):
                    cancel_event.set()
                stop_event.set()
                return

    target = _watch_windows if sys.platform == "win32" else _watch_posix
    watcher = threading.Thread(
        target=target,
        name=f"menu-mic-stop-{recording_id}",
        daemon=True,
    )
    watcher.start()
    return watcher


def run_terminal_voice_turn(
    controller: Any,
    *,
    dispatch_fn: DispatchFn,
    input_fn: InputFn | None = None,
    print_fn: PrintFn | None = None,
    stop_event: threading.Event | None = None,
    cancel_event: threading.Event | None = None,
    wait_for_enter: bool | None = None,
    initiated_by_user: bool = True,
    probe_network: bool = True,
) -> VoiceCommandOutcome | None:
    """Execute one deliberate, user-initiated terminal voice turn with auto-submit & zero TTS.

    Returns the VoiceCommandOutcome when a turn ran, or None when cancelled before recording.
    """
    if not initiated_by_user:
        raise PermissionError("Voice recording can only start from an explicit user action.")

    safe_input: InputFn = input_fn if input_fn is not None else input
    safe_print: PrintFn = print_fn if print_fn is not None else _default_print

    selection = _resolve_next_provider(controller, probe_network=probe_network)
    if not selection.ready:
        safe_print(
            f"Voice STT unavailable ({selection.display_name}): "
            f"{selection.reason or 'check voice setup or switch STT mode.'}"
        )
        return None

    allowed, selection = _ensure_first_use_cloud_consent(
        controller,
        selection,
        input_fn=safe_input,
        print_fn=safe_print,
    )
    if not allowed or not selection.ready:
        return None

    recording_id = f"menu-{uuid.uuid4().hex[:12]}"
    cloud_auth = None
    if selection.is_cloud:
        auth_fn = getattr(controller, "begin_ui_recording_authorization", None)
        if callable(auth_fn):
            cloud_auth = auth_fn(
                recording_id,
                selection.provider_id,
                initiated_by_user=True,
            )

    local_stop = stop_event if stop_event is not None else threading.Event()
    local_cancel = cancel_event if cancel_event is not None else threading.Event()
    done_event = threading.Event()
    watcher: threading.Thread | None = None

    safe_print(
        f"[MIC READY] Provider: {selection.display_name} "
        f"({'CLOUD' if selection.is_cloud else 'LOCAL — zero cloud upload'})"
    )
    should_wait_enter = (
        wait_for_enter
        if wait_for_enter is not None
        else ((input_fn is None or input_fn is input) and _stdin_is_interactive())
    )
    if stop_event is None and should_wait_enter:
        safe_print("Recording... Speak naturally, then press Enter to stop (or Ctrl+C to cancel).")
        watcher = _start_enter_stop_watcher(
            stop_event=local_stop,
            cancel_event=local_cancel,
            done_event=done_event,
            recording_id=recording_id,
        )

    # One-shot guard prevents duplicate command submission for the same recording.
    dispatch_guard = {"submitted": False}

    def _once_dispatch(text: str, intent: str, approval_input_fn: InputFn) -> str:
        # Recording has ended before dispatch; stop the Enter watcher cleanly so it cannot
        # consume any character typed at an interactive approval prompt.
        done_event.set()
        if watcher is not None:
            watcher.join(timeout=0.3)
        if dispatch_guard["submitted"]:
            return ""
        dispatch_guard["submitted"] = True
        return dispatch_fn(text, intent, approval_input_fn)

    def _ui_state_cb(state: VoiceUIState, detail: str = "") -> None:
        if state == VoiceUIState.LISTENING:
            safe_print("[LISTENING] Microphone active...")
        elif state == VoiceUIState.TRANSCRIBING_CLOUD:
            safe_print("[TRANSCRIBING] Using Gemini Cloud STT...")
        elif state == VoiceUIState.TRANSCRIBING_LOCAL:
            safe_print("[TRANSCRIBING] Using Faster-Whisper Local STT (offline)...")
        elif state == VoiceUIState.PROCESSING_COMMAND and detail:
            safe_print(f"[HEARD] {sanitize_voice_text(detail, max_chars=240)}")
        elif state == VoiceUIState.AWAITING_APPROVAL:
            safe_print("[SECURITY] Typed keyboard confirmation required (spoken words cannot approve).")

    def _notify_cb(msg: str) -> None:
        if msg:
            safe_print(f"[VOICE] {sanitize_voice_text(msg, max_chars=300)}")

    try:
        outcome = controller.run_one_click_turn(
            stop_event=local_stop,
            cancel_event=local_cancel,
            recording_id=recording_id,
            cloud_auth=cloud_auth,
            ui_state_cb=_ui_state_cb,
            notify_cb=_notify_cb,
            input_fn=safe_input,
            dispatch_fn=_once_dispatch,
            initiated_by_user=True,
        )
    finally:
        done_event.set()
        if watcher is not None:
            watcher.join(timeout=0.3)

    if outcome.cancelled:
        safe_print("Voice recording cancelled — audio buffer discarded.")
    elif not outcome.ok and outcome.error:
        safe_print(f"Voice request failed: {sanitize_voice_text(outcome.error, max_chars=300)}")
    elif outcome.intent == "voice_mode_switch" and outcome.response_text:
        safe_print(outcome.response_text)

    return outcome

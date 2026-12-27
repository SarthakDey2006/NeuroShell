"""Lightweight Tkinter companion desktop voice panel for NeuroShell (Phase 10+ Dual-STT).

Built exclusively with Python stdlib (tkinter, queue, threading) and NeuroShell
modules. Zero new GUI dependencies, zero top-level imports of optional local
packages, and zero TTS/audio playback in the one-click voice flow.
"""

from __future__ import annotations

import inspect
import io
import os
import queue
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import scrolledtext, ttk
from typing import Any, Callable
import uuid

from agent.project_analyzer import redact_secrets
from core.config import get_cloud_model, get_voice_local_model_path
from memory import DEFAULT_DB_PATH, MemoryManager
from voice_terminal.models import (
    ProviderSelection,
    STTMode,
    VoiceCommandOutcome,
    VoiceUIState,
    sanitize_voice_text,
    strip_unsafe_controls,
)


_STATE_COLORS: dict[VoiceUIState, tuple[str, str]] = {
    VoiceUIState.IDLE: ("#334155", "#e2e8f0"),
    VoiceUIState.LISTENING: ("#047857", "#ecfdf5"),
    VoiceUIState.TRANSCRIBING_CLOUD: ("#1d4ed8", "#eff6ff"),
    VoiceUIState.TRANSCRIBING_LOCAL: ("#6d28d9", "#f5f3ff"),
    VoiceUIState.PROCESSING_COMMAND: ("#0369a1", "#f0f9ff"),
    VoiceUIState.AWAITING_APPROVAL: ("#b45309", "#fffbeb"),
    VoiceUIState.COMPLETED: ("#15803d", "#f0fdf4"),
    VoiceUIState.ERROR: ("#b91c1c", "#fef2f2"),
}

_MODE_LABELS: tuple[tuple[str, str], ...] = (
    (STTMode.AUTO.value, "AUTO"),
    (STTMode.CLOUD.value, "CLOUD"),
    (STTMode.LOCAL.value, "LOCAL"),
)

_LANGUAGE_OPTIONS: tuple[str, ...] = ("auto", "en", "hi", "bn")


def _format_elapsed(seconds: float) -> str:
    val = max(0.0, float(seconds))
    mins = int(val // 60)
    rem = val - (mins * 60)
    return f"{mins:02d}:{rem:04.1f}"


def _redact_multiline(text: str, *, max_chars: int = 16_000) -> str:
    if not text:
        return ""
    lines = str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    safe_lines = [strip_unsafe_controls(line, max_chars=4_000) for line in lines]
    joined = "\n".join(safe_lines)[:max_chars]
    redacted, _ = redact_secrets(joined)
    return redacted


def _default_connectivity_probe(timeout_seconds: float = 1.5) -> bool:
    """Non-blocking-safe connectivity helper (call only from background threads)."""
    try:
        from voice_terminal import speech_recognition as sr_mod

        fn = getattr(sr_mod, "check_internet_connectivity", None)
        if callable(fn):
            return bool(fn(timeout_seconds=timeout_seconds))
    except Exception:
        pass

    sock: socket.socket | None = None
    try:
        sock = socket.create_connection(
            ("generativelanguage.googleapis.com", 443),
            timeout=max(0.2, float(timeout_seconds)),
        )
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def create_standalone_controller(memory_manager: Any | None = None) -> Any:
    """Create a VoiceController wired to persistent MemoryManager preferences."""
    if memory_manager is None:
        db_override = os.getenv("NEUROSHELL_MEMORY_DB", "").strip()
        db_path = db_override or DEFAULT_DB_PATH
        memory_manager = MemoryManager(db_path)

    from voice_terminal.voice_controller import VoiceController

    return VoiceController(memory_manager=memory_manager)


class _ConsolePreviewTee(io.StringIO):
    """In-memory buffer capturing main.console output for pre-prompt approval previews."""

    def __init__(self) -> None:
        super().__init__()
        self._buf_lock = threading.Lock()
        self._chunks: list[str] = []

    def write(self, s: str) -> int:
        text = "" if s is None else str(s)
        with self._buf_lock:
            self._chunks.append(text)
        return len(text)

    def flush(self) -> None:
        return

    def drain(self) -> str:
        with self._buf_lock:
            if not self._chunks:
                return ""
            out = "".join(self._chunks)
            self._chunks.clear()
            return out


def _resolve_dispatch_fn(
    dispatch_fn: Callable[[str, str, Callable[[str], str]], str] | None,
) -> Callable[[str, str, Callable[[str], str], Callable[[str], None] | None], str]:
    """Return a dispatch wrapper that captures main.console and flushes pre-prompt previews."""
    if dispatch_fn is not None:
        sig = inspect.signature(dispatch_fn)
        accepts_preview_cb = "preview_cb" in sig.parameters

        def _custom_dispatch(
            text: str,
            intent: str,
            input_fn: Callable[[str], str],
            preview_cb: Callable[[str], None] | None = None,
        ) -> str:
            if accepts_preview_cb:
                return str(dispatch_fn(text, intent, input_fn, preview_cb=preview_cb) or "")  # type: ignore[call-arg]
            return str(dispatch_fn(text, intent, input_fn) or "")

        return _custom_dispatch

    import main as neuro_main

    captured_fn = getattr(neuro_main, "_voice_dispatch_captured", None)
    if callable(captured_fn):
        sig = inspect.signature(captured_fn)
        accepts_preview_cb = "preview_cb" in sig.parameters

        def _captured_dispatch(
            text: str,
            intent: str,
            input_fn: Callable[[str], str],
            preview_cb: Callable[[str], None] | None = None,
        ) -> str:
            if accepts_preview_cb:
                return str(captured_fn(text, intent, input_fn, preview_cb=preview_cb) or "")
            return str(captured_fn(text, intent, input_fn) or "")

        return _captured_dispatch

    base_dispatch = getattr(neuro_main, "_voice_dispatch")
    console_capture_lock = threading.Lock()

    def _fallback_captured_dispatch(
        text: str,
        intent: str,
        input_fn: Callable[[str], str],
        preview_cb: Callable[[str], None] | None = None,
    ) -> str:
        tee = _ConsolePreviewTee()
        console_obj = getattr(neuro_main, "console", None)

        def _wrapped_input(prompt: str) -> str:
            pre_prompt = tee.drain()
            if pre_prompt and preview_cb is not None:
                preview_cb(pre_prompt)
            return input_fn(prompt)

        with console_capture_lock:
            old_file = getattr(console_obj, "file", None) if console_obj is not None else None
            if console_obj is not None and old_file is not None:
                console_obj.file = tee
            try:
                result = base_dispatch(text, intent, _wrapped_input)
            finally:
                if console_obj is not None and old_file is not None:
                    console_obj.file = old_file

        trailing = tee.drain().strip()
        result_str = "" if result is None else str(result).strip()
        if trailing and result_str and result_str != f"Executed '{intent}'." and result_str not in trailing:
            return f"{trailing}\n{result_str}"
        return trailing or result_str

    return _fallback_captured_dispatch


class _CloudPrivacyDialog(tk.Toplevel):
    """Modal first-use disclosure before sending audio to Google Gemini."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        model_name: str,
        on_decision: Callable[[str], None],
    ) -> None:
        super().__init__(parent)
        self.title("Cloud Speech Recognition Privacy Disclosure")
        self.configure(bg="#0f172a")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self._on_decision = on_decision
        self._decided = False

        container = tk.Frame(self, bg="#0f172a", padx=20, pady=18)
        container.pack(fill="both", expand=True)

        tk.Label(
            container,
            text="Google Gemini Cloud Speech Recognition",
            font=("Segoe UI", 12, "bold"),
            fg="#f8fafc",
            bg="#0f172a",
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        disclosure = (
            f"When cloud recognition is used, your recorded voice audio is sent directly\n"
            f"from your device over HTTPS/TLS to Google Gemini ({model_name}) for transcription.\n\n"
            f"• NeuroShell stores zero raw audio locally (store_audio=False).\n"
            f"• Cloud audio processing is subject to Google's retention & privacy policies.\n"
            f"• You can switch to LOCAL (Faster-Whisper Small on CPU) or disable cloud\n"
            f"  recognition at any time from the top mode bar."
        )
        tk.Label(
            container,
            text=disclosure,
            font=("Segoe UI", 10),
            fg="#cbd5e1",
            bg="#1e293b",
            justify="left",
            padx=12,
            pady=10,
            relief="flat",
        ).pack(fill="x", pady=(0, 14))

        btn_row = tk.Frame(container, bg="#0f172a")
        btn_row.pack(fill="x")

        self.enable_btn = tk.Button(
            btn_row,
            text="Enable Cloud & Continue",
            command=lambda: self._finish("enable"),
            bg="#2563eb",
            fg="#ffffff",
            activebackground="#1d4ed8",
            activeforeground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=6,
            relief="flat",
            cursor="hand2",
        )
        self.enable_btn.pack(side="left", padx=(0, 10))

        self.local_btn = tk.Button(
            btn_row,
            text="Use Local Only (Disable Cloud)",
            command=lambda: self._finish("local"),
            bg="#334155",
            fg="#f8fafc",
            activebackground="#475569",
            activeforeground="#ffffff",
            font=("Segoe UI", 10),
            padx=12,
            pady=6,
            relief="flat",
            cursor="hand2",
        )
        self.local_btn.pack(side="left")

        self.protocol("WM_DELETE_WINDOW", lambda: self._finish("cancel"))
        self.bind("<Escape>", lambda _e: self._finish("cancel"))
        self.enable_btn.focus_set()

    def _finish(self, choice: str) -> None:
        if self._decided:
            return
        self._decided = True
        try:
            self.grab_release()
        except tk.TclError:
            pass
        try:
            self.destroy()
        except tk.TclError:
            pass
        self._on_decision(choice)


class _KeyboardApprovalDialog(tk.Toplevel):
    """Keyboard-only modal for NeuroShell security approvals (never populated by voice)."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        prompt: str,
        preview_text: str,
        on_submit: Callable[[str], None],
    ) -> None:
        super().__init__(parent)
        self.title("Security Approval Required — Keyboard Input Only")
        self.configure(bg="#0f172a")
        self.minsize(540, 320)
        self.transient(parent)
        self.grab_set()

        self._on_submit = on_submit
        self._submitted = False

        container = tk.Frame(self, bg="#0f172a", padx=18, pady=16)
        container.pack(fill="both", expand=True)

        tk.Label(
            container,
            text="Awaiting Security Approval (Keyboard Entry Only)",
            font=("Segoe UI", 12, "bold"),
            fg="#fbbf24",
            bg="#0f172a",
            anchor="w",
        ).pack(fill="x", pady=(0, 4))

        tk.Label(
            container,
            text=(
                "Spoken words cannot satisfy security confirmations. "
                "Review the action preview and type the exact confirmation on your keyboard."
            ),
            font=("Segoe UI", 9),
            fg="#cbd5e1",
            bg="#0f172a",
            anchor="w",
            wraplength=560,
            justify="left",
        ).pack(fill="x", pady=(0, 10))

        safe_preview = _redact_multiline(preview_text, max_chars=8_000)
        if safe_preview.strip():
            tk.Label(
                container,
                text="Action Preview:",
                font=("Segoe UI", 9, "bold"),
                fg="#94a3b8",
                bg="#0f172a",
                anchor="w",
            ).pack(fill="x")
            preview_box = scrolledtext.ScrolledText(
                container,
                height=8,
                bg="#1e293b",
                fg="#e2e8f0",
                insertbackground="#e2e8f0",
                font=("Consolas", 9),
                wrap="word",
                relief="flat",
                padx=8,
                pady=6,
            )
            preview_box.insert("1.0", safe_preview)
            preview_box.configure(state="disabled")
            preview_box.pack(fill="both", expand=True, pady=(4, 10))

        safe_prompt = _redact_multiline(prompt, max_chars=2_000) or "Type confirmation token:"
        if not safe_preview.strip() and "\n" in safe_prompt:
            lines = [ln for ln in safe_prompt.split("\n") if ln.strip()]
            if len(lines) > 1:
                extra_preview = "\n".join(lines[:-1])
                safe_prompt = lines[-1]
                tk.Label(
                    container,
                    text="Action Preview:",
                    font=("Segoe UI", 9, "bold"),
                    fg="#94a3b8",
                    bg="#0f172a",
                    anchor="w",
                ).pack(fill="x")
                preview_box = scrolledtext.ScrolledText(
                    container,
                    height=8,
                    bg="#1e293b",
                    fg="#e2e8f0",
                    insertbackground="#e2e8f0",
                    font=("Consolas", 9),
                    wrap="word",
                    relief="flat",
                    padx=8,
                    pady=6,
                )
                preview_box.insert("1.0", extra_preview)
                preview_box.configure(state="disabled")
                preview_box.pack(fill="both", expand=True, pady=(4, 10))

        tk.Label(
            container,
            text=safe_prompt,
            font=("Segoe UI", 10, "bold"),
            fg="#f8fafc",
            bg="#0f172a",
            anchor="w",
            wraplength=560,
            justify="left",
        ).pack(fill="x", pady=(0, 6))

        self.entry_var = tk.StringVar()
        self.entry = tk.Entry(
            container,
            textvariable=self.entry_var,
            bg="#1e293b",
            fg="#f8fafc",
            insertbackground="#f8fafc",
            font=("Consolas", 10),
            relief="flat",
        )
        self.entry.pack(fill="x", ipady=6, pady=(0, 12))
        self.entry.bind("<Return>", lambda _e: self.submit())

        btn_row = tk.Frame(container, bg="#0f172a")
        btn_row.pack(fill="x")

        self.submit_btn = tk.Button(
            btn_row,
            text="Submit Typed Approval",
            command=self.submit,
            bg="#d97706",
            fg="#ffffff",
            activebackground="#b45309",
            activeforeground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=6,
            relief="flat",
            cursor="hand2",
        )
        self.submit_btn.pack(side="left", padx=(0, 10))

        self.cancel_btn = tk.Button(
            btn_row,
            text="Cancel",
            command=self.cancel,
            bg="#334155",
            fg="#f8fafc",
            activebackground="#475569",
            activeforeground="#ffffff",
            font=("Segoe UI", 10),
            padx=12,
            pady=6,
            relief="flat",
            cursor="hand2",
        )
        self.cancel_btn.pack(side="left")

        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.bind("<Escape>", lambda _e: self.cancel())
        self.entry.focus_set()

    def submit(self) -> None:
        self._finish(self.entry_var.get())

    def cancel(self) -> None:
        self._finish("")

    def _finish(self, value: str) -> None:
        if self._submitted:
            return
        self._submitted = True
        try:
            self.grab_release()
        except tk.TclError:
            pass
        try:
            self.destroy()
        except tk.TclError:
            pass
        self._on_submit(value)


class VoicePanelApp:
    """Companion Tkinter Voice Panel managing non-blocking one-click voice turns."""

    def __init__(
        self,
        root: tk.Tk | tk.Toplevel,
        controller: Any,
        *,
        dispatch_fn: Callable[[str, str, Callable[[str], str]], str] | None = None,
        on_close: Callable[[], None] | None = None,
        connectivity_probe_fn: Callable[[], bool] | None = None,
        auto_start_probe: bool = True,
    ) -> None:
        self.root = root
        self.controller = controller
        self._raw_dispatch_fn = dispatch_fn
        self._on_close = on_close
        self._connectivity_probe_fn = connectivity_probe_fn or _default_connectivity_probe

        self._ui_queue: queue.Queue[tuple[Any, ...]] = queue.Queue()
        self._closed = False
        self._turn_active = False
        self._preflight_active = False
        self._cached_online: bool | None = None
        self._probe_in_flight = False
        self._listening_started_at: float | None = None
        self._current_ui_state = VoiceUIState.IDLE
        self._cloud_indicator_active = False

        self._stop_event: threading.Event | None = None
        self._cancel_event: threading.Event | None = None
        self._preflight_cancel_event: threading.Event | None = None
        self._active_probe_token: object | None = None
        self._worker_thread: threading.Thread | None = None
        self._active_approval_dialog: _KeyboardApprovalDialog | None = None
        self._active_privacy_dialog: _CloudPrivacyDialog | None = None
        self._approval_cancel_cb: Callable[[], None] | None = None

        cfg = self._safe_get_config()
        self.mode_var = tk.StringVar(value=self._normalize_mode(getattr(cfg, "stt_mode", "auto")))
        initial_lang = str(getattr(cfg, "language", "auto") or "auto").strip()
        self.language_var = tk.StringVar(
            value=initial_lang if initial_lang in _LANGUAGE_OPTIONS else "auto"
        )
        self.disable_cloud_var = tk.BooleanVar(
            value=not bool(getattr(cfg, "cloud_stt_enabled", True))
        )
        self.model_badge_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value=VoiceUIState.IDLE.value)
        self.status_detail_var = tk.StringVar(value="Ready for one-click voice input.")
        self.next_provider_var = tk.StringVar(value="Next recording: checking...")
        self.cloud_rx_var = tk.StringVar(value="○ Gemini Cloud: Not receiving")
        self.timer_var = tk.StringVar(value="00:00.0")
        self.rms_var = tk.DoubleVar(value=0.0)
        self.notification_var = tk.StringVar(value="")
        self.transcript_meta_var = tk.StringVar(value="No recording yet.")

        self._configure_window()
        self._build_ui()
        self._apply_ui_state(VoiceUIState.IDLE, "Ready for one-click voice input.")
        self.refresh_status(probe_network=False)

        self._poll_after_id: str | None = self.root.after(50, self._poll_queue)
        if auto_start_probe:
            self._start_background_probe()

    @property
    def current_ui_state(self) -> VoiceUIState:
        return self._current_ui_state

    @property
    def cloud_indicator_active(self) -> bool:
        return self._cloud_indicator_active

    @staticmethod
    def _normalize_mode(raw: Any) -> str:
        val = str(raw.value if isinstance(raw, STTMode) else raw or "auto").strip().casefold()
        return val if val in {"auto", "cloud", "local"} else "auto"

    def _safe_get_config(self) -> Any:
        return getattr(self.controller, "config", None)

    def _safe_get_diagnostics(self) -> dict[str, Any]:
        getter = getattr(self.controller, "get_voice_diagnostics", None)
        if callable(getter):
            try:
                res = getter()
                if isinstance(res, dict):
                    return res
            except Exception:
                pass
        return {}

    def _safe_get_next_provider(
        self,
        *,
        probe_network: bool = False,
        cached_online: bool | None = None,
    ) -> ProviderSelection:
        getter = getattr(self.controller, "get_next_provider", None)
        if callable(getter):
            sel = getter(probe_network=probe_network, cached_online=cached_online)
            if isinstance(sel, ProviderSelection):
                return sel

        cfg = self._safe_get_config()
        mode_str = self._normalize_mode(getattr(cfg, "stt_mode", "auto"))
        mode = STTMode(mode_str)
        cloud_enabled = bool(getattr(cfg, "cloud_stt_enabled", True))
        if mode == STTMode.LOCAL or (mode == STTMode.AUTO and (not cloud_enabled or cached_online is False)):
            return ProviderSelection(
                mode=mode,
                provider_id="local:faster_whisper",
                display_name="Faster-Whisper Local (small, CPU INT8)",
                is_cloud=False,
                ready=True,
                fallback_active=(mode == STTMode.AUTO),
            )
        return ProviderSelection(
            mode=mode,
            provider_id="cloud:gemini_stt",
            display_name=f"Gemini Cloud ({get_cloud_model()})",
            is_cloud=True,
            ready=cloud_enabled,
        )

    def _configure_window(self) -> None:
        self.root.title("NeuroShell Voice Panel")
        self.root.configure(bg="#0f172a")
        try:
            self.root.minsize(720, 620)
            self.root.geometry("820x700")
        except tk.TclError:
            pass
        self.root.protocol("WM_DELETE_WINDOW", self.shutdown)

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Voice.Horizontal.TProgressbar",
            troughcolor="#1e293b",
            background="#10b981",
            bordercolor="#334155",
            lightcolor="#10b981",
            darkcolor="#10b981",
        )

    def _build_ui(self) -> None:
        root_frame = tk.Frame(self.root, bg="#0f172a", padx=16, pady=14)
        root_frame.pack(fill="both", expand=True)

        # 1. Top Mode Bar
        mode_card = tk.Frame(root_frame, bg="#1e293b", padx=12, pady=10)
        mode_card.pack(fill="x", pady=(0, 10))

        top_row = tk.Frame(mode_card, bg="#1e293b")
        top_row.pack(fill="x")

        tk.Label(
            top_row,
            text="STT Mode:",
            font=("Segoe UI", 10, "bold"),
            fg="#cbd5e1",
            bg="#1e293b",
        ).pack(side="left", padx=(0, 8))

        self._mode_buttons: dict[str, tk.Radiobutton] = {}
        for mode_val, label in _MODE_LABELS:
            rb = tk.Radiobutton(
                top_row,
                text=label,
                value=mode_val,
                variable=self.mode_var,
                command=lambda m=mode_val: self.on_mode_change(m),
                indicatoron=False,
                selectcolor="#2563eb",
                bg="#334155",
                fg="#f8fafc",
                activebackground="#1d4ed8",
                activeforeground="#ffffff",
                font=("Segoe UI", 9, "bold"),
                padx=12,
                pady=4,
                bd=0,
                relief="flat",
                cursor="hand2",
            )
            rb.pack(side="left", padx=(0, 4))
            self._mode_buttons[mode_val] = rb

        self.disable_cloud_chk = tk.Checkbutton(
            top_row,
            text="Disable cloud recognition",
            variable=self.disable_cloud_var,
            command=self.on_disable_cloud_toggle,
            bg="#1e293b",
            fg="#f8fafc",
            selectcolor="#334155",
            activebackground="#1e293b",
            activeforeground="#f8fafc",
            font=("Segoe UI", 9),
            cursor="hand2",
        )
        self.disable_cloud_chk.pack(side="left", padx=(14, 0))

        tk.Label(
            top_row,
            text="Lang:",
            font=("Segoe UI", 9),
            fg="#cbd5e1",
            bg="#1e293b",
        ).pack(side="left", padx=(14, 4))

        self.language_menu = tk.OptionMenu(
            top_row,
            self.language_var,
            *_LANGUAGE_OPTIONS,
            command=self.on_language_change,
        )
        self.language_menu.configure(
            bg="#334155",
            fg="#f8fafc",
            activebackground="#475569",
            activeforeground="#ffffff",
            font=("Segoe UI", 9),
            highlightthickness=0,
            bd=0,
            relief="flat",
            width=4,
            cursor="hand2",
        )
        self.language_menu["menu"].configure(bg="#1e293b", fg="#f8fafc", font=("Segoe UI", 9))
        self.language_menu.pack(side="left")

        self.refresh_btn = tk.Button(
            top_row,
            text="Refresh",
            command=lambda: self.refresh_status(probe_network=True),
            bg="#334155",
            fg="#e2e8f0",
            activebackground="#475569",
            activeforeground="#ffffff",
            font=("Segoe UI", 9),
            padx=10,
            pady=3,
            relief="flat",
            cursor="hand2",
        )
        self.refresh_btn.pack(side="right")

        tk.Label(
            mode_card,
            textvariable=self.model_badge_var,
            font=("Consolas", 9),
            fg="#94a3b8",
            bg="#1e293b",
            anchor="w",
        ).pack(fill="x", pady=(6, 0))

        # 2. Status & Provider Strip
        status_card = tk.Frame(root_frame, bg="#1e293b", padx=12, pady=10)
        status_card.pack(fill="x", pady=(0, 10))

        strip_top = tk.Frame(status_card, bg="#1e293b")
        strip_top.pack(fill="x")

        self.state_badge = tk.Label(
            strip_top,
            textvariable=self.status_var,
            font=("Segoe UI", 10, "bold"),
            bg="#334155",
            fg="#e2e8f0",
            padx=10,
            pady=3,
        )
        self.state_badge.pack(side="left")

        self.cloud_rx_badge = tk.Label(
            strip_top,
            textvariable=self.cloud_rx_var,
            font=("Segoe UI", 9, "bold"),
            bg="#0f172a",
            fg="#64748b",
            padx=10,
            pady=3,
        )
        self.cloud_rx_badge.pack(side="right")

        tk.Label(
            status_card,
            textvariable=self.next_provider_var,
            font=("Segoe UI", 9),
            fg="#cbd5e1",
            bg="#1e293b",
            anchor="w",
        ).pack(fill="x", pady=(6, 2))

        tk.Label(
            status_card,
            textvariable=self.status_detail_var,
            font=("Segoe UI", 9),
            fg="#94a3b8",
            bg="#1e293b",
            anchor="w",
        ).pack(fill="x")

        # 3. Notification Banner (hidden until populated)
        self.notification_frame = tk.Frame(root_frame, bg="#1e3a8a", padx=10, pady=6)
        self.notification_label = tk.Label(
            self.notification_frame,
            textvariable=self.notification_var,
            font=("Segoe UI", 9),
            fg="#eff6ff",
            bg="#1e3a8a",
            anchor="w",
            justify="left",
            wraplength=680,
        )
        self.notification_label.pack(side="left", fill="x", expand=True)
        tk.Button(
            self.notification_frame,
            text="Dismiss",
            command=self._clear_notification,
            bg="#1d4ed8",
            fg="#ffffff",
            font=("Segoe UI", 8),
            padx=6,
            pady=2,
            relief="flat",
            cursor="hand2",
        ).pack(side="right", padx=(8, 0))

        # 4. Center One-Click Controls
        center_card = tk.Frame(root_frame, bg="#1e293b", padx=14, pady=12)
        self._center_card = center_card
        center_card.pack(fill="x", pady=(0, 10))

        mic_row = tk.Frame(center_card, bg="#1e293b")
        mic_row.pack(fill="x")

        self.mic_canvas = tk.Canvas(
            mic_row,
            width=84,
            height=84,
            bg="#1e293b",
            highlightthickness=0,
            cursor="hand2",
        )
        self.mic_canvas.pack(side="left", padx=(0, 16))
        self.mic_canvas.bind("<Button-1>", lambda _e: self.on_mic_click())
        self._draw_mic_icon("#475569", "#e2e8f0")

        ctrl_col = tk.Frame(mic_row, bg="#1e293b")
        ctrl_col.pack(side="left", fill="both", expand=True)

        btn_bar = tk.Frame(ctrl_col, bg="#1e293b")
        btn_bar.pack(fill="x", pady=(4, 8))

        self.speak_button = tk.Button(
            btn_bar,
            text="Click to Speak",
            command=self.on_mic_click,
            bg="#059669",
            fg="#ffffff",
            activebackground="#047857",
            activeforeground="#ffffff",
            font=("Segoe UI", 11, "bold"),
            padx=18,
            pady=8,
            relief="flat",
            cursor="hand2",
        )
        self.speak_button.pack(side="left", padx=(0, 10))

        self.cancel_button = tk.Button(
            btn_bar,
            text="Cancel",
            command=self.on_cancel_click,
            bg="#475569",
            fg="#e2e8f0",
            activebackground="#dc2626",
            activeforeground="#ffffff",
            font=("Segoe UI", 10),
            padx=14,
            pady=8,
            relief="flat",
            state="disabled",
            cursor="hand2",
        )
        self.cancel_button.pack(side="left")

        tk.Label(
            btn_bar,
            textvariable=self.timer_var,
            font=("Consolas", 13, "bold"),
            fg="#f8fafc",
            bg="#1e293b",
        ).pack(side="right", padx=(10, 0))

        meter_row = tk.Frame(ctrl_col, bg="#1e293b")
        meter_row.pack(fill="x")
        tk.Label(
            meter_row,
            text="Level:",
            font=("Segoe UI", 9),
            fg="#94a3b8",
            bg="#1e293b",
        ).pack(side="left", padx=(0, 8))
        self.rms_bar = ttk.Progressbar(
            meter_row,
            variable=self.rms_var,
            maximum=100.0,
            mode="determinate",
            style="Voice.Horizontal.TProgressbar",
        )
        self.rms_bar.pack(side="left", fill="x", expand=True)

        # 5. Read-only Transcript & NeuroShell Output
        io_frame = tk.Frame(root_frame, bg="#0f172a")
        io_frame.pack(fill="both", expand=True)

        trans_header = tk.Frame(io_frame, bg="#0f172a")
        trans_header.pack(fill="x")
        tk.Label(
            trans_header,
            text="Recognized Transcript (Read-Only)",
            font=("Segoe UI", 10, "bold"),
            fg="#cbd5e1",
            bg="#0f172a",
        ).pack(side="left")
        tk.Label(
            trans_header,
            textvariable=self.transcript_meta_var,
            font=("Segoe UI", 9),
            fg="#94a3b8",
            bg="#0f172a",
        ).pack(side="right")

        self.transcript_text = scrolledtext.ScrolledText(
            io_frame,
            height=4,
            bg="#1e293b",
            fg="#f8fafc",
            font=("Segoe UI", 10),
            wrap="word",
            relief="flat",
            padx=10,
            pady=8,
            state="disabled",
        )
        self.transcript_text.pack(fill="x", pady=(4, 10))

        tk.Label(
            io_frame,
            text="NeuroShell Output (Read-Only • Zero TTS)",
            font=("Segoe UI", 10, "bold"),
            fg="#cbd5e1",
            bg="#0f172a",
            anchor="w",
        ).pack(fill="x")

        self.output_text = scrolledtext.ScrolledText(
            io_frame,
            height=10,
            bg="#020617",
            fg="#e2e8f0",
            font=("Consolas", 10),
            wrap="word",
            relief="flat",
            padx=10,
            pady=8,
            state="disabled",
        )
        self.output_text.pack(fill="both", expand=True, pady=(4, 0))

    def _draw_mic_icon(self, ring_color: str, glyph_color: str) -> None:
        c = self.mic_canvas
        c.delete("all")
        # Outer ring
        c.create_oval(6, 6, 78, 78, outline=ring_color, width=3, fill="#0f172a")
        # Microphone capsule
        c.create_oval(33, 18, 51, 34, fill=glyph_color, outline=glyph_color)
        c.create_rectangle(33, 26, 51, 43, fill=glyph_color, outline=glyph_color)
        c.create_oval(33, 35, 51, 51, fill=glyph_color, outline=glyph_color)
        # Subtle capsule grill lines
        c.create_line(36, 28, 48, 28, fill="#0f172a", width=1.5)
        c.create_line(36, 33, 48, 33, fill="#0f172a", width=1.5)
        c.create_line(36, 38, 48, 38, fill="#0f172a", width=1.5)
        # Cradle arc, stem, and stand base
        c.create_arc(
            26,
            27,
            58,
            57,
            start=180,
            extent=180,
            style="arc",
            outline=glyph_color,
            width=3,
        )
        c.create_line(42, 57, 42, 66, fill=glyph_color, width=3)
        c.create_line(32, 66, 52, 66, fill=glyph_color, width=3)

    def _set_readonly_text(self, widget: scrolledtext.ScrolledText, text: str) -> None:
        safe = _redact_multiline(text)
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        if safe:
            widget.insert("1.0", safe)
        widget.configure(state="disabled")

    def _show_notification(self, message: str, *, level: str = "info") -> None:
        safe = sanitize_voice_text(message, max_chars=360)
        if not safe:
            return
        bg = "#1e3a8a" if level == "info" else ("#78350f" if level == "warn" else "#7f1d1d")
        fg = "#eff6ff" if level == "info" else ("#fef3c7" if level == "warn" else "#fee2e2")
        self.notification_var.set(safe)
        self.notification_frame.configure(bg=bg)
        self.notification_label.configure(bg=bg, fg=fg)
        if not self.notification_frame.winfo_ismapped():
            self.notification_frame.pack(
                fill="x",
                pady=(0, 10),
                before=self._center_card,
            )

    def _clear_notification(self) -> None:
        self.notification_var.set("")
        if self.notification_frame.winfo_ismapped():
            self.notification_frame.pack_forget()

    def _set_cloud_indicator(self, active: bool) -> None:
        self._cloud_indicator_active = bool(active)
        if active:
            self.cloud_rx_var.set("● Gemini Cloud: RECEIVING AUDIO")
            self.cloud_rx_badge.configure(bg="#1d4ed8", fg="#ffffff")
        else:
            self.cloud_rx_var.set("○ Gemini Cloud: Not receiving")
            self.cloud_rx_badge.configure(bg="#0f172a", fg="#64748b")

    def _apply_ui_state(self, state: VoiceUIState, detail: str = "") -> None:
        self._current_ui_state = state
        self.status_var.set(state.value)
        if detail:
            self.status_detail_var.set(sanitize_voice_text(detail, max_chars=240))

        bg, fg = _STATE_COLORS.get(state, ("#334155", "#e2e8f0"))
        self.state_badge.configure(bg=bg, fg=fg)

        if state == VoiceUIState.LISTENING:
            if self._listening_started_at is None:
                self._listening_started_at = time.monotonic()
            self._draw_mic_icon("#10b981", "#ecfdf5")
            self._set_cloud_indicator(False)
            self.speak_button.configure(
                text="Stop & Transcribe",
                bg="#0284c7",
                activebackground="#0369a1",
                state="normal",
            )
            self.cancel_button.configure(state="normal", bg="#b91c1c")
        elif state == VoiceUIState.TRANSCRIBING_CLOUD:
            self._listening_started_at = None
            self._draw_mic_icon("#3b82f6", "#dbeafe")
            self._set_cloud_indicator(True)
            self.speak_button.configure(text="Transcribing...", state="disabled", bg="#334155")
            self.cancel_button.configure(state="normal", bg="#b91c1c")
        elif state == VoiceUIState.TRANSCRIBING_LOCAL:
            self._listening_started_at = None
            self._draw_mic_icon("#8b5cf6", "#ede9fe")
            self._set_cloud_indicator(False)
            self.speak_button.configure(text="Transcribing...", state="disabled", bg="#334155")
            self.cancel_button.configure(state="normal", bg="#b91c1c")
        elif state == VoiceUIState.PROCESSING_COMMAND:
            self._listening_started_at = None
            self._draw_mic_icon("#0ea5e9", "#e0f2fe")
            self._set_cloud_indicator(False)
            self.speak_button.configure(text="Processing...", state="disabled", bg="#334155")
            self.cancel_button.configure(state="normal", bg="#b91c1c")
        elif state == VoiceUIState.AWAITING_APPROVAL:
            self._listening_started_at = None
            self._draw_mic_icon("#f59e0b", "#fef3c7")
            self._set_cloud_indicator(False)
            self.speak_button.configure(text="Awaiting Approval", state="disabled", bg="#334155")
            self.cancel_button.configure(state="normal", bg="#b91c1c")
        elif state == VoiceUIState.COMPLETED:
            self._listening_started_at = None
            self._draw_mic_icon("#22c55e", "#f0fdf4")
            self._set_cloud_indicator(False)
            self.speak_button.configure(
                text="Click to Speak",
                bg="#059669",
                activebackground="#047857",
                state="normal",
            )
            self.cancel_button.configure(state="disabled", bg="#475569")
            self.rms_var.set(0.0)
        elif state == VoiceUIState.ERROR:
            self._listening_started_at = None
            self._draw_mic_icon("#ef4444", "#fee2e2")
            self._set_cloud_indicator(False)
            self.speak_button.configure(
                text="Click to Speak",
                bg="#059669",
                activebackground="#047857",
                state="normal",
            )
            self.cancel_button.configure(state="disabled", bg="#475569")
            self.rms_var.set(0.0)
        else:  # IDLE
            self._listening_started_at = None
            self._draw_mic_icon("#475569", "#e2e8f0")
            self._set_cloud_indicator(False)
            self.speak_button.configure(
                text="Click to Speak",
                bg="#059669",
                activebackground="#047857",
                state="normal",
            )
            self.cancel_button.configure(state="disabled", bg="#475569")
            self.rms_var.set(0.0)

        self._set_controls_locked(self._turn_active or self._preflight_active)

    def _set_controls_locked(self, locked: bool) -> None:
        state = "disabled" if locked else "normal"
        for rb in self._mode_buttons.values():
            rb.configure(state=state)
        self.disable_cloud_chk.configure(state=state)
        self.language_menu.configure(state=state)
        self.refresh_btn.configure(state=state)

    def _start_background_probe(self) -> None:
        if self._closed or self._probe_in_flight:
            return
        self._probe_in_flight = True
        probe_token = object()
        self._active_probe_token = probe_token

        def _probe_worker() -> None:
            online = False
            try:
                online = bool(self._connectivity_probe_fn())
            except Exception:
                online = False
            if not self._closed:
                self._ui_queue.put(("probe_result", probe_token, online))

        threading.Thread(
            target=_probe_worker,
            name="voice-panel-net-probe",
            daemon=True,
        ).start()

    def refresh_status(self, *, probe_network: bool = False) -> None:
        """Refresh mode selector, model storage badge, and next-recording provider (non-blocking)."""
        cfg = self._safe_get_config()
        if cfg is not None:
            self.mode_var.set(self._normalize_mode(getattr(cfg, "stt_mode", "auto")))
            self.disable_cloud_var.set(not bool(getattr(cfg, "cloud_stt_enabled", True)))
            cfg_lang = str(getattr(cfg, "language", "auto") or "auto").strip()
            self.language_var.set(cfg_lang if cfg_lang in _LANGUAGE_OPTIONS else cfg_lang)

        selection = self._safe_get_next_provider(
            probe_network=False,
            cached_online=self._cached_online,
        )
        prefix = "Next recording"
        if selection.ready:
            note = f" ({selection.reason})" if selection.fallback_active and selection.reason else ""
            self.next_provider_var.set(f"{prefix}: {selection.display_name}{note}")
        else:
            self.next_provider_var.set(
                f"{prefix}: Unavailable — {selection.reason or selection.display_name}"
            )

        diag = self._safe_get_diagnostics()
        fw_diag = diag.get("faster_whisper_local") if isinstance(diag, dict) else None
        if isinstance(fw_diag, dict):
            model_name = str(fw_diag.get("model_name") or "small")
            quant = str(fw_diag.get("quantization") or "int8").upper()
            path_str = str(fw_diag.get("configured_model_path") or get_voice_local_model_path())
            size_str = str(fw_diag.get("model_storage_human") or "0 B")
            fw_state = "ready" if fw_diag.get("ready") else "not ready"
            self.model_badge_var.set(
                f"Local Model: {model_name} (CPU {quant}) • {path_str} ({size_str} • {fw_state})"
            )
        else:
            path_str = str(getattr(cfg, "local_stt_model_path", "") or get_voice_local_model_path())
            self.model_badge_var.set(f"Local Model: small (CPU INT8) • {path_str}")

        if probe_network:
            self._start_background_probe()

    def on_language_change(self, language: str | None = None) -> None:
        if self._turn_active or self._preflight_active:
            return
        target = str(language if language is not None else self.language_var.get()).strip().casefold()
        if target not in _LANGUAGE_OPTIONS:
            self._show_notification(
                f"Unsupported quick language '{target}'. Choose one of: auto, en, hi, bn.",
                level="error",
            )
            return
        self.language_var.set(target)
        try:
            self.controller.update_config("language", target, initiated_by_user=True)
        except Exception as exc:
            self._show_notification(f"Could not update language: {exc}", level="error")
            return
        self._show_notification(f"Speech recognition language set to '{target}'.", level="info")
        self.refresh_status(probe_network=False)

    def on_mode_change(self, mode: str | None = None) -> None:
        if self._turn_active or self._preflight_active:
            return
        target = self._normalize_mode(mode if mode is not None else self.mode_var.get())
        self.mode_var.set(target)
        try:
            setter = getattr(self.controller, "set_stt_mode", None)
            if callable(setter):
                setter(target, initiated_by_user=True)
            else:
                self.controller.update_config("stt_mode", target, initiated_by_user=True)
        except Exception as exc:
            self._apply_ui_state(VoiceUIState.ERROR, str(exc))
            self._show_notification(f"Could not change mode: {exc}", level="error")
            return

        if target == STTMode.CLOUD.value and self.disable_cloud_var.get():
            self._show_notification(
                "Mode set to CLOUD, but cloud recognition is currently disabled in settings.",
                level="warn",
            )
        else:
            self._show_notification(f"Voice STT mode switched to {target.upper()}.", level="info")
        self.refresh_status(probe_network=(target != STTMode.LOCAL.value))

    def on_disable_cloud_toggle(self) -> None:
        if self._turn_active or self._preflight_active:
            return
        disable_cloud = bool(self.disable_cloud_var.get())
        enable_cloud = not disable_cloud
        try:
            setter = getattr(self.controller, "set_cloud_stt_enabled", None)
            if callable(setter):
                setter(enable_cloud, initiated_by_user=True)
            else:
                self.controller.update_config("cloud_stt_enabled", enable_cloud, initiated_by_user=True)
                if not enable_cloud:
                    self.controller.update_config("allow_cloud_audio", False, initiated_by_user=True)
        except Exception as exc:
            self._show_notification(f"Failed to update cloud setting: {exc}", level="error")
            return

        if disable_cloud:
            self._show_notification(
                "Cloud recognition disabled — audio will never be sent to Google Gemini.",
                level="warn",
            )
        else:
            self._show_notification("Cloud recognition enabled.", level="info")
        self.refresh_status(probe_network=enable_cloud)

    def on_mic_click(self) -> None:
        if self._closed or self._preflight_active:
            return
        if self._turn_active:
            if self._current_ui_state == VoiceUIState.LISTENING and self._stop_event is not None:
                self._stop_event.set()
                self.speak_button.configure(text="Finalizing...", state="disabled")
            return

        cfg = self._safe_get_config()
        mode_str = self._normalize_mode(getattr(cfg, "stt_mode", "auto"))
        cloud_enabled = bool(getattr(cfg, "cloud_stt_enabled", True))

        # In AUTO mode with cloud enabled, probe connectivity on a background thread
        # so stale _cached_online never causes a mismatch with run_one_click_turn().
        if mode_str == STTMode.AUTO.value and cloud_enabled:
            self._start_auto_preflight()
            return

        selection = self._safe_get_next_provider(
            probe_network=False,
            cached_online=self._cached_online,
        )
        self._continue_mic_click_after_preflight(selection)

    def _start_auto_preflight(self) -> None:
        self._preflight_active = True
        preflight_cancel = threading.Event()
        self._preflight_cancel_event = preflight_cancel
        self._set_controls_locked(True)
        self.speak_button.configure(text="Checking...", state="disabled", bg="#334155")
        self.cancel_button.configure(state="normal", bg="#b91c1c")
        self.status_detail_var.set("Checking network connectivity for AUTO mode...")

        def _preflight_worker() -> None:
            sel: ProviderSelection | None = None
            err = ""
            try:
                sel = self._safe_get_next_provider(probe_network=True)
            except Exception as exc:
                err = str(exc)
            if not self._closed and not preflight_cancel.is_set():
                self._ui_queue.put(("preflight_done", preflight_cancel, sel, err))

        threading.Thread(
            target=_preflight_worker,
            name="voice-panel-preflight",
            daemon=True,
        ).start()

    def _continue_mic_click_after_preflight(self, selection: ProviderSelection) -> None:
        self._preflight_active = False
        self._preflight_cancel_event = None
        cfg = self._safe_get_config()
        cloud_enabled = bool(getattr(cfg, "cloud_stt_enabled", True))

        if selection.mode == STTMode.AUTO and cloud_enabled:
            if selection.is_cloud:
                self._cached_online = True
            elif "offline" in (selection.reason or "").casefold():
                self._cached_online = False
            self.refresh_status(probe_network=False)

        # Fail clearly before privacy disclosure if selected provider is not ready.
        if not selection.ready:
            msg = selection.reason or f"Selected provider '{selection.display_name}' is not ready."
            self._apply_ui_state(VoiceUIState.ERROR, msg)
            self._show_notification(msg, level="error")
            return

        if (
            selection.is_cloud
            and cloud_enabled
            and not bool(getattr(cfg, "cloud_privacy_acknowledged", False))
        ):
            self._apply_ui_state(VoiceUIState.IDLE, "Awaiting cloud privacy disclosure.")
            self._open_privacy_dialog(selection)
            return

        self._begin_recording_with_selection(selection)

    def _open_privacy_dialog(self, selection: ProviderSelection) -> None:
        if self._active_privacy_dialog is not None:
            return

        def _handle_decision(choice: str) -> None:
            self._active_privacy_dialog = None
            if self._closed or choice == "cancel":
                self._apply_ui_state(VoiceUIState.IDLE, "Cloud disclosure dismissed.")
                return
            if choice == "enable":
                try:
                    ack_fn = getattr(self.controller, "acknowledge_cloud_privacy", None)
                    if callable(ack_fn):
                        ack_fn(initiated_by_user=True)
                    else:
                        self.controller.update_config(
                            "cloud_privacy_acknowledged", True, initiated_by_user=True
                        )
                    en_fn = getattr(self.controller, "set_cloud_stt_enabled", None)
                    if callable(en_fn):
                        en_fn(True, initiated_by_user=True)
                    else:
                        self.controller.update_config("cloud_stt_enabled", True, initiated_by_user=True)
                    self.disable_cloud_var.set(False)
                except Exception as exc:
                    self._apply_ui_state(VoiceUIState.ERROR, str(exc))
                    self._show_notification(f"Could not save cloud preference: {exc}", level="error")
                    return
                updated_sel = self._safe_get_next_provider(
                    probe_network=False,
                    cached_online=self._cached_online,
                )
                self._begin_recording_with_selection(updated_sel)
                return

            if choice == "local":
                try:
                    en_fn = getattr(self.controller, "set_cloud_stt_enabled", None)
                    if callable(en_fn):
                        en_fn(False, initiated_by_user=True)
                    else:
                        self.controller.update_config("cloud_stt_enabled", False, initiated_by_user=True)
                        self.controller.update_config("allow_cloud_audio", False, initiated_by_user=True)
                    self.disable_cloud_var.set(True)
                except Exception as exc:
                    self._apply_ui_state(VoiceUIState.ERROR, str(exc))
                    self._show_notification(f"Could not disable cloud recognition: {exc}", level="error")
                    return

                self.refresh_status(probe_network=False)
                updated_sel = self._safe_get_next_provider(
                    probe_network=False,
                    cached_online=self._cached_online,
                )
                if updated_sel.mode == STTMode.CLOUD:
                    self._apply_ui_state(VoiceUIState.IDLE, "Cloud recognition disabled.")
                    self._show_notification(
                        "Cloud recognition disabled. Switch to AUTO or LOCAL to use Faster-Whisper Local.",
                        level="warn",
                    )
                    return

                if updated_sel.ready:
                    self._show_notification(
                        "Cloud recognition disabled — proceeding with Faster-Whisper Local.",
                        level="info",
                    )
                    self._begin_recording_with_selection(updated_sel)
                else:
                    err = updated_sel.reason or "Faster-Whisper Local model is unavailable."
                    self._apply_ui_state(VoiceUIState.ERROR, err)
                    self._show_notification(err, level="error")

        self._active_privacy_dialog = _CloudPrivacyDialog(
            self.root,
            model_name=get_cloud_model(),
            on_decision=_handle_decision,
        )

    def _begin_recording_with_selection(self, selection: ProviderSelection) -> None:
        if not selection.ready:
            err = selection.reason or f"Selected provider '{selection.display_name}' is not ready."
            self._apply_ui_state(VoiceUIState.ERROR, err)
            self._show_notification(err, level="error")
            return

        recording_id = f"ui-{uuid.uuid4().hex[:12]}"
        cloud_auth = None
        if selection.is_cloud:
            try:
                auth_fn = getattr(self.controller, "begin_ui_recording_authorization", None)
                if callable(auth_fn):
                    cloud_auth = auth_fn(
                        recording_id,
                        selection.provider_id,
                        initiated_by_user=True,
                    )
            except Exception as exc:
                self._apply_ui_state(VoiceUIState.ERROR, str(exc))
                self._show_notification(f"Cloud authorization failed: {exc}", level="error")
                return

        self._turn_active = True
        self._stop_event = threading.Event()
        self._cancel_event = threading.Event()
        self.timer_var.set("00:00.0")
        self.rms_var.set(0.0)
        self._apply_ui_state(VoiceUIState.LISTENING, "Listening... speak naturally or click Stop & Transcribe.")

        stop_ev = self._stop_event
        cancel_ev = self._cancel_event
        resolved_dispatch = _resolve_dispatch_fn(self._raw_dispatch_fn)

        def _ui_state_cb(state: VoiceUIState, detail: str = "") -> None:
            if not self._closed:
                self._ui_queue.put(("ui_state", cancel_ev, state, detail))

        def _progress_cb(elapsed_s: float, rms: float) -> None:
            if not self._closed:
                self._ui_queue.put(("progress", cancel_ev, float(elapsed_s), float(rms)))

        def _notify_cb(msg: str) -> None:
            if not self._closed:
                self._ui_queue.put(("notify", cancel_ev, str(msg)))

        pending_previews: list[str] = []

        def _preview_cb(chunk: str) -> None:
            if chunk:
                pending_previews.append(chunk)

        def _dispatch_wrapper(text: str, intent: str, input_fn: Callable[[str], str]) -> str:
            return resolved_dispatch(text, intent, input_fn, _preview_cb)

        def _worker_input_fn(prompt: str) -> str:
            if self._closed or cancel_ev.is_set():
                return ""
            done_ev = threading.Event()
            holder: dict[str, str] = {"value": ""}
            preview_text = "".join(pending_previews)
            pending_previews.clear()
            self._ui_queue.put(("approval_request", cancel_ev, prompt, preview_text, holder, done_ev))
            while not done_ev.wait(timeout=0.05):
                if self._closed or cancel_ev.is_set():
                    return ""
            return holder["value"]

        def _turn_worker() -> None:
            try:
                outcome = self.controller.run_one_click_turn(
                    stop_event=stop_ev,
                    cancel_event=cancel_ev,
                    recording_id=recording_id,
                    cloud_auth=cloud_auth,
                    ui_state_cb=_ui_state_cb,
                    progress_cb=_progress_cb,
                    notify_cb=_notify_cb,
                    input_fn=_worker_input_fn,
                    dispatch_fn=_dispatch_wrapper,
                    initiated_by_user=True,
                )
                if not self._closed:
                    self._ui_queue.put(("turn_finished", cancel_ev, outcome))
            except Exception as exc:
                if not self._closed:
                    self._ui_queue.put(("worker_error", cancel_ev, str(exc)))

        self._worker_thread = threading.Thread(
            target=_turn_worker,
            name=f"voice-turn-{recording_id}",
            daemon=True,
        )
        self._worker_thread.start()

    def on_cancel_click(self) -> None:
        if self._preflight_cancel_event is not None:
            self._preflight_cancel_event.set()
        if self._preflight_active and not self._turn_active:
            self._preflight_active = False
            self._preflight_cancel_event = None
            if not self._closed:
                self._apply_ui_state(VoiceUIState.IDLE, "Recording cancelled.")
                self._show_notification("Cancelled before recording started.", level="info")
            return
        if self._cancel_event is not None:
            self._cancel_event.set()
        if self._stop_event is not None:
            self._stop_event.set()
        if self._active_approval_dialog is not None:
            try:
                self._active_approval_dialog.cancel()
            except Exception:
                pass
        if self._approval_cancel_cb is not None:
            try:
                self._approval_cancel_cb()
            except Exception:
                pass
        interrupt_fn = getattr(self.controller, "interrupt", None)
        if callable(interrupt_fn):
            try:
                interrupt_fn()
            except Exception:
                pass

    def _open_approval_modal(
        self,
        prompt: str,
        preview_text: str,
        holder: dict[str, str],
        done_ev: threading.Event,
    ) -> None:
        self._apply_ui_state(
            VoiceUIState.AWAITING_APPROVAL,
            "Keyboard approval required before executing sensitive action.",
        )

        def _finish(val: str) -> None:
            self._active_approval_dialog = None
            self._approval_cancel_cb = None
            holder["value"] = val
            done_ev.set()

        self._approval_cancel_cb = lambda: _finish("")
        self._active_approval_dialog = _KeyboardApprovalDialog(
            self.root,
            prompt=prompt,
            preview_text=preview_text,
            on_submit=_finish,
        )

    def _handle_turn_finished(self, outcome: VoiceCommandOutcome) -> None:
        self._turn_active = False
        self._stop_event = None
        self._cancel_event = None
        self._set_cloud_indicator(False)

        tr = getattr(outcome, "transcription", None)
        if tr is not None:
            text_to_show = tr.cleaned_text or tr.raw_text
            self._set_readonly_text(self.transcript_text, text_to_show)
            lang = tr.detected_language or tr.language or "auto"
            fb = " • fallback" if getattr(tr, "fallback_used", False) else ""
            self.transcript_meta_var.set(f"{tr.provider_id} • lang={lang}{fb}")
            if getattr(tr, "fallback_used", False) and getattr(tr, "fallback_reason", ""):
                self._show_notification(tr.fallback_reason, level="warn")

        if outcome.cancelled:
            self._apply_ui_state(VoiceUIState.IDLE, "Recording cancelled — audio discarded.")
            self._show_notification("Recording cancelled — buffer discarded without processing.", level="info")
        elif outcome.ok:
            if outcome.intent == "voice_mode_switch":
                cfg = self._safe_get_config()
                if cfg is not None:
                    self.mode_var.set(self._normalize_mode(getattr(cfg, "stt_mode", "auto")))
                self._show_notification(outcome.response_text or "Voice STT mode updated.", level="info")
                self._set_readonly_text(self.output_text, outcome.response_text)
                self._apply_ui_state(VoiceUIState.COMPLETED, "Voice mode updated for subsequent recordings.")
            else:
                self._set_readonly_text(self.output_text, outcome.response_text)
                self._apply_ui_state(
                    VoiceUIState.COMPLETED,
                    f"Completed ({outcome.intent or 'command'}).",
                )
        else:
            err = outcome.error or "Voice command failed."
            self._set_readonly_text(self.output_text, err)
            self._apply_ui_state(VoiceUIState.ERROR, err)
            self._show_notification(err, level="error")

        self.refresh_status(probe_network=False)

    def process_pending_events(self) -> None:
        """Drain queued worker events on the Tk main thread (also useful in tests)."""
        latest_progress: tuple[float, float] | None = None
        while True:
            try:
                item = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            kind = item[0]
            if kind == "progress":
                turn_token = item[1]
                if turn_token is not self._cancel_event:
                    continue
                latest_progress = (float(item[2]), float(item[3]))
                continue
            if kind == "probe_result":
                probe_token, online = item[1], item[2]
                if probe_token is not self._active_probe_token:
                    continue
                self._probe_in_flight = False
                self._active_probe_token = None
                self._cached_online = bool(online)
                if not self._turn_active and not self._preflight_active:
                    self.refresh_status(probe_network=False)
            elif kind == "preflight_done":
                preflight_cancel, sel, err = item[1], item[2], item[3]
                if preflight_cancel is not self._preflight_cancel_event:
                    continue
                if self._closed or preflight_cancel.is_set():
                    if self._preflight_active:
                        self._preflight_active = False
                        self._preflight_cancel_event = None
                        self._apply_ui_state(VoiceUIState.IDLE, "Recording cancelled.")
                    continue
                if err or sel is None:
                    self._preflight_active = False
                    self._preflight_cancel_event = None
                    msg = err or "Unable to resolve STT provider."
                    self._apply_ui_state(VoiceUIState.ERROR, msg)
                    self._show_notification(msg, level="error")
                    continue
                self._continue_mic_click_after_preflight(sel)
            elif kind == "ui_state":
                turn_token = item[1]
                if turn_token is not self._cancel_event:
                    continue
                self._apply_ui_state(item[2], item[3])
            elif kind == "notify":
                turn_token = item[1]
                if turn_token is not self._cancel_event:
                    continue
                self._show_notification(item[2], level="info")
            elif kind == "approval_request":
                turn_token, prompt, preview_text, holder, done_ev = (
                    item[1],
                    item[2],
                    item[3],
                    item[4],
                    item[5],
                )
                if turn_token is not self._cancel_event or turn_token.is_set():
                    done_ev.set()
                    continue
                self._open_approval_modal(prompt, preview_text, holder, done_ev)
            elif kind == "turn_finished":
                turn_token = item[1]
                if turn_token is not self._cancel_event:
                    continue
                self._handle_turn_finished(item[2])
            elif kind == "worker_error":
                turn_token = item[1]
                if turn_token is not self._cancel_event:
                    continue
                self._turn_active = False
                self._stop_event = None
                self._cancel_event = None
                self._apply_ui_state(VoiceUIState.ERROR, item[2])
                self._show_notification(item[2], level="error")
                self.refresh_status(probe_network=False)

        if latest_progress is not None:
            elapsed_s, rms = latest_progress
            self.timer_var.set(_format_elapsed(elapsed_s))
            clamped_rms = max(0.0, min(1.0, rms))
            self.rms_var.set(clamped_rms * 100.0)
        elif self._current_ui_state == VoiceUIState.LISTENING and self._listening_started_at is not None:
            self.timer_var.set(_format_elapsed(time.monotonic() - self._listening_started_at))

    def _poll_queue(self) -> None:
        if self._closed:
            return
        self.process_pending_events()
        try:
            self._poll_after_id = self.root.after(50, self._poll_queue)
        except tk.TclError:
            self._poll_after_id = None

    def shutdown(self) -> None:
        """Cancel any active turn/dialogs, stop controller session, and close window cleanly."""
        if self._closed:
            return
        self._closed = True
        if self._poll_after_id is not None:
            try:
                self.root.after_cancel(self._poll_after_id)
            except tk.TclError:
                pass
            self._poll_after_id = None

        self.on_cancel_click()
        if self._active_privacy_dialog is not None:
            try:
                self._active_privacy_dialog.destroy()
            except tk.TclError:
                pass
            self._active_privacy_dialog = None

        stop_fn = getattr(self.controller, "stop_session", None)
        if callable(stop_fn):
            try:
                stop_fn()
            except Exception:
                pass

        if self._on_close is not None:
            try:
                self._on_close()
            except Exception:
                pass

        try:
            self.root.destroy()
        except tk.TclError:
            pass


def launch_voice_panel(
    controller: Any | None = None,
    dispatch_fn: Callable[[str, str, Callable[[str], str]], str] | None = None,
) -> int:
    """Launch the standalone Tkinter Companion Voice Panel and return exit code."""
    owned_controller = controller is None
    ctrl = create_standalone_controller() if owned_controller else controller
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Unable to launch NeuroShell Voice Panel (Tkinter display error): {exc}", file=sys.stderr)
        if owned_controller and callable(getattr(ctrl, "stop_session", None)):
            try:
                ctrl.stop_session()
            except Exception:
                pass
        return 1

    app = VoicePanelApp(root, ctrl, dispatch_fn=dispatch_fn)
    try:
        root.mainloop()
    finally:
        app.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(launch_voice_panel())

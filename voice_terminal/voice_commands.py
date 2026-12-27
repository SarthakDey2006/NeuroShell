"""Decoupled CLI subcommand handler for Phase 9 Voice Terminal (zero main.py import)."""

from __future__ import annotations

import shlex
import threading
from pathlib import Path
from typing import Any, Callable

from voice_terminal.conversation import DispatchFn
from voice_terminal.models import (
    ConsentScope,
    InteractionMode,
    VoiceError,
    sanitize_voice_text,
)
from voice_terminal.voice_controller import VoiceController


def _safe_print(console_print: Callable[..., None] | None, text: str) -> None:
    if console_print is not None:
        console_print(text)
    else:
        print(text)


def _make_approve_fn(
    input_fn: Callable[[str], str],
    console_print: Callable[..., None] | None,
) -> Callable[[str, str], bool]:
    def _approve(required_token: str, disclosure: str) -> bool:
        _safe_print(console_print, disclosure)
        reply = input_fn(f"Type '{required_token}' to confirm (or anything else to cancel): ").strip()
        return reply == required_token

    return _approve


def _print_help(console_print: Callable[..., None] | None) -> None:
    _safe_print(
        console_print,
        "\n".join(
            [
                "Voice Terminal commands:",
                "  voice help                               Show this help message",
                "  voice ui                                 Open the one-click desktop Voice Panel",
                "  voice mode [auto|cloud|local]            Show or set unified STT mode (AUTO | CLOUD | LOCAL)",
                "  voice prepare-local [model_dir]          Download/verify Faster-Whisper Small local model",
                "  voice status                             Show session state, devices, providers, and privacy",
                "  voice devices                            Discover input/output devices passively (no mic activation)",
                "  voice setup                              Run passive readiness & provider check",
                "  voice enable                             Enable voice mode (voice.enabled = true)",
                "  voice start [--mode push_to_talk|continuous]  Start voice session in READY state",
                "  voice stop                               Stop voice session and clear session consents",
                "  voice push-to-talk | voice ptt           Run one push-to-talk voice turn",
                "  voice continuous                         Run one bounded continuous VAD turn",
                "  voice listen                             Run one voice turn in current interaction mode",
                "  voice transcribe <wav_path> [--lang XX] [--cloud]  Transcribe a project WAV file",
                "  voice speak <text> [--cloud]             Speak text via TTS",
                "  voice providers                          Show STT/TTS provider availability and privacy notes",
                "  voice settings [set <k> <v> | reset]     View, update, or reset voice settings",
                "  voice privacy                            Show privacy & consent policy summary",
                "  voice history [limit]                    Show recent transcription history (no audio stored)",
                "  voice clear-history                      Clear voice transcription history (requires typed CLEAR)",
                "  voice disable                            Stop voice session and disable voice mode",
            ]
        ),
    )


def _parse_cli_tokens(args_text: str) -> list[str]:
    stripped = (args_text or "").strip()
    if not stripped:
        return []
    try:
        raw_tokens = shlex.split(stripped, posix=False)
    except ValueError:
        raw_tokens = stripped.split()
    tokens: list[str] = []
    for tok in raw_tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in {'"', "'"}:
            tok = tok[1:-1]
        tokens.append(tok)
    if tokens and tokens[0].casefold() == "voice":
        tokens = tokens[1:]
    return tokens


def _coerce_cli_setting(raw_val: str) -> Any:
    low = raw_val.strip().casefold()
    if low in {"true", "false"}:
        return low == "true"
    return raw_val


def handle_voice_cli(
    args_text: str,
    controller: VoiceController,
    *,
    input_fn: Callable[[str], str] | None = None,
    console_print: Callable[..., None] | None = None,
    dispatch_fn: DispatchFn | None = None,
    ui_dispatch_fn: DispatchFn | None = None,
    project_root: Path | None = None,
) -> bool:
    """Handle 'voice ...' CLI subcommands cleanly without importing main.py."""
    safe_input = input_fn if input_fn is not None else input
    root = project_root if project_root is not None else Path.cwd()
    tokens = _parse_cli_tokens(args_text)
    sub = tokens[0].casefold() if tokens else "help"
    rest = tokens[1:]

    try:
        if sub in {"help", "-h", "--help"}:
            _print_help(console_print)
            return True

        if sub == "ui":
            from voice_terminal.voice_panel import launch_voice_panel

            launch_voice_panel(
                controller=controller,
                dispatch_fn=ui_dispatch_fn or dispatch_fn,
            )
            return True

        if sub == "mode":
            if not rest:
                cfg = controller.config
                sel = controller.get_next_provider(probe_network=False)
                _safe_print(
                    console_print,
                    "\n".join(
                        [
                            f"Voice STT Mode: {cfg.stt_mode.upper()}",
                            f"Cloud Recognition Enabled: {cfg.cloud_stt_enabled}",
                            f"Next Recording Provider: {sel.display_name} ({sel.provider_id}, ready={sel.ready})",
                            f"Note: {sel.reason}" if sel.reason else "",
                        ]
                    ).strip(),
                )
                return True
            if len(rest) == 1:
                cfg = controller.set_stt_mode(rest[0], initiated_by_user=True)
                sel = controller.get_next_provider(probe_network=False)
                _safe_print(
                    console_print,
                    f"Voice STT mode set to {cfg.stt_mode.upper()} "
                    f"(next provider: {sel.display_name} [{sel.provider_id}], ready={sel.ready}).",
                )
                return True
            _safe_print(console_print, "Usage: voice mode [auto|cloud|local]")
            return False

        if sub == "prepare-local":
            if len(rest) > 1:
                _safe_print(console_print, "Usage: voice prepare-local [model_dir]")
                return False
            target = rest[0] if rest else None
            _safe_print(
                console_print,
                f"Preparing Faster-Whisper Small local model in '{target or controller.config.local_stt_model_path}'...",
            )
            res = controller.prepare_local_model(target_dir=target, initiated_by_user=True)
            _safe_print(
                console_print,
                f"Faster-Whisper Local: ok={res.get('ok')} | path={res.get('model_path')} | "
                f"storage={res.get('model_storage_human')} | {res.get('reason')}",
            )
            return bool(res.get("ok"))

        if sub == "status":
            st = controller.get_status()
            cfg = controller.config
            diag = controller.get_voice_diagnostics()
            fw = diag.get("faster_whisper_local", {})
            uni = diag.get("unified_voice", {})
            lines = [
                f"Voice Enabled: {st.enabled}",
                f"Session State: {st.state.value}",
                f"Mode: {st.mode.value}",
                f"STT Mode: {cfg.stt_mode.upper()}",
                f"Next Recording Provider: {uni.get('next_recording_display_name', st.stt_provider)} ({uni.get('next_recording_provider', st.stt_provider)})",
                f"Cloud Recognition Enabled: {cfg.cloud_stt_enabled}",
                f"Mic Active: {st.mic_active}",
                f"Speaking: {st.speaking}",
                f"Input Device: {st.active_input_device}",
                f"Output Device: {st.active_output_device}",
                f"STT Provider: {st.stt_provider}",
                f"Faster-Whisper Local: model={fw.get('model_name', 'small')}, ready={fw.get('ready', False)}, storage={fw.get('model_storage_human', '0 B')}, beam={fw.get('beam_size', cfg.stt_beam_size)}, vad={fw.get('vad_filter', cfg.stt_vad_filter)}, path={fw.get('configured_model_path', cfg.local_stt_model_path)}",
                f"TTS Provider: {st.tts_provider}",
                f"Language: {st.language}",
                f"Text-Only Fallback: {st.text_only_fallback}",
                f"Session Elapsed: {st.session_elapsed_seconds:.1f}s",
                f"Privacy: {st.privacy_summary}",
            ]
            _safe_print(console_print, "\n".join(lines))
            return True

        if sub == "devices":
            inputs, outputs = controller.list_devices()
            lines = ["Input devices (passive discovery; mic not activated):"]
            if not inputs:
                lines.append("  (none detected — text-only fallback active)")
            for d in inputs:
                mark = "*" if d.is_default else " "
                lines.append(f"  {mark} [{d.device_id}] {d.name} (backend={d.backend or 'os'}, rates={d.supported_sample_rates})")
            lines.append("Output devices:")
            if not outputs:
                lines.append("  (none detected)")
            for d in outputs:
                mark = "*" if d.is_default else " "
                lines.append(f"  {mark} [{d.device_id}] {d.name} (backend={d.backend or 'os'})")
            _safe_print(console_print, "\n".join(lines))
            return True

        if sub == "setup":
            report = controller.setup_check()
            fw = report.get("faster_whisper_local", {})
            gem = report.get("gemini_cloud_stt", {})
            uni = report.get("unified_voice", {})
            lines = [
                f"Voice Setup Check (platform={report['platform']}, enabled={report['enabled']}):",
                f"  STT Mode: {str(uni.get('stt_mode', controller.config.stt_mode)).upper()} (next={uni.get('next_recording_provider', 'none')})",
                f"  Input devices: {len(report['input_devices'])}",
                f"  Output devices: {len(report['output_devices'])}",
                f"  Gemini Cloud STT: readiness={gem.get('readiness', 'UNKNOWN')}, model={gem.get('configured_model', '')}, key_configured={gem.get('api_key_configured', False)}",
                f"  Faster-Whisper Local: model={fw.get('model_name', 'small')}, readiness={fw.get('readiness', 'UNKNOWN')}, storage={fw.get('model_storage_human', '0 B')}, path={fw.get('configured_model_path', '')} — {fw.get('reason', '')}",
                f"  Local STT (legacy): available={report['providers']['local_stt']['available']} — {report['providers']['local_stt']['reason']}",
                f"  Cloud STT: available={report['providers']['cloud_stt']['available']} — {report['providers']['cloud_stt']['reason']}",
                f"  Local TTS: available={report['providers']['local_tts']['available']} — {report['providers']['local_tts']['reason']}",
                f"  Cloud TTS: available={report['providers']['cloud_tts']['available']} — {report['providers']['cloud_tts']['reason']}",
                f"  Text-only fallback: {report['text_only_fallback']}"
                + (f" ({report['text_only_reason']})" if report["text_only_reason"] else ""),
            ]
            _safe_print(console_print, "\n".join(lines))
            return True

        if sub == "enable":
            cfg = controller.update_config("enabled", True, initiated_by_user=True)
            _safe_print(
                console_print,
                f"Voice mode enabled (mode={cfg.interaction_mode.value}). Run 'voice start' to begin a session.",
            )
            return True

        if sub == "start":
            mode: InteractionMode | None = None
            idx = 0
            while idx < len(rest):
                tok = rest[idx]
                if tok == "--mode" and idx + 1 < len(rest):
                    mode = InteractionMode(rest[idx + 1].strip().casefold())
                    idx += 2
                elif tok.casefold() in {"push_to_talk", "push-to-talk", "ptt"}:
                    mode = InteractionMode.PUSH_TO_TALK
                    idx += 1
                elif tok.casefold() == "continuous":
                    mode = InteractionMode.CONTINUOUS
                    idx += 1
                elif tok.casefold() in {"text_only", "text-only"}:
                    mode = InteractionMode.TEXT_ONLY
                    idx += 1
                else:
                    raise ValueError(f"Unknown option for 'voice start': '{tok}'.")
            st = controller.start_session(mode=mode, initiated_by_user=True, enable_if_user=True)
            _safe_print(
                console_print,
                f"Voice session ready (state={st.state.value}, mode={st.mode.value}, mic_active={st.mic_active}, "
                f"text_only_fallback={st.text_only_fallback}).",
            )
            return True

        if sub == "stop":
            controller.stop_session()
            _safe_print(console_print, "Voice session stopped; microphone closed and session consents cleared.")
            return True

        if sub in {"push-to-talk", "ptt", "continuous", "listen"}:
            cfg = controller.config
            if not cfg.enabled:
                _safe_print(
                    console_print,
                    "Voice mode is disabled (voice.enabled is False). Run 'voice start' or 'voice enable' first.",
                )
                return False

            target_mode = cfg.interaction_mode
            if sub in {"push-to-talk", "ptt"}:
                target_mode = InteractionMode.PUSH_TO_TALK
            elif sub == "continuous":
                target_mode = InteractionMode.CONTINUOUS

            if controller.session.state.value == "idle":
                controller.start_session(mode=target_mode, initiated_by_user=True, enable_if_user=False)
            elif target_mode != controller.session.mode:
                controller.update_config("interaction_mode", target_mode.value, initiated_by_user=True)

            if target_mode == InteractionMode.TEXT_ONLY:
                _safe_print(console_print, "Voice mode is set to text_only; microphone capture is skipped.")
                return True

            stop_or_release = threading.Event()
            cancel_ev = threading.Event()
            approve_fn = _make_approve_fn(safe_input, console_print)

            if target_mode == InteractionMode.CONTINUOUS:
                _safe_print(
                    console_print,
                    "[MIC ACTIVE] Listening (continuous VAD mode)... Press Enter to stop early.",
                )
                if input_fn is None:
                    waiter = threading.Thread(
                        target=lambda: (safe_input(""), stop_or_release.set()),
                        daemon=True,
                    )
                    waiter.start()
                outcome = controller.run_continuous_turn(
                    stop_event=stop_or_release,
                    cancel_event=cancel_ev,
                    approve_cloud_fn=approve_fn,
                    input_fn=safe_input,
                    dispatch_fn=dispatch_fn,
                    initiated_by_user=True,
                )
            else:
                _safe_print(
                    console_print,
                    "[MIC ACTIVE] Push-to-talk recording... Press Enter to stop recording.",
                )
                if input_fn is None:
                    waiter = threading.Thread(
                        target=lambda: (safe_input(""), stop_or_release.set()),
                        daemon=True,
                    )
                    waiter.start()
                else:
                    stop_or_release.set()
                outcome = controller.run_push_to_talk(
                    release_event=stop_or_release,
                    cancel_event=cancel_ev,
                    approve_cloud_fn=approve_fn,
                    input_fn=safe_input,
                    dispatch_fn=dispatch_fn,
                    initiated_by_user=True,
                )

            if outcome.ok:
                if outcome.response_text:
                    _safe_print(console_print, outcome.response_text)
                return True
            _safe_print(console_print, f"Voice turn did not execute: {outcome.error or 'cancelled'}")
            return False

        if sub == "transcribe":
            if not rest:
                _safe_print(console_print, "Usage: voice transcribe <wav_path> [--lang <code>] [--cloud]")
                return False
            wav_path = rest[0]
            lang: str | None = None
            allow_cloud = False
            idx = 1
            while idx < len(rest):
                if rest[idx] == "--lang" and idx + 1 < len(rest):
                    lang = rest[idx + 1]
                    idx += 2
                elif rest[idx] == "--cloud":
                    allow_cloud = True
                    idx += 1
                else:
                    raise ValueError(f"Unknown option for 'voice transcribe': '{rest[idx]}'.")

            res = controller.transcribe_wav_file(
                wav_path,
                allowed_root=root,
                allow_cloud=allow_cloud,
                approve_cloud_fn=_make_approve_fn(safe_input, console_print),
                language=lang,
                require_enabled=True,
            )
            if not res.ok:
                _safe_print(console_print, f"Transcription failed: {res.error}")
                return False
            conf_str = f"{res.confidence:.2f}" if res.confidence is not None else "n/a"
            _safe_print(
                console_print,
                f"Transcribed ({res.provider_id}, lang={res.detected_language or res.language}, "
                f"confidence={conf_str}, cloud={res.is_cloud}): {res.cleaned_text}",
            )
            return True

        if sub == "speak":
            if not rest:
                _safe_print(console_print, "Usage: voice speak <text>")
                return False
            allow_cloud = False
            text_parts: list[str] = []
            for tok in rest:
                if tok == "--cloud":
                    allow_cloud = True
                else:
                    text_parts.append(tok)
            text = " ".join(text_parts).strip()
            if not text:
                _safe_print(console_print, "Usage: voice speak <text>")
                return False
            res = controller.speak(
                text,
                allow_cloud=allow_cloud,
                approve_cloud_fn=_make_approve_fn(safe_input, console_print),
                require_enabled=True,
            )
            if not res.ok:
                _safe_print(console_print, f"Speech output failed: {res.error}")
                return False
            _safe_print(console_print, f"Spoken ({res.provider_id}, chars={res.spoken_chars}).")
            return True

        if sub == "providers":
            report = controller.setup_check()["providers"]
            lines = ["Voice Providers:"]
            for name, info in report.items():
                extra = (
                    f" [storage={info['model_storage_human']}]"
                    if "model_storage_human" in info
                    else ""
                )
                lines.append(
                    f"  - {name} ({info['provider_id']}): available={info['available']}{extra} | {info['reason']}"
                )
            _safe_print(console_print, "\n".join(lines))
            return True

        if sub == "settings":
            if not rest:
                cfg_dict = controller.config.export_safe_dict()
                lines = ["Voice Settings:"] + [f"  {k} = {v}" for k, v in sorted(cfg_dict.items())]
                _safe_print(console_print, "\n".join(lines))
                return True
            action = rest[0].casefold()
            if action == "reset":
                controller.reset_config(initiated_by_user=True)
                _safe_print(console_print, "Voice settings reset to secure defaults.")
                return True
            if action == "set" and len(rest) >= 3:
                key = rest[1]
                raw_val = " ".join(rest[2:])
                updated = controller.update_config(key, _coerce_cli_setting(raw_val), initiated_by_user=True)
                _safe_print(
                    console_print,
                    f"Updated {key} = {updated.export_safe_dict().get(key if key.startswith('voice.') else 'voice.' + key)}",
                )
                return True
            _safe_print(console_print, "Usage: voice settings [set <key> <value> | reset]")
            return False

        if sub == "privacy":
            cfg = controller.config
            summary = controller.consent_manager.summary()
            _safe_print(
                console_print,
                "\n".join(
                    [
                        "Voice Privacy & Consent Policy:",
                        "  - Local-first STT/TTS: missing local providers never auto-fallback to cloud.",
                        f"  - Raw audio persistence (voice.store_audio): {cfg.store_audio} (disabled by policy)",
                        f"  - Opt-in transcription memory (voice.store_transcriptions): {cfg.store_transcriptions}",
                        f"  - Explicit text confirmation required: {cfg.require_transcription_confirmation}",
                        f"  - Cloud audio allowed (CLI typed '{ConsentScope.CLOUD_STT_AUDIO.value}'): {cfg.allow_cloud_audio}",
                        f"  - Cloud recognition enabled (UI one-click / AUTO / CLOUD): {cfg.cloud_stt_enabled}",
                        f"  - Cloud privacy disclosure acknowledged: {cfg.cloud_privacy_acknowledged}",
                        f"  - Cloud text allowed (requires typed '{ConsentScope.CLOUD_TTS_TEXT.value}'): {cfg.allow_cloud_text}",
                        f"  - Session consents recorded: {summary}",
                    ]
                ),
            )
            return True

        if sub == "history":
            limit = 20
            if rest:
                limit = max(1, min(100, int(rest[0])))
            entries = controller.get_history(limit=limit)
            if not entries:
                _safe_print(console_print, "No voice transcription history recorded.")
                return True
            lines = [f"Recent Voice Transcriptions ({len(entries)}):"]
            for entry in entries:
                lines.append(
                    f"  [{entry.created_at}] ({entry.provider_id}, lang={entry.language}, "
                    f"confirmed={entry.confirmed}): {entry.cleaned_text}"
                )
            _safe_print(console_print, "\n".join(lines))
            return True

        if sub == "clear-history":
            reply = safe_input("Type 'CLEAR' to delete voice transcription history: ").strip()
            if reply != "CLEAR":
                _safe_print(console_print, "Voice history deletion cancelled.")
                return False
            count = controller.clear_history(authorized_by_user=True)
            _safe_print(console_print, f"Cleared {count} voice history entry/entries.")
            return True

        if sub == "disable":
            controller.disable(initiated_by_user=True)
            _safe_print(console_print, "Voice mode disabled; text-only NeuroShell operation remains active.")
            return True

        _safe_print(console_print, f"Unknown voice subcommand '{sanitize_voice_text(sub, max_chars=40)}'. Run 'voice help'.")
        return False
    except (VoiceError, ValueError) as exc:
        _safe_print(console_print, f"Voice error: {sanitize_voice_text(str(exc), max_chars=400)}")
        return False

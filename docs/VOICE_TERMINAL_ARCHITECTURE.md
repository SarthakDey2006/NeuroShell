# NeuroShell Voice Terminal & Dual-Provider STT Architecture

**Status:** Implemented (Phase 9 baseline 2026-12-21; Phase 10 hardening 2026-12-24; Dual-Provider STT & Companion Tkinter One-Click UI 2026-12-25; Faster-Whisper Small upgrade & tuning 2026-12-26)  
**Model:** Dual-provider speech-to-text (`Gemini Cloud` + local `Faster-Whisper Small` multilingual CPU INT8) with unified `AUTO | CLOUD | LOCAL` mode selection, quick language selector (`auto | en | hi | bn`), a lightweight companion Tkinter one-click desktop Voice Panel, explicit privacy controls, pure-stdlib Python 3.13 audio pipeline, and text-only fallback  
**Core Dependencies Added:** `0` (`requirements.txt` and `requirements-lock.txt` unchanged; SQLite `SCHEMA_VERSION = 6` preserved; optional local Faster-Whisper packages isolated in `requirements-voice-local.txt`)

---

## 1. Overview & Design Philosophy

The `voice_terminal/` subsystem layers both a CLI voice workflow and a one-click desktop Voice Panel cleanly on top of NeuroShell's existing intent detector, AI router, `ToolRegistry`, `AgentOrchestrator`, and security validation pipeline without altering core text-mode behavior or mandatory core dependencies.

1. **Text-Only by Default in CLI (`voice.enabled = False`):**  
   NeuroShell's terminal REPL starts in ordinary text mode with zero microphone activation, zero background capture threads, and zero audio hardware requirements. CLI voice mode requires explicit user activation (`voice start` or `voice enable`), while the companion Voice Panel (`neuroshell-voice.bat` / `--voice-ui` / `voice ui`) starts in `Idle` and records **only** on an explicit user click.
2. **Dual-Provider STT (`AUTO | CLOUD | LOCAL`) with Strict Fallback Rules:**  
   - **Legacy CLI `SpeechRecognizer.transcribe()`** remains local-first with zero automatic cloud fallback (preserving backward compatibility and typed `SEND AUDIO` consent).
   - **Unified Mode Routing (`SpeechRecognizer.transcribe_with_mode()`):** Supports `AUTO` (default), `CLOUD`, and `LOCAL`. In `AUTO`, Gemini Cloud (`gemini-3.5-flash-lite`) is preferred when online, configured, and enabled, and falls back to `FasterWhisperSTTProvider` (`Systran/faster-whisper-small` CPU INT8) **only** when offline or when a network connection drops during a request—never silently falling back on auth, quota, or config errors.
3. **Zero Unauthorized Runtime Dependencies or Auto-Downloads:**  
   `requirements.txt` (`google-genai==2.7.0`, `python-dotenv==1.2.2`, `rich==15.0.0`) and `requirements-lock.txt` remain untouched. Optional Python 3.13 Windows CPU INT8 packages for Faster-Whisper live in `requirements-voice-local.txt` (imported lazily via `importlib.import_module` so AST dependency scanning never flags them), and `Systran/faster-whisper-small` (`486,212,372` bytes / `463.7 MiB`) is downloaded into the shared external directory `C:\AI-Models\faster-whisper\small` only when the user explicitly runs `voice prepare-local` / `FasterWhisperSTTProvider.prepare_model()`.
4. **Voice Cannot Weaken Phases 1–10 Security:**  
   Transcriptions are treated as untrusted input, never authorize typed approval tokens (`DELETE`, `APPROVE`, `COMMIT`, `REVIEWED COMMIT`, `ROLLBACK`, `INSTALL PACKAGE`, `EXTRACT ARCHIVE`, `DOWNLOAD FILE`, `SEND`, `SEND AUDIO`, `SEND TEXT`, etc.), never manufacture click-scoped cloud authorizations, and never allow AI agents to activate the microphone or mutate privacy/history settings. One-click UI turns perform **zero TTS or audio playback**.

---

## 2. `voice_terminal/` Modular Package Structure & Responsibilities

The `voice_terminal/` package strictly separates platform hardware adapters, PCM/WAV processing, device discovery, capture, STT/TTS providers, session state, concurrency control, CLI commands, and privacy/permission policies:

| Module | Responsibility |
|---|---|
| `voice_terminal/__init__.py` | Public package exports across models, config, mode switching, privacy, permissions, audio, providers, platform adapters, session, controller, and CLI handler. |
| `voice_terminal/models.py` | Exception hierarchy (`VoiceError` base + 10 typed subclasses), enums (`InteractionMode`, `VoiceSessionState` [12 states], `AudioDeviceKind`, `ConsentScope`, `ProviderKind`, `STTMode`, `VoiceUIState` [8 states], `STTErrorKind`), frozen `VoiceLimits` (`MAX_BUFFER_HARD_CAP = 20 MiB`, `MAX_TTS_TEXT_HARD_CAP = 10,000`), core dataclasses (`AudioDeviceInfo`, `AudioBuffer`, `ProcessedAudio`, `ProviderInfo`, `ProviderSelection`, `CloudAudioAuthorization`, `TranscriptionResult` with `error_kind`/`fallback_used`/`fallback_reason`, `SpeechRequest`, `SpeechResult`, `ConsentRecord`, `VoiceHistoryEntry`, `VoiceCommandOutcome`, `VoiceStatusSnapshot`), and Unicode-safe sanitizers (`strip_unsafe_controls()`, `sanitize_voice_text()`). |
| `voice_terminal/config.py` | `VoiceConfig` validation (`store_audio=True` fail-closed rejection, `stt_mode` in `{"auto", "cloud", "local"}`, `local_stt_model_path` up to 512 chars & credential-path rejection, `cloud_stt_enabled`, `cloud_privacy_acknowledged`, BCP-47/ISO-639-1 language tag validation, secret-free `export_safe_dict()`) and `VoiceConfigStore` loading with precedence `core/config.py defaults < MemoryManager preferences (or _in_memory_cache) < NEUROSHELL_VOICE_* env vars` (`store_audio=False` enforced fail-closed at every stage). |
| `voice_terminal/mode_switch.py` | Pure deterministic `parse_voice_mode_switch()` mapping exact normalized spoken phrases (e.g., `"Use local recognition."`, `"Switch to offline mode."`, `"Use Gemini recognition."`, `"Switch back to automatic mode."`) to `STTMode` without matching incidental substrings inside unrelated commands. |
| `voice_terminal/privacy.py` | `ConsentManager` enforcing separate per-operation typed `SEND AUDIO` (CLI Cloud STT) and `SEND TEXT` (Cloud TTS) consent, non-forgable thread-safe single-use `CloudAudioAuthorization` minting/consumption (`mint_ui_audio_authorization()`, `consume_ui_audio_authorization()`), `build_audio_disclosure()`, `build_text_disclosure()`, and `redact_diagnostic_dict()`. |
| `voice_terminal/permissions.py` | `VoicePermissionGuard`, `TYPED_APPROVAL_TOKENS`, `is_voice_allowed_for_typed_approval()` (always `False`), `assert_voice_cannot_approve()`, `detect_policy_override_attempt()`, `validate_transcription_text()`, and `assert_user_initiated()`. |
| `voice_terminal/audio_devices.py` | `AudioDeviceManager`: passive device discovery (`discover_devices()`), explicit selection (`select_input_device()`, `select_output_device()`), disconnect refusal without silent switching (`resolve_active_input_device()`, `resolve_active_output_device()`), and default-device change alerts (`check_device_health()`). |
| `voice_terminal/audio_processing.py` | `AudioProcessor`: pure-stdlib Python 3.13 PCM16/WAV conversion (`pcm_to_wav()`, bounded-chunk `wav_to_pcm()`), mono 16 kHz resampling (`convert_to_mono_16khz_pcm16()`), normalized RMS / dBFS / peak metrics, energy speech detection (`is_speech_chunk()`), and `process_buffer()`. |
| `voice_terminal/audio_capture.py` | `AudioCapturer`: explicit-activation bounded microphone capture for push-to-talk (`capture_push_to_talk()`), continuous VAD (`capture_continuous_utterance()` with opt-in `no_speech_timeout` and `progress_cb`), and guaranteed cleanup (`shutdown()`). |
| `voice_terminal/providers/base.py` | Provider-independent `STTProvider` and `TTSProvider` `@runtime_checkable` protocols. |
| `voice_terminal/providers/faster_whisper_stt.py` | `FasterWhisperSTTProvider`: local `Systran/faster-whisper-small` multilingual CPU INT8 provider with lazy `importlib` imports, lazy model loading & reuse, tuned decoding (`beam_size=5`, `vad_filter=True` with fallback, `temperature=0.0`, `condition_on_previous_text=False`, optional `initial_prompt`), local-only audio preprocessing, external shared directory validation (`model.bin` + config/tokenizer/vocab), `prepare_model()` with `allow_patterns` and `.cache/huggingface/` cleanup, `diagnostics()` with byte measurement, and in-memory WAV transcription. |
| `voice_terminal/providers/local_stt.py` | `LocalSTTProvider`: legacy local STT supporting injected callbacks or already-installed `faster_whisper`, `vosk`, `whisper`, or `whisper-cli`/`whisper` with a pre-existing local model path. |
| `voice_terminal/providers/cloud_stt.py` | `CloudSTTProvider` & `classify_gemini_error()`: Gemini `google-genai` STT (`gemini-3.5-flash-lite` via `core.ai_engine._gemini_client()` and `get_cloud_model()`), raw exception chain classification (`NETWORK`, `AUTH`, `QUOTA`, `CONFIG`, `TIMEOUT`, `RESPONSE_INVALID`, `CANCELLED`), strict JSON parsing, 20 MiB cap, and secret redaction. |
| `voice_terminal/providers/local_tts.py` | `LocalTTSProvider`: supports injected callbacks, `pyttsx3`, or validated `piper`/`espeak-ng`/`espeak` via `shell=False` subprocesses (explicitly forbidding `powershell`/`cmd`/`bash`). |
| `voice_terminal/providers/cloud_tts.py` | `CloudTTSProvider`: optional TLS cloud TTS transport or injected `speak_fn` gated behind `SEND TEXT` consent with secret redaction on outbound text and errors. |
| `voice_terminal/speech_recognition.py` | `SpeechRecognizer` & `check_internet_connectivity()`: preserves legacy local-first `select_provider()`/`transcribe()`, adds `resolve_provider_for_mode()` and `transcribe_with_mode()` for `AUTO \| CLOUD \| LOCAL` routing, and `evaluate_uncertainty()` without ever inventing confidence scores. |
| `voice_terminal/speech_synthesis.py` | `SpeechSynthesizer`: thread-safe bounded `deque(maxlen=max_tts_queue_size)` queue, `SEND TEXT` consent enforcement, secret redaction, and immediate `stop()` outside lock. |
| `voice_terminal/transcription.py` | `TranscriptionManager`: preserves `raw_text` separately from `cleaned_text`, maintains bounded in-memory `VoiceHistoryEntry` ring buffer, and handles opt-in Phase 1 memory persistence (`store_transcriptions=True`) and authorized `clear_history()`. |
| `voice_terminal/conversation.py` | `VoiceConversationBridge`: prepares/confirms transcriptions, blocks spoken `"voice"` and `"exit"` intents, and routes confirmed text through `detect_intent()` and `dispatch_fn` using keyboard `input_fn` only. |
| `voice_terminal/voice_session.py` | `VoiceSession` and `VALID_TRANSITIONS` implementing the 12-state voice lifecycle, `mic_active` invariant, and `max_session_seconds` timeout enforcement. |
| `voice_terminal/voice_controller.py` | Thread-safe `VoiceController` facade coordinating all subsystems with lock-free blocking I/O, `run_one_click_turn()`, mode & cloud-toggle setters, `begin_ui_recording_authorization()`, `prepare_local_model()`, `get_voice_diagnostics()`, stateless `transcribe_wav_file()`, `speak()`, `interrupt()`, `stop_session()`, and `disable()`. |
| `voice_terminal/voice_commands.py` | Decoupled `handle_voice_cli()` parser/dispatcher for all `voice ...` CLI subcommands (`ui`, `mode`, `prepare-local`, `status`, `setup`, etc.) with zero `main.py` import. |
| `voice_terminal/voice_panel.py` | Lightweight Python stdlib `tkinter` Companion Voice Panel (`VoicePanelApp`, `_CloudPrivacyDialog`, `_KeyboardApprovalDialog`, `launch_voice_panel()`), launched via `neuroshell-voice.bat`, `main.py --voice-ui`, `python -m voice_terminal.voice_panel`, or `voice ui`. |
| `voice_terminal/platform_adapters/` | `base.py` (`AudioInputStream`, `AudioPlatformAdapter`, `UnsupportedAudioPlatformAdapter`), `windows.py` (`WindowsAudioAdapter`, `WindowsAudioInputStream`), `linux.py` (`LinuxAudioAdapter`, `LinuxAudioInputStream`), and `__init__.py` (`get_audio_platform_adapter()`). |

---

## 3. Interaction Modes

`InteractionMode` (`voice_terminal/models.py`) defines three explicit modes:

1. **Push-to-Talk (`push_to_talk` — Default):**  
   - The user explicitly activates voice mode (`voice start`) to reach `READY`, never starting microphone recording automatically on launch or `voice start`.
   - When triggered (`voice push-to-talk`, `voice ptt`, or `VoiceController.run_push_to_talk()`), `AudioCapturer.capture_push_to_talk()` records 100 ms chunks until `release_event` is set, `cancel_event` is set, `max_ptt_seconds` (`60.0s` default) elapses, or `max_audio_buffer_bytes` (`20 MiB`) is reached.
   - Audio is processed to mono 16 kHz PCM16, transcribed, confirmed via keyboard text (`require_transcription_confirmation=True` by default), routed to NeuroShell, and optionally spoken via TTS (`auto_speak_responses` or `speak_response=True`).
2. **Continuous Conversation (`continuous` — Optional, Never Auto-Enabled):**  
   - Requires explicit user selection (`voice start --mode continuous` or `voice continuous`) and emits an active mic indicator (`[MIC ACTIVE] Listening (continuous VAD mode)...`).
   - `AudioCapturer.capture_continuous_utterance()` performs energy-based Voice Activity Detection (`AudioProcessor.is_speech_chunk()` with default `speech_threshold = 0.015` normalized RMS) and ends capture cleanly once `silence_timeout_seconds` (`1.5s` default) elapses after speech onset, or immediately upon `stop_event`, `cancel_event`, `max_continuous_seconds` (`120.0s` default), or `max_audio_buffer_bytes` (`20 MiB`).
   - Stopping the session (`voice stop`, `interrupt()`, `disable()`, or CLI exit) immediately sets shutdown/cancel events, closes any open stream, and leaves zero background capture threads.
3. **Text-Only Fallback (`text_only`):**  
   - Whenever no microphone/output device exists, OS audio tools/APIs are missing, `UnsupportedAudioPlatformAdapter` is active, permissions fail, or `voice.interaction_mode == "text_only"` / `voice.enabled == False`, `VoiceController.get_status()` and `setup_check()` report `text_only_fallback=True` with the exact reason while keeping all NeuroShell text CLI features 100% functional.

---

## 4. Audio Device Discovery, Selection & Hot-Swap / Disconnect Handling

`AudioDeviceManager` (`voice_terminal/audio_devices.py`) manages devices with strict passive discovery and no-silent-switch guarantees:

- **Passive Discovery (`discover_devices()`):** Calls `adapter.list_input_devices()` and `adapter.list_output_devices()` using OS metadata APIs only (`waveInGetNumDevs`/`waveInGetDevCapsW` on Windows; `arecord -l`/`pactl`/`/proc/asound/cards` on Linux). It **never** opens an input stream or activates the microphone, and sanitizes all OS-supplied device names through `sanitize_voice_text(..., max_chars=200)`.
- **Explicit Selection (`select_input_device()` / `select_output_device()`):** Validates that the target `device_id` exists and has `available=True`, raising `VoiceDeviceError` otherwise.
- **No Silent Switching on Disconnect (`resolve_active_input_device()` / `resolve_active_output_device()`):**  
  - If `voice.input_device_id` or `voice.output_device_id` is explicitly configured and that device is missing or disconnected, `AudioDeviceManager` raises `VoiceDeviceError` instructing the user to select another device or clear the configured ID—it **never** silently switches to a different microphone or speaker.
  - When operating in OS-default mode (empty configured ID), `AudioDeviceManager` tracks `_last_default_input_id` and `_last_default_output_id` across calls and returns an explicit notice (`"OS default input device changed from '...' to '...'"`) whenever the system default changes.
  - `check_device_health(expected_device_id, kind)` provides explicit disconnect and default-device-change checks for callers.

---

## 5. Pure-Stdlib Python 3.13 Audio Processing & Enforced Limits

Because Python 3.13 removed the legacy `audioop` module, `AudioProcessor` (`voice_terminal/audio_processing.py`) is implemented purely with Python stdlib modules (`wave`, `array`, `io`, `math`, `sys`).

### 5.1 Processing Pipeline & OOM Protections
- **`pcm_to_wav()`:** Encodes validated 1–2 channel, 8/16-bit PCM (`8,000–48,000 Hz`, frame-aligned, `<= 20 MiB`) into standard RIFF/WAV bytes via `wave.open(..., "wb")`.
- **`wav_to_pcm()` (Spoofed Header OOM Protection):** Pre-checks `len(wav_bytes) <= max_bytes + 4096`, requires uncompressed `comptype == "NONE"`, `1..2` channels, `1..2` byte sample width, and `8,000..48,000 Hz` sample rate, then reads frames incrementally in `_WAV_READ_CHUNK_FRAMES = 16_384` chunks while counting total decoded bytes so a malicious WAV header declaring `nframes = 0xFFFFFFFF` cannot trigger unbounded memory allocation.
- **`convert_to_mono_16khz_pcm16()`:** Converts unsigned 8-bit PCM or signed 16-bit PCM (with big-endian `byteswap()` handling if needed) into `array('h')`, averages stereo channels to mono, resamples via bounded linear interpolation to `16,000 Hz`, and enforces `len(output) <= max_output_bytes` both before and after allocation.
- **Metrics & VAD (`compute_rms_normalized()`, `compute_rms_dbfs()`, `compute_peak()`, `is_speech_chunk()`):** Computes normalized RMS (`[0.0, 1.0]`), dBFS (`[-120.0, 0.0]`), peak amplitude, and energy speech detection (`rms >= 0.015` default). `process_buffer()` optionally trims leading/trailing silence on 20 ms (`640`-byte) frame boundaries and produces a `ProcessedAudio` record.

### 5.2 Enforced Audio, Session & TTS Limits (`VoiceLimits`)

| Limit Field | Default | Validated Bounds | Config Key (`voice.*`) |
|---|---|---|---|
| `sample_rate_hz` | `16,000` Hz | `8,000 .. 48,000` (int) | `voice.sample_rate_hz` |
| `channels` | `1` (mono) | `1 .. 2` (int) | `voice.channels` |
| `sample_width_bytes` | `2` (PCM16) | `2` (fixed 16-bit) | — |
| `max_ptt_seconds` | `60.0` s | `1.0 .. 120.0` (finite) | `voice.max_ptt_seconds` |
| `silence_timeout_seconds` | `1.5` s | `0.3 .. 10.0` (finite) | `voice.silence_timeout_seconds` |
| `max_continuous_seconds` | `120.0` s | `5.0 .. 300.0` (finite) | `voice.max_continuous_seconds` |
| `max_session_seconds` | `1,800.0` s (30 min) | `60.0 .. 7,200.0` (finite) | `voice.max_session_seconds` |
| `max_audio_buffer_bytes` | `20 MiB` (`20,971,520`) | `1 .. 20 MiB` (`MAX_BUFFER_HARD_CAP`) | `voice.max_audio_buffer_bytes` |
| `min_confidence_threshold` | `0.55` | `0.0 .. 1.0` (finite) | `voice.min_confidence` |
| `max_tts_text_chars` | `2,000` chars | `1 .. 10,000` (`MAX_TTS_TEXT_HARD_CAP`) | — |
| `max_tts_queue_size` | `10` items | `1 .. 50` (int) | — |
| `max_transcription_chars` | `8,000` chars | `1 .. 32,000` (int) | — |
| `max_history_entries` | `100` entries | `1 .. 1,000` (int) | — |
| `provider_timeout_seconds` | `30.0` s | `1.0 .. 300.0` (finite) | — |

All numeric limits reject booleans, `NaN`, and `inf` in `VoiceLimits.__post_init__()` and `VoiceConfig.validate()`, raising `VoiceConfigurationError`. `AudioBuffer.__post_init__()` additionally enforces frame alignment and `len(pcm_bytes) <= MAX_BUFFER_HARD_CAP`.

---

## 6. Platform Adapters (`voice_terminal/platform_adapters/`)

`get_audio_platform_adapter()` selects the runtime `AudioPlatformAdapter` implementation (`WindowsAudioAdapter`, `LinuxAudioAdapter`, or `UnsupportedAudioPlatformAdapter`):

### 6.1 `WindowsAudioAdapter` (`windows.py`, `platform_name = "windows-winmm"`)
- **Pure-Stdlib `ctypes` (`winmm.dll`):** Uses explicit `argtypes`/`restype` declarations for WinMM (`WAVEINCAPSW`, `WAVEOUTCAPSW`, `WAVEFORMATEX`, `WAVEHDR`), with injectable `winmm` test doubles.
- **Passive Discovery:** Enumerates `waveInGetNumDevs()` + `waveInGetDevCapsW()` and `waveOutGetNumDevs()` + `waveOutGetDevCapsW()`, decoding `dwFormats` into supported sample rates (`16,000`, `11,025`, `22,050`, `44,100`, `48,000`).
- **Capture (`WindowsAudioInputStream`):** Opens `waveInOpen` (`CALLBACK_NULL`), prepares `num_buffers = 4` `WAVEHDR` buffers, starts `waveInStart`, and polls `WHDR_DONE` on a daemon thread (`neuroshell-winmm-capture`) feeding a bounded `queue.Queue(maxsize=128)`. `close()` is idempotent and guarantees `waveInStop` -> `waveInReset` -> `waveInUnprepareHeader` -> `waveInClose`.
- **Playback (`play_wav_bytes()`):** Validates WAV format, opens `waveOutOpen`, pins audio bytes via `ctypes.create_string_buffer`, prepares and writes via `waveOutPrepareHeader`/`waveOutWrite`, and polls `WHDR_DONE` while respecting `cancel_event` and `stop_playback()`. Guarantees `waveOutReset` -> `waveOutUnprepareHeader` -> `waveOutClose` in `finally` so `SPEAKING` never exits early or leaks buffers.

### 6.2 `LinuxAudioAdapter` (`linux.py`, `platform_name = "linux-alsa-pulse"`)
- **Device ID Injection Prevention:** `validate_linux_device_id()` strictly enforces `^[A-Za-z0-9._:@,/=-]{1,128}$` and rejects NUL bytes, whitespace, shell metacharacters, and leading `-` (`VoiceDeviceError`).
- **Safe Executable Resolution & `shell=False`:** Uses `core.process_runner.resolve_safe_executable()` (blocking `cwd`/repo-local binaries and script wrappers) and `run_process(..., shell=False, timeout=5.0)` or `subprocess.Popen(..., shell=False, env=build_safe_subprocess_env(), start_new_session=True)` so `.env` secrets are stripped from child audio processes.
- **Passive Discovery:** Probes `arecord -l` / `aplay -l`, falls back to `pactl list short sources` / `sinks`, and falls back to `/proc/asound/cards`.
- **Capture & Playback:** Captures raw `S16_LE` PCM from `arecord` or `parecord` (`LinuxAudioInputStream`) and plays WAV bytes via `aplay` or `paplay` with fixed argument arrays, process termination/kill on cancel/close, and pipe cleanup in `finally`.

### 6.3 `UnsupportedAudioPlatformAdapter` (`base.py`)
- Returns `[]` for `list_input_devices()` and `list_output_devices()`, and raises `VoiceDeviceError` on `open_input_stream()` or `play_wav_bytes()`, enabling seamless text-only fallback on unsupported OSes (e.g., macOS or headless environments without adapters).

---

## 7. Dual-Provider STT, Unified Mode Routing & `< 1 GB` Storage Budget

### 7.1 Protocol Interfaces (`providers/base.py`)
- **`STTProvider`:** `transcribe(audio, *, language="auto", timeout_seconds=30.0, cancel_event=None) -> TranscriptionResult`, `supported_languages() -> tuple[str, ...]`, `is_available() -> bool`, `provider_info() -> ProviderInfo`.
- **`TTSProvider`:** `speak(request, *, cancel_event=None) -> SpeechResult`, `stop() -> None`, `supported_voices() -> tuple[str, ...]`, `is_available() -> bool`, `provider_info() -> ProviderInfo`.

### 7.2 Dual-Provider STT Implementations
- **`CloudSTTProvider` (`providers/cloud_stt.py`):**
  - Reuses NeuroShell's existing Gemini integration verbatim: `gemini-3.5-flash-lite` via `core.config.get_cloud_model()`, `core.ai_engine._gemini_client()`, `GEMINI_API_KEY`, `google-genai 2.7.0`, `client.models.generate_content()`, and Mono 16 kHz 16-bit PCM WAV.
  - Instructs the model to transcribe verbatim in the spoken language without translating to English, strips optional markdown code fences, parses JSON with `_reject_duplicate_keys`, enforces `MAX_BUFFER_HARD_CAP` (20 MiB) on both PCM and encoded WAV payloads, sets `confidence=None`, `is_cloud=True`, and redacts secrets.
  - **Raw Error Taxonomy (`classify_gemini_error()`):** Walks the raw exception chain (`__cause__` / `__context__`) **before** generic `ai_engine._provider_error()` wrapping so HTTP statuses and transport errors are classified accurately into `STTErrorKind`: `CANCELLED`, `AUTH` (`401`/`403`), `QUOTA` (`429`/`RESOURCE_EXHAUSTED`), `CONFIG` (`400`/`404`/missing config), `TIMEOUT`, `NETWORK` (`OSError`/`socket.gaierror`/`ConnectionError`/`httpx.NetworkError`/DNS/EOF), `RESPONSE_INVALID`, or `UNKNOWN`.
- **`FasterWhisperSTTProvider` (`providers/faster_whisper_stt.py`):**
  - Runs `Systran/faster-whisper-small` (multilingual `small`, **not** `small.en`) with `device="cpu"`, `compute_type="int8"`, `local_files_only=True` during inference, and `task="transcribe"` (never `"translate"`).
  - **Tuned Decoding & Local-Only Preprocessing:** Passes `beam_size=5` (validated 1–10), `temperature=0.0` (0.0–1.0), `condition_on_previous_text=False`, `vad_filter=True` with `vad_parameters={"min_silence_duration_ms": 500, "speech_pad_ms": 250}` (single-shot retry with `vad_filter=False` and warning log if VAD fails), optional `initial_prompt` (default empty, max 300 chars, secret-rejected), and never passes unsupported `multilingual` kwarg. Applies outer silence trimming (`trim_pad_frames=10`) and bounded noise-floor-gated peak normalization (`noise_floor_peak=0.015`, `target_peak=0.75`, `max_gain=6.0`) strictly inside `FasterWhisperSTTProvider` so Gemini Cloud STT audio remains untouched.
  - **Lazy Imports & Lazy Loading:** All optional packages (`faster_whisper`, `ctranslate2`, `huggingface_hub`) are imported via `importlib.import_module()` so `agent/dependency_agent.py` AST scanning never flags missing core dependencies. `WhisperModel` is loaded lazily under `_model_lock` only inside `transcribe()` or explicit `warm_up()`, reused across requests, and updated in place via `update_transcription_settings()`.
  - **Strict Directory Readiness:** `_inspect_model_dir()` rejects credential paths (`is_credential_path`) and requires `model.bin` (non-empty), `config.json`, `tokenizer.json`, and `vocabulary.txt` or `vocabulary.json` on disk—never reporting ready merely because `faster_whisper` is installed.
  - **In-Memory Audio & Honesty:** Encodes WAV bytes into `io.BytesIO(wav_bytes)` (zero temp audio files written to disk), honors `cancel_event` before and between segments, records `detected_language`, and leaves `confidence=None`.
- **`LocalSTTProvider` (`providers/local_stt.py`):** Retained for legacy local CLI/WAV workflows (`faster_whisper`, `vosk`, `whisper`, `whisper-cli`/`whisper`, or injected callbacks) with zero automatic cloud fallback.
- **`LocalTTSProvider` & `CloudTTSProvider`:** Retained for CLI `voice speak`; `CloudTTSProvider` defaults to `is_available() == False` (`NOT_CONFIGURED` stub) unless a TLS transport is supplied. One-click UI turns never invoke TTS.

### 7.3 External Shared Model Storage & `< 1 GB` Storage Budget
- **Optional Dependencies (`requirements-voice-local.txt`):** Pins Python 3.13 Windows (`win_amd64`) CPU INT8 packages (`faster-whisper>=1.1.0,<2`, `ctranslate2>=4.6.0,<5`, `av>=11,<17`, `onnxruntime>=1.20,<2`, `tokenizers>=0.20,<1`, `huggingface-hub>=0.23`) without CUDA, cuDNN, or system FFmpeg, keeping `requirements.txt` and `requirements-lock.txt` unchanged. Recommended install uses `pip install --no-cache-dir -r requirements-voice-local.txt`.
- **Shared External Path:** Weights are stored in `C:\AI-Models\faster-whisper\small` by default (configurable via `voice.local_stt_model_path` or `NEUROSHELL_VOICE_LOCAL_MODEL_PATH`), allowing cross-project reuse with zero per-repo duplication and zero automatic deletion.
- **Explicit Model Preparation (`prepare_model()` / `voice prepare-local`):** Downloads only the required inference files (`config.json`, `model.bin`, `tokenizer.json`, `vocabulary.txt`) from `Systran/faster-whisper-small` directly via `huggingface_hub.snapshot_download(..., local_dir=..., allow_patterns=...)` and removes `.cache/huggingface/` plus `.lock`/`.incomplete`/`.tmp` artifacts inside the target directory so only one clean copy exists on disk.
- **Measured Storage Budget Breakdown (`< 1,000,000,000` bytes):**
  - Unpacked optional Python dependencies in `.venv` (delta above `66,165,774` B baseline): `303,387,818` bytes (`303.39 MB`).
  - `Systran/faster-whisper-small` (`model.bin` `483,546,902` B + `config.json` `2,370` B + `tokenizer.json` `2,203,239` B + `vocabulary.txt` `459,861` B): `486,212,372` bytes (`486.21 MB`).
  - HF Hub metadata (`~/.cache/huggingface`): `104,066` bytes (`104.07 KB`).
  - **Measured total additional storage:** **`789,704,256` bytes (`789.70 MB`)**, leaving `210,295,744` bytes (`210.30 MB`) headroom below the 1 GB cap. `FasterWhisperSTTProvider.diagnostics()` reports `model_name: "small"`, `model_available`, `initialized`, `quantization`, `beam_size`, `vad_filter`, and live bytes on disk (`model_storage_bytes` / `model_storage_human`) without following symlinks or junctions.

### 7.4 Unified Mode Selection (`AUTO | CLOUD | LOCAL`) & Spoken Mode Switching
`SpeechRecognizer` (`voice_terminal/speech_recognition.py`) provides `resolve_provider_for_mode()` and `transcribe_with_mode()` alongside legacy `select_provider()` / `transcribe()`:

| Mode | Initial Selection | Fallback & Error Behavior |
|---|---|---|
| **`AUTO`** *(default)* | Gemini Cloud when `cloud_stt_enabled=True`, Gemini is configured, and `check_internet_connectivity()` (`generativelanguage.googleapis.com:443` TCP connect without HTTP/key transmission) succeeds; otherwise Faster-Whisper Local if ready | Auto-falls back to Faster-Whisper Local with a user notification (`fallback_used=True`) **only** when offline, missing `allow_cloud_audio` in CLI mode, or when a `NETWORK` error (or `TIMEOUT` with offline probe) occurs mid-request. **Never** falls back on `AUTH`, `QUOTA`, `CONFIG`, `RESPONSE_INVALID`, or `UNKNOWN`. |
| **`CLOUD`** | Gemini Cloud (`cloud:gemini_stt`) if `cloud_stt_enabled=True` and configured | **Never** falls back to Faster-Whisper; surfaces redacted Gemini error directly. |
| **`LOCAL`** | `FasterWhisperSTTProvider` (`local:faster_whisper`) | Requires no internet after `voice prepare-local`; **never** contacts or falls back to Gemini. |

**Spoken Mode-Switching (`voice_terminal/mode_switch.py`):** `parse_voice_mode_switch()` matches exact normalized phrases (e.g., `"Use local recognition."`, `"Switch to offline mode."`, `"Use Gemini recognition."`, `"Switch back to automatic mode."`) inside `VoiceController.run_one_click_turn()`. Switching updates **only** `voice.stt_mode` for subsequent recordings—never altering `cloud_stt_enabled`, `allow_cloud_audio`, `ToolRegistry`, or typed approvals. If `cloud_stt_enabled` is `False`, switching to `CLOUD` notifies the user that cloud recognition remains disabled.

### 7.5 Bounded TTS Queue & Interruption (`SpeechSynthesizer`)
- Enforces `SpeechRequest` bounds (`len(text) <= 2,000` default / `10,000` hard cap, no NUL bytes, finite `rate` in `0.5..2.0`, finite `volume` in `0.0..1.0`).
- Queues requests in a bounded `collections.deque(maxlen=limits.max_tts_queue_size)` (`10` default, max `50`), raising `TTSError` when full.
- Drains the queue **outside** `self._lock` so `SpeechSynthesizer.stop()` can immediately set `_stop_event`, clear pending items, and invoke `stop()` on active local/cloud providers without deadlocking.

---

## 8. Privacy, Consent & Security Architecture

| Security / Privacy Invariant | Implementation Mechanism |
|---|---|
| **Separate Per-Operation Cloud Consent (CLI vs. One-Click UI)** | **CLI paths (`ui_cloud_auth=None`):** `ConsentManager.require_cloud_audio_consent()` requires `allow_cloud_audio == True` + typed `"SEND AUDIO"`, and `require_cloud_text_consent()` requires `allow_cloud_text == True` + typed `"SEND TEXT"`. **One-click UI path:** Clicking the microphone when Gemini is selected mints a non-forgable, single-use `CloudAudioAuthorization` token registered in `_minted_ui_tokens` (scoped to `recording_id` and `provider_id`, rejecting replay or forged objects via `consume_ui_audio_authorization()`), gated by first-use privacy disclosure (`cloud_privacy_acknowledged`) and the **Disable cloud recognition** toggle (`cloud_stt_enabled=False` also sets `allow_cloud_audio=False`). |
| **Explicit Cloud Disclosures** | `build_audio_disclosure()` and `build_text_disclosure()` identify the exact receiving provider/model, direct HTTPS/TLS transmission, exact byte/duration or character payload, retention notice, and required confirmation token. |
| **Typed-Approval Isolation** | `VoicePermissionGuard.TYPED_APPROVAL_TOKENS` lists all NeuroShell keyboard tokens (`DELETE`, `APPROVE`, `COMMIT`, `REVIEWED COMMIT`, `ROLLBACK`, `INSTALL PACKAGE`, `EXTRACT ARCHIVE`, `DOWNLOAD FILE`, `SEND`, `CREATE`, `EXECUTE`, `CLEAR`, `LOCAL`, `SEND AUDIO`, `SEND TEXT`, `INIT GIT`, `APPLY PATCH`, `DELETE FILE`, `MODIFY STAGED FILE`, `MODIFY MANIFEST`, `RUN TESTS`). `is_voice_allowed_for_typed_approval()` always returns `False`; `assert_voice_cannot_approve()` always raises `VoicePermissionError`; `VoiceConversationBridge` always passes keyboard `input_fn` (never STT) downstream. |
| **Untrusted Transcription & Injection Defense** | `VoicePermissionGuard.validate_transcription_text()` rejects NUL bytes, strips ANSI/control/bidi chars via `sanitize_voice_text()`, flags policy-override/approval-bypass phrases (`detect_policy_override_attempt()`), and forces confirmation when flagged. `VoiceConversationBridge` blocks spoken `"voice"` and `"exit"` intents (`_BLOCKED_SPOKEN_INTENTS`). |
| **Uncertainty Confirmation** | `SpeechRecognizer.evaluate_uncertainty()` and `TranscriptionManager.process_result()` mark `uncertain=True` when `cleaned_text` is empty/garbled or `confidence is not None and confidence < min_confidence` (`0.55`). `VoiceConversationBridge.prepare_submission()` prompts the user to confirm, edit, or repeat when `require_transcription_confirmation=True`, `uncertain=True`, or a validation warning is present—never guessing missing paths or arguments. |
| **Zero Raw Audio Persistence** | `VoiceConfig.validate()` rejects `store_audio=True`, and `VoiceConfigStore.load()` forces `store_audio=False` fail-closed. `VoiceHistoryEntry` stores only metadata and sanitized text. Zero SQLite schema changes (`SCHEMA_VERSION = 6` preserved). |
| **Opt-In Phase 1 Memory Integration** | `TranscriptionManager.record_transcription()` writes to `MemoryManager` **only** when `config.store_transcriptions is True` AND `memory_manager.is_enabled()` is `True`, storing secret-redacted text under `provider="voice:<provider_id>"`. `clear_history()` requires `authorized_by_user=True` and deletes only `provider.startswith("voice:")` messages. |
| **Secret Redaction & Diagnostics** | Outbound cloud TTS text, `VoiceConfig.export_safe_dict()`, transcription text/errors, and `redact_diagnostic_dict()` run `agent.project_analyzer.redact_secrets()` and replace any binary audio payload keys/buffers with `<redacted_audio_bytes:N>`. |
| **User-Initiated Enforcement** | `VoicePermissionGuard.assert_user_initiated()` prevents AI agents from enabling voice, starting sessions, running capture, mutating privacy config, or clearing voice history. |

---

## 9. 12-State Voice Session Machine & Thread-Safe `VoiceController`

`VoiceSession` (`voice_terminal/voice_session.py`) enforces the 12-state lifecycle under `threading.RLock()` and validates session duration against `max_session_seconds` (`1,800s`):

```text
IDLE ──► INITIALIZING ──► READY ──► LISTENING ──► PROCESSING_AUDIO ──► TRANSCRIBING
  ▲         │               ▲  │       │                │                   │
  │         ▼               │  │       ▼                ▼                   ▼
  │       STOPPING ◄────────┴──┼── INTERRUPTED ◄────────┴─────── AWAITING_CONFIRMATION
  │         ▲               │  │       ▲                                    │
  │         │               │  ▼       │                                    ▼
  └─────────┴──── ERROR ◄───┴──┴── SPEAKING ◄─────────────────────────── THINKING
```

Key lifecycle & concurrency invariants:
- **`mic_active` Invariant:** `VoiceSession.mic_active` returns `True` **exclusively** when `state == VoiceSessionState.LISTENING`.
- **Full `VALID_TRANSITIONS` Matrix:**
  - `IDLE -> {INITIALIZING, ERROR}`
  - `INITIALIZING -> {READY, ERROR, STOPPING}`
  - `READY -> {LISTENING, PROCESSING_AUDIO, SPEAKING, INTERRUPTED, STOPPING, ERROR}`
  - `LISTENING -> {PROCESSING_AUDIO, INTERRUPTED, STOPPING, ERROR, READY}`
  - `PROCESSING_AUDIO -> {TRANSCRIBING, INTERRUPTED, STOPPING, ERROR, READY}`
  - `TRANSCRIBING -> {AWAITING_CONFIRMATION, THINKING, INTERRUPTED, STOPPING, ERROR, READY}`
  - `AWAITING_CONFIRMATION -> {THINKING, LISTENING, READY, INTERRUPTED, STOPPING, ERROR}`
  - `THINKING -> {SPEAKING, READY, INTERRUPTED, STOPPING, ERROR}`
  - `SPEAKING -> {READY, INTERRUPTED, STOPPING, ERROR}`
  - `INTERRUPTED -> {READY, STOPPING, IDLE, ERROR}`
  - `ERROR -> {READY, STOPPING, IDLE}`
  - `STOPPING -> {IDLE}`
- **Lock-Free Blocking I/O Invariant (`VoiceController`):** `self._lock` (`threading.RLock`) is acquired **only** for short atomic state/config reads and transitions—**never** across audio capture, audio processing, STT inference/network calls, AI routing, or TTS playback. Consequently, `interrupt()` and `stop_session()` called from another thread set `_cancel_event`, invoke `capturer.shutdown()` and `synthesizer.stop()`, and transition state without lock inversion or deadlock.
- **Idempotent Shutdown & Stateless Operations:** `stop_session()` is an idempotent no-op from `IDLE` and clears transient session cloud consents. `transcribe_wav_file()` (which validates `resolve_project_path(..., must_exist=True)`, blocks `is_credential_path()`, and checks file size `<= max_audio_buffer_bytes + 4096` before reading bytes) and `speak()` operate cleanly from `IDLE` or `READY` without opening the microphone.

---

## 10. CLI Commands, Intent Routing (`VoiceConversationBridge`) & `ToolRegistry` Integration

### 10.1 Intent Routing & `main.py` Integration
- **`core/config.py`:** Declares `VOICE_*` defaults (`VOICE_ENABLED = False`, `VOICE_INTERACTION_MODE = "push_to_talk"`, `VOICE_SAMPLE_RATE_HZ = 16_000`, `VOICE_CHANNELS = 1`, `VOICE_MAX_PTT_SECONDS = 60.0`, `VOICE_SILENCE_TIMEOUT_SECONDS = 1.5`, `VOICE_MAX_CONTINUOUS_SECONDS = 120.0`, `VOICE_MAX_SESSION_SECONDS = 1_800.0`, `VOICE_MAX_AUDIO_BUFFER_BYTES = 20 * 1024 * 1024`, `VOICE_REQUIRE_TRANSCRIPTION_CONFIRMATION = True`, `VOICE_STORE_AUDIO = False`, `VOICE_STORE_TRANSCRIPTIONS = False`, `VOICE_ALLOW_CLOUD_AUDIO = False`, `VOICE_ALLOW_CLOUD_TEXT = False`, `VOICE_DEFAULT_LANGUAGE = "auto"`, `VOICE_MIN_CONFIDENCE = 0.55`, `VOICE_MAX_TTS_CHARS = 2_000`, `VOICE_MAX_TTS_QUEUE = 10`, `VOICE_STT_MODE = "auto"`, `VOICE_LOCAL_STT_MODEL_NAME = "small"`, `VOICE_LOCAL_STT_MODEL_PATH = r"C:\AI-Models\faster-whisper\small"`, `VOICE_LOCAL_STT_BEAM_SIZE = 5`, `VOICE_LOCAL_STT_VAD_FILTER = True`, `VOICE_LOCAL_STT_TEMPERATURE = 0.0`, `VOICE_LOCAL_STT_CONDITION_ON_PREVIOUS_TEXT = False`, `VOICE_LOCAL_STT_INITIAL_PROMPT = ""`, `VOICE_CLOUD_STT_ENABLED = True`, `VOICE_CLOUD_PRIVACY_ACKNOWLEDGED = False`).
- **`core/intent_detector.py`:** Routes `^voice(?:\b|$)` to `"voice"` before `COMMAND_WORDS` evaluation without disturbing existing commands.
- **`main.py`:** Provides lazy thread-safe `VOICE_CONTROLLER` initialization, `--voice-ui` CLI flag launching `voice_terminal.voice_panel.launch_voice_panel(controller=..., dispatch_fn=_voice_dispatch_captured)`, registers `"voice": handle_voice` in `COMMAND_REGISTRY` (delegating to `voice_terminal.voice_commands.handle_voice_cli`), forwards keyboard `input_fn` through `_voice_dispatch()` / `_voice_dispatch_captured()` (which tees `main.console` via `_CapturedConsoleTee` to capture output and pre-prompt approval previews for the UI without changing CLI REPL stdout), and ensures `VOICE_CONTROLLER.stop_session()` executes via `shutdown_runtime()` inside `main()`'s `finally:` block. Read-only `neuroshell doctor [--json]` inspects voice status without calling `_get_voice_controller()`, without opening the mic, without making network calls (`cloud_connectivity: "not_probed_offline"`), and without creating `neuroshell_memory.db`, reporting `gemini_cloud_stt`, `faster_whisper_local` (with live `model_storage_bytes` / `model_storage_human`, never reporting ready from package presence alone), and `unified_voice` alongside legacy `sub_states`.

### 10.2 CLI Subcommands (`voice_commands.py`)

```text
voice help
voice ui
voice mode [auto|cloud|local]
voice prepare-local [model_dir]
voice status
voice devices
voice setup
voice enable
voice start [--mode push_to_talk|continuous]
voice stop
voice push-to-talk | voice ptt
voice continuous
voice listen
voice transcribe <wav_path> [--lang XX] [--cloud]
voice speak <text> [--cloud]
voice providers
voice settings [set <key> <value> | reset]
voice privacy
voice history [limit]
voice clear-history
voice disable
```

`voice clear-history` explicitly requires typing `CLEAR` on the keyboard before calling `controller.clear_history(authorized_by_user=True)`.

---

## 11. Companion Tkinter One-Click Voice Panel (`voice_terminal/voice_panel.py`)

Built exclusively with Python stdlib `tkinter`, `tkinter.ttk`, `queue`, and `threading` (zero new GUI dependencies; launched via `.\neuroshell-voice.bat`, `main.py --voice-ui`, `python -m voice_terminal.voice_panel`, or REPL `voice ui`):

- **Non-Blocking Architecture & Persistence:** Standalone launches wire `MemoryManager(os.getenv("NEUROSHELL_MEMORY_DB") or DEFAULT_DB_PATH)` via `create_standalone_controller()` so `stt_mode`, `cloud_stt_enabled`, `allow_cloud_audio`, and `cloud_privacy_acknowledged` persist across runs. Idle/mode rendering calls `get_next_provider(probe_network=False)` on the Tk main thread while a background daemon thread probes connectivity and updates the UI via `queue.Queue` (`50 ms` polling).
- **8 `VoiceUIState` States:** `Idle` -> `Listening` -> `Transcribing — Gemini Cloud` / `Transcribing — Faster-Whisper Local` -> `Processing command` -> `Awaiting security approval` -> `Completed` / `Error`.
- **One-Click Capture, VAD & Controls:**
  - Top bar: `AUTO | CLOUD | LOCAL` selector, **Disable cloud recognition** checkbox (`set_cloud_stt_enabled(False)` also sets `allow_cloud_audio=False`), Refresh button, and local model path/storage badge.
  - Status strip: active state badge, next-recording provider indicator, and illuminated `Gemini Cloud: RECEIVING AUDIO` indicator during cloud uploads.
  - Center controls: clickable microphone icon / **Click to Speak** (switches to **Stop & Transcribe** while `Listening`), **Cancel** (sets `cancel_event` / `interrupt()`, discarding audio without uploading or processing), live timer (`00:00.0`), and RMS level meter. Capture reuses `AudioCapturer.capture_continuous_utterance()` with `silence_timeout_seconds` (`1.5s` default) + `no_speech_timeout=8.0s` + `progress_cb`.
  - First-use privacy disclosure (`_CloudPrivacyDialog`): shown before the first Gemini upload when `not cloud_privacy_acknowledged`, offering **Enable Cloud & Continue** or **Use Local Only (Disable Cloud)**.
  - Keyboard-only security modal (`_KeyboardApprovalDialog`): shown in `Awaiting security approval` with pre-prompt command preview text flushed from `main.console` and a keyboard-only entry field (never populated by voice).
  - Read-only Transcript & NeuroShell Output boxes (secret-redacted, **zero TTS / zero audio playback**). Clean window close (`WM_DELETE_WINDOW`) cancels any active turn and calls `controller.stop_session()`.

---

## 12. `ToolRegistry` Integration (5 Restricted Tools; No Agent Mic Capture)
`agent/tool_registry.py` adds `voice_controller: Any | None = None` to `ToolContext` and registers **5 strictly restricted tools** in `build_default_tool_registry()` (increasing total registered tools from `52` to **`57`**):

| Tool Name | Category | Risk / Mutating | Permission | Project-Scoped | Restrictions & Behavior |
|---|---|---|---|---|---|
| `voice_status` | `voice` | `READ_ONLY` (`False`) | `none` | `False` | Returns sanitized voice status & privacy posture (`10s` timeout). |
| `voice_list_devices` | `voice` | `READ_ONLY` (`False`) | `none` | `False` | Passive device discovery only; never activates microphone (`10s` timeout). |
| `voice_session_status` | `voice` | `READ_ONLY` (`False`) | `none` | `False` | Reports session state, mode, `mic_active`, `speaking`, and elapsed seconds (`10s` timeout). |
| `voice_transcribe` | `voice` | `READ_ONLY` (`False`) | `none` (local) / `SEND AUDIO` (cloud) | `True` | Requires `voice.enabled == True` (fails cleanly with `error_code="voice_disabled"` otherwise); validates `wav_path` (`<= 256` chars) inside `project_root`, blocks credential paths, pre-checks file size `<= 20 MiB + 4096`, normalizes empty `language=""` to `None`, forces local-only unless `allow_cloud=True` AND `config.allow_cloud_audio` AND `ctx.request_approval("SEND AUDIO", disclosure)` succeed (`60s` timeout). Never opens microphone. |
| `voice_speak` | `voice` | `LOW` (`False`) | `none` (local) / `SEND TEXT` (cloud) | `False` | Requires `voice.enabled == True`; bounds `text` (`<= 500` chars), `voice` (`<= 64`), `rate` (`0.5..2.0`), `volume` (`0.0..1.0`); forces local-only unless `allow_cloud=True` AND `config.allow_cloud_text` AND `ctx.request_approval("SEND TEXT", disclosure)` succeed (`30s` timeout). |

Microphone capture (`push-to-talk` / `continuous`), privacy/config mutation, and `clear-history` tools are **intentionally omitted** from `ToolRegistry` so the AI agent can never initiate recording, change privacy settings, upload audio without explicit typed `SEND AUDIO` consent, or delete transcription history.

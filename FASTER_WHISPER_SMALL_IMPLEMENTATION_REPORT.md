# Faster-Whisper Small Implementation Report

**Project:** NeuroShell  
**Scope:** Replace Faster-Whisper Base (`Systran/faster-whisper-base`) with Faster-Whisper Small (`Systran/faster-whisper-small`, multilingual, CPU INT8) and optimize local speech-to-text decoding & audio preprocessing.  
**Host:** Windows 11, Python `3.13.12` (`.venv`), `faster-whisper 1.2.1` (CPU INT8; GPU/CUDA untouched).  
**Status:** Implemented, verified on host, regression suite green (`427` tests run | `425` passed | `0` failed | `0` errors | `2` pre-existing sandbox skips).

---

## 1. Execution Sequence Completed

1. **Deleted Base model first** (`C:\AI-Models\faster-whisper\base`, exact `147,886,409` bytes, 6 files). Verified `BASE_EXISTS: False` and `C:\AI-Models\faster-whisper` empty before downloading Small.
2. **Downloaded & verified Small directly** (`Systran/faster-whisper-small` → `C:\AI-Models\faster-whisper\small`, inference files only: `config.json`, `model.bin`, `tokenizer.json`, `vocabulary.txt`). Removed `.cache` and temp/lock artifacts. Verified exact file sizes and `model.bin` SHA-256 against Hugging Face LFS metadata.
3. **Integrated Small into NeuroShell** across config, provider, controller, CLI, UI, and `main.py` diagnostics while preserving `AUTO | CLOUD | LOCAL` routing and keeping Gemini Cloud STT untouched.
4. **Tuned local decoding & local-only audio preprocessing** strictly inside `FasterWhisperSTTProvider` (leaving Gemini Cloud STT upload audio untouched).
5. **Verified & documented** with unit/integration tests, AST syntax check, live host Small smoke test, `scripts/benchmark_faster_whisper.py` RSS/latency check, host `main.py doctor --json`, and documentation updates.

---

## 2. Exact Storage Accounting (Strict 1 GB = 1,000,000,000 Bytes Budget)

| Component | Exact Bytes | Decimal MB | Notes |
|---|---:|---:|---|
| Deleted Base model (`C:\AI-Models\faster-whisper\base`) | `147,886,409` (removed) | `147.89 MB` | Verified `BASE_EXISTS: False` |
| `.venv` baseline before local STT | `66,165,774` | `66.17 MB` | Pre-existing core environment |
| `.venv` total after local STT deps | `369,553,592` | `369.55 MB` | Measured on host |
| **Added Python dependency delta** | **`303,387,818`** | **`303.39 MB`** | No CUDA/cuDNN/torch added |
| `config.json` | `2,370` | `0.002 MB` | Small inference file |
| `model.bin` | `483,546,902` | `483.55 MB` | SHA-256 verified (`3e305921506d...`) |
| `tokenizer.json` | `2,203,239` | `2.20 MB` | Small inference file |
| `vocabulary.txt` | `459,861` | `0.46 MB` | Small inference file |
| **Small model total (`C:\AI-Models\faster-whisper\small`)** | **`486,212,372`** | **`486.21 MB`** | Binary `463.7 MiB` in `diagnostics()` |
| HF Hub metadata (`~/.cache/huggingface`) | `104,066` | `0.10 MB` | Metadata only; zero duplicated weights |
| **Total additional STT storage** | **`789,704,256`** | **`789.70 MB`** | **`210,295,744` B (`210.30 MB`) headroom under 1 GB** |

---

## 3. Code & Configuration Changes

- [`core/config.py`](core/config.py): Updated `VOICE_LOCAL_STT_MODEL_PATH` to `r"C:\AI-Models\faster-whisper\small"`; added defaults `VOICE_LOCAL_STT_MODEL_NAME="small"`, `VOICE_LOCAL_STT_BEAM_SIZE=5`, `VOICE_LOCAL_STT_VAD_FILTER=True`, `VOICE_LOCAL_STT_VAD_MIN_SILENCE_MS=500`, `VOICE_LOCAL_STT_VAD_SPEECH_PAD_MS=250`, `VOICE_LOCAL_STT_TEMPERATURE=0.0`, `VOICE_LOCAL_STT_CONDITION_ON_PREVIOUS_TEXT=False`, `VOICE_LOCAL_STT_INITIAL_PROMPT=""`, `VOICE_LOCAL_STT_TRIM_SILENCE=True`, `VOICE_LOCAL_STT_NORMALIZE_PEAK=True`, `VOICE_LOCAL_STT_NOISE_FLOOR_PEAK=0.015`, `VOICE_LOCAL_STT_TARGET_PEAK=0.75`, `VOICE_LOCAL_STT_MAX_GAIN=6.0`.
- [`voice_terminal/config.py`](voice_terminal/config.py): Added validated fields (`stt_beam_size` 1–10, `stt_vad_filter` bool, `stt_temperature` 0.0–1.0, `stt_condition_on_previous_text` bool, `stt_initial_prompt` max 300 chars secret-rejected) and `NEUROSHELL_VOICE_*` env mappings; kept `store_audio=False` fail-closed.
- [`voice_terminal/audio_processing.py`](voice_terminal/audio_processing.py): Added `normalize_peak_pcm16()` (noise-floor-gated at `0.015`, `target_peak=0.75`, `max_gain=6.0`, hard-clamped to `[-32768, 32767]`, leaves silence & loud audio untouched) and default-off optional kwargs on `process_buffer()` (`trim_pad_frames`, `normalize_peak`, etc.) so Gemini Cloud STT stays untouched.
- [`voice_terminal/providers/faster_whisper_stt.py`](voice_terminal/providers/faster_whisper_stt.py): Switched default repo to `Systran/faster-whisper-small`, `allow_patterns` restricted to the 4 inference files, applied local-only preprocessing (`trim_silence=True`, `trim_pad_frames=10`, `normalize_peak=True`), passed tuned decoding kwargs (no unsupported `multilingual` kwarg), added single-shot retry with `vad_filter=False` and warning log on VAD failure, added `update_transcription_settings()` for in-place updates without reloading weights, and updated `diagnostics()` to report `model_name="small"`, `model_available`, `device`, `quantization`, `initialized`, `beam_size`, `vad_filter`, `vad_parameters`, `temperature`, `condition_on_previous_text`, `initial_prompt_configured`, and live storage bytes (removed misleading `base_model_available` key).
- [`voice_terminal/voice_controller.py`](voice_terminal/voice_controller.py): Wired tuning config into `FasterWhisperSTTProvider` construction and `_apply_updated_config()`, and updated `_faster_whisper_diagnostics()`. Shared `self._processor.process_buffer(raw_buf)` left untouched so Gemini Cloud STT is isolated.
- [`voice_terminal/voice_commands.py`](voice_terminal/voice_commands.py) & [`voice_terminal/speech_recognition.py`](voice_terminal/speech_recognition.py): Updated Small labels and CLI `status`/`setup` diagnostics output.
- [`voice_terminal/voice_panel.py`](voice_terminal/voice_panel.py): Added compact `auto | en | hi | bn` language selector in the top mode bar (locked during active turns, persists via `controller.update_config("language", ...)`), updated badge to display `small (CPU INT8)` and privacy modal text.
- [`main.py`](main.py): Updated `run_doctor()` `faster_whisper_local` payload to report `model_name: "small"`, `model_available`, `device`, `quantization`, `beam_size`, `vad_filter`, `temperature`, `condition_on_previous_text`, `initial_prompt_configured`, `language`, `initialized`, and storage bytes.
- [`scripts/benchmark_faster_whisper.py`](scripts/benchmark_faster_whisper.py): Added local-only benchmark utility supporting `--wav` and `--manifest` JSON with WER, CER, detected language, latency, RTF, model init time, and Windows/POSIX RSS measurement (zero cloud calls).
- [`tests/test_faster_whisper_small.py`](tests/test_faster_whisper_small.py): Added 8 targeted tests covering Small defaults, validation, diagnostics, tuned kwargs & no `multilingual` kwarg, VAD fallback, local-only preprocessing vs. Cloud STT isolation, `LOCAL` mode never calling Gemini, and security guards.
- [`tests/test_voice_dual_stt.py`](tests/test_voice_dual_stt.py): Updated 2 Base assertions to Small (`model_available`, `Systran/faster-whisper-small`, `allow_patterns`) and updated `_FakeWhisperModel.transcribe()` signature to accept `**kwargs`.
- **Host preference update:** Updated only `voice.local_stt_model_path` in `neuroshell_memory.db` from `C:\AI-Models\faster-whisper\base` to `C:\AI-Models\faster-whisper\small` so this host's saved preference no longer points at the deleted Base directory. All other preferences, sessions, and memories were left intact.
- **Docs updated:** [`README.md`](README.md), [`USER_MANUAL.md`](USER_MANUAL.md), and [`docs/VOICE_TERMINAL_ARCHITECTURE.md`](docs/VOICE_TERMINAL_ARCHITECTURE.md).

**Unchanged / Preserved:**
- `voice_terminal/providers/cloud_stt.py`, `core/ai_engine.py`, `gemini-3.5-flash-lite`, `GEMINI_API_KEY`, and Cloud STT upload preprocessing.
- `requirements.txt` and `requirements-lock.txt` (zero new runtime dependencies).
- `git diff --cached --stat` empty (nothing staged, committed, or pushed).
- `NeuroShell User Manual.pdf` untouched; no TTS or background recording added.

---

## 4. Verification Results (Honest Categorization)

### A. Automated Tests (Mocked / Offline Unit & Integration)
- Targeted voice suites (`test_faster_whisper_small`, `test_voice_dual_stt`, `test_voice_terminal`): **90/90 passed** (`19.485s`).
- Full regression suite (`unittest discover -s tests -v`): **427 run | 425 passed | 0 failed | 0 errors | 2 skipped** (`684.580s`). The 2 skips are pre-existing Windows sandbox `os.link()` restrictions.
- AST syntax check: **133/133 Python files clean**.

### B. Live Host Verification (`C:\AI-Models\faster-whisper\small`, CPU INT8)
- **Host `main.py doctor --json`:** `faster_whisper_local.readiness = "AVAILABLE"`, `model_name = "small"`, `model_available = true`, `initialized = false` (lazy loading verified), `model_storage_bytes = 486212372` (`463.7 MB` binary MiB), `beam_size = 5`, `vad_filter = true`, `temperature = 0.0`, `condition_on_previous_text = false`.
- **Live Small smoke test (zero cloud calls):**
  - Model init latency: **`1,756.2 ms` – `1,867.8 ms`**.
  - Process RSS (`scripts/benchmark_faster_whisper.py`): **`88.0 MB`** before init → **`412.1 MB`** after init → **`458.7 MB`** after 1.0s silence inference.
  - 1.0s silence (first call, `auto`): `ok=True`, `text=""` (no hallucination), `2,307.9 ms` (`2,393.6 ms` via benchmark script).
  - 1.0s silence (second call, `auto`): `ok=True`, `text=""`, `1,963.0 ms`.
  - 1.5s 440 Hz pure tone (`en`, VAD filtered): `ok=True`, `text=""`, `77.5 ms`.

### C. Not Yet Measured (Requires Real User Recordings)
- **Real spoken English, Bengali, Hindi, and mixed-language accuracy (WER/CER):** No user-supplied spoken WAV fixtures were available during this run. Therefore, **no accuracy improvement percentage or live Base-vs-Small WER/CER comparison is claimed.**
- To benchmark your own recordings locally without uploading audio:
  ```powershell
  .\.venv\Scripts\python.exe -B -X utf8 scripts/benchmark_faster_whisper.py --manifest bench_manifest.json
  ```
  where each manifest entry has `{"wav": "...", "reference": "...", "language": "auto"}`.

---

## 5. Known Limitations

- Real-world Bengali/Hindi/English transcription accuracy depends on microphone placement, ambient noise, and spoken accents; test with `language="auto"` and compare against explicit `bn`/`hi`/`en` selection and optional `stt_initial_prompt` for technical terms.
- Base weights were deleted per authorization before downloading Small, so future Base-vs-Small side-by-side testing would require external recordings previously transcribed by Base.
- Inside Standard Sandbox Mode, `C:\AI-Models\*` is access-restricted (`doctor --json` reports `NOT_CONFIGURED` there); host execution outside the sandbox sees `AVAILABLE`.

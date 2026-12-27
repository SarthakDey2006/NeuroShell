# NeuroShell

NeuroShell is an interactive, default-deny AI-powered terminal assistant built in Python. It translates natural-language requests into structured JSON command plans, executes approved commands without an implicit shell (`shell=False`), provides bounded agentic workflows with typed user approvals, and supports cloud inference via Google Gemini (`google-genai`) with local fallback via Ollama.

## User Manual

New to NeuroShell? Start with the complete beginner-friendly **[User Manual](USER_MANUAL.md)** covering installation, feature walkthroughs, the full command reference, practical workflows, AI provider setup, security/privacy, and troubleshooting.

## Key Capabilities

- **Unified Interactive Home Menu & Keyboard/Text/Voice Navigation:** Launching NeuroShell interactively (`.\neuroshell.bat` or `python main.py`) opens a structured **Home Menu** covering all 12 implemented capability categories (`AI Assistant`, `System Intelligence`, `Project Intelligence`, `Software Engineering`, `Agentic AI & Workflows`, `File Management & Utilities`, `Downloads & Installation`, `Voice Assistant`, `Memory & History`, `Git & Development Tools`, `Additional Features`, `Settings & Diagnostics`), nested submenus, and live offline availability badges derived from `doctor`. Navigate freely without restarting using:
  - **Numbered keyboard selection** (`1`–`12`, submenu numbers, `[B]` Back, `[H]` Home, `[0]` Exit)
  - **Natural-language text commands** (e.g., `"Analyze my project"`, `"Show CPU and GPU usage"`, `"Find duplicate files"`, `"Search my previous conversations for auth"`, `"Open voice assistant"`, `"Return to home"`)
  - **Optional deliberate microphone input** (`[M]` or `"activate microphone"`): records once via the existing `VoiceController` (`AUTO | CLOUD | LOCAL` with Faster-Whisper Small local CPU INT8 and Gemini Cloud STT), auto-submits the transcript through the exact same validation pipeline without typing `SEND AUDIO`, preserves first-use cloud privacy disclosure, uses zero TTS, and **never** lets spoken words approve destructive actions.
  - **Full CLI backward compatibility:** Direct CLI commands (`--help`, `--version`, `--voice-ui`, `doctor [--json]`) and raw interactive commands (`system gpu`, `memory search ...`, `project index`, `agent code ...`, `duplicates scan`, `downloads ...`, `archives ...`, `install ...`, `voice ...`) continue to work unchanged.
- **Structured Command Execution (Default-Deny):** AI command proposals must conform to a strict `{"executable": "...", "args": [...]}` JSON schema. Shell strings, shell operators, interpreters, and unapproved executables are blocked.
- **Interactive Preview & Typed Approvals:** Every command is formatted for the host OS (`Windows` or `POSIX`) and previewed before execution. Mutating operations (`mkdir`, directory cleanup, `git init`, `git commit`, cloud project analysis, cloud voice STT/TTS) require explicit typed confirmation tokens (`CREATE`, `DELETE`, `INIT GIT`, `REVIEWED COMMIT`, `SEND`, `SEND AUDIO`, `SEND TEXT`).
- **Hybrid AI Routing:** Uses Google Gemini (`GEMINI_MODEL`, default `gemini-3.5-flash-lite`) with lazy client initialization and bounded timeouts, falling back to local Ollama (`OLLAMA_MODEL`, default `llama3`) when cloud assistance is unavailable.
- **Project & Workspace Tools:** Bounded Python project analysis with credential-path exclusions, regex and high-entropy secret redaction before preview, and optional local-only Ollama analysis (`LOCAL` or `"analyze this project locally"`); project organization suggestions; bounded, cancellable disk scanning with depth/file/timeout limits; and junk-directory cleanup (`__pycache__`, `.pytest_cache`, `build`, `dist`).
- **Git & Secret Protection:** Commits operate strictly on changes already staged by the user (`git diff --cached`), verify staged tree stability across approval, block protected credential paths, and require a passing `gitleaks git --staged --redact` scan (fail-closed when Gitleaks is missing or fails).
- **Phase 10 CLI Diagnostics & System-Wide Hardening:** Provides non-mutating CLI flags (`--help`/`-h`, `--version`, `doctor [--json]`, exit `2` on unknown flags) with explicit capability reporting (`AVAILABLE`, `UNAVAILABLE`, `NOT_CONFIGURED`, `DISABLED`, `PERMISSION_DENIED`, `TEXT_ONLY`, `MOCK_ONLY`, `ERROR`), `build_safe_subprocess_env()` child-process secret stripping, redacted `cat`/`type` & `_format_user_error()` error output (`NEUROSHELL_DEBUG=1`), unified `shutdown_runtime()` cleanup, and read-only SQLite `health_check()` without creating `neuroshell_memory.db` during diagnostics.
- **Command, Persistent Memory, Semantic Search, Project Intelligence, Advanced Agent, Software Engineering, System Intelligence, Duplicate Finder, Safe Downloads/Installations & Dual-Provider Voice Terminal:** Keeps exact command-plan autocomplete in `command_memory.json` (`core/memory_engine.py`), adds versioned SQLite persistent memory (`memory/` / `neuroshell_memory.db`, schema v6) with multi-session conversation history, bounded context summarization, isolated per-project memories, preferences, and read-only legacy migration, provider-independent embeddings and semantic retrieval (`intelligence/` — local Ollama default, optional Gemini `--cloud` with `SEND`), Phase 3 multi-language project intelligence (`project ...`), Phase 4 checkpointed DAG agentic AI (`agent ...`, **57** registered tools), Phase 5/5.1 controlled autonomous software engineering (`agent code ...` with durable crash-safe raw-byte recovery intents), Phase 6 strictly read-only cross-platform system intelligence (`system ...`), Phase 7 bounded duplicate file finder (`duplicates scan|clean ...`), Phase 8 Safe Downloads & Installation Manager (`downloads ...`, `archives ...`, `install ...` — HTTPS-only DNS-pinned downloads, manual staging-isolated archive extraction without `extractall()`, and privilege-guarded OS package manager integration with single-use SHA-256-bound approvals), and the Voice Terminal (`voice_terminal/` package, `voice ...` CLI commands, 12-state `VoiceSession` & thread-safe `VoiceController`, Push-to-Talk / Continuous VAD / Text-Only Fallback, pure-stdlib 16 kHz mono PCM16 processing & 20 MiB buffer cap, dual-provider STT combining Gemini Cloud `gemini-3.5-flash-lite` + local `FasterWhisperSTTProvider` using `Systran/faster-whisper-small` multilingual CPU INT8 from shared `C:\AI-Models\faster-whisper\small`, unified `AUTO | CLOUD | LOCAL` mode selector with offline/network-drop fallback, language selector (`auto|en|hi|bn`), local-only audio preprocessing & tuned decoding (`beam_size=5`, `vad_filter=True` with fallback, `temperature=0.0`, `condition_on_previous_text=False`, optional `initial_prompt`), spoken mode-switching phrases, lightweight companion Tkinter one-click desktop Voice Panel via `neuroshell-voice.bat` / `--voice-ui`, single-use click-scoped cloud authorization with first-use privacy disclosure & disable-cloud toggle, zero TTS in one-click UI, typed-approval isolation, opt-in Phase 1 memory without storing audio, and `5` restricted `ToolRegistry` voice tools).

## Setup

Requires Python 3.13 (tested on Python 3.13.12; compatible with Python 3.10+ for core text CLI).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\neuroshell.bat
```

On Linux/macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-lock.txt
.venv/bin/python main.py
```

### Optional Dual-Provider Voice & One-Click Voice Panel

Core `requirements.txt` and `requirements-lock.txt` remain unchanged. To add local offline speech-to-text (`Systran/faster-whisper-small` multilingual, CPU INT8, lazy-loaded and reused across requests):

```powershell
# 1. Install optional Python 3.13 Windows CPU INT8 dependencies without pip cache bloat
.\.venv\Scripts\python.exe -m pip install --no-cache-dir -r requirements-voice-local.txt

# 2. Download/verify Faster-Whisper Small once into the shared external directory (C:\AI-Models\faster-whisper\small)
.\neuroshell.bat
# At NeuroShell >
voice prepare-local
```

- **Shared Model Path & `< 1 GB` Budget:** Model weights are stored externally at `C:\AI-Models\faster-whisper\small` (configurable via `voice.local_stt_model_path` or `NEUROSHELL_VOICE_LOCAL_MODEL_PATH`) for cross-project reuse with zero auto-deletion and `.cache/huggingface/` cleanup after download. Measured total additional storage (optional Python dependencies `303,387,818` B + Small model `486,212,372` B + HF metadata `104,066` B) is **`789,704,256` bytes (`789.70 MB`)**, strictly under the 1 GB budget.
- **Tuned Local Decoding & Local-Only Preprocessing:** Defaults to `beam_size=5`, `vad_filter=True` (`min_silence_duration_ms=500`, `speech_pad_ms=250`, single fallback without VAD on failure), `temperature=0.0`, `condition_on_previous_text=False`, optional `stt_initial_prompt` (default empty), `language="auto"` (quick selector: `auto | en | hi | bn`), outer silence trimming with generous padding, and bounded noise-floor-gated peak normalization strictly inside `FasterWhisperSTTProvider` (Gemini Cloud STT upload audio is untouched).
- **Local Benchmark Utility:** Run `.\.venv\Scripts\python.exe scripts/benchmark_faster_whisper.py --wav sample.wav` (or `--manifest manifest.json`) for local-only WER/CER, latency, and RAM measurements without cloud calls.
- **Launch the One-Click Companion Voice Panel:**
  ```powershell
  .\neuroshell-voice.bat
  # or:
  .\.venv\Scripts\python.exe main.py --voice-ui
  .\.venv\Scripts\python.exe -m voice_terminal.voice_panel
  ```
  Or run `voice ui` inside the NeuroShell REPL.
- **Unified Modes (`AUTO | CLOUD | LOCAL`):**
  - `AUTO` (default): Uses Gemini Cloud (`gemini-3.5-flash-lite`) when online, configured, and enabled; automatically falls back to Faster-Whisper Local with a notification if offline or if the network drops mid-request (never silently falling back on auth/quota/config errors).
  - `CLOUD`: Gemini Cloud STT only (no fallback to Faster-Whisper).
  - `LOCAL`: Faster-Whisper Small locally only (no internet required after model prep; never sends audio to Gemini).
- **Spoken Mode Switching:** Say phrases such as `"Use local recognition."`, `"Switch to offline mode."`, `"Use Gemini recognition."`, or `"Switch back to automatic mode."` to switch modes for subsequent recordings.
- **Privacy & Security:** No background or uninitiated recording, `store_audio=False` enforced fail-closed, single-use click-scoped cloud authorization with first-use privacy disclosure and a visible `Gemini Cloud: RECEIVING AUDIO` indicator, an accessible **Disable cloud recognition** toggle, zero TTS in the one-click panel, and mandatory typed keyboard approvals for all sensitive/destructive commands.

### CLI Options & Diagnostics

```powershell
.\neuroshell.bat --help           # Show CLI usage, interactive commands, and exit codes (exit 0)
.\neuroshell.bat --version        # Show NeuroShell 0.10.0 | Python 3.13.12 | SQLite schema v6 (exit 0)
.\neuroshell.bat --voice-ui       # Launch the one-click companion Tkinter Voice Panel (exit 0/1)
.\neuroshell.bat doctor           # Run read-only offline diagnostics without creating a DB (exit 0/1)
.\neuroshell.bat doctor --json    # Machine-readable capability diagnostics (including gemini_cloud_stt, faster_whisper_local, unified_voice)
```

Interactive commands include `help`, `doctor [--json]`, `agent code propose <task_id> [--cloud]`, `agent code reconcile <task_id>`, `voice ui`, `voice mode [auto|cloud|local]`, `voice prepare-local [model_dir]`, and `voice speak <text> [--cloud]`. Unknown CLI flags exit cleanly with code `2` without initializing `neuroshell_memory.db`.

### Configuration

- `GEMINI_API_KEY`: Set in your process environment or a local `.env` file (process environment values take precedence; stripped from non-AI child subprocesses via `build_safe_subprocess_env()`).
- `GEMINI_MODEL`, `OLLAMA_MODEL`, `GEMINI_TIMEOUT_SECONDS`, `OLLAMA_TIMEOUT_SECONDS`: Optional runtime overrides (see `core/config.py`).
- `NEUROSHELL_MEMORY_DB`: Optional explicit SQLite database path override (default: `neuroshell_memory.db`).
- `NEUROSHELL_DEBUG`: Set to `1` to include redacted traceback summaries in CLI error messages (normal mode prints concise secret-redacted messages).
- `NEUROSHELL_VOICE_*`: Optional voice configuration overrides taking precedence over defaults and saved preferences (including `NEUROSHELL_VOICE_STT_MODE`, `NEUROSHELL_VOICE_LOCAL_MODEL_PATH`, `NEUROSHELL_VOICE_CLOUD_STT_ENABLED`, `NEUROSHELL_VOICE_CLOUD_PRIVACY_ACKNOWLEDGED`; `store_audio=False` remains enforced fail-closed).
- `GITLEAKS_PATH`: Optional explicit path to the Gitleaks binary (otherwise resolved from `PATH`). Git commit assistance fails closed unless Gitleaks is installed.

## Testing

Run the full unit, integration, and security regression suite (`475` tests) without internet access:

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -v
```

## Documentation

- [Final Project Integration & Release Report](FINAL_PROJECT_INTEGRATION_AND_RELEASE_REPORT.md)
- [Final Project Audit Report](docs/FINAL_PROJECT_AUDIT_REPORT.md)
- [Interactive Home Menu Implementation Report](INTERACTIVE_HOME_MENU_IMPLEMENTATION_REPORT.md)
- [Faster-Whisper Small Implementation Report](FASTER_WHISPER_SMALL_IMPLEMENTATION_REPORT.md)
- [Final Integration Architecture (Phase 10)](docs/FINAL_INTEGRATION_ARCHITECTURE.md)
- [Phase 10 Integration Audit](docs/PHASE_10_INTEGRATION_AUDIT.md)
- [Phase 10 Completion Report](docs/PHASE_10_COMPLETION_REPORT.md)
- [Project Architecture](docs/PROJECT_ARCHITECTURE.md)
- [Feature Inventory](docs/FEATURE_INVENTORY.md)
- [Bugs and Security Audit](docs/BUGS_AND_SECURITY_AUDIT.md)
- [Testing Report](docs/TESTING_REPORT.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [Memory Architecture](docs/MEMORY_ARCHITECTURE.md)
- [Embeddings and Semantic Search](docs/EMBEDDINGS_AND_SEMANTIC_SEARCH.md)
- [Project Intelligence Architecture](docs/PROJECT_INTELLIGENCE_ARCHITECTURE.md)
- [Phase 3 Completion Report](docs/PHASE_3_COMPLETION_REPORT.md)
- [Advanced Agent Architecture](docs/ADVANCED_AGENT_ARCHITECTURE.md)
- [Phase 4 Completion Report](docs/PHASE_4_COMPLETION_REPORT.md)
- [Code Engineering Architecture](docs/CODE_ENGINEERING_ARCHITECTURE.md)
- [Phase 5 Completion Report](docs/PHASE_5_COMPLETION_REPORT.md)
- [Phase 5.1 Hardening Report](docs/PHASE_5_1_HARDENING_REPORT.md)
- [System Intelligence Architecture](docs/SYSTEM_INTELLIGENCE_ARCHITECTURE.md)
- [Phase 6 Completion Report](docs/PHASE_6_COMPLETION_REPORT.md)
- [Duplicate Finder Architecture](docs/DUPLICATE_FINDER_ARCHITECTURE.md)
- [Phase 7 Completion Report](docs/PHASE_7_COMPLETION_REPORT.md)
- [Download Manager Architecture](docs/DOWNLOAD_MANAGER_ARCHITECTURE.md)
- [Phase 8 Completion Report](docs/PHASE_8_COMPLETION_REPORT.md)
- [Voice Terminal Architecture](docs/VOICE_TERMINAL_ARCHITECTURE.md)
- [Phase 9 Completion Report](docs/PHASE_9_COMPLETION_REPORT.md)
- [Independent Engineering Audit](docs/ANTIGRAVITY_INDEPENDENT_AUDIT.md)
- [Gitleaks Verification](docs/GITLEAKS_VERIFICATION.md)
- [Dependency Security Audit](docs/DEPENDENCY_SECURITY_AUDIT.md)
- [Final Cleanup Report](docs/FINAL_CLEANUP_REPORT.md)
- [Final Release Readiness](docs/NEUROSHELL_FINAL_RELEASE_READINESS.md)
- [Contributing](CONTRIBUTING.md)

## License

Available under the MIT License; see [LICENSE](LICENSE).

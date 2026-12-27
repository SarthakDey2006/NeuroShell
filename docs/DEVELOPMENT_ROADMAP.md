# NeuroShell Development Roadmap

**Final Release Hardening update:** 2026-12-26. Phases 1–10, Dual-Provider STT (Gemini Cloud + Faster-Whisper Small CPU INT8), and the Unified Interactive Home Menu (`navigation/`) are **Complete & Release-Hardened** (`475` tests across `20` modules: `473` passed, `0` failed, `0` errors, `2` pre-existing Windows sandbox `os.link()` skips). Remaining deferred Priority 3 and Priority 4 features remain out of scope pending review/approval.

## Priority 1 - Essential

| Improvement | Status | Evidence / remaining work |
|---|---|---|
| Command execution policy and approval | Implemented and hardened (Phase 10) | JSON argv only, shell-free execution (`shell=False`), `build_safe_subprocess_env()` child-env secret stripping, default-deny allowlist, exact preview, secret-redacted `cat`/`type` output, typed mutation approval, regression + security matrix tests. |
| Agent capability and mutation approvals | Implemented and hardened | Known-action parsing, `57` unique `ToolRegistry` tools (`6` categories), finite `float`/int arg validation, bounded loop & DAG orchestrator, scoped cleanup, init approval, pre-staged-only commit with normalized `"Commit blocked: ..."` returns, reviewed-commit confirmation. |
| Reproducible install and dependency correction | Implemented and verified (`pip-audit` clean) | Direct pins (`requirements.txt`, `3` pins) plus transitive lock (`requirements-lock.txt`, `30` packages) untouched across Phases 1–10; `pip check` clean on Python `3.13.12`. |
| Bounded process and API lifecycle | Implemented and hardened | Configurable Gemini/Ollama/process timeouts, cancellation, sanitized `_format_user_error()` (`NEUROSHELL_DEBUG=1`), non-mutating CLI pre-dispatch (`--help`, `--version`, `doctor [--json]`, exit `2` on unknown flags), and `shutdown_runtime()` cleanup. Live external provider inference remains unverified offline. |
| Secret handling and commit gate | Implemented and live-verified | Gitleaks staged scan with secret-stripped subprocess env, `--redact` (including `.env`/HTTP-header patterns), fail-closed errors, `write-tree` TOCTOU guard, and ignored/protected credential paths verified live with Gitleaks 8.30.1 on Windows. |

## Priority 2 - Reliability and usability

| Improvement | Status | Next useful step |
|---|---|---|
| Shell/platform adapter | Implemented (`HOST_VERIFIED` Windows 11; `MOCK_VERIFIED` Linux) | POSIX case sensitivity in `_project_id_for_root` and mocked Linux adapters verified on Windows host; run live Linux smoke checks when on a Linux host. |
| Provider/model configuration | Implemented (`NOT_CONFIGURED` / `OPTIONAL_SETUP_REQUIRED` without keys/engines) | `run_doctor()` reports `AVAILABLE`, `UNAVAILABLE`, `NOT_CONFIGURED`, `DISABLED`, `PERMISSION_DENIED`, `TEXT_ONLY`, `MOCK_ONLY`, `ERROR` offline without touching network or DB. |
| Command execution results and controls | Implemented baseline | Add streaming only if needed; current calls report exit status and support cancellation. |
| Memory and history lifecycle | Phases 1–10 implemented | SQLite persistent memory (`memory/`, schema v6) with symlink guard, `PersistentMemoryError` wrapping, read-only `health_check()`, defensive redacted `export_all()`, embeddings/semantic search (`intelligence/`), Phase 3 project intelligence, Phase 4 checkpointed DAG agent (**57** tools), Phase 5/5.1 controlled software engineering (`agent code propose`/`reconcile`), Phase 6 read-only system intelligence (`system_intelligence/`, shared `_get_system_collector()`), Phase 7 bounded duplicate file finder (`agent/duplicate_finder.py`), Phase 8 Safe Downloads & Installation Manager (`download_manager/`), and Phase 9 Voice Terminal (`voice_terminal/`, `VoiceConfigStore` `defaults < persisted/cache < env` precedence). |
| Voice Terminal (Phase 9–10+, dual-provider STT + Voice Panel) | Implemented, hardened & host-verified (Small) | `voice_terminal/` modular package (`voice` CLI + companion Tkinter one-click Voice Panel via `neuroshell-voice.bat` / `--voice-ui`), `VoiceConfigStore.load()` precedence (`defaults < persisted/cache < env`, `store_audio=False` fail-closed), 12-state `VoiceSession` & thread-safe `VoiceController`, Push-to-Talk default / Continuous VAD / Text-Only Fallback, pure-stdlib 16 kHz mono PCM16 processing & 20 MiB buffer cap, dual-provider STT (Gemini Cloud `gemini-3.5-flash-lite` + lazy-loaded local `FasterWhisperSTTProvider` using `Systran/faster-whisper-small` CPU INT8 in `C:\AI-Models\faster-whisper\small`, `789,704,256` B total under 1 GB), `AUTO \| CLOUD \| LOCAL` selector, language selector (`auto\|en\|hi\|bn`), first-use cloud disclosure & single-use click-scoped auth, zero TTS in one-click UI, typed-approval isolation, opt-in Phase 1 memory without storing audio, `5` restricted `ToolRegistry` voice tools (`57` total). `CloudTTSProvider` remains an unconfigured transport-pluggable stub. |
| Unified Interactive Home Menu (`navigation/`) | Implemented & verified ([INTERACTIVE_HOME_MENU_IMPLEMENTATION_REPORT.md](../INTERACTIVE_HOME_MENU_IMPLEMENTATION_REPORT.md)) | 12 top-level categories + 4 nested submenus covering `57/57` `ToolRegistry` tools and `16/16` `COMMAND_REGISTRY` handlers, number/keyboard/NL/optional-voice (`[M]`) navigation, dynamic availability badges from `doctor`, zero TTS, zero background recording, keyboard-only typed approvals, and full CLI flag backward compatibility. |
| System-wide Integration, Validation & Hardening (Phase 10 & Release) | **Complete** ([FINAL_PROJECT_INTEGRATION_AND_RELEASE_REPORT.md](../FINAL_PROJECT_INTEGRATION_AND_RELEASE_REPORT.md), [PHASE_10_COMPLETION_REPORT.md](PHASE_10_COMPLETION_REPORT.md)) | Full audit, final architecture, `475` tests across `20` modules (`473` passed, `0` failed, `0` errors, `2` pre-existing Windows sandbox `os.link()` skips), `141` Python source files (`0` syntax errors), live Gitleaks `8.30.1` clean. |
| Project-analysis privacy and context | Implemented with redaction and local-only mode | Consent, limits, regex + `.env`/HTTP-header + high-entropy redaction, and optional local-only Ollama analysis (`LOCAL`) implemented; heuristic detection limits documented. |
| Intent and error handling | Implemented and hardened | Added `help` and `doctor` intents; unified `_format_user_error()` secret-redacted error formatting with `NEUROSHELL_DEBUG=1`. |
| Baseline test and CI coverage | `475` unit/integration/security tests implemented (`20` modules); CI absent | Add CI workflow configuration in a later task if desired. |

## Priority 3 - Deferred

Reversible disk cleanup for small snapshots (`<= 10 MiB`) and checkpointed plans are implemented in Phase 4; structured organization changes, contextual suggestions, and policy profiles remain unimplemented.

## Priority 4 - Deferred

Transactions/rollback beyond Phase 4/5 scope, plugin APIs, team policy exports, and desktop/web UI remain deferred outside Phase 1–10 scope.
# NeuroShell Final Integration Architecture (Phase 10)

**Date:** 2026-12-24  
**Version:** `0.10.0` (Python `3.13.12`, SQLite `SCHEMA_VERSION = 6`, `57` unique `ToolRegistry` tools across `6` categories)  
**Scope:** End-to-end integration, lifecycle, security hardening, cross-platform boundaries, and diagnostics across Phases 1–10

---

## 1. Integrated System Overview

NeuroShell integrates nine functional subsystems behind a single, default-deny CLI and runtime coordinator (`main.py`) with zero added runtime dependencies (`requirements.txt` retains its `3` direct pins; `requirements-lock.txt` retains `30` locked packages).

```text
CLI / REPL Entrypoint (main.py, neuroshell.bat)
  ├── Non-mutating CLI Pre-Dispatch: --help/-h (0), --version (0), doctor [--json] (0/1), invalid (2)
  └── Interactive REPL (0-arg) -> suggest() -> detect_intent() -> COMMAND_REGISTRY / handle_general_ai()
        │
        ├── core/       -> AI routing (Gemini cloud / Ollama local), strict JSON CommandPlan,
        │                  default-deny security_validator, shell=False process_runner
        │                  (build_safe_subprocess_env), command_executor (redacted output),
        │                  legacy command_memory.json
        ├── memory/     -> Transactional SQLite (SCHEMA_VERSION = 6, PRAGMA foreign_keys = ON,
        │                  symlink guard, read-only health_check(), redacted export_all())
        ├── intelligence/ -> Local Ollama / SEND-gated Gemini embeddings, SQLite float32 vector store,
        │                    multi-language project index, AST/structural parsers, file:line Q&A
        ├── agent/      -> 57-tool ToolRegistry (6 categories, independent risk/permission gates),
        │                  DAG TaskPlanner, AgentOrchestrator (v4 checkpoints & ledger),
        │                  rollback_manager, git_agent + fail-closed Gitleaks, disk_scanner,
        │                  duplicate_finder, redact_secrets (.env/HTTP-header/entropy), dependency_agent
        ├── engineering/ -> Phase 5/5.1 code workflow (plan, propose, review, apply, test, debug,
        │                   reconcile, rollback), Schema v6 durable raw-byte intents, path_guard
        ├── system_intelligence/ -> Strictly read-only WindowsAdapter (Win32 ctypes) & LinuxAdapter
        │                          (/proc, /sys), shared _get_system_collector() (maxlen=300),
        │                          deterministic health analyzer, SEND-gated system explain --cloud
        ├── download_manager/ -> HTTPS-only DNS-pinned downloads, SSRF blocklist, manual staging
        │                        archive inspection/extraction (no extractall), privilege-guarded
        │                        winget / apt / dnf / pacman / flatpak adapters
        └── voice_terminal/   -> Disabled by default (voice.enabled=False), Push-to-Talk default,
                                 pure-stdlib 16 kHz PCM16 DSP (20 MiB cap), 12-state VoiceSession,
                                 lock-free VoiceController, local-first STT/TTS, typed-approval isolation
```

---

## 2. Startup, CLI Dispatch, Diagnostics & Shutdown Lifecycle

### 2.1 Non-Mutating CLI Pre-Dispatch (`main.py:main(argv=None) -> int`)
`main()` accepts an explicit `argv: Sequence[str] | None = None` (defaulting to `sys.argv[1:]`) and propagates integer exit codes via `if __name__ == "__main__": raise SystemExit(main())`:

| Invocation | Behavior | DB Created When Absent | Exit Code |
|---|---|---|---|
| `neuroshell` (0 args) | Initializes session via `_get_memory_manager().get_active_session(create_if_missing=True)`, enters interactive REPL | Yes (for active REPL session) | `0` (`exit` / `EOFError` / `KeyboardInterrupt`) |
| `neuroshell --help` / `-h` | Prints CLI usage, interactive commands, and exit codes | **No** | `0` |
| `neuroshell --version` | Prints `NeuroShell 0.10.0 \| Python 3.13.12 \| SQLite schema v6` | **No** | `0` |
| `neuroshell doctor [--json]` | Executes read-only `run_doctor()`, prints table or JSON | **No** | `0` (`1` on fatal diagnostic failure) |
| `neuroshell doctor --help` / `-h` | Prints `doctor` usage | **No** | `0` |
| Unknown flags / subcommands | Prints concise usage hint | **No** | `2` |

### 2.2 Read-Only Diagnostics (`run_doctor()`)
`run_doctor()` inspects **11** subsystem checks (`python_runtime`, `dependencies`, `cloud_ai`, `local_ai`, `sqlite_memory`, `tool_registry`, `git`, `gitleaks`, `system_intelligence`, `download_and_packages`, `voice_terminal`) using the explicit capability vocabulary:
- `AVAILABLE`, `UNAVAILABLE`, `NOT_CONFIGURED`, `DISABLED`, `PERMISSION_DENIED`, `TEXT_ONLY`, `MOCK_ONLY`, `ERROR`.

Key safety invariants enforced by `run_doctor()`:
1. **Zero Side Effects:** Never installs packages, pulls models, mutates configuration, activates the microphone, or contacts cloud endpoints (`network_probed: False`, `inference_probed: False`).
2. **Zero DB Creation:** Calls `MemoryStore(resolved_db_path).health_check()` rather than `_get_memory_manager()`. When `neuroshell_memory.db` does not exist, `sqlite_memory` reports `NOT_CONFIGURED` (`"exists": false`) without creating the file or parent directories.
3. **Read-Only Voice Inspection:** Avoids calling `_get_voice_controller()` (which would initialize `_get_memory_manager()`). Instead, it uses `_ReadOnlyPreferenceStore` (SQLite `?mode=ro` URI) if the DB already exists, or `VoiceConfigStore(memory_manager=None)` when absent.
4. **Secret Redaction:** `_redact_doctor_value()` strips control characters, replaces sensitive dictionary keys with `[REDACTED]`, and applies `redact_secrets()` across all string fields.

### 2.3 Shared Singletons & Clean Shutdown (`shutdown_runtime()`)
- `_get_system_collector()` maintains a lazy thread-safe `SystemCollector` singleton across interactive commands so `system monitor` history persists for `system health` and `system explain` (while preserving optional `collector=` dependency injection for tests).
- `shutdown_runtime()`, invoked in `main()`'s `finally:` block, stops any active `VOICE_CONTROLLER` session (clearing transient `SEND AUDIO` / `SEND TEXT` consents and closing capture/playback handles) and resets `VOICE_CONTROLLER`, `DOWNLOAD_STORE`, `_SYSTEM_COLLECTOR`, and `MEMORY_MANAGER` cleanly so repeated init/shutdown cycles leave zero dangling threads or active hardware streams.

---

## 3. Configuration, Precedence & Error Handling

### 3.1 Environment & Provider Configuration
- **`core/config.py`:** Defines defaults (`CLOUD_MODEL = "gemini-3.5-flash-lite"`, `LOCAL_MODEL = "llama3"`, `CLOUD_EMBED_MODEL = "gemini-embedding-001"`, `LOCAL_EMBED_MODEL = "nomic-embed-text"`, bounded finite timeouts clamped `1.0..600.0`s, and restrictive `VOICE_*` defaults).
- **`core/ai_engine.py`:** Loads `.env` with `load_dotenv(override=False)` so process environment variables take precedence, initializes the Gemini client lazily, and falls back from cloud to local Ollama via `hybrid_ai_router()` (never swallowing `AIProviderCancelled`).
- **`voice_terminal/config.py` (`VoiceConfigStore.load()`):** Enforces strict precedence:
  1. `core.config` `VOICE_*` defaults (lowest)
  2. Persisted `MemoryManager` preferences (`voice.*`) or `_in_memory_cache` when `memory_manager is None`
  3. `NEUROSHELL_VOICE_*` environment overrides (highest)
  4. Fail-closed `store_audio = False` enforced at every stage.

### 3.2 Concise, Secret-Redacted User Errors (`_format_user_error()`)
- All interactive handlers in `main.py` route exceptions through `_format_user_error(exc, context=...)`.
- Normal mode strips ANSI/control characters, applies `redact_secrets()`, truncates to bounded length (`400` chars), and suppresses raw Python tracebacks.
- Setting `NEUROSHELL_DEBUG=1` (or `true`/`yes`/`on`) includes sanitized exception type and bounded traceback tail (`1,200` chars) with secrets and control characters still redacted.

---

## 4. Security & Privacy Hardening Boundaries

### 4.1 Child Subprocess Environment Isolation (`core/process_runner.py`)
Because `core/ai_engine.py` loads `.env` secrets into `os.environ` at import time, Phase 10 introduces `build_safe_subprocess_env(extra=None, *, base=None)`:
- Strips variables matching `_SENSITIVE_ENV_KEY_RE` (`api_key`, `access_key`, `secret`, `token`, `password`, `passwd`, `credential`, `private_key`, `auth_token`/`auth_header`/`auth_key`) and `_EXPLICIT_SENSITIVE_ENV_KEYS` (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`, `AWS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `HF_TOKEN`, `PYPI_TOKEN`, `SLACK_TOKEN`, etc.).
- Preserves benign operational variables (`GIT_PAGER`, `PAGER`, `GIT_TERMINAL_PROMPT`, `DBUS_SESSION_BUS_ADDRESS`).
- Enforces `NoDefaultCurrentDirectoryInExePath=1` on Windows.
- Used as the default environment in `run_process(..., env=None)` and explicitly in `core/command_executor.py`, `agent/git_agent.py`, `engineering/path_guard.py`, `voice_terminal/providers/local_tts.py`, and `voice_terminal/platform_adapters/linux.py` (while `engineering/test_runner.py` and `download_manager/platform_adapters/base.py` retain stricter `_SAFE_ENV_KEYS` allowlists).

### 4.2 Secret Redaction & Output Sanitization
- `agent/project_analyzer.py` (`redact_secrets`) includes constrained patterns for unquoted `.env`-style assignments (`KEY=VALUE`) and HTTP header assignments (`X-Api-Key: VALUE`, `Authorization: ...`), avoiding false positives on Python expressions, booleans, numbers, or already redacted placeholders.
- `main.py:execute_system_command()` redacts `cat`/`type` file contents via `redact_secrets(result.output)` before printing to the console.
- `agent/git_agent.py:commit_changes()` normalizes all fail-closed returns to `"Commit blocked: ..."` while preserving `"timed out"` and `"protected credential path"` protections and `git write-tree` TOCTOU verification.

### 4.3 `ToolRegistry` & Agent Controls (`agent/tool_registry.py`)
- Registers **57** unique tools across **6** categories (`downloads`: 7, `git`: 4, `memory`: 6, `project_intel`: 11, `system`: 24, `voice`: 5).
- `ToolRegistry.validate_args()` accepts `int` or `float` (never `bool`) for `ArgRule(float, ...)`, coerces to `float`, and rejects `NaN`/`inf` (`not math.isfinite`).
- `_handle_voice_transcribe()` normalizes empty `"language": ""` to `None`.
- `SystemCollector.monitor()` validates finite positive `interval_seconds` and `duration_seconds` prior to clamping.
- `agent/dependency_agent.py` (`LOCAL_PACKAGES`) recognizes all first-party packages (`agent`, `core`, `memory`, `intelligence`, `engineering`, `system_intelligence`, `download_manager`, `voice_terminal`, `utils`, `voice`, `tests`).
- `main.py` exposes the full Phase 5 engineering lifecycle on CLI via `agent code propose <task_id> [--cloud]` and `agent code reconcile <task_id>`, alongside `voice speak <text> [--cloud]` and interactive `help` / `doctor`.

---

## 5. SQLite Persistence & Cross-Platform Boundaries

### 5.1 SQLite `SCHEMA_VERSION = 6` (`memory/store.py`)
- `_project_id_for_root()` casefolds paths only on Windows (`os.name == "nt"`), preserving case-sensitive directory isolation on POSIX/Linux (`/tmp/App` vs `/tmp/app`).
- `MemoryStore._connect()` rejects symlinked database files (`self.db_path.is_symlink()`), enforces `PRAGMA foreign_keys = ON`, and wraps `sqlite3.Error` (after rollback) into `PersistentMemoryError`.
- `MemoryStore.health_check()` performs a strictly read-only check (`file:...?mode=ro` URI + `PRAGMA quick_check` + `schema_migrations` inspection) when the DB file exists and returns `status="not_initialized"` without creating files or directories when absent.
- `MemoryStore.export_all()` applies a final defensive `redact_secrets` pass across exported fields.

### 5.2 Cross-Platform Compatibility Boundaries
- **Windows 11 (`Windows-11-10.0.26300-SP0`, Python `3.13.12`):** Live-verified for CLI, `run_process`, `WindowsAdapter` system telemetry, WinMM passive audio enumeration, Gitleaks `8.30.1` staged scans, and SQLite v6 persistence.
- **Linux:** Implemented via `ShellProfile("posix")`, `LinuxAdapter` (`/proc`, `/sys`), `LinuxPackageManagerAdapter` (`apt`, `dnf`, `pacman`, `flatpak`), and `LinuxAudioAdapter` (`arecord`/`aplay`/`parecord`/`paplay`); verified on this Windows host via deterministic synthetic `/proc`/`/sys`, adapter, and subprocess mocks.

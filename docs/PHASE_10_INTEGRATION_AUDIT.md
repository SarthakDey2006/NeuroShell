# NeuroShell Phase 10 Integration Audit & Baseline Report

**Date:** 2026-12-22  
**Audit Scope:** Phases 1–9 Repository Integration, Security, Lifecycle, Cross-Platform, and Documentation Audit  
**Repository Root:** `c:\Users\Sarthak\CS\PROJECTS\NeuroShell`  
**Audit Mode:** Read-only source inspection and reproducible pre-edit baseline verification (zero code, dependency, or Git index modifications)

---

## 1. Executive Summary & Redesign Verdict

### 1.1 Redesign Verdict
**No breaking redesign is required.**

Direct inspection of all Phase 1–9 source packages (`core/`, `agent/`, `memory/`, `intelligence/`, `engineering/`, `system_intelligence/`, `download_manager/`, `voice_terminal/`, and `main.py`) confirms that NeuroShell's architecture is modular, cohesive, and security-hardened:
- All **57** registered tools in `agent/tool_registry.py` (`build_default_tool_registry()`) own their risk classifications and typed-approval gates independently of AI-generated plans.
- SQLite persistence (`SCHEMA_VERSION = 6` in `memory/models.py`) enforces `PRAGMA foreign_keys = ON`, transactional migrations (`v1`–`v6`), secret redaction prior to storage, and crash-safe recovery metadata.
- Command execution (`core/security_validator.py`, `core/process_runner.py`, `core/command_executor.py`) enforces strict JSON `{"executable", "args"}` plans, `shell=False`, default-deny allowlisting, and safe executable resolution.
- Phase 5–9 subsystems (`engineering/`, `system_intelligence/`, `download_manager/`, `voice_terminal/`) maintain strict isolation, explicit typed single-use approvals, and privacy-preserving defaults.

All 12 verified integration gaps (`IG-01` through `IG-12`) can be resolved through **targeted, backward-compatible fixes** within existing module boundaries while preserving every public interface, configuration default, and regression invariant.

### 1.2 Non-Negotiable Constraints Preserved
1. **Dependencies & Runtime:** Zero changes to `requirements.txt` (`google-genai==2.7.0`, `python-dotenv==1.2.2`, `rich==15.0.0`), `requirements-lock.txt` (`30` locked packages), or Python target (`3.13.12`).
2. **Zero Side Effects on Startup/Diagnostics:** No automatic model downloads, package installations, privilege escalation, microphone activation, filesystem-wide indexing, or unapproved cloud calls.
3. **Git & Workspace Hygiene:** Zero automatic `git add`, `commit`, `push`, `reset`, `clean`, or `rebase`; `git diff --cached --stat` remains empty; tests and read-only diagnostics (`--help`, `--version`, `doctor`) must never create `neuroshell_memory.db` in the repository root.

---

## 2. Reproducible Pre-Modification Baseline

All measurements below were captured directly prior to any Phase 10 code edits.

### 2.1 Environment & Runtime
- **Python Version:** `Python 3.13.12` (`3.13.12 (tags/v3.13.12:1cbe481, Feb  3 2026, 18:22:25) [MSC v.1944 64 bit (AMD64)]`) via `.venv\Scripts\python.exe`
- **OS / Platform (`platform.platform()`):** `Windows-11-10.0.26300-SP0`
- **Gitleaks Binary:** `8.30.1` (`C:\Users\Sarthak\AppData\Local\Microsoft\WinGet\Packages\Gitleaks.Gitleaks_Microsoft.Winget.Source_8wekyb3d8bbwe\gitleaks.exe`)

### 2.2 Full `unittest` Regression Suite

**Canonical Uncontended Command:**
```powershell
.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -v
```
- **Total Discovered:** `335`
- **Passed:** `333`
- **Failed:** `0`
- **Errored:** `0`
- **Skipped:** `2`
- **Exit Code:** `0` (`OK (skipped=2)`)
- **Runtime:** `108.088s` reported by `unittest` (`112.664s` wall-clock) — matches the reported Phase 9 baseline (`335` tests, `333` passed, `2` skipped; faster than Phase 9's `141.514s`).

**Exact Skipped Tests & Reasons (Windows Sandbox `os.link()` Restriction):**
1. `test_08_hardlink_integration_when_supported (test_duplicate_finder.DuplicateFinderTests.test_08_hardlink_integration_when_supported)`
   - `"os.link() unavailable in environment: [WinError 5] Access is denied: 'C:\\Users\\Sarthak\\AppData\\Local\\Temp\\tmpgvb_0hn8\\real.txt' -> 'C:\\Users\\Sarthak\\AppData\\Local\\Temp\\tmpgvb_0hn8\\link.txt'"`
2. `test_14_hardlink_target_blocked (test_engineering_assistant.Phase5EngineeringTests.test_14_hardlink_target_blocked)`
   - `'Hard links unavailable on this filesystem'`

**Contended-Run Diagnostic Note:**  
During an initial concurrent run where `unittest discover` executed in parallel with a full-workspace Gitleaks scan across `.venv`, CPU/disk contention extended runtime to `493.521s` (`497.745s` wall-clock) and caused **1 transient timeout** in `test_real_temp_git_repo_blocks_commit_when_gitleaks_missing_or_untrusted` (`tests/test_final_hardening.py:50`). Under contention, `agent/git_agent.py:_git()` hit its `20.0s` timeout and returned `'Git inspection failed or timed out. Commit was blocked.'`, which did not match the test's `'Commit blocked'` substring expectation. Standalone execution passed in `1.178s`, and the uncontended full suite passed `333/333` non-skipped tests. Phase 10 will avoid concurrent heavy scans during test runs and normalize fail-closed messages in `agent/git_agent.py:commit_changes()` to begin with `"Commit blocked: ..."`.

### 2.3 Static, Schema, ToolRegistry, Dependency, and Security Baseline

| Check | Command / Source | Verified Baseline Result |
|---|---|---|
| `ToolRegistry` inventory | `agent.tool_registry.build_default_tool_registry()` | `57` tools across `6` categories, `57` unique names, `0` duplicates |
| SQLite `SCHEMA_VERSION` | `memory/models.py:9` | `SCHEMA_VERSION = 6` |
| AST syntax validation | All `.py` files excluding `.venv`, `__pycache__` | `125` files checked, `0` syntax errors |
| Live Gitleaks `8.30.1` scan | `gitleaks.exe dir <target> --redact --no-banner` | **`0` findings** across all production source targets (`main.py`, `core`, `agent`, `memory`, `intelligence`, `engineering`, `system_intelligence`, `download_manager`, `voice_terminal`, `README.md`) |
| Doc/Test fixture Gitleaks note | `gitleaks.exe dir docs` / `tests` | `4` intentional fake examples in `docs/GITLEAKS_VERIFICATION.md` (lines 46–49); `21` intentional synthetic fixtures in `tests/` (`test_final_hardening.py`, `test_independent_security_audit.py`, `test_duplicate_finder.py`). Full-tree `detect --no-git` ignores `.gitignore` and flags `.venv/` + gitignored `.env`, so Gate 2 must scope scans to source targets/exclude fixtures. |
| Dependency manifests | `git diff -- requirements.txt requirements-lock.txt` | Empty (`3` direct pins in `requirements.txt`, `30` locked packages in `requirements-lock.txt`) |
| Git staged index | `git diff --cached --stat` | Empty (`0` staged files) |
| Repo-root DB hygiene | `Test-Path neuroshell_memory.db` | `False` before and after full test suite |
| Working tree baseline | `git status --short` | `10` modified tracked files, `44` untracked files/dirs from prior Phases 1–9 |

---

## 3. System Architecture & Module Inventory (Phases 1–9)

NeuroShell is organized into 8 primary source packages plus the interactive CLI entrypoint (`main.py`) and Windows launcher (`neuroshell.bat`).

| Phase / Layer | Package / Entrypoint | Key Modules & Responsibilities |
|---|---|---|
| **Core CLI & Execution** | `main.py`, `neuroshell.bat`, `core/` | `main.py` (`COMMAND_REGISTRY`, REPL, interactive handlers), `core/config.py` (constants & env helpers), `core/intent_detector.py` (`detect_intent`, `COMMAND_WORDS`), `core/ai_engine.py` (Gemini/Ollama providers & `hybrid_ai_router`), `core/ai_router.py` (legacy router wrapper), `core/security_validator.py` (strict JSON `CommandPlan`, `analyze_command`, `resolve_project_path`, `is_credential_path`), `core/process_runner.py` (`resolve_safe_executable`, `run_process` with `shell=False` & process-group termination), `core/command_executor.py` (`execute_plan`, built-ins), `core/shell_adapter.py` (`detect_shell_profile`, `format_command`), `core/memory_engine.py` (legacy atomic `command_memory.json`). |
| **Phase 1: Persistent Memory** | `memory/` | `memory/models.py` (`SCHEMA_VERSION = 6`, typed records, `PersistentMemoryError`), `memory/store.py` (`MemoryStore` thread-safe transactional SQLite store), `memory/context.py` (bounded context window & deterministic extractive summarization), `memory/manager.py` (`MemoryManager`, session/project isolation, legacy read-only migration, atomic export). |
| **Phase 2 & 3: Project Intelligence & Semantic Search** | `intelligence/` | `intelligence/embeddings.py` (local Ollama `127.0.0.1:11434` & `SEND`-gated Gemini), `intelligence/vector_store.py` (`SQLiteVectorStore` packed `float32` vectors), `intelligence/semantic_search.py` (`SemanticSearchService`), `intelligence/discovery.py` (`.gitignore`-aware traversal, 8 manifest types), `intelligence/parsers.py` (Python `ast` + C/C++/Java/JS/TS/HTML/CSS/SQL heuristic parsers), `intelligence/project_index.py` (`ProjectIndexStore`, `ProjectIndexer`), `intelligence/analysis.py` (`analyze_dependencies`, `find_circular_dependencies`, `analyze_unused_code`, `build_architecture_summary`, `answer_project_question`). |
| **Phase 4 & 7: Agent Orchestration, Git, Cleanup & Duplicates** | `agent/` | `agent/tool_registry.py` (`ToolRegistry`, `57` tools across `6` categories, `ArgRule`, `ToolContext`), `agent/task_models.py` (typed states, `AgentLimits`), `agent/task_planner.py` (DAG validation & replanning), `agent/task_executor.py` (`AgentOrchestrator` with bounded retries, loop guards, crash reconciliation), `agent/checkpoint_store.py` (SQLite v4 runs/results/ledger), `agent/rollback_manager.py` (cleanup snapshots `<= 10 MiB`), `agent/agent_loop.py` & `agent_brain.py` (legacy 8-step loop & org suggestions), `agent/cleanup_agent.py`, `agent/disk_scanner.py`, `agent/dependency_agent.py`, `agent/project_analyzer.py` (`redact_secrets`, `collect_project_excerpts`), `agent/git_agent.py`, `agent/security_scanner.py` (fail-closed Gitleaks), `agent/duplicate_finder.py` (Phase 7 3-stage hashing & `DELETE`-gated cleanup). |
| **Phase 5 & 5.1: Software Engineering & Crash Recovery** | `engineering/` | `engineering/models.py`, `engineering/path_guard.py` (reparse/hardlink/ADS/reserved-name/case-collision guards, UTF-8/BOM/CRLF preservation), `engineering/code_context.py`, `engineering/code_planner.py`, `engineering/patch_engine.py` (atomic writes, single-use hash-bound approvals), `engineering/store.py` (Schema v5/v6 durable raw-byte intents & `reconcile_patch_state`), `engineering/test_runner.py` (sanitized env, AST syntax check, `unittest`/lint runner), `engineering/debug_engine.py`, `engineering/workflow.py` (`EngineeringWorkflowOrchestrator`). |
| **Phase 6: System Intelligence** | `system_intelligence/` | `system_intelligence/models.py`, `collector.py` (`SystemCollector`, 10s TTL cache, `deque(maxlen=300)`, bounded `monitor()`), `cpu.py`, `memory.py`, `gpu.py`, `temperature.py`, `battery.py`, `storage.py`, `processes.py`, `services.py`, `network.py`, `health_analyzer.py` (`analyze_health`), `system_report.py` (`format_system_report`, `format_untrusted_system_context`), `platform_adapters/` (`WindowsAdapter`, `LinuxAdapter`, `UnsupportedPlatformAdapter`). |
| **Phase 8: Downloads, Archives & Package Managers** | `download_manager/` | `url_validator.py` (HTTPS-only, IDNA, SSRF IP blocklist), `network_transport.py` (`PinnedHTTPSConnection`, TLS 1.2+, manual redirects `<= 5`, zero proxy), `filename_policy.py`, `path_guard.py`, `integrity.py` (`CALCULATED_LOCAL_ONLY` vs `INDEPENDENT_VERIFIED`), `download_store.py` (max 100 entries), `download_engine.py` (`DownloadManager`), `archive_inspector.py` & `archive_extractor.py` (manual entry-by-entry extraction, bomb/traversal guards), `package_manager.py` (`PackageInstallationManager`), `platform_adapters/` (`WindowsWingetAdapter`, `LinuxPackageManagerAdapter`, `UnsupportedPackageManagerAdapter`). |
| **Phase 9: Voice Terminal** | `voice_terminal/` | 25 modules: `models.py`, `config.py` (`VoiceConfig`, `VoiceConfigStore`), `privacy.py`, `permissions.py` (`VoicePermissionGuard`), `audio_devices.py`, `audio_processing.py` (pure-stdlib Python 3.13 PCM16 DSP, no `audioop`), `audio_capture.py` (20 MiB cap), `speech_recognition.py`, `speech_synthesis.py`, `transcription.py`, `conversation.py`, `voice_session.py` (12-state machine), `voice_controller.py` (`VoiceController`), `voice_commands.py` (`handle_voice_cli`), `providers/` (`LocalSTTProvider`, `CloudSTTProvider`, `LocalTTSProvider`, `CloudTTSProvider`), `platform_adapters/` (`WindowsAudioAdapter` `winmm.dll`, `LinuxAudioAdapter` ALSA/Pulse, `UnsupportedAudioPlatformAdapter`). |
| **Legacy Empty Directories** | `utils/`, `voice/` | Empty legacy directories retained untouched. |

---

## 4. Startup & Shutdown Lifecycle Flow

### 4.1 Current Behavior (`main.py`)
1. **Launch:** `neuroshell.bat` resolves `.venv\Scripts\python.exe` (or fallback) and executes `python main.py %*`.
2. **Import-time actions:**
   - `core/ai_engine.py` calls `load_dotenv(override=False)` (loading `.env` into `os.environ`) without creating a Gemini client or network connection (`_gemini_client()` is lazy).
   - `main.py` initializes `console = Console()` and `None` module-level singletons (`MEMORY_MANAGER`, `DOWNLOAD_STORE`, `VOICE_CONTROLLER`).
3. **Entrypoint (`main.py:2700`):**
   - `main()` accepts **no `argv` parameter** and ignores `sys.argv[1:]`. Passing `--help`, `--version`, or `doctor` drops directly into the REPL.
   - `main()` unconditionally calls `_get_memory_manager().get_active_session(create_if_missing=True, project_root=Path.cwd())`, which creates `neuroshell_memory.db` in the working/app directory even if the user only wanted help or diagnostics.
   - `if __name__ == "__main__": main()` does not return or propagate integer exit codes.
4. **Shutdown (`main.py:2728`):**
   - `finally:` stops `VOICE_CONTROLLER` if non-`None`, but leaves `MEMORY_MANAGER`, `DOWNLOAD_STORE`, and `VOICE_CONTROLLER` references populated without a unified `shutdown_runtime()` helper, and `handle_system_intel` instantiates a fresh `SystemCollector()` per call instead of maintaining a session collector.

### 4.2 Hardened Phase 10 Target Flow
1. **Non-mutating CLI Pre-Dispatch (`main(argv: Sequence[str] | None = None) -> int`):**
   - Inspects `argv` (`sys.argv[1:]` when `None`):
     - `--help` / `-h`: prints CLI usage, subcommands, and exit codes; returns `0` without touching `MEMORY_MANAGER`, microphone, or network.
     - `--version`: prints NeuroShell version, Python version, and SQLite `SCHEMA_VERSION = 6`; returns `0`.
     - `doctor [--json]`: executes read-only `run_doctor()`, inspecting DB existence *before* any `MemoryStore` or `VoiceConfigStore` call (`VoiceConfigStore(memory_manager=None)` when DB is absent), returning `0` (or `1` on fatal diagnostic error).
     - Unknown flags/subcommands: prints concise usage error and returns `2` without creating `neuroshell_memory.db` or entering the REPL.
     - `[]` (no args): preserves existing interactive REPL startup.
   - `if __name__ == "__main__": raise SystemExit(main())`.
2. **Safe Runtime Singletons & `shutdown_runtime()`:**
   - Lazy `_get_system_collector()` preserves monitoring history across REPL commands (`system monitor` -> `system health`).
   - `shutdown_runtime()` called in `main()`'s `finally:` block stops `VOICE_CONTROLLER` (clearing session consents and active streams), clears `_SYSTEM_COLLECTOR`, `DOWNLOAD_STORE`, `VOICE_CONTROLLER`, and `MEMORY_MANAGER` cleanly so repeated `init`/`shutdown` cycles leak no workers or state.

---

## 5. CLI & Intent Detection Map

### 5.1 Entrypoint Flags & Subcommands (`main.py` / `neuroshell.bat`)
- **Current:** No CLI argument handling (`sys.argv[1:]` ignored).
- **Phase 10 Target:** `neuroshell.bat --help | -h`, `neuroshell.bat --version`, `neuroshell.bat doctor [--json]`, and 0-arg interactive REPL.

### 5.2 Interactive Intents (`core/intent_detector.py` & `main.py:COMMAND_REGISTRY`)

`detect_intent(query)` normalizes whitespace (`re.sub(r"\s+", " ", query.casefold().strip())`) and routes to `COMMAND_REGISTRY` (`14` current handlers + `exit` + Phase 10 `help`/`doctor`):

| Intent Key | Trigger Pattern (`core/intent_detector.py`) | Handler (`main.py`) | Subcommands / Flags |
|---|---|---|---|
| `help` *(Phase 10)* | `^help$` | `_print_top_level_help` | Interactive command overview (zero AI call) |
| `doctor` *(Phase 10)* | `^doctor(?:\b|$)` | `_handle_doctor_command` | `doctor [--json]` (read-only diagnostics) |
| `analyze_project` | `^analyze(?:\s+this)?\s+project` or `\banalyze\s+this\s+project\b` | `handle_analyze_project` | `[path] [local\|locally\|offline\|ollama]` (`SEND` or `LOCAL`) |
| `scan_disk` | `^scan\s+disk(?:\b|$)` | `handle_scan_disk` | `scan disk [path]` |
| `organize_project` | `\borganize project\b` | `handle_organize_project` | Read-only project suggestions |
| `clean_project` | `\bclean project\b` | `handle_clean_project` | Preview + `DELETE` approval |
| `optimize_project` | `\boptimize project\b` | `handle_optimize_project` | `EXECUTE` + `DELETE`/`CREATE` per step |
| `run_agent` | `^agent\s+\S` | `handle_run_agent` | `agent <goal>` (legacy); `agent help\|plan\|run\|tasks\|status\|resume\|cancel\|history\|rollback`; `agent code help\|<goal>\|plan\|propose\|review\|status\|apply\|test\|debug\|reconcile\|history\|rollback [--cloud]` |
| `memory` | `^memory(?:\b|$)` | `handle_memory` | `status\|sessions\|new\|use\|history\|search\|projects\|project\|delete\|clear\|prefs\|pref\|enable\|disable\|export\|migrate\|semantic [status\|index\|reindex\|search\|tasks\|clear]` |
| `project_intel` | `^project(?:\b|$)` | `handle_project_intel` | `index [status]\|reindex\|search\|symbols\|dependencies\|graph\|architecture\|find unused\|ask` (`--embed`, `--prune`, `--cloud`) |
| `system_intel` | `^system(?:\b|$)` | `handle_system_intel` | `help\|overview\|cpu\|memory\|gpu\|temperature\|battery\|storage\|processes\|services\|network\|health\|monitor\|report\|explain [--cloud]` |
| `find_duplicates` | `^duplicates?(?:\b|$)` or `\bfind\s+duplicates?\b` | `handle_find_duplicates` | `help\|scan\|clean [path] [--min-size N] [--include-ignored] [--include-empty] [--limit N] [--keep first\|shortest]` |
| `downloads` | `^downloads?(?:\b|$)` | `handle_downloads` | `help\|preview\|get\|status\|verify` (`--dest`, `--name`, `--sha256`, `--explain [--cloud]`) |
| `archives` | `^archives?(?:\b|$)` | `handle_archives` | `help\|inspect\|preview-extract\|extract` (`--dest`, `--explain [--cloud]`) |
| `install` | `^install(?:\b|$)` | `handle_install` | `help\|status\|search\|info\|preview\|run` (`--manager`, `--scope user\|system`, `--explain [--cloud]`) |
| `voice` | `^voice(?:\b|$)` | `handle_voice` | `help\|status\|devices\|setup\|enable\|start\|stop\|push-to-talk\|ptt\|continuous\|listen\|transcribe\|speak [--cloud]\|providers\|settings\|privacy\|history\|clear-history\|disable` |
| `exit` | `query == "exit"` | REPL break | Stops `VOICE_CONTROLLER` and exits cleanly |
| `general_command` / `general_question` | Token match on `COMMAND_WORDS` vs fallback | `handle_general_ai` | Command memory -> `hybrid_ai_router` -> `execute_system_command` or text response |

---

## 6. Configuration, AI Routing & Secret Redaction Map

### 6.1 Configuration & Environment Precedence
- **`core/config.py`:**
  - `CLOUD_MODEL = "gemini-3.5-flash-lite"`, `LOCAL_MODEL = "llama3"`, `CLOUD_EMBED_MODEL = "gemini-embedding-001"`, `LOCAL_EMBED_MODEL = "nomic-embed-text"`, `LOCAL_EMBED_URL = "http://127.0.0.1:11434/api/embed"`.
  - Env overrides: `GEMINI_MODEL`, `OLLAMA_MODEL`, `GEMINI_EMBED_MODEL`, `OLLAMA_EMBED_MODEL`, `GEMINI_TIMEOUT_SECONDS`, `OLLAMA_TIMEOUT_SECONDS` (clamped `1.0..600.0` via `get_timeout_seconds()`, finite-checked), `NEUROSHELL_MEMORY_DB` (`main.py`), `GITLEAKS_PATH` (`agent/security_scanner.py`, `agent/dependency_agent.py`).
  - Restrictive voice defaults: `VOICE_ENABLED = False`, `VOICE_INTERACTION_MODE = "push_to_talk"`, `VOICE_STORE_AUDIO = False`, `VOICE_STORE_TRANSCRIPTIONS = False`, `VOICE_ALLOW_CLOUD_AUDIO = False`, `VOICE_ALLOW_CLOUD_TEXT = False`, `VOICE_REQUIRE_TRANSCRIPTION_CONFIRMATION = True`.
- **`core/ai_engine.py`:**
  - Loads `.env` (`load_dotenv(override=False)`), preserving existing process environment variables.
  - Lazy `_gemini_client()` with `HttpRetryOptions(attempts=1)` and bounded `HttpOptions(timeout=...)`.
  - `hybrid_ai_router()` tries `cloud_ai()` first, then falls back to `local_ai()`/`local_reasoning()`, propagating `AIProviderCancelled` without fallback and sanitizing error types (`AIError` hierarchy).
- **`voice_terminal/config.py` (`VoiceConfigStore`):**
  - Supports `24` `NEUROSHELL_VOICE_*` environment overrides (`_ENV_MAP`).
  - **Defect identified (`IG-07`):** Currently applies `env` first and overwrites from `MemoryManager` preferences (and returns `_in_memory_cache` early when `memory_manager is None`). Target precedence: `core.config defaults < persisted MemoryManager prefs (or _in_memory_cache) < NEUROSHELL_VOICE_* env overrides`, with `store_audio = False` enforced fail-closed at every stage.

### 6.2 Secret Redaction & Env Stripping
- **`agent/project_analyzer.py` (`redact_secrets`):** Redacts PEM private keys, base64 PEM headers, Google API/OAuth keys, AWS keys, GitHub/GitLab/HF/PyPI/OpenAI/Anthropic/Stripe/Slack tokens, Slack webhooks, `Bearer`/`Basic` auth headers, JWTs, URL credentials, quoted/triple-quoted credential assignments, and high-entropy hex/compact literals (`_shannon_entropy`).
- **Gap identified (`IG-03`, `IG-04`, `IG-08`):** `core/process_runner.py:run_process` currently falls back to `os.environ.copy()` when `env=None` (meaning `.env` secrets loaded by `core/ai_engine.py` leak into child subprocesses), `execute_system_command` prints `cat`/`type` file output unredacted, and `_SECRET_PATTERNS` misses unquoted `.env`/HTTP-header secrets.

---

## 7. ToolRegistry & Agent Orchestration Map

### 7.1 `ToolRegistry` (`agent/tool_registry.py`)
`build_default_tool_registry()` registers **57** uniquely named tools across **6** categories. Risk levels (`RiskClass`), `mutating` flags, and `required_permission` tokens are statically defined on `ToolSpec` and enforced by `ToolRegistry.execute()`, independent of any AI plan.

| Category | Count | Tools (`risk_class` / `mutating` / `required_permission`) |
|---|---|---|
| `downloads` | **7** | `download_preview` (`read_only`/`False`/`none`), `download_file` (`medium`/`True`/`DOWNLOAD FILE`), `download_status` (`read_only`/`False`/`none`), `download_verify` (`read_only`/`False`/`none`), `inspect_archive` (`read_only`/`False`/`none`), `extract_archive_preview` (`read_only`/`False`/`none`), `extract_archive` (`medium`/`True`/`EXTRACT ARCHIVE`) |
| `git` | **4** | `check_git_status` (`read_only`/`False`/`none`), `git_staged_diff` (`read_only`/`False`/`none`), `init_git` (`medium`/`True`/`INIT GIT`), `commit_code` (`high`/`True`/`REVIEWED COMMIT`) |
| `memory` | **6** | `memory_conversations` (`read_only`/`False`/`none`), `memory_project_list` (`read_only`/`False`/`none`), `memory_semantic_search` (`read_only`/`False`/`none`), `memory_similar_tasks` (`read_only`/`False`/`none`), `agent_execution_history` (`read_only`/`False`/`none`), `code_task_history` (`read_only`/`False`/`none`) |
| `project_intel` | **11** | `project_index` (`low`/`False`/`none`), `project_architecture` (`read_only`/`False`/`none`), `project_search` (`read_only`/`False`/`none`), `project_symbols` (`read_only`/`False`/`none`), `project_dependencies` (`read_only`/`False`/`none`), `project_graph` (`read_only`/`False`/`none`), `project_circular_deps` (`read_only`/`False`/`none`), `project_find_unused` (`read_only`/`False`/`none`), `project_analyze_local` (`low`/`False`/`LOCAL`), `project_analyze_cloud` (`medium`/`False`/`SEND`), `code_detect_tests` (`read_only`/`False`/`none`) |
| `system` | **24** | `scan_disk`, `inspect_project`, `organize_project`, `check_dependencies`, `plan_cleanup` (`read_only`/`False`/`none`); `cleanup_project` (`medium`/`True`/`DELETE`); `system_overview`, `system_cpu`, `system_memory`, `system_gpu`, `system_temperature`, `system_battery`, `system_storage`, `system_processes`, `system_services`, `system_network`, `system_health`, `system_monitor`, `find_duplicates`, `package_manager_status`, `search_packages`, `inspect_package`, `install_package_preview` (`read_only`/`False`/`none`); `install_package` (`high`/`True`/`INSTALL PACKAGE`) |
| `voice` | **5** | `voice_status`, `voice_list_devices`, `voice_session_status`, `voice_transcribe` (`read_only`/`False`/`none`); `voice_speak` (`low`/`False`/`none`). *(Mic capture/continuous recording are intentionally excluded from `ToolRegistry`.)* |

### 7.2 Agent Orchestration, Checkpoints & Rollback (`agent/`)
- **DAG Planner (`agent/task_planner.py`):** Validates acyclic task dependencies (`depends_on`), bounded task counts, and tool-ID membership against `ToolRegistry`.
- **Orchestrator (`agent/task_executor.py`):** Enforces `AgentLimits` (max steps, retries, replan iterations, tool calls, elapsed budget, output char cap), loop detection, `ToolContext.approve_token` gating for mutating/external tools, and SQLite v4 checkpointing (`agent_runs`, `agent_task_results`, `agent_ledger`).
- **Crash Reconciliation & Rollback (`agent/rollback_manager.py`, `engineering/`):** Interrupted mutating tasks transition to `REQUIRES_RECONCILIATION` on `resume_run`; cleanup snapshots (`<= 10 MiB`) support typed `ROLLBACK`; non-reversible actions (`init_git`, `commit_code`, `download_file`, `extract_archive`, `install_package`) are explicitly recorded as `reversible=0` with limitation notes.

---

## 8. SQLite Persistence Overview (`SCHEMA_VERSION = 6`)

`memory/store.py` (`MemoryStore`) manages transactional SQLite persistence (`DEFAULT_DB_PATH = <repo>/neuroshell_memory.db` unless `NEUROSHELL_MEMORY_DB` or explicit path is supplied), enforcing `PRAGMA foreign_keys = ON` on every connection and rejecting schema versions `> 6`.

| Migration Version | Tables Created | Purpose & Foreign-Key / Index Guarantees |
|---|---|---|
| **v1** | `schema_migrations`, `projects`, `sessions`, `messages`, `project_memories`, `preferences`, `legacy_command_imports`, `legacy_command_entries` | Core conversation & project memory, preferences (with sensitive-key rejection), read-only `command_memory.json` import tracking. FKs: `sessions.project_id -> projects(id) ON DELETE SET NULL`, `messages.session_id -> sessions(id) ON DELETE CASCADE`, `project_memories.project_id -> projects(id) ON DELETE CASCADE`. |
| **v2** | `embeddings` | Packed `float32` semantic vectors keyed by `UNIQUE(source_type, source_id, model_name, model_version)` with `dimension > 0`. Deletion methods clean orphan vectors. |
| **v3** | `code_files`, `code_symbols`, `code_imports`, `code_relations`, `code_manifests`, `code_index_meta` | Phase 3 local code graph (`ON DELETE CASCADE` to `projects` and `code_files`). |
| **v4** | `agent_runs`, `agent_task_results`, `agent_ledger`, `agent_rollbacks` | Phase 4 checkpointed DAG state, execution ledger, and rollback snapshots (`ON DELETE CASCADE` to `agent_runs`). |
| **v5** | `code_tasks`, `code_patches`, `code_test_runs` | Phase 5 engineering tasks, single-use patch approvals, and validation run history (`ON DELETE CASCADE` to `code_tasks`). |
| **v6** | `code_patch_operations` | Phase 5.1 durable raw-byte patch intent journal (`UNIQUE(patch_id, op_index)`), enabling `reconcile_patch_state` crash recovery. |

**Persistence Hardening Gaps (`IG-10`):**
1. `_project_id_for_root` unconditionally calls `.casefold()`, which collapses distinct case-sensitive POSIX paths (`/tmp/App` vs `/tmp/app`).
2. `MemoryStore._connect()` does not check `self.db_path.is_symlink()` and can leak raw `sqlite3.Error` outside `initialize()`.
3. No read-only `health_check()` exists for `neuroshell doctor` (opening via `file:...?mode=ro` URI only when DB already exists).
4. `export_all()` returns stored rows without a final defensive `redact_secrets` pass.

---

## 9. Cross-Platform Adapters Matrix

| Subsystem | Windows Implementation & Verification Status | Linux Implementation & Verification Status | Unsupported OS Fallback |
|---|---|---|---|
| **Shell / Process (`core/shell_adapter.py`, `core/process_runner.py`)** | `ShellProfile("windows", ...)` (`list2cmdline`), `CREATE_NEW_PROCESS_GROUP`, `CTRL_BREAK_EVENT`, `NoDefaultCurrentDirectoryInExePath=1`, Windows script wrapper blocking (`.bat`, `.cmd`, `.ps1`, etc.). **Host-verified (live Windows 11).** | `ShellProfile("posix", "Linux", ...)` (`shlex.join`), `start_new_session=True`, `os.killpg(..., SIGTERM)`, POSIX allowlisted commands (`which`, `uname`). **Mock-verified.** | `ShellProfile("unknown", ...)` |
| **System Intelligence (`system_intelligence/platform_adapters/`)** | `WindowsAdapter`: Win32 `ctypes` (`GetSystemTimes`, `GlobalMemoryStatusEx`, `GetSystemPowerStatus`, `CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `iphlpapi`), `winreg`, `sc query`, optional `nvidia-smi`. **Host-verified (live).** | `LinuxAdapter`: `/proc/stat`, `/proc/meminfo`, `/proc/net/dev`, `/proc/PID/*`, `/sys/class/thermal`, `/sys/class/power_supply`, `/sys/class/drm`, `os.statvfs`, optional `nvidia-smi`/`systemctl`. **Mock-verified via synthetic `/proc`/`/sys` fixtures.** | `UnsupportedPlatformAdapter` (`CapabilityStatus.UNSUPPORTED`) |
| **Package Managers (`download_manager/platform_adapters/`)** | `WindowsWingetAdapter`: `winget` (`--scope user`/`machine`, `--accept-package-agreements`, zero auto-elevation). **Host-verified + mock-verified.** | `LinuxPackageManagerAdapter`: `apt`/`apt-get`, `dnf`, `pacman`, `flatpak` (`--user` default, non-root install blocked cleanly without `sudo`/`su`/`doas`/`pkexec`). **Mock-verified.** | `UnsupportedPackageManagerAdapter` |
| **Voice Terminal Audio (`voice_terminal/platform_adapters/`)** | `WindowsAudioAdapter`: pure-stdlib `ctypes` `winmm.dll` (`waveIn*`, `waveOut*`, `WAVEINCAPSW`, `WAVEOUTCAPSW`). **Unit/adapter-verified; live mic/speaker hardware environment-dependent.** | `LinuxAudioAdapter`: `/proc/asound/cards`, `arecord`/`parecord`/`aplay`/`paplay` with strict `validate_linux_device_id()` and `shell=False`. **Mock-verified.** | `UnsupportedAudioPlatformAdapter` |

---

## 10. Security Boundaries & Invariants

1. **Structured Command Plans (`core/security_validator.py`, `core/process_runner.py`):**
   - Strict JSON `{"executable", "args"}` only; duplicate keys, shell operators, shells/interpreters, privilege tools, and unknown executables are denied by default.
   - `shell=False`, sanitized `PATH` excluding CWD/app-root/project-root, Windows script-extension block, process-group timeout/Ctrl+C cleanup.
2. **Single-Use Operation-Bound Typed Approvals:**
   - Distinct tokens across subsystems: `CREATE`, `DELETE`, `EXECUTE`, `LOCAL`, `SEND`, `INIT GIT`, `REVIEWED COMMIT`, `ROLLBACK`, `CLEAR`, `APPROVE`, `APPLY PATCH`, `DELETE FILE`, `MODIFY STAGED FILE`, `MODIFY MANIFEST`, `RUN TESTS`, `DOWNLOAD FILE`, `EXTRACT ARCHIVE`, `INSTALL PACKAGE`, `SEND AUDIO`, `SEND TEXT`.
   - Phase 5/8 bind approvals to cryptographic SHA-256 operation digests (`approval_digest`) and mark them single-use.
3. **Git & Secret Scanning (`agent/git_agent.py`, `agent/security_scanner.py`):**
   - NeuroShell never runs `git add`/`push`/`reset`/`clean`/`rebase`.
   - `commit_changes()` inspects staged-only files, blocks credential paths (`is_credential_path`), verifies `write-tree` pre- and post-approval (TOCTOU guard), and runs fail-closed Gitleaks `git --staged --redact`.
4. **Filesystem & Patch Guards (`core/security_validator.py`, `engineering/path_guard.py`, `download_manager/path_guard.py`):**
   - Canonical root containment, symlink/junction/reparse-point blocking on every path segment, hardlink detection, Windows ADS (`:`), reserved device names (`CON`, `PRN`, `NUL`, etc.), trailing space/dot rejection, case-collision detection, atomic writes (`tempfile` + `fsync` + `os.replace`).
5. **Network, SSRF, Archives & Installers (`download_manager/`):**
   - HTTPS-only, IDNA normalization, SSRF blocklist (`loopback`, `private`, `link-local`, `multicast`, `reserved`, `unspecified`, IPv4-mapped IPv6, mixed public+private DNS answers), DNS-pinned `PinnedHTTPSConnection`, TLS 1.2+ with `CERT_REQUIRED` & `check_hostname=True`, manual redirect revalidation (`<= 5`), zero proxy use.
   - Streaming size caps, ZIP/TAR bomb ratios (`100:1`, `10,000` entries, `2 GiB` total, `512 MiB` file), manual entry-by-entry extraction (never `extractall()`), `is_installer_file()` auto-execution block.
6. **Voice Isolation & Privacy (`voice_terminal/permissions.py`, `privacy.py`, `config.py`):**
   - `voice.enabled=False` and `store_audio=False` fail-closed defaults.
   - `VoicePermissionGuard.is_voice_allowed_for_typed_approval()` always returns `False`; spoken intents `voice`/`exit` are blocked in `_voice_dispatch`; `SEND AUDIO` and `SEND TEXT` consents are strictly separated and cleared on stop/disable.
   - Missing local STT/TTS engines and unconfigured `CloudTTSProvider` (`is_available() == False`) degrade honestly to text-only mode without silent cloud fallback.

---

## 11. Verified Integration Gaps, Defects, Targeted Fixes & Compatibility Risks

| ID | Severity | Location & Symbol | Verified Defect / Gap | Targeted Fix (Preserves Public APIs) |
|---|---|---|---|---|
| **IG-01** | **High** | `main.py` (`main`, `__main__`), `neuroshell.bat`, `core/intent_detector.py` (`detect_intent`) | `main.py` ignores `sys.argv[1:]` (`neuroshell.bat --help` / `doctor` enters `input()` REPL) and drops exit codes; no `neuroshell doctor` command exists; interactive `help` / `doctor` fall through to AI. | Parse `argv: Sequence[str] \| None = None` (`--help`/`-h`, `--version`, `doctor [--json]`, exit `0`/`1`/`2`), propagate exit code via `raise SystemExit(main())`, keep 0-arg REPL launch, and route `help` & `doctor` in `detect_intent()`/`COMMAND_REGISTRY`. |
| **IG-02** | **Medium** | `main.py` (`main`, `_get_memory_manager`, `_get_voice_controller`) | No `shutdown_runtime()` cleanup; read-only CLI paths (`--help`, `--version`, `doctor`, exit `2`) must not create `neuroshell_memory.db` (calling `_get_voice_controller()` inside `doctor` would call `_get_memory_manager()`). | Add `shutdown_runtime()` in `main()` `finally:`; keep `doctor` / `--help` / `--version` strictly off `_get_memory_manager()`, checking `db_path.exists()` first and using `VoiceConfigStore(memory_manager=None)` when DB is absent. Preserve `MEMORY_MANAGER` behavior in existing handlers. |
| **IG-03** | **High (Security)** | `core/process_runner.py` (`run_process`), `core/command_executor.py`, `agent/git_agent.py`, `engineering/path_guard.py`, `voice_terminal/providers/local_tts.py`, `voice_terminal/platform_adapters/linux.py` | `.env` secrets (e.g., `GEMINI_API_KEY`) loaded into `os.environ` by `core/ai_engine.py` leak into child processes when `run_process(..., env=None)` or `{**os.environ, ...}` is used. | Add `build_safe_subprocess_env()` in `core/process_runner.py` stripping API keys/tokens/secrets/credentials/passwords; default `run_process(..., env=None)` to `build_safe_subprocess_env()`, and update explicit `os.environ` callers (`git_agent`, `command_executor`, `path_guard`, `local_tts` `Popen`, `linux.py` `Popen`). |
| **IG-04** | **Medium (Security)** | `main.py:867` (`execute_system_command`) | `cat`/`type` output (`result.output`) prints to console without `redact_secrets()`. | Apply `redact_secrets(result.output)` in `execute_system_command()` before printing. |
| **IG-05** | **Medium** | `main.py:1460` (`handle_system_intel`) | Creates a new `SystemCollector()` per command when `collector is None`, discarding monitoring history between `system monitor` and `system health`/`explain`. | Add lazy thread-safe `_get_system_collector()` cleared by `shutdown_runtime()`, preserving `collector=` injection for tests. |
| **IG-06a** | **Medium** | `agent/tool_registry.py:149` (`ToolRegistry.validate_args`) | `ArgRule(float, ...)` rejects JSON `int` values (e.g., `1`) and allows `float("nan")`/`inf` to bypass `min_value`/`max_value`. | Accept `(int, float)` (excluding `bool`) for `float` rules, coerce to `float`, and reject `not math.isfinite(value)`. |
| **IG-06b** | **Medium** | `system_intelligence/collector.py:124` (`SystemCollector.monitor`) | `min(max(float(interval_seconds), 0.5), 60.0)` propagates `NaN`, causing `ValueError` in `time.sleep` or infinite loops. | Validate `math.isfinite` and `> 0` for `interval_seconds` and `duration_seconds` at `monitor()` entry. |
| **IG-06c** | **Medium** | `main.py` (`_handle_agent_code`, `handle_run_agent`, `handle_find_duplicates`, `handle_scan_disk`) | `agent code` CLI lacks `propose` and `reconcile` (present in `EngineeringWorkflowOrchestrator`); `user_input[len("agent "):]` mis-slices tabs; `duplicates` flags at EOL emit `Unknown option`; `handle_scan_disk` line 141 omits `markup=False`. | Add `agent code propose <task_id> [--cloud]` and `reconcile <task_id>`; use regex whitespace split in `handle_run_agent`; emit explicit missing-value errors in `handle_find_duplicates`; add `markup=False` in `handle_scan_disk`. |
| **IG-06d** | **Low** | `main.py:2589` (`_print_voice_help`), `voice_terminal/voice_commands.py:61` | Help text omits `[--cloud]` on `voice speak <text>` despite implementation and documentation. | Update both help strings to `voice speak <text> [--cloud]`. |
| **IG-07** | **Medium** | `voice_terminal/config.py:345` (`VoiceConfigStore.load`) | `load()` applies env vars first and overwrites from `MemoryManager` preferences (and short-circuits `_in_memory_cache`), breaking `NEUROSHELL_VOICE_*` overrides once any setting is saved. | Enforce precedence `defaults < MemoryManager prefs (or _in_memory_cache) < NEUROSHELL_VOICE_* env overrides`, keeping `store_audio=False` fail-closed at every stage. |
| **IG-08** | **Medium (Security)** | `agent/project_analyzer.py:42` (`_SECRET_PATTERNS`), `main.py` error handlers | `_SECRET_PATTERNS` misses unquoted `.env`-style (`KEY=val`) and HTTP-header (`X-Api-Key: val`) secrets; `main.py` exception handlers do not uniformly redact secrets or separate normal vs `NEUROSHELL_DEBUG` output. | Add constrained `.env`/HTTP-header patterns (excluding Python expressions, booleans, numbers, `[REDACTED` so `.py` code & `VoiceConfig` have zero false positives); add `_format_user_error()` with `redact_secrets` + `NEUROSHELL_DEBUG`. |
| **IG-09** | **Medium** | `agent/dependency_agent.py:16` (`LOCAL_PACKAGES`) | `LOCAL_PACKAGES` omits Phases 1–9 packages (`memory`, `intelligence`, `engineering`, `system_intelligence`, `download_manager`, `voice_terminal`). | Expand `LOCAL_PACKAGES` to include all first-party packages. |
| **IG-10** | **Medium (Cross-Platform/DB)** | `memory/store.py:44,432,1022` | `_project_id_for_root` unconditionally `.casefold()`s paths (colliding POSIX case-distinct dirs); `_connect()` lacks symlink guard and raw `sqlite3.Error` wrapping; no read-only `health_check()`; `export_all()` lacks defensive final redaction pass. | Casefold only when `os.name == "nt"`; reject `db_path.is_symlink()`; wrap `sqlite3.Error` into `PersistentMemoryError`; add read-only `health_check()`; apply defensive `redact_secrets` in `export_all()`. |
| **IG-11** | **Low** | `agent/tool_registry.py:1653` (`_handle_voice_transcribe`) | Passing `"language": ""` forwards `""` instead of `None`. | Normalize `language=args.get("language") or None`. |
| **IG-12** | **High (Docs/Honesty)** | `docs/FEATURE_INVENTORY.md:15`, `README.md`, `docs/*.md` | `FEATURE_INVENTORY.md` states `schema v3` instead of `v6`; docs lack `neuroshell doctor`, `agent code propose/reconcile`, `CloudTTSProvider` stub honesty, and Phase 10 capability matrix. | Fix `v3` -> `v6`, update all required docs, and publish `FINAL_INTEGRATION_ARCHITECTURE.md` and `PHASE_10_COMPLETION_REPORT.md` with explicit capability matrix. |

**Additional Compatibility Risks Monitored:**
- **Contended `git_agent._git` Timeout:** Under heavy concurrent disk/CPU load, `git diff --cached` / `write-tree` can exceed `20.0s`; normalizing all fail-closed returns in `commit_changes()` to `"Commit blocked: ..."` ensures deterministic caller/test behavior while keeping the fail-closed timeout intact.
- **Test Isolation with `sys.argv`:** Because `unittest discover -s tests -v` populates `sys.argv[1:]`, any unit tests invoking `main.main()` must pass explicit `argv=[]` or `argv=[...]` (or patch `sys.argv`), while keeping zero-argument `main.main()` invocations backward-compatible for CLI users.
- **Honest Optional Capability Reporting:** `LocalSTTProvider` (`faster-whisper`/`vosk`/`whisper`), `LocalTTSProvider` (`pyttsx3`/`piper`/`espeak-ng`/`espeak`), and `CloudTTSProvider` (transport-pluggable stub returning `is_available() == False` until wired) must be reported transparently in `neuroshell doctor` (`DISABLED`, `NOT_CONFIGURED`, `TEXT_ONLY`, `UNAVAILABLE`) without installing packages or activating audio hardware.

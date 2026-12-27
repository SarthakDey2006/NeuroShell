# Interactive Home Menu Implementation Report

**Date:** 2026-12-26  
**NeuroShell Version:** `0.10.0` | **Python:** `3.13.12` (Windows 11) | **SQLite Schema:** `v6`

## 1. Existing Interface Analysis

Before modification, launching `main.py` interactively printed only a single-line welcome banner (`Welcome to NeuroShell AI Terminal`) followed by a raw `NeuroShell >` prompt. Users had to memorize CLI command prefixes (`system ...`, `project ...`, `agent code ...`, `duplicates ...`, `downloads ...`, `archives ...`, `install ...`, `voice ...`, `memory ...`, `doctor`, `help`), and several registered `ToolRegistry` tools (`project_circular_deps`, `code_detect_tests`, `inspect_project`, `check_dependencies`, `plan_cleanup`, `check_git_status`, `git_staged_diff`, `init_git`, `commit_code`, `voice_session_status`) were not surfaced as top-level interactive commands.

## 2. Complete Feature Inventory (Phase 1 Discovery)

Discovered across the full repository:

- **CLI entrypoints:** `--help` / `-h`, `--version`, `--voice-ui`, `doctor [--json]`, exit `2` on unknown flags (`neuroshell.bat`, `neuroshell-voice.bat`).
- **`COMMAND_REGISTRY` (16 handlers):** `help`, `doctor`, `analyze_project`, `scan_disk`, `organize_project`, `clean_project`, `optimize_project`, `run_agent`, `memory`, `project_intel`, `system_intel`, `find_duplicates`, `downloads`, `archives`, `install`, `voice` (+ fallback `handle_general_ai`).
- **`ToolRegistry` (57 unique tools across 6 categories):**
  - `downloads` (7): `download_file`, `download_preview`, `download_status`, `download_verify`, `extract_archive`, `extract_archive_preview`, `inspect_archive`
  - `git` (4): `check_git_status`, `commit_code`, `git_staged_diff`, `init_git`
  - `memory` (6): `agent_execution_history`, `code_task_history`, `memory_conversations`, `memory_project_list`, `memory_semantic_search`, `memory_similar_tasks`
  - `project_intel` (11): `code_detect_tests`, `project_analyze_cloud`, `project_analyze_local`, `project_architecture`, `project_circular_deps`, `project_dependencies`, `project_find_unused`, `project_graph`, `project_index`, `project_search`, `project_symbols`
  - `system` (24): 12 System Intelligence tools, 5 OS package manager tools, 7 workspace/file/cleanup/duplicate tools
  - `voice` (5): `voice_list_devices`, `voice_session_status`, `voice_speak`, `voice_status`, `voice_transcribe`
- **Additional standalone capability:** `agent.security_scanner.scan_for_secrets()` (fail-closed staged Gitleaks scan).
- **Availability reality (verified via `main.py doctor`):**
  - `AVAILABLE`: `python_runtime`, `dependencies`, `cloud_ai` (key configured; offline), `local_ai` (Ollama binary present), `sqlite_memory` (`v6/6`), `tool_registry` (`57` unique tools), `git`, `gitleaks`, `system_intelligence` (`WindowsAdapter`), `voice_terminal` (with `faster_whisper=AVAILABLE`, `stt_mode=local`, `inputs=1`, `outputs=1`).
  - `UNAVAILABLE`: `download_and_packages` OS package manager (`winget` not found on safe PATH; HTTPS/TLS and archive tools remain available).
  - `NOT_CONFIGURED`: `cloud_tts` (existing transport-pluggable stub; no TTS added to the new flow).

## 3. Final Menu Structure

12 top-level Home Menu categories + 4 nested submenus (100% `ToolRegistry` coverage verified: **57/57** registered tools, `0` missing, `0` unknown):

1. **[1] AI Assistant** — Ask a Question (hybrid), Propose Safe OS Command, Analyze Project (Local Ollama Only), Analyze Project (Cloud Gemini or Local Ollama), AI Provider & Model Overview.
2. **[2] System Intelligence** — Overview, CPU, RAM/Swap, GPU, Temperature, Battery, Storage, Processes, Services, Network, Health & Bottlenecks, Live Monitor, Detailed Report, Ask AI About System Health.
3. **[3] Project Intelligence** — Analyze Project, Build/Update Index, Force Re-Index, Index Status, Architecture, Dependencies & Manifests, Module Import Graph, Circular Dependencies (`ToolRegistry`), Unused & Duplicate Code, Search Symbols, Semantic Code Search, Ask Project Questions.
4. **[4] Software Engineering** — Workflow, Plan, Detect Validation/Test Tools (`ToolRegistry`), Propose, Review, Apply, Run Tests, Debug, Status, Reconcile, Rollback, History.
5. **[5] Agentic AI & Workflows** — Plan DAG, Run Checkpointed Goal, Run Legacy 8-Step Agent, List Runs, Run Status, Resume, Cancel, Execution Ledger History, Rollback Snapshot.
6. **[6] File Management & Utilities** — Find Duplicate Files, Clean Duplicate Files (preview + `DELETE`), Scan Disk, List Eligible Project Files (`ToolRegistry`), Organize Project, Preview Cleanup Candidates (`ToolRegistry`), Clean Disposable Folders (`DELETE`), Optimize Project.
7. **[7] Downloads & Installation** *(nested submenus)*:
   - **Safe HTTPS Downloads** (`preview`, `get`, `status`, `verify`)
   - **Archive Inspector & Extractor** (`inspect`, `preview-extract`, `extract`)
   - **OS Package Manager** (`status`, `search`, `info`, `preview`, `run`) — carries honest `download_and_packages` badge
8. **[8] Voice Assistant** — One-Turn Mic Capture (auto-submit), Launch Desktop Voice Panel (`voice ui`), Status, Session Details (`ToolRegistry`), View/Switch STT Mode, List Devices, Setup Check, Providers, Privacy, Settings, Transcribe WAV, Legacy Push-to-Talk, Legacy Continuous VAD, Enable/Start, Stop/Disable, History, Clear History, Verify/Prepare Faster-Whisper Small, Legacy CLI `voice speak` (marked as existing feature; CloudTTS stub).
9. **[9] Memory & History** — Status, Sessions, History, Keyword Search, **Semantic Search & Embeddings** *(nested submenu: status, index, reindex, search, tasks, clear)*, New/Switch Session, Project Memories, Add/Edit/Delete Memory, Clear Session/All, Preferences, Export JSON, Migrate Legacy `command_memory.json`.
10. **[10] Git & Development Tools** — Git Status (`ToolRegistry`), Staged Diff (`ToolRegistry`), Gitleaks Staged Secret Scan, Check Python Imports & Gitleaks (`ToolRegistry`), Initialize Git (`INIT GIT`), Commit Pre-Staged Changes (`REVIEWED COMMIT`).
11. **[11] Additional Features** — Browse All Registered Tools (live dynamic view of all 57 tools), Run Any Existing CLI Command, CLI Command Reference (`help`), Legacy Command Memory Summary.
12. **[12] Settings & Diagnostics** — `doctor`, `doctor --json`, AI & Model Configuration, Voice Mode & Privacy Settings, Enable/Disable Persistent Memory, Version & Runtime Info.

Footer controls consistently offer `[M] Speak using microphone`, `[B] Back` (in submenus), `[H] Home`, and `[0] Exit`.

## 4. Architecture & Design Decisions

Implemented as a standalone `navigation/` package with zero circular imports and zero new runtime dependencies:

- `navigation/models.py` — `ActionKind`, `InputField`, `MenuItem`, `MenuCategory`, `CapabilityStatus`, `NavigationState`, `InterpretationResult`.
- `navigation/catalog.py` — Single source of truth for the menu tree and capability registry, verified dynamically against `build_default_tool_registry()`.
- `navigation/interpreter.py` — Deterministic input interpreter combining integer selection, nav shortcuts (`H`/`B`/`0`/`M` and NL equivalents), direct CLI command passthrough via `detect_intent()`, natural-language overlap disambiguation (preventing English words like `"files."` from being treated as directory paths), compound system queries (`"cpu and gpu"`), ambiguity clarification, and general AI passthrough.
- `navigation/renderer.py` — Clean Rich/plain-text-safe (`markup=False`) renderer with acronym-safe display formatting, honest doctor-sourced badges, no repeated welcome banners in submenus, and compact post-action navigation bars.
- `navigation/voice_bridge.py` — Thin privacy-preserving bridge reusing `VoiceController.get_next_provider()`, `begin_ui_recording_authorization()`, and `run_one_click_turn()` with a one-shot duplicate-submission guard and zero TTS.
- `navigation/router.py` — `NavigationRouter` owning pure navigation state (completely isolated from SQLite conversation/project memory) and routing directly through existing `COMMAND_REGISTRY`, `handle_general_ai`, `ToolRegistry.execute()`, `scan_for_secrets()`, `suggest()`, and `run_doctor()`.
- `navigation/__init__.py` — Public module exports.

### Minimal Edits to Existing Files

- `main.py`: Wired interactive startup (empty `argv`) to `NavigationRouter.run_loop()`, extended `_voice_dispatch()` so the graphical Voice Panel (`--voice-ui` / `voice ui`) also benefits from safe NL capability routing while keeping `voice`/`exit` blocks and keyboard-only approvals intact, and updated the `--help` line describing interactive startup.
- `agent/dependency_agent.py`: Added `"navigation"` to `LOCAL_PACKAGES`.
- `README.md` and `USER_MANUAL.md`: Documented the new unified Home Menu, categories, keyboard/NL/voice navigation, and approval/security rules.

## 5. Voice Integration Details

- Preserves existing `VoiceController`, `FasterWhisperSTTProvider` (`C:\AI-Models\faster-whisper\small`, CPU INT8), Gemini Cloud STT, `AUTO` / `CLOUD` / `LOCAL` modes, language config, and `store_audio=False`.
- No background recording, no always-listening loop, no hidden activation (`initiated_by_user=True` enforced).
- In `LOCAL` mode, `cloud_auth=None` and zero cloud requests are made.
- In `CLOUD` or online `AUTO` mode, first-use privacy disclosure must be explicitly acknowledged (`ENABLE`) or declined (`LOCAL` disables cloud recognition / anything else cancels). Once acknowledged, deliberate `[M]` activation mints a single-use `cloud_auth` for that recording so the user does **not** need to type `SEND AUDIO`.
- Transcripts are auto-submitted through `NavigationRouter.dispatch_voice_transcript()` (one-shot guard prevents duplicate submission). Zero TTS is invoked.

## 6. Security Preservation Details

- Menu selections, natural-language routes, and voice transcripts **never** grant permissions or bypass `COMMAND_REGISTRY` / `ToolRegistry` validation.
- Destructive/sensitive operations (`DELETE`, `SEND`, `LOCAL`, `INIT GIT`, `REVIEWED COMMIT`, `DOWNLOAD FILE`, `EXTRACT ARCHIVE`, `INSTALL PACKAGE`, `EXECUTE`, `CREATE`, `ROLLBACK`, `CLEAR`) still prompt on the **real keyboard** `input_fn`.
- Spoken `"exit"` and `"voice ..."` commands remain blocked via `VoicePermissionError`.
- All rendered output uses `markup=False` to block Rich markup injection from untrusted strings.
- Fixed a bug caught by unit testing where `RollbackManager` was passed `mm.store` instead of `AgentCheckpointStore(mm.store)` in `navigation/router.py` and `main._voice_dispatch`.

## 7. Verification Record

- **New unit/integration suite (`tests/test_interactive_home_menu.py`):** **41/41 passed** (covering feature discovery, menu rendering, hierarchical/nested navigation, post-action `[1]`, state isolation, NL routing, compound queries, ambiguity clarification, voice privacy/LOCAL/CLOUD/one-shot/no-TTS, Enter-watcher thread cleanup, security blocks & typed `DELETE` enforcement, Windows path backslash preservation in `voice_commands._parse_cli_tokens`, `main._voice_dispatch` `SCAN_SECRETS` parity, and `main.main()` integration).
- **Full repository `unittest` suite (`discover -s tests -p "test_*.py"`):** **468 run | 466 passed | 0 failed | 0 errors | 2 pre-existing Windows sandbox `os.link()` skips** (`138.559s`).
- **Syntax check (`py_compile`):** Passed cleanly on `main.py`, `agent/dependency_agent.py`, `voice_terminal/voice_commands.py`, all 7 `navigation/*.py` modules, and `tests/test_interactive_home_menu.py`.
- **Dependency check (`agent.dependency_agent.check_dependencies('.')`):** `All source imports and required external tools are available.`
- **CLI compatibility checks:** `main.py --help` (`0`), `main.py --version` (`0`), `main.py --bogus` (`2`), `neuroshell.bat --version` (`0`), `main.py doctor` (`0`).
- **Live startup smoke test (with temporary `NEUROSHELL_MEMORY_DB`):** Verified Home Menu rendering, `[7]` Downloads & Installation submenu showing honest `[unavailable]` badge on `OS Package Manager` only, and clean `0` exit.

## 8. Known Limitations

- Live audio microphone capture and live Gemini Cloud STT transcription were **not** exercised over real hardware/network in this automated session; voice bridge tests used `_FakeVoiceController` matching the real `VoiceController` contract.
- Live `winget` installs were unavailable in this environment (`winget` not on safe PATH).
- Pre-existing Windows sandbox `os.link()` limitation skips 2 existing hardlink tests.
- Natural-language routing uses deterministic patterns plus active-submenu keywords (not an LLM classifier); phrasing outside those rules passes through to `handle_general_ai`.

### Review Fixes Applied

- Fixed fatal `stop_event` pre-set bug in `navigation/voice_bridge.py` (`main.py` passed `input_fn`, causing `run_terminal_voice_turn()` to immediately abort recording with 0 bytes captured) and replaced the blocking daemon `input("")` thread with a cancellable non-blocking watcher (`msvcrt.kbhit()` on Windows / `select.select` on POSIX) that exits cleanly before dispatch so it cannot steal typed approval tokens.
- Passed `input_fn=input` directly from `main.py` to `NavigationRouter`.
- Closed a spoken-command security bypass in `navigation/router.py` where saying submenu numbers (`"5"`, `"14"`, `"15"`, `"17"` inside `voice` or `"4"` inside `settings`) bypassed the spoken `voice` command block via `ActionKind.COMMAND`/`PROMPT_COMMAND`.
- Threaded `approval_input_fn` through `_execute_menu_item()` and allowed all-optional `PROMPT_COMMAND` items (e.g. `"find duplicate files"` inside `files`) to run with defaults from voice while preserving typed approval gates.
- Reordered `navigation/interpreter.py` so high-precision `_NL_RULES` run before fuzzy submenu keyword matching, fixed `"check python dependencies"` ordering, expanded `"check staged diff"`, added `"show voice status"`, and removed `"open voice assistant"` from `voice.ui.keywords`.
- Fixed stale post-action bar emission after voice navigation/cancel/failure in `NavigationRouter.handle_input()`.
- Added `menu_item` routing (`SCAN_SECRETS`, `SHOW_TOOLS`, `SHOW_VERSION`, `SHOW_AI_INFO`, `COMMAND`, optional `PROMPT_COMMAND`, `TOOL`) and `voice_*` tool guards in `main._voice_dispatch()`.
- Fixed Windows backslash stripping in `voice_terminal/voice_commands.py` (`_parse_cli_tokens` now uses `shlex.split(..., posix=False)` and strips matching outer quotes).

## 9. Preserved User Files & Git Hygiene

Untouched: `neuroshell_memory.db`, `command_memory.json`, `.env`, `neuroshell-key.json`, `NeuroShell User Manual.pdf`, `requirements.txt`, `requirements-lock.txt`, `C:\AI-Models\faster-whisper\small`. No Git stage/commit/reset/clean commands were executed.

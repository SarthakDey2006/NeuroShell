# NeuroShell User Manual

**Version:** `0.10.0` | **Tested Runtime:** Python `3.13.12` (Windows 11; Linux adapters implemented and mock-verified) | **SQLite Schema:** `v6`

Welcome to **NeuroShell**, an AI-powered terminal assistant designed to help you run everyday tasks, understand codebases, inspect system health, manage files, safely download software, and optionally interact using voice — all while keeping **you** in control of every change.

> [!NOTE]
> Every command, flag, approval token, default setting, and limitation in this manual was verified directly against NeuroShell's actual source code. You do not need to read Python files to use NeuroShell.

---

## Quick Feature Discovery

| What do you want to do? | Feature to explore | Start with |
|---|---|---|
| Ask questions or run safe commands using plain English | [A. AI Terminal Assistant](#a-ai-terminal-assistant) | Type a question or request at `NeuroShell >` |
| Analyze, organize, scan disk, clean junk, optimize, or commit Git safely | [K. Original Workspace, Git, Secret-Scan & Utility Features](#k-original-workspace-git-secret-scan--utility-features) | `analyze project`, `scan disk`, `organize project`, `clean project`, `optimize project` |
| Remember previous chats, notes, and project context | [B. Persistent Memory](#b-persistent-memory) | `memory help` |
| Search conversations and project notes by meaning | [C. Semantic Search](#c-semantic-search) | `memory semantic status` |
| Understand a codebase, dependencies, or unused code | [D. Project Intelligence](#d-project-intelligence) | `project help` |
| Plan and run multi-step tasks with checkpoints | [E. Agentic AI](#e-agentic-ai) | `agent help` |
| Propose, review, apply, and test code edits safely | [F. Autonomous Software Engineering](#f-autonomous-software-engineering) | `agent code help` |
| Check CPU, RAM, GPU, storage, processes, and health | [G. System Intelligence](#g-system-intelligence) | `system overview` |
| Find duplicate files and preview safe cleanup | [H. Duplicate File Finder](#h-duplicate-file-finder) | `duplicates scan` |
| Download HTTPS files, inspect archives, or install apps | [I. Download & Installation Manager](#i-download-and-installation-manager) | `downloads help`, `archives help`, `install help` |
| Speak commands using Gemini Cloud + Faster-Whisper Small or open the one-click Voice Panel | [J. Voice Terminal](#j-voice-terminal) | `.\neuroshell-voice.bat` or `voice status` |
| Check what is installed and ready on your computer | [Diagnostics (`doctor`)](#checking-readiness-with-doctor) | `neuroshell doctor` |
| See what is host-verified, mocked, optional, or not implemented | [10. Complete Feature Timeline & Capability Matrix](#10-complete-feature-timeline--capability-matrix) | Jump to Section 10 |

---

## Table of Contents

1. [Introduction to NeuroShell](#1-introduction-to-neuroshell)
2. [Getting Started](#2-getting-started)
3. [Understanding the Interface](#3-understanding-the-interface)
4. [Complete Feature Directory](#4-complete-feature-directory)
   - [A. AI Terminal Assistant](#a-ai-terminal-assistant)
   - [B. Persistent Memory](#b-persistent-memory)
   - [C. Semantic Search](#c-semantic-search)
   - [D. Project Intelligence](#d-project-intelligence)
   - [E. Agentic AI](#e-agentic-ai)
   - [F. Autonomous Software Engineering](#f-autonomous-software-engineering)
   - [G. System Intelligence](#g-system-intelligence)
   - [H. Duplicate File Finder](#h-duplicate-file-finder)
   - [I. Download and Installation Manager](#i-download-and-installation-manager)
   - [J. Voice Terminal](#j-voice-terminal)
   - [K. Original Workspace, Git, Secret-Scan & Utility Features](#k-original-workspace-git-secret-scan--utility-features)
5. [Command Reference](#5-command-reference)
6. [Practical Things You Can Do with NeuroShell](#6-practical-things-you-can-do-with-neuroshell)
7. [AI Providers and Configuration](#7-ai-providers-and-configuration)
8. [Security and Privacy for Users](#8-security-and-privacy-for-users)
9. [Troubleshooting and FAQ](#9-troubleshooting-and-faq)
10. [Complete Feature Timeline & Capability Matrix](#10-complete-feature-timeline--capability-matrix)

---

## 1. Introduction to NeuroShell

### What NeuroShell Is
NeuroShell is a command-line assistant that sits inside your terminal. Instead of memorizing dozens of flags for inspecting projects, checking computer health, searching past notes, or reviewing downloads, you can type plain-English requests or structured NeuroShell commands at the `NeuroShell >` prompt.

### What Problem It Solves
Conventional terminals are fast and powerful, but they expect exact syntax and give you no guardrails when something risky is suggested. General-purpose chatbots can write commands, but they do not know your workspace boundaries and cannot safely check whether a command is dangerous before running it.

NeuroShell bridges that gap with a **preview-first, default-deny** workflow:
- AI suggestions are checked against a strict safety policy before anything runs.
- You always see the exact action before approving it.
- Changing files, deleting duplicates, extracting archives, installing packages, or sending data to cloud services requires you to type a specific confirmation phrase (such as `DELETE`, `SEND`, or `INSTALL PACKAGE`).

### Traditional Commands vs. AI-Assisted Commands

| Aspect | Conventional Terminal | NeuroShell |
|---|---|---|
| Input style | Exact command syntax | Built-in commands **or** plain English |
| Execution | Runs immediately via a shell | Built-ins run directly; AI commands use a strict allowlist with `shell=False` |
| Risky actions | Easy to run by mistake | Shown in a preview; require exact typed approval |
| Context | Forgets everything on exit | Optional local SQLite memory & project isolation |
| Secrets | May appear in output/history | Automatic redaction before previews, cloud sends, and stored exports |

### What NeuroShell Can and Cannot Do
- **Can do:** Answer questions via local Ollama or optional Gemini; run a small allowlist of safe terminal commands; store/search session and project memories; index and analyze multi-language codebases; run checkpointed multi-step agent tasks; propose/review/apply/test code patches with rollback; monitor system health read-only; find and safely clean duplicates; download HTTPS files with DNS pinning and SHA-256 checks; inspect/extract ZIP and TAR archives safely; inspect/preview/install packages with user approval; and coordinate optional local-first voice interaction.
- **Cannot (and intentionally will not) do:** Run arbitrary shell scripts, pipes (`|`), command chaining (`&&`), or interpreters (`bash`, `powershell`, `cmd`, `node`, `python -c`); delete arbitrary files without approval; automatically stage/push Git commits; automatically execute downloaded installers; elevate privileges (`sudo`, `runas`, UAC); silently upload files or microphone audio to the cloud; or let spoken words replace typed approvals.

### Who It Is Designed For
- Developers exploring, auditing, or maintaining software repositories.
- Students and power users who want safer AI assistance inside the terminal.
- Privacy-conscious users who prefer local-first defaults and explicit cloud consent.

---

## 2. Getting Started

### System Requirements & Supported Platforms
- **Operating Systems:**
  - **Windows 11 (Primary, host-verified):** Full CLI, Win32 system telemetry, `winget` adapter (when available), and passive Windows audio device discovery.
  - **Linux (Implemented, mock-verified on Windows):** `/proc`/`/sys` telemetry, `apt`/`dnf`/`pacman`/`flatpak` adapters, ALSA/PulseAudio detection, and POSIX paths. Live Linux hardware execution has not yet been performed on this release.
- **Python:** Python `3.13` recommended (tested on Python `3.13.12`; `requirements.txt` notes Python `3.10+` compatibility for core text usage).
- **Mandatory Python Packages** (installed from `requirements-lock.txt`, `30` locked packages):
  - `google-genai==2.7.0`
  - `python-dotenv==1.2.2`
  - `rich==15.0.0`

### Mandatory Setup (Core Text-Only NeuroShell)

#### Windows (PowerShell)
```powershell
git clone https://github.com/SarthakDey2006/NeuroShell.git
cd NeuroShell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
```

#### Linux / macOS (Bash)
```bash
git clone https://github.com/SarthakDey2006/NeuroShell.git
cd NeuroShell
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-lock.txt
```

> [!TIP]
> Always install from `requirements-lock.txt` rather than upgrading packages individually. It contains the exact vulnerability-audited dependency closure for NeuroShell.

### Optional Setup (Only If You Want These Features)
You do **not** need any of the following to launch and use NeuroShell:

1. **Local AI & Embeddings (Ollama):** Install [Ollama](https://ollama.com/), ensure it is running locally (`127.0.0.1:11434`), and pull models:
   ```bash
   ollama pull llama3
   ollama pull nomic-embed-text
   ```
2. **Cloud AI (Google Gemini):** Obtain a Gemini API key and place it in your environment or a local `.env` file in the repository root (never commit `.env`):
   ```text
   GEMINI_API_KEY=<YOUR_API_KEY>
   ```
   Existing process environment variables take precedence over `.env`.
3. **Git Commit Secret Scanning (Gitleaks):** Install Gitleaks externally and ensure it is on `PATH`, or set `GITLEAKS_PATH` to the executable path. NeuroShell **blocks Git commits** if Gitleaks is missing or fails.
4. **Dual-Provider Voice Recognition (Optional):** NeuroShell supports dual-provider speech-to-text without modifying `requirements.txt` or `requirements-lock.txt`:
   - **Gemini Cloud STT (`gemini-3.5-flash-lite`):** Reuses your `GEMINI_API_KEY` and `google-genai` SDK automatically when cloud recognition is enabled.
   - **Local Faster-Whisper Small Multilingual (CPU INT8, `789.70 MB` measured under the `< 1 GB` budget):** Install the optional Windows Python 3.13 packages without pip cache bloat and prepare the shared model directory (`C:\AI-Models\faster-whisper\small`) once:
     ```powershell
     .\.venv\Scripts\python.exe -m pip install --no-cache-dir -r requirements-voice-local.txt
     .\neuroshell.bat
     # At NeuroShell >
     voice prepare-local
     ```
     Weights are stored externally at `C:\AI-Models\faster-whisper\small` (configurable via `voice.local_stt_model_path` or `NEUROSHELL_VOICE_LOCAL_MODEL_PATH`) for cross-project reuse without duplication or automatic deletion. Note that legacy local/TTS engines (`whisper`, `whisper-cli`, `vosk`, `pyttsx3`, `piper`, `espeak-ng`, `espeak`) can still be installed separately for CLI `voice transcribe` / `voice speak`. Without optional engines, NeuroShell degrades cleanly to text-only mode.

### First Launch & Verifying Everything Works

Check the version and run offline diagnostics (neither creates a database, activates the microphone, nor contacts the cloud):

#### Windows
```powershell
.\neuroshell.bat --version
.\neuroshell.bat doctor
.\neuroshell.bat
```

#### Linux / macOS
```bash
.venv/bin/python main.py --version
.venv/bin/python main.py doctor
.venv/bin/python main.py
```

*(Note: When invoking via Python on Windows, replace `neuroshell` in help examples with `.\neuroshell.bat` or `.\.venv\Scripts\python.exe main.py`.)*

---

## 3. Understanding the Interface

### Direct CLI Mode vs. Interactive REPL Mode
NeuroShell supports two ways to run it:

1. **Direct CLI flags** (run once and exit immediately without creating `neuroshell_memory.db`):
   - `neuroshell --voice-ui` — Launch the lightweight companion Tkinter one-click desktop Voice Panel (`0`, or `1` on Tkinter display error).
   - `neuroshell --help` or `neuroshell -h` — Show usage, interactive commands, and exit codes (`0`).
   - `neuroshell --version` — Print NeuroShell version, Python version, and SQLite schema version (`0`).
   - `neuroshell doctor [--json]` — Run read-only offline subsystem diagnostics (`0`, or `1` on fatal error).
   - Any unknown CLI flag or subcommand prints usage guidance and exits with code `2`.
2. **Interactive Home Menu Mode & Desktop Launcher:** Run `.\neuroshell.bat` (Windows) or `.venv/bin/python main.py` (Linux/macOS) with no arguments to open the **Unified Interactive Home Menu**, or double-click / run `.\neuroshell-voice.bat` for the one-click desktop Voice Panel. On interactive startup you will see:
   ```text
   =========================================================
                          NEUROSHELL
                    Your AI-Powered Terminal
   =========================================================

   Welcome to NeuroShell!

   What would you like to do today?

     [ 1] AI Assistant
     [ 2] System Intelligence
     [ 3] Project Intelligence
     [ 4] Software Engineering
     [ 5] Agentic AI & Workflows
     [ 6] File Management & Utilities
     [ 7] Downloads & Installation
     [ 8] Voice Assistant
     [ 9] Memory & History
     [10] Git & Development Tools
     [11] Additional Features
     [12] Settings & Diagnostics

   ---------------------------------------------------------
     Enter a number or describe what you want to do.

     Examples:
     - Analyze my project
     - Show CPU and GPU usage
     - Find duplicate files
     - Search my conversation history
     - Open voice assistant

     [M] Speak using microphone | [H] Home | [0] Exit
   =========================================================

   Your choice:
   ```

   #### Using the Home Menu (Keyboard, Text, and Optional Voice)
   1. **Starting NeuroShell:** Run `.\neuroshell.bat` (Windows) or `.venv/bin/python main.py` (Linux/macOS). Non-interactive CLI flags (`--help`, `--version`, `--voice-ui`, `doctor [--json]`) bypass the menu and run directly.
   2. **Understanding Availability Badges:** Categories and tools that require optional setup or are disabled by default show honest read-only badges sourced from `doctor` (for example `[disabled]`, `[not configured]`, or `[unavailable]`).
   3. **Navigating Categories & Submenus:** Enter a category number (for example `3` for **Project Intelligence** or `7` for **Downloads & Installation**). Submenus list every implemented operation along with short descriptions and approval notes (`Typed DELETE`, `Typed SEND or LOCAL`, etc.). Categories with many operations use nested submenus (for example **Downloads & Installation** → **Safe HTTPS Downloads**, **Archive Inspector & Extractor**, **OS Package Manager**; **Memory & History** → **Semantic Search & Embeddings**).
   4. **Natural-Language Commands:** At any prompt you can type ordinary requests instead of numbers:
      - `"Analyze my project"` or `"Analyze my project locally"`
      - `"Show my GPU usage"` or `"Show CPU and GPU usage"`
      - `"Check my system health"`
      - `"Find duplicate files"` or `"Delete these duplicate files"` (preview + typed `DELETE` still mandatory)
      - `"Search my previous conversations for auth"`
      - `"Download a file"` / `"Install a package"` / `"Open voice assistant"` / `"Open settings"` / `"Show me other available tools"`
      - Ambiguous single-word inputs (such as `"clean"` or `"check"`) ask for clarification rather than guessing.
   5. **Using the Optional Microphone (`[M]`):** Voice is strictly optional and **never** runs in the background. Press `M` (or type `activate microphone` / `speak`, or pick **Voice Assistant → Speak Command Now**) to record one utterance:
      - Uses the existing STT configuration (`AUTO`, `CLOUD` Gemini, or `LOCAL` Faster-Whisper Small CPU INT8).
      - In `LOCAL` mode, audio never leaves your device.
      - In `CLOUD` / online `AUTO` mode, first-use privacy disclosure is shown once; once acknowledged, a deliberate microphone click authorizes that single recording without typing `SEND AUDIO`.
      - The transcript is automatically submitted through the same interpreter and security pipeline as typed text (zero TTS).
      - You can also launch the graphical Tkinter Voice Panel (`[8]` → `[2]` or `.\neuroshell-voice.bat` / `--voice-ui`) for a clickable microphone button.
   6. **Returning Home, Going Back & Switching Features:** Press `B` (or say/type `"go back"`) to return to the previous menu, `H` (or `"return to home"`) to jump straight to the Home Menu, or `[1]` on the post-action bar to return to the active category menu. You can switch between keyboard, text, and voice freely without restarting NeuroShell.
   7. **Browsing All Tools & Legacy Commands:** Open `[11] Additional Features` → `[1] Browse All Registered Tools` to inspect all **57** registered `ToolRegistry` tools dynamically with their risk classes and approval tokens, or `[2] Run Any Existing CLI Command` (or just type any CLI command like `system gpu` or `doctor --json` directly at any prompt).
   8. **Exiting Safely:** Type `0`, `exit`, `quit`, press `Ctrl+D` (`EOF`), or press `Ctrl+C` on the Home Menu (pressing `Ctrl+C` inside a submenu cancels back to Home).
   9. **Approval & Security Behavior:** Menu selection and natural-language routing never grant permissions. Destructive or sensitive operations (`DELETE`, `SEND`, `LOCAL`, `INIT GIT`, `REVIEWED COMMIT`, `DOWNLOAD FILE`, `EXTRACT ARCHIVE`, `INSTALL PACKAGE`, `EXECUTE`, `CREATE`, `ROLLBACK`, `CLEAR`) always display a preview and require **typed keyboard confirmation**. Spoken words can never approve destructive actions, and spoken `exit` / `voice ...` commands are blocked for safety.

### Actual `--help` Output
```text
NeuroShell v0.10.0 — Default-Deny AI Terminal Assistant

CLI Usage:
  neuroshell                     Launch unified interactive Home Menu
  neuroshell --voice-ui          Launch the one-click desktop Voice Panel
  neuroshell --help | -h         Show CLI usage, interactive commands, and exit codes
  neuroshell --version           Show NeuroShell, Python, and SQLite schema versions
  neuroshell doctor [--json]     Run read-only offline subsystem diagnostics

Interactive Commands:
  help                           Show this help summary
  doctor [--json]                Run read-only subsystem diagnostics
  analyze project [path] [local] Analyze redacted project files (SEND or LOCAL)
  scan disk [path]               Bounded read-only largest-files scan
  organize project | clean project | optimize project
  agent help                     Checkpointed DAG agent & Phase 5 'agent code' commands
  memory help                    Persistent SQLite memory & semantic search
  project help                   Multi-language project index & Q&A
  system help                    Read-only system telemetry & health analysis
  duplicates help                Bounded duplicate finder & DELETE-gated cleanup
  downloads help | archives help | install help
  voice help                     Local-first voice terminal (disabled by default)
  exit                           Exit NeuroShell

Exit Codes:
  0  Success / clean exit
  1  Fatal diagnostics failure
  2  Invalid CLI flags or unknown subcommand
```

### Checking Readiness with `doctor`
`doctor` inspects your setup strictly read-only. It never installs software, downloads models, modifies settings, activates the microphone, or contacts cloud services. Example output (machine-specific paths anonymized):

```text
NeuroShell Doctor (v0.10.0 | Python 3.13.12 | SQLite Schema v6)
- python_runtime [AVAILABLE]: Python 3.13.12 on Windows 11
- dependencies [AVAILABLE]: Core dependencies available (google-genai, python-dotenv, rich).
- cloud_ai [AVAILABLE]: Gemini SDK and GEMINI_API_KEY configured (model=gemini-3.5-flash-lite; live connectivity not probed offline).
- local_ai [AVAILABLE]: Ollama binary found (default model=llama3, embed=nomic-embed-text).
- sqlite_memory [AVAILABLE]: SQLite memory healthy (schema v6/6).
- tool_registry [AVAILABLE]: 57 unique tools registered across 6 categories.
- git [AVAILABLE]: Git binary available (<GIT_PATH>).
- gitleaks [AVAILABLE]: Gitleaks available (<GITLEAKS_PATH>); fail-closed staged secret scanning active.
- system_intelligence [AVAILABLE]: WindowsAdapter read-only telemetry available.
- download_and_packages [UNAVAILABLE]: HTTPS/TLS transport available; OS package manager (winget) not found.
- voice_terminal [DISABLED]: Voice disabled by default (mode=push_to_talk, stt_mode=auto, inputs=2, outputs=2, faster_whisper=NOT_CONFIGURED [0 B], local_stt=UNAVAILABLE, local_tts=UNAVAILABLE, cloud_stt=AVAILABLE, cloud_tts=NOT_CONFIGURED [stub]).
```
*(When Faster-Whisper Small is installed and prepared at `C:\AI-Models\faster-whisper\small`, `doctor` reports `faster_whisper=AVAILABLE` with `486,212,372` bytes / `463.7 MB` and `initialized=false` until the first local voice turn.)*

Capability states reported by `doctor`:
- `AVAILABLE` — Ready locally (offline check; live cloud endpoints are never probed).
- `UNAVAILABLE` — Missing binary, dependency, or hardware backend.
- `NOT_CONFIGURED` — Optional transport/API key is not configured (for example, `cloud_tts` stub).
- `DISABLED` — Intentionally off by default (for example, `voice_terminal`).
- `PERMISSION_DENIED` — OS denied read-only access.
- `TEXT_ONLY` — Voice unavailable; standard text terminal active.
- `MOCK_ONLY` — Simulated/test-only backend.
- `ERROR` — Diagnostic probe encountered an error.

### How Errors, Approvals, and Exiting Work
- **Discovering Help:** Every command group supports `<group> help` (for example, `memory help`, `project help`, `agent help`, `agent code help`, `system help`, `duplicates help`, `downloads help`, `archives help`, `install help`, `voice help`).
- **Command Suggestions:** When you mistype or shorten a previously remembered command, NeuroShell may ask `Did you mean -> <command>? (y/n)`.
- **Approvals:** Risky or external actions display a preview and ask for an exact case-sensitive token (for example, `Type DELETE to confirm`). Anything else cancels the operation with zero changes.
- **Errors:** Normal mode displays concise, secret-redacted error messages. Set `NEUROSHELL_DEBUG=1` to include redacted traceback summaries when troubleshooting.
- **Safe Exit:** Type `exit`, press `Ctrl+D` (`EOF`), or press `Ctrl+C` (`KeyboardInterrupt`). NeuroShell cleanly shuts down active voice sessions and releases runtime resources.

---

## 4. Complete Feature Directory

### A. AI Terminal Assistant
- **What it does:** Translates plain-English questions into explanations and plain-English terminal requests into strict JSON command plans (`{"executable": "...", "args": [...]}`).
- **Why use it:** Quickly check Git status, list project files, query versions, or ask general questions without memorizing flags.
- **Where to access it:** Home Menu `[1] AI Assistant`, or type a question/request directly at any prompt.
- **Syntax:** Any natural-language query or request (for example, `list files in this project`, `show git status`, `explain Python decorators`).
- **Simple example:** `NeuroShell > show git status`
- **Practical example:** `NeuroShell > create a folder called reports` (proposes `mkdir reports`, previews it, and asks you to type `CREATE`).
- **Expected output:** For commands, NeuroShell prints the host profile (`Windows` or `POSIX`), the exact formatted command preview, the security policy verdict, and asks for confirmation before running. General questions return an AI answer (with bounded conversation context).
- **Providers:** Uses Google Gemini first when configured (`GEMINI_API_KEY`), falling back to local Ollama (`OLLAMA_MODEL`, default `llama3`) if cloud inference fails.
- **Limitations:** Only a small allowlist of safe read-only commands plus scoped `mkdir` is permitted. Pipes, redirection, shell scripts, interpreters (`bash`, `pwsh`, `cmd`, `node`, `python -c`), and destructive commands (`rm`, `del`, `sudo`, `format`, etc.) are blocked by design.
- **Approvals:** Every command asks for confirmation before executing; `mkdir` requires typed `CREATE`. Previously remembered commands in `command_memory.json` still require approval when reused.

### B. Persistent Memory
- **What it does:** Stores multi-session conversation history, project-isolated notes/outcomes, and user preferences in a local SQLite database (`neuroshell_memory.db`, schema `v6`), completely separate from the legacy `command_memory.json` autocomplete file.
- **Why use it:** Pick up conversations later, keep notes separate per project, and carry bounded, summarized context into AI queries without repeating yourself.
- **Where to access it:** `memory ...` at the `NeuroShell >` prompt.
- **Syntax:** `memory help`, `memory status`, `memory sessions`, `memory new [title]`, `memory use <session_id>`, `memory history [session_id]`, `memory search <query>`, `memory projects`, `memory project list|add|edit ...`, `memory delete <message|memory|session> <id>`, `memory clear [all]`, `memory prefs|pref set|pref del`, `memory enable|disable`, `memory export [relative_path.json]`, `memory migrate`.
- **Simple example:** `memory new "API refactor"`
- **Practical example:** `memory project add note "Auth Flow" | Uses short-lived tokens validated server-side.`
- **Expected output:** Confirmation with saved session/memory ID, or matching records when searching. Older messages are summarized deterministically when context grows large.
- **Prerequisites:** None (built-in Python SQLite).
- **Privacy & Redaction:** Secret-like patterns are redacted before storage and again on export. Stored memories are treated as untrusted context and never grant permissions. Voice audio is **never** stored in the database. Legacy `command_memory.json` is preserved untouched during `memory migrate` (read-only snapshot import).
- **Approvals:** `memory clear all` requires typing `CLEAR`. `memory export` writes only to a relative path inside the current project root.

### C. Semantic Search
- **What it does:** Indexes messages, project memories, tasks, and optional redacted project documentation as packed `float32` vectors in SQLite so you can search by *meaning* rather than exact words.
- **Why use it:** Find "where we talked about authentication timeouts" even if the original message used the words "login expiry."
- **Where to access it:** `memory semantic ...` (and `project search` / `project index --embed` for code).
- **Syntax:** `memory semantic status`, `memory semantic index [--docs] [--cloud]`, `memory semantic reindex [--docs] [--prune] [--cloud]`, `memory semantic search [--cloud] <query>`, `memory semantic tasks [--cloud] <query>`, `memory semantic clear`.
- **Simple example:** `memory semantic status`
- **Practical example:** `memory semantic search "database connection timeout handling"`
- **Expected output:** Ranked matches with similarity scores and source metadata.
- **Prerequisites:** Local **Ollama** running with an embedding model pulled (default `nomic-embed-text`), **or** explicit `--cloud` flag with `GEMINI_API_KEY` (`gemini-embedding-001`).
- **Limitations:** If Ollama is unavailable, NeuroShell reports the error and does **not** silently switch to cloud embeddings.
- **Approvals:** Passing `--cloud` requires typing `SEND` after reviewing what will be sent.

### D. Project Intelligence
- **What it does:** Locally and read-only indexes source files, extracts symbols and imports, detects manifests, maps module dependency graphs, finds circular imports and candidate unused/duplicate code, summarizes architecture, and answers grounded `file:line` questions.
- **Why use it:** Quickly understand an unfamiliar repository before editing it.
- **Where to access it:** `project ...` (plus legacy `analyze project [path] [local]` and `organize project`).
- **Syntax:** `project index [path] [--embed] [--cloud]`, `project index status [path]`, `project reindex [path] [--embed] [--prune] [--cloud]`, `project search <query> [--cloud]`, `project symbols <name>`, `project dependencies [path]`, `project graph [path]`, `project architecture [path]`, `project find unused [path]`, `project ask <question> [--cloud]`.
- **Supported Languages & Analysis Depth:**
  - **Python** (`.py`, `.pyi`): Exact AST parsing (`ast`).
  - **C / C++** (`.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx`), **Java** (`.java`), **JavaScript** (`.js`, `.mjs`, `.cjs`, `.jsx`), **TypeScript** (`.ts`, `.mts`, `.cts`, `.tsx`), **HTML** (`.html`, `.htm`), **CSS** (`.css`, `.scss`), **SQL** (`.sql`): Structural heuristic parsing (`structural_heuristic`).
- **Supported Manifests:** `requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `CMakeLists.txt`.
- **Simple example:** `project index`
- **Practical example:** `project ask "Where are database connections opened?"`
- **Expected output:** Counts of indexed/unchanged/deleted/skipped files, symbols, imports, relations, and manifests; or grounded answers referencing `path:line`.
- **Limitations:** Heuristic parsers do not capture every dynamic construct; "unused code" findings are **candidates only** (never auto-deleted) because decorators, reflection, or dynamic imports can cause false positives. Incremental indexing respects `.gitignore`, skips symlinks/junctions outside the root, and enforces file/byte/time limits (`2,000` files, `512 KiB`/file, `20 MiB` total, `30s` default).
- **Approvals:** Local indexing and Q&A are read-only. `--cloud` embeddings/questions and cloud `analyze project` require typed `SEND` (local Ollama `analyze project ... local` requires typed `LOCAL`).

### E. Agentic AI
- **What it does:** Turns complex goals into structured Directed Acyclic Graph (DAG) task plans using NeuroShell's registered tools, saves checkpoints in SQLite (`v4+`), enforces loop/retry/time budgets, supports pause/resume/cancel, records an execution ledger, and supports snapshot-backed rollback for small junk-directory cleanups (`<= 10 MiB`).
- **Why use it:** Automate multi-step read-only investigations (or supervised cleanups) safely without giving an AI unrestricted access to your machine.
- **Where to access it:** `agent ...` at the `NeuroShell >` prompt.
- **Syntax:** `agent <goal>` (legacy 8-step loop), `agent plan <goal>`, `agent run <goal>`, `agent tasks`, `agent status <run_id>`, `agent resume <run_id>`, `agent cancel <run_id>`, `agent history`, `agent rollback <rollback_id>`.
- **Simple example:** `agent plan "Inspect project architecture, dependencies, and unused code"`
- **Practical example:** `agent run "Check project health and circular imports"`
- **Expected output:** Structured plan preview with task IDs, dependencies, risk levels, and required permissions before execution; per-step status and summary afterward.
- **Limitations:** Agents can **only** call NeuroShell's 57 registered tools and cannot invent permissions, override risk classes, or bypass approvals. Interrupted runs with uncertain side effects enter `requires_reconciliation` rather than blindly retrying.
- **Approvals:** Approving an overall plan never authorizes individual mutations. Mutating tools always require their own typed approval (`DELETE`, `INIT GIT`, `REVIEWED COMMIT`, `DOWNLOAD FILE`, `EXTRACT ARCHIVE`, `INSTALL PACKAGE`, `ROLLBACK`, `SEND`, `LOCAL`).

### F. Autonomous Software Engineering
- **What it does:** Guides controlled code changes inside a project: planning, generating structured patch proposals, validating paths/hashes, showing unified diffs, applying approved edits atomically (preserving UTF-8/BOM/CRLF bytes), running approved tests/validation tools, debugging tracebacks, reconciling interrupted patches, and rolling back changes.
- **Why use it:** Safely ask NeuroShell to fix a bug, add tests, or refactor a module without risking your uncommitted work or letting an AI overwrite arbitrary files.
- **Where to access it:** `agent code ...` at the `NeuroShell >` prompt.
- **Syntax:** `agent code <goal> [--cloud]`, `agent code plan <goal> [--cloud]`, `agent code propose <task_id> [--cloud]`, `agent code review <task_id>`, `agent code status <task_id>`, `agent code apply <task_id>`, `agent code test <task_id> [command_id]`, `agent code debug <task_id> [--cloud]`, `agent code reconcile <task_id>`, `agent code history`, `agent code rollback <task_id|patch_id>`.
- **Simple example:** `agent code plan "Add input validation for empty queries"`
- **Practical example:** Plan → `agent code propose <task_id>` → `agent code review <task_id>` → `agent code apply <task_id>` → `agent code test <task_id>`.
- **Expected output:** Unified diff preview, line counts, risk flags (e.g. staged file or lockfile/manifest), test command preview, and recorded before/after SHA-256 hashes.
- **Limitations:** Blocks writes to `.env`, credential files, `.git/`, virtualenvs, binary files, symlinks/junctions, hardlinks (`st_nlink > 1`), NTFS alternate data streams, and paths outside the project root. Stale patches (where the file changed after preview) are rejected. Crash recovery uses Schema `v6` durable raw-byte intents and marks ambiguous states `requires_reconciliation` instead of guessing.
- **Approvals:** Every action uses separate single-use typed tokens: `APPLY PATCH`, `DELETE FILE`, `MODIFY STAGED FILE`, `MODIFY MANIFEST`, `RUN TESTS`, `ROLLBACK`, and `SEND` (for `--cloud`).

### G. System Intelligence
- **What it does:** Collects read-only hardware and OS telemetry (CPU, RAM/swap/pagefile, GPU, temperatures, battery, storage partitions, processes, services, network interfaces/counters), runs deterministic threshold-based health analysis, and supports bounded in-memory monitoring.
- **Why use it:** Diagnose why a computer feels slow, check disk free space, inspect top memory-using processes, or spot sustained CPU pressure.
- **Where to access it:** `system ...` at the `NeuroShell >` prompt.
- **Syntax:** `system help`, `system overview`, `system cpu`, `system memory`, `system gpu`, `system temperature`, `system battery`, `system storage`, `system processes [--sort cpu|memory] [--pid <pid>] [--limit N]`, `system services`, `system network`, `system health`, `system monitor [--interval S] [--duration S]`, `system report [--detailed]`, `system explain <question> [--cloud]`.
- **Simple example:** `system overview`
- **Practical example:** `system processes --sort memory --limit 10`
- **Expected output:** Structured unit-explicit metrics (GiB/MiB, %, MHz, °C), deterministic health warnings distinguishing single spikes from sustained 3-sample pressure, and honest `unavailable`/`permission_denied` labels when sensors are unreadable.
- **Platform Notes:**
  - **Windows 11 (host-verified):** Uses Win32 APIs and optional `nvidia-smi`. Non-admin Windows does **not** expose CPU/NVMe thermal sensors, per-process CPU%, battery health%, or Linux-style load averages. Service enumeration may report `permission_denied` in restricted environments.
  - **Linux (mock-verified):** Reads `/proc` and `/sys` plus optional `nvidia-smi`/`systemctl`.
- **Privacy & Approvals:** Strictly read-only — never kills processes, restarts services, or edits registry/network settings. Does not collect command lines, packet payloads, or Windows usernames. `system monitor` stores at most `300` in-memory samples (no DB writes, no background threads). `system explain --cloud` fences telemetry as untrusted data and requires typed `SEND`.

### H. Duplicate File Finder
- **What it does:** Finds byte-identical duplicate files using a bounded 3-stage pipeline (size grouping → head/tail `64 KiB` partial SHA-256 → full streaming SHA-256) and offers optional preview-first cleanup that guarantees at least one surviving copy per duplicate group.
- **Why use it:** Reclaim wasted disk space safely without risking unique files, hardlinks, or credentials.
- **Where to access it:** `duplicates ...` or `find duplicates ...` at the `NeuroShell >` prompt.
- **Syntax:** `duplicates help`, `duplicates scan [path] [--min-size BYTES] [--include-ignored] [--include-empty] [--limit N]`, `duplicates clean [path] [--keep first|shortest] [--include-ignored] [--include-empty]`, `find duplicates [path]`.
- **Simple example:** `duplicates scan`
- **Practical example:** `duplicates clean <FOLDER_PATH> --keep shortest`
- **Expected output:** Scan statistics (files scanned/skipped, errors, bytes hashed, duplicate groups, reclaimable space), grouped SHA-256 matches, and (for `clean`) an explicit `KEEP` and `DELETE` preview before prompting.
- **Exclusions & Safety:** Empty (`0`-byte) files and `IGNORE_DIRS` are skipped by default. `.git/`, credential files, and `*.env` are **always** excluded even with `--include-ignored`. Symlinks, junctions, and hardlinks sharing an inode are skipped during scanning and rejected during deletion. Before deleting each file, NeuroShell re-verifies its live SHA-256 **and** confirms a surviving kept copy matching that hash still exists.
- **Limitations:** Exact byte matches only (no perceptual image matching). Deletion calls `os.unlink()` directly (not Recycle Bin/Trash).
- **Approvals:** `scan` is read-only. `clean` requires exact typed `DELETE`.

### I. Download and Installation Manager
Provides three **separately permissioned** subsystems (a download never automatically triggers extraction or installation, and downloaded `.exe`/`.msi`/`.deb`/`.rpm`/`.sh`/`.bat`/`.ps1`/`.py` files are **never** executed automatically):

1. **Safe Downloads (`downloads ...`):**
   - HTTPS-only URLs with SSRF protection (blocks loopback, private, link-local/cloud metadata, multicast, reserved, unspecified, IP-literal URLs, credentials, and HTTPS→HTTP downgrades).
   - DNS-pinned TLSv1.2+ connections defeating DNS rebinding, zero implicit proxy bypass, manual redirects (max `5`).
   - Bounded defaults: `1 GiB` max size, `15s` connect timeout, `30s` read timeout, `2` retries, `1` concurrent download, `100` in-memory history records.
   - Safe filename neutralization, no-overwrite default, exclusive temporary files, atomic finalization, and incremental SHA-256 distinguishing **locally calculated** checksums from **user-supplied independent checksum matches** (and noting that a checksum alone is not a publisher signature).
   - Commands: `downloads help`, `downloads preview <url> [--dest DIR] [--name FILE] [--sha256 HEX] [--explain [--cloud]]`, `downloads get <url> [--dest DIR] [--name FILE] [--sha256 HEX]`, `downloads status [id]`, `downloads verify <file_path> [expected_sha256]`.
   - Approval: `DOWNLOAD FILE` (plus `SEND` for `--explain --cloud`).

2. **Safe Archive Inspection & Extraction (`archives ...`):**
   - Supports `.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, and `.tar.xz`/`.txz` via Python's standard library (unsupported formats such as `.7z`/`.rar` are reported honestly without adding libraries).
   - Read-only preflight inspection checks for path traversal, drive/UNC/ADS paths, reserved device names, symlinks/hardlinks/devices/FIFOs, duplicate/case-insensitive collisions, encrypted ZIP entries, and bomb limits (`10,000` entries, `2 GiB` total, `512 MiB`/file, `100:1` ratio, depth `20`, path length `260`).
   - Extracts manually (never `extractall()`) into an exclusive staging directory with conservative user permissions, enforcing limits during streaming extraction too. Nested archives are never auto-extracted.
   - Commands: `archives help`, `archives inspect <archive_path> [--explain [--cloud]]`, `archives preview-extract <archive_path> [--dest DIR]`, `archives extract <archive_path> [--dest DIR]`.
   - Approval: `EXTRACT ARCHIVE` (plus `SEND` for `--explain --cloud`).

3. **OS Package Manager Helper (`install ...`):**
   - Supported adapters: Windows (`winget`, preferring deterministic user-scope installs) and Linux (`apt`, `dnf`, `pacman`, `flatpak`, mock-verified).
   - Uses `resolve_safe_executable()`, `shell=False`, fixed argument arrays, secret-stripped environment, and **zero automatic privilege escalation** (never invokes `sudo`, `su`, `doas`, `pkexec`, `runas`, or UAC). Refuses execution if required privileges are unavailable or safe user-scope cannot be confirmed.
   - Never auto-updates the OS, upgrades/removes unrelated packages, adds repos, imports keys, or silently accepts licenses.
   - Commands: `install help`, `install status [--manager M]`, `install search <query> [--manager M]`, `install info <package_id> [--manager M] [--explain [--cloud]]`, `install preview <package_id> [--manager M] [--scope user|system]`, `install run <package_id> [--manager M] [--scope user|system]`.
   - Approval: `INSTALL PACKAGE` (plus `SEND` for `--explain --cloud`).

### J. Voice Terminal
- **What it does:** Dual-provider speech-to-text (`Gemini Cloud` + local `Faster-Whisper Small` multilingual) with unified `AUTO | CLOUD | LOCAL` mode selection, quick language selector (`auto | en | hi | bn`), spoken mode-switching phrases, a lightweight **companion Tkinter one-click desktop Voice Panel**, and the full `voice ...` CLI layer wrapping NeuroShell's intent router, AI router, `ToolRegistry`, and security checks.
- **Why use it:** Speak commands one click at a time with automatic silence completion, automatic offline fallback when configured, and local-only operation when desired — without sacrificing privacy or security.
- **Where to access it:** Run `.\neuroshell-voice.bat`, `.\.venv\Scripts\python.exe main.py --voice-ui`, `.\.venv\Scripts\python.exe -m voice_terminal.voice_panel`, or `voice ...` at the `NeuroShell >` prompt (`voice ui`, `voice mode [auto|cloud|local]`, `voice prepare-local [model_dir]`, `voice help`, `voice status`, `voice devices`, `voice setup`, `voice enable`, `voice start [--mode push_to_talk|continuous]`, `voice stop`, `voice push-to-talk` / `voice ptt`, `voice continuous`, `voice listen`, `voice transcribe <wav_path> [--lang XX] [--cloud]`, `voice speak <text> [--cloud]`, `voice providers`, `voice settings [set <k> <v> | reset]`, `voice privacy`, `voice history [limit]`, `voice clear-history`, `voice disable`).
- **Dual-Provider STT Architecture:**
  - **Gemini Cloud STT (`CloudSTTProvider`):** Reuses NeuroShell's existing Gemini integration (`gemini-3.5-flash-lite` via `core.config.get_cloud_model()`, `core.ai_engine._gemini_client()`, `GEMINI_API_KEY`, `google-genai 2.7.0`, `client.models.generate_content()`, and Mono 16 kHz 16-bit PCM WAV). Classifies raw exceptions (`NETWORK`, `AUTH`, `QUOTA`, `CONFIG`, `TIMEOUT`, `RESPONSE_INVALID`, `CANCELLED`) before generic wrapping so network drops are distinguished accurately from API key or quota failures.
  - **Local Faster-Whisper Small (`FasterWhisperSTTProvider`):** Runs `Systran/faster-whisper-small` (multilingual `small`, **not** `small.en`) locally on **CPU with `compute_type="int8"`**, automatic language detection (`language="auto"` → `language=None`, quick selector `auto | en | hi | bn`), tuned decoding (`beam_size=5`, `vad_filter=True` with single fallback without VAD on failure, `temperature=0.0`, `condition_on_previous_text=False`, optional `stt_initial_prompt`), local-only outer silence trimming and bounded peak normalization (Gemini Cloud audio untouched), `local_files_only=True` during inference, lazy model loading (no download or import on startup), in-memory `io.BytesIO` WAV streaming (no temp audio files), and model reuse across requests.
- **External Shared Model Storage & `< 1 GB` Budget:**
  - Optional packages live in `requirements-voice-local.txt` (`faster-whisper`, `ctranslate2`, `av`, `onnxruntime`, `tokenizers`, `huggingface-hub`), leaving `requirements.txt` and `requirements-lock.txt` untouched and compatible with Python 3.13 on Windows (`win_amd64`) without CUDA, cuDNN, or system FFmpeg.
  - Model weights are stored externally in a shared directory defaulting to `C:\AI-Models\faster-whisper\small` (configurable via `voice.local_stt_model_path` or `NEUROSHELL_VOICE_LOCAL_MODEL_PATH`), allowing reuse across projects without duplication or automatic deletion.
  - Running `voice prepare-local` downloads only the required inference files from `Systran/faster-whisper-small` directly to the shared path and deletes `.cache/huggingface/` and temporary `.lock`/`.tmp` files inside it. Measured total additional disk usage is **`789,704,256` bytes (`789.70 MB`)** (`303,387,818` B optional Python dependencies installed via `--no-cache-dir` + `486,212,372` B Small model + `104,066` B HF metadata), well within the strict **1 GB** budget.
- **Unified Provider Selection (`AUTO | CLOUD | LOCAL`):**
  - **`AUTO` (default):** Selects Gemini Cloud when internet is reachable, Gemini is configured, and cloud recognition is enabled. If offline or if the network connection drops during a Gemini request (and the local model is ready), NeuroShell automatically falls back to Faster-Whisper Small and shows a notification explaining which provider was selected and why. If offline and the local model is missing, it shows a clear error. **Auth (`401`/`403`), quota (`429`), and config (`400`/`404`/missing key) errors never silently fall back.**
  - **`CLOUD`:** Uses only Gemini Cloud STT; never falls back automatically to Faster-Whisper; shows useful redacted errors on failure.
  - **`LOCAL`:** Uses only Faster-Whisper Small locally; requires no internet after `voice prepare-local`; never sends audio to Gemini and never falls back to cloud.
  - **Spoken Mode Switching:** In the one-click panel, phrases such as `"Use local recognition."`, `"Switch to offline mode."`, `"Use Gemini recognition."`, and `"Switch back to automatic mode."` switch `voice.stt_mode` for **subsequent** recordings without changing security permissions or overriding the `"Disable cloud recognition"` setting.
- **One-Click Companion Tkinter Voice Panel (`neuroshell-voice.bat`, `main.py --voice-ui`, `python -m voice_terminal.voice_panel`, `voice ui`):**
  - Built purely with Python stdlib `tkinter` (`TkVersion 8.6`)—zero new GUI dependencies.
  - **Idle view:** Displays a clickable microphone icon (`Click to Speak`), `AUTO | CLOUD | LOCAL` selector, **Disable cloud recognition** toggle, local model path/storage badge, and next-recording provider indicator.
  - **Recording & VAD:** Clicking the microphone checks provider readiness, captures audio, shows a live timer and RMS level bar, automatically finalizes on silence (`silence_timeout_seconds=1.5s` after speech onset, or `8.0s` `no_speech_timeout`), and provides manual **Stop & Transcribe** plus **Cancel** (immediately discards the audio buffer without uploading or processing).
  - **8 Non-Blocking UI States:** `Idle`, `Listening`, `Transcribing — Gemini Cloud`, `Transcribing — Faster-Whisper Local`, `Processing command`, `Awaiting security approval`, `Completed`, `Error`.
  - **Auto-Submit & Zero TTS:** Non-empty, non-uncertain transcripts are displayed in the read-only transcript box and automatically submitted into NeuroShell's command pipeline (`detect_intent`, `hybrid_ai_router`, `ToolRegistry`, and security validation). **Zero text-to-speech or audio playback** runs during one-click UI turns.
  - **First-Use Privacy Disclosure & Single-Use Cloud Authorization:** Before the first Gemini Cloud upload (`voice.cloud_privacy_acknowledged = False`), a modal discloses that audio is sent over HTTPS/TLS to Google Gemini (`gemini-3.5-flash-lite`) with choices **Enable Cloud & Continue** or **Use Local Only (Disable Cloud)**. Clicking the microphone while cloud is selected mints a non-forgable, single-use, recording- and provider-scoped `CloudAudioAuthorization` token—eliminating repeated `SEND AUDIO` prompts in the UI while illuminating the **Gemini Cloud: RECEIVING AUDIO** badge whenever audio is sent. Legacy CLI commands (`voice transcribe --cloud`, `voice ptt`, and `ToolRegistry` `voice_transcribe`) retain typed `SEND AUDIO` consent.
- **Audio & Language Limits:** Pure-stdlib mono `16 kHz` PCM16/WAV pipeline (`60s` max push-to-talk, `1.5s` silence timeout, `120s` max continuous turn, `1,800s` max session, `20 MiB` audio buffer cap). Language tags accept `auto`, `en` (English), `hi` (Hindi), `bn` (Bengali), or valid BCP-47 tags. Original script is preserved without auto-translation, and `confidence` remains `None` whenever a provider does not supply one.
- **Security & Privacy Guarantees:**
  - **No uninitiated recording:** Startup and `voice start` never open the microphone; only an explicit click or capture command records.
  - **Zero raw audio persistence:** `voice.store_audio = False` is enforced fail-closed even via environment variables. Transcription history is off by default (`voice.store_transcriptions = False`).
  - **Spoken approvals NEVER work:** Transcripts are untrusted input. Saying *"Yes, approve it"*, *"DELETE"*, or *"APPLY PATCH"* cannot satisfy typed confirmations (`DELETE`, `APPROVE`, `COMMIT`, `REVIEWED COMMIT`, `ROLLBACK`, `INSTALL PACKAGE`, `EXTRACT ARCHIVE`, `DOWNLOAD FILE`, `SEND`, `CREATE`, `CLEAR`, etc.) or manufacture cloud authorizations. The UI opens a **keyboard-only** approval modal (`Awaiting security approval`) whenever a command requires confirmation.
  - **No API key exposure:** `GEMINI_API_KEY` is redacted from all logs, UI outputs, and `doctor` reports.
  - **Legacy / stub note:** `CloudTTSProvider` remains an unconfigured stub (`NOT_CONFIGURED` / `is_available() == False`) unless a TLS transport is supplied in code. Local TTS remains CLI-only (`voice speak`) and is never invoked by the one-click panel.
- **Approvals:** One-click UI cloud STT uses single-use click-scoped authorization (`CloudAudioAuthorization`) + first-use privacy disclosure. Legacy CLI cloud STT requires `allow_cloud_audio=True` + typed `SEND AUDIO`. Cloud TTS requires separate typed `SEND TEXT`. `voice clear-history` requires typed `CLEAR`.

### K. Original Workspace, Git, Secret-Scan & Utility Features
These foundational features existed in the original NeuroShell baseline (and were hardened across audits and Phases 1–10):

1. **Portable Windows Launcher (`neuroshell.bat`):** Launches NeuroShell using paths relative to its own folder (automatically selecting `.venv\Scripts\python.exe` when present) and forwards CLI flags such as `--help`, `--version`, and `doctor`.
2. **Legacy Command Memory & Autocomplete (`command_memory.json`):** Remembers approved command plans for the project root with bounded entries, atomic writes, and duplicate-key/corrupt-file protection. When you type a shorter prefix of a remembered command, NeuroShell asks `Did you mean -> <command>? (y/n)`. Reusing a remembered command **still** requires approval. Separate from Phase 1 SQLite memory (import a read-only snapshot via `memory migrate`).
3. **Hybrid AI Routing & Fallback (`core/ai_engine.py`, legacy wrapper `core/ai_router.py`):** Sends requests to Google Gemini first when configured, falling back to local Ollama if cloud inference is unavailable while propagating cancellations and stripping provider internals from errors.
4. **Host-Aware Shell Adapter (`core/shell_adapter.py`):** Formats command previews and prompts according to your host OS (`Windows` vs. `POSIX`) without parsing or executing shell scripts.
5. **Project Analysis (`analyze project [path] [local]`):** Selects bounded, sorted Python excerpts (max `50` files, `128 KiB`/file, `2 MiB` total), skips configured exclusions (including `.secrets`) and credential files, and redacts secret-like patterns (API keys, `.env`/HTTP-header assignments, dict/env assignments, credential URLs, JWTs, high-entropy literals) *before* preview. Displays exact selected paths, byte counts, and redaction counts. Requires typed `SEND` (Gemini cloud) or `LOCAL` (local Ollama only — never calls Gemini). Note: heuristic redaction cannot guarantee catching every custom or obfuscated secret.
6. **Project Organization Suggestions (`organize project`):** Read-only, project-scoped scan that suggests simple structural improvements, detects virtual environments before skipping them, and ignores symlinks/junctions.
7. **Bounded Disk Scanner (`scan disk [path]`):** Deterministic, low-memory (`O(top_n)`) scan ranking the largest files under a directory. Defaults: max `50,000` files, max depth `20`, `15s` timeout, cancellation support (`Ctrl+C`/callback), symlink/junction/root-boundary protection, permission-error counting, and explicit limit notices.
8. **Junk-Directory Cleanup (`clean project`):** Finds configured disposable directories (`__pycache__`, `.pytest_cache`, `build`, `dist`) under the project root without following links/junctions, shows project-relative candidates, requires typed `DELETE`, and prints ASCII-safe status paths.
9. **Optimization Plan Prototype (`optimize project`):** Fixed optimization planning checklist. Any filesystem write (such as creating a `logs` directory) requires separate typed `CREATE`. Does not automatically measure or validate optimization outcomes.
10. **Legacy Bounded Agent Loop (`agent <goal>`):** Original 8-step tool loop kept alongside Phase 4's checkpointed DAG orchestrator (`agent plan`/`run`). Unknown actions are rejected, and every mutating action requires its own typed approval.
11. **Git Integration (Status, Init, Pre-Staged Commit):** Available via agent tools (`check_git_status`, `git_staged_diff`, `init_git`, `commit_code`) and allowlisted read-only `git` commands (`status`, `diff`, `log`, `show`, `rev-parse`, `ls-files`). NeuroShell **never** runs `git add`, `git push`, `git reset`, `git clean`, or `git rebase`. Initializing a repo requires `INIT GIT`. Committing operates **only** on changes you already staged, displays `git diff --cached` review info, checks whitespace, verifies staged tree stability (`git write-tree`) across approval, blocks protected paths, runs Gitleaks, and requires typed `REVIEWED COMMIT`.
12. **Staged Secret Scanning (`agent/security_scanner.py`):** Resolves external Gitleaks safely (never from the project directory or `cwd`), runs `gitleaks git --staged --redact` with a secret-stripped environment, and **fails closed** (blocks commit with `"Commit blocked: ..."`) if Gitleaks is missing, errors, times out, or detects a secret. Verified live with Gitleaks `8.30.1`.
13. **Dependency & Gitleaks Availability Checker (`agent/dependency_agent.py`):** Uses static AST import scanning (never imports/executes package code), recognizes all first-party NeuroShell packages (`LOCAL_PACKAGES`), maps import names to distributions (e.g., `google.genai` → `google-genai`), and checks Gitleaks availability safely via `resolve_safe_executable()`.
14. **Self-Verification & Diagnostic Controls:**
    - `neuroshell doctor [--json]` — offline read-only subsystem health check (`0` / `1`).
    - `NEUROSHELL_DEBUG=1` — optional debug mode adding redacted traceback summaries to error output.
    - Built-in test suite verification: `.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -v` (`475` tests across `20` test modules; `473` passed, `0` failed, `0` errors, `2` pre-existing Windows sandbox `os.link()` skips).
15. **Legacy / Non-User Assets Retained in Repo:**
    - `utils/` and `voice/`: Empty legacy directories (voice functionality now lives in `voice_terminal/`).
    - `core/ai_router.py`: Legacy compatibility wrapper alongside `core/ai_engine.py`.
    - `LOGO.jpeg`, `neuro.bot.txt`: Static project assets retained untouched.
    - **Not Implemented (Out of Scope):** Full web/desktop terminal GUI (companion Tkinter desktop panel is dedicated to one-click voice input), plugin marketplace/API, automatic installer execution, automatic privilege escalation, fuzzy/perceptual duplicate matching, and automatic background recording/downloads.

---

## 5. Command Reference

This reference separates **Direct CLI Flags**, **Interactive REPL Commands**, **Built-in Safe External Commands** (proposed by AI), and **Internal AI Tools** (`ToolRegistry`).

### 5.1 Direct CLI Commands (Outside REPL)

| Command | Description | Read-Only? | Approval |
|---|---|---|---|
| `neuroshell` (`.\neuroshell.bat` / `.venv/bin/python main.py`) | Launch unified interactive Home Menu | Starts session (creates DB lazily) | None |
| `neuroshell --voice-ui` (`.\neuroshell-voice.bat`) | Launch one-click companion Tkinter Voice Panel | Launches GUI (persists voice prefs on change) | Click-scoped UI auth for cloud |
| `neuroshell --help` \| `-h` | Show usage, commands, exit codes (exit `0`) | Read-only (no DB created) | None |
| `neuroshell --version` | Show version, Python & SQLite schema version (exit `0`) | Read-only (no DB created) | None |
| `neuroshell doctor [--json]` | Offline capability diagnostics (exit `0`/`1`) | Read-only (no DB created) | None |

### 5.2 Core Interactive Commands

| Command | Arguments / Flags | Description | Mode | Approval |
|---|---|---|---|---|
| `help` | — | Show interactive help summary | Read-only | None |
| `doctor` | `[--json]` | Run offline capability diagnostics | Read-only | None |
| `exit` | — | Cleanly shut down and exit NeuroShell | Session | None |
| `analyze project` | `[path] [local]` | Redacted project analysis via Gemini (`SEND`) or Ollama (`LOCAL`) | Read-only (may transmit) | `SEND` or `LOCAL` |
| `scan disk` | `[path]` | Bounded largest-files scan (`50,000` files, depth `20`, `15s`) | Read-only | None |
| `organize project` | — | Read-only project organization suggestions | Read-only | None |
| `clean project` | — | Preview & delete junk dirs (`__pycache__`, `.pytest_cache`, `build`, `dist`) | Mutating | `DELETE` |
| `optimize project` | — | Fixed optimization checklist (creating `logs` requires `CREATE`) | Preview / Mutating | `CREATE` (if chosen) |

### 5.3 Memory & Semantic Search Commands

| Command | Arguments / Flags | Description | Mode | Approval |
|---|---|---|---|---|
| `memory help` | — | Show memory help | Read-only | None |
| `memory status` | — | Show DB status, enabled flag, active session, counts | Read-only | None |
| `memory sessions` | — | List stored conversation sessions | Read-only | None |
| `memory new` | `[title]` | Start a new active session | Mutating (DB) | None |
| `memory use` | `<session_id>` | Switch active session | Mutating (DB) | None |
| `memory history` | `[session_id]` | Show messages in session | Read-only | None |
| `memory search` | `<query>` | Keyword search across messages & project memories | Read-only | None |
| `memory projects` | — | List projects with stored memory | Read-only | None |
| `memory project list` | `[project_id]` | List memories for a project | Read-only | None |
| `memory project add` | `<analysis\|task\|outcome\|note\|info> <title> \| <content>` | Save a redacted project memory | Mutating (DB) | None |
| `memory project edit` | `<memory_id> <new_content>` | Update an existing project memory | Mutating (DB) | None |
| `memory delete` | `<message\|memory\|session> <id>` | Delete a single record or session | Mutating (DB) | None |
| `memory clear` | `[all]` | Clear active session messages, or all sessions (`all`) | Mutating (DB) | `CLEAR` for `all` |
| `memory prefs` | — | List saved preferences | Read-only | None |
| `memory pref set` / `del` | `<key> <value>` / `<key>` | Set or delete a non-secret preference | Mutating (DB) | None |
| `memory enable` / `disable` | — | Enable or pause persistent memory | Mutating (DB) | None |
| `memory export` | `[relative_path.json]` | Export redacted memory to a project-relative JSON file | Mutating (file) | None (scoped) |
| `memory migrate` | — | Import read-only snapshot from legacy `command_memory.json` | Mutating (DB) | None |
| `memory semantic status` | — | Show embedding provider & vector index status | Read-only | None |
| `memory semantic index` | `[--docs] [--cloud]` | Incrementally embed memories (and optionally project docs) | Mutating (DB) | `SEND` if `--cloud` |
| `memory semantic reindex` | `[--docs] [--prune] [--cloud]` | Rebuild embeddings (optionally prune old model vectors) | Mutating (DB) | `SEND` if `--cloud` |
| `memory semantic search` | `[--cloud] <query>` | Semantic search across stored memories/docs | Read-only | `SEND` if `--cloud` |
| `memory semantic tasks` | `[--cloud] <query>` | Semantic search over stored project tasks | Read-only | `SEND` if `--cloud` |
| `memory semantic clear` | — | Clear stored embeddings | Mutating (DB) | None |

### 5.4 Project Intelligence Commands

| Command | Arguments / Flags | Description | Mode | Approval |
|---|---|---|---|---|
| `project help` | — | Show project intelligence help | Read-only | None |
| `project index` | `[path] [--embed] [--cloud]` | Incrementally index project files locally | Mutating (DB) | `SEND` if `--cloud` |
| `project index status` | `[path]` | Show indexed files, languages, symbols, manifests | Read-only | None |
| `project reindex` | `[path] [--embed] [--prune] [--cloud]` | Force full re-index | Mutating (DB) | `SEND` if `--cloud` |
| `project search` | `<query> [--cloud]` | Semantic search over indexed code | Read-only | `SEND` if `--cloud` |
| `project symbols` | `<name>` | Lookup symbols with `file:line` references | Read-only | None |
| `project dependencies` | `[path]` | Show manifests, edges, cycles, undeclared Python imports | Read-only | None |
| `project graph` | `[path]` | Print internal module import edges and cycles | Read-only | None |
| `project architecture` | `[path]` | Entry points, major modules, warnings | Read-only | None |
| `project find unused` | `[path]` | Report candidate unused functions/classes/imports/modules | Read-only | None |
| `project ask` | `<question> [--cloud]` | Answer grounded `file:line` question using index | Read-only | `SEND` if `--cloud` |

### 5.5 Agent & Software Engineering Commands

| Command | Arguments / Flags | Description | Mode | Approval |
|---|---|---|---|---|
| `agent help` | — | Show agent help | Read-only | None |
| `agent <goal>` | — | Run legacy bounded 8-step tool loop | Mixed | Per mutation |
| `agent plan` | `<goal>` | Build and preview a DAG plan without executing | Read-only | None |
| `agent run` | `<goal>` | Plan, approve, and run a checkpointed DAG | Mixed | Plan + per mutation |
| `agent tasks` | — | List saved checkpointed runs for this project | Read-only | None |
| `agent status` | `<run_id>` | Inspect run plan, steps, retries, and ledger | Read-only | None |
| `agent resume` | `<run_id>` | Re-validate and safely resume a checkpointed run | Mixed | Fresh approvals |
| `agent cancel` | `<run_id>` | Cancel a saved run | Mutating (DB) | None |
| `agent history` | — | Show recent execution ledger events | Read-only | None |
| `agent rollback` | `<rollback_id>` | Preview and restore a reversible cleanup snapshot | Mutating | `ROLLBACK` |
| `agent code help` | — | Show Phase 5 software engineering help | Read-only | None |
| `agent code <goal>` | `[--cloud]` | Create engineering plan/workflow | Mixed | `SEND` if `--cloud` |
| `agent code plan` | `<goal> [--cloud]` | Generate structured coding plan | Read-only | `SEND` if `--cloud` |
| `agent code propose` | `<task_id> [--cloud]` | Propose structured code patch | Mutating (DB) | `SEND` if `--cloud` |
| `agent code review` | `<task_id>` | Display unified diff and risk flags | Read-only | None |
| `agent code status` | `<task_id>` | Show task/patch state and hashes | Read-only | None |
| `agent code apply` | `<task_id>` | Atomically apply reviewed patch | Mutating (file) | `APPLY PATCH` (+ `DELETE FILE` / `MODIFY STAGED FILE` / `MODIFY MANIFEST`) |
| `agent code test` | `<task_id> [command_id]` | Run approved validation/test tool | Execution | `RUN TESTS` |
| `agent code debug` | `<task_id> [--cloud]` | Analyze test failure/traceback | Read-only | `SEND` if `--cloud` |
| `agent code reconcile` | `<task_id>` | Reconcile interrupted patch against raw-byte intents | Read-only / DB | None (no auto-reapply) |
| `agent code history` | — | List engineering tasks | Read-only | None |
| `agent code rollback` | `<task_id\|patch_id>` | Conflict-checked restore from snapshot | Mutating (file) | `ROLLBACK` |

### 5.6 System Intelligence & Duplicate Finder Commands

| Command | Arguments / Flags | Description | Mode | Approval |
|---|---|---|---|---|
| `system help` | — | Show system intelligence help | Read-only | None |
| `system overview` | — | Concise hardware & health overview | Read-only | None |
| `system cpu` / `memory` / `gpu` | — | Inspect CPU, RAM/swap, or GPU metrics | Read-only | None |
| `system temperature` / `battery` | — | Inspect readable thermal sensors or battery state | Read-only | None |
| `system storage` / `services` / `network` | — | Inspect partitions, services, or network counters | Read-only | None |
| `system processes` | `[--sort cpu\|memory] [--pid <pid>] [--limit N]` | List processes (no command lines) | Read-only | None |
| `system health` | — | Deterministic warnings & bottleneck findings | Read-only | None |
| `system monitor` | `[--interval S] [--duration S]` | Bounded in-memory sampling (`deque(maxlen=300)`) | Read-only | None |
| `system report` | `[--detailed]` | Concise or detailed system report | Read-only | None |
| `system explain` | `<question> [--cloud]` | Explain measured telemetry locally or via Gemini | Read-only | `SEND` if `--cloud` |
| `duplicates help` | — | Show duplicate finder help | Read-only | None |
| `duplicates scan` | `[path] [--min-size BYTES] [--include-ignored] [--include-empty] [--limit N]` | Bounded 3-stage SHA-256 duplicate scan | Read-only | None |
| `duplicates clean` | `[path] [--keep first\|shortest] [--include-ignored] [--include-empty]` | Preview keep/delete plan and delete duplicates | Mutating (file) | `DELETE` |
| `find duplicates` | `[path]` | Alias for `duplicates scan [path]` | Read-only | None |

### 5.7 Downloads, Archives & Package Installation Commands

| Command | Arguments / Flags | Description | Mode | Approval |
|---|---|---|---|---|
| `downloads help` | — | Show download manager help | Read-only | None |
| `downloads preview` | `<url> [--dest DIR] [--name FILE] [--sha256 HEX] [--explain [--cloud]]` | Validate URL/SSRF & preview destination | Read-only | `SEND` if `--cloud` |
| `downloads get` | `<url> [--dest DIR] [--name FILE] [--sha256 HEX]` | DNS-pinned HTTPS download with SHA-256 check | Mutating (file) | `DOWNLOAD FILE` |
| `downloads status` | `[id]` | View bounded session download history (max `100`) | Read-only | None |
| `downloads verify` | `<file_path> [expected_sha256]` | Compute/compare SHA-256 locally | Read-only | None |
| `archives help` | — | Show archive manager help | Read-only | None |
| `archives inspect` | `<archive_path> [--explain [--cloud]]` | Read-only ZIP/TAR safety inspection | Read-only | `SEND` if `--cloud` |
| `archives preview-extract` | `<archive_path> [--dest DIR]` | Preview safe staging extraction | Read-only | None |
| `archives extract` | `<archive_path> [--dest DIR]` | Manually extract into staging dir (no `extractall()`) | Mutating (file) | `EXTRACT ARCHIVE` |
| `install help` | — | Show package manager help | Read-only | None |
| `install status` | `[--manager M]` | Detect OS package managers & sources | Read-only | None |
| `install search` | `<query> [--manager M]` | Search packages read-only | Read-only | None |
| `install info` | `<package_id> [--manager M] [--explain [--cloud]]` | Inspect exact package ID | Read-only | `SEND` if `--cloud` |
| `install preview` | `<package_id> [--manager M] [--scope user\|system]` | Preview exact argv, scope, privileges, warnings | Read-only | None |
| `install run` | `<package_id> [--manager M] [--scope user\|system]` | Execute approved install (no auto-elevation) | High-risk mutating | `INSTALL PACKAGE` |

### 5.8 Voice Terminal Commands

| Command | Arguments / Flags | Description | Mode | Approval |
|---|---|---|---|---|
| `voice help` | — | Show voice help | Read-only | None |
| `voice ui` | — | Open the companion Tkinter one-click Voice Panel | Interactive GUI | Click-scoped UI auth for cloud |
| `voice mode` | `[auto\|cloud\|local]` | Show or persist unified STT mode (`AUTO \| CLOUD \| LOCAL`) | Config | User CLI only |
| `voice prepare-local` | `[model_dir]` | Download/verify `Systran/faster-whisper-small` into shared path | Mutating (model dir) | User CLI only |
| `voice status` | — | Show enabled state, session state, STT mode, next provider, privacy | Read-only | None |
| `voice devices` | — | Passive input/output device listing (no mic activation) | Read-only | None |
| `voice setup` | — | Passive readiness check for devices & STT/TTS | Read-only | None |
| `voice enable` / `disable` | — | Turn voice mode on or off (stops session on disable) | Mutating (config) | User CLI only |
| `voice start` | `[--mode push_to_talk\|continuous]` | Start session in `READY` state | Session | User CLI only |
| `voice stop` | — | Stop session and clear transient cloud consents | Session | None |
| `voice push-to-talk` \| `voice ptt` | — | Run one push-to-talk turn | Audio capture | User CLI only |
| `voice continuous` | — | Run one bounded continuous VAD turn | Audio capture | User CLI only |
| `voice listen` | — | Run one turn in the configured mode | Audio capture | User CLI only |
| `voice transcribe` | `<wav_path> [--lang XX] [--cloud]` | Transcribe a project WAV file | Read-only / Cloud | `SEND AUDIO` if `--cloud` |
| `voice speak` | `<text> [--cloud]` | Speak text via TTS | Audio output | `SEND TEXT` if `--cloud` |
| `voice providers` | — | Show STT/TTS availability & privacy notes | Read-only | None |
| `voice settings` | `[set <k> <v> \| reset]` | View, update, or reset validated voice settings | Config | User CLI only |
| `voice privacy` | — | Show privacy & consent summary | Read-only | None |
| `voice history` | `[limit]` | Show opt-in transcription history (no audio) | Read-only | None |
| `voice clear-history` | — | Clear transcription history | Mutating (DB) | `CLEAR` |

### 5.9 Allowlisted External Commands (AI Command Proposals Only)
When the AI proposes a direct command JSON plan (`{"executable": "...", "args": [...]}`), NeuroShell only permits:
- **Scoped built-ins:** `dir`/`ls`, `pwd`, `cat`/`type` (regular files `<= 128 KiB`, non-credential, output redacted), and `mkdir` (requires `CREATE`).
- **Allowlisted read-only external programs (`shell=False`):** `git` (`status`, `diff`, `log`, `show`, `rev-parse`, `ls-files` only; dangerous flags blocked), `python`/`python3` (`--version` / `-V` only), `ollama` (`list` / `show` only), `find` (`.` only), `rg` (single pattern), `where` (Windows), `which` (POSIX), `uname` (POSIX basic flags), `hostname` (no args), `whoami` (no args), `ipconfig` (Windows, no args or `/all`).

### 5.10 Internal AI Tools (`ToolRegistry` — Not Direct CLI Commands)
NeuroShell registers **57** internal tools across **6** categories that the **Agent** can invoke under strict argument schemas and independent permission checks. You do not type these directly:
- **downloads (7):** `download_preview`, `download_file` (`DOWNLOAD FILE`), `download_status`, `download_verify`, `inspect_archive`, `extract_archive_preview`, `extract_archive` (`EXTRACT ARCHIVE`).
- **git (4):** `check_git_status`, `git_staged_diff`, `init_git` (`INIT GIT`), `commit_code` (`REVIEWED COMMIT`).
- **memory (6):** `agent_execution_history`, `code_task_history`, `memory_conversations`, `memory_project_list`, `memory_semantic_search`, `memory_similar_tasks`.
- **project_intel (11):** `code_detect_tests`, `project_index`, `project_architecture`, `project_search`, `project_symbols`, `project_dependencies`, `project_graph`, `project_circular_deps`, `project_find_unused`, `project_analyze_local` (`LOCAL`), `project_analyze_cloud` (`SEND`).
- **system (24):** `check_dependencies`, `cleanup_project` (`DELETE`), `find_duplicates`, `inspect_package`, `inspect_project`, `install_package` (`INSTALL PACKAGE`), `install_package_preview`, `organize_project`, `package_manager_status`, `plan_cleanup`, `scan_disk`, `search_packages`, `system_battery`, `system_cpu`, `system_gpu`, `system_health`, `system_memory`, `system_monitor`, `system_network`, `system_overview`, `system_processes`, `system_services`, `system_storage`, `system_temperature`.
- **voice (5):** `voice_list_devices`, `voice_session_status`, `voice_speak`, `voice_status`, `voice_transcribe`. *(Microphone capture, `voice enable`, privacy changes, and history deletion are intentionally **excluded** from the agent registry.)*

---

## 6. Practical Things You Can Do with NeuroShell

### Workflow 1 — First AI-Assisted Terminal Task
1. Launch NeuroShell (`.\neuroshell.bat` or `.venv/bin/python main.py`).
2. Type: `show git status`
3. Review the preview (`Target`, `Command preview: git status`, `Policy: Read-only Git command.`).
4. Confirm to execute (or cancel so nothing runs).

### Workflow 2 — Remembering Project Context
1. Start a fresh session: `memory new "Release Prep"`
2. Save a project note: `memory project add note "Release Check" | Always run doctor and unittest before tagging.`
3. Search later: `memory search "tagging"`
4. Export a redacted backup inside your project: `memory export backup_memory.json`

### Workflow 3 — Understanding an Unfamiliar Codebase
1. Index locally (read-only on project files): `project index`
2. Check architecture: `project architecture`
3. Inspect dependencies and cycles: `project dependencies`
4. Find a specific symbol: `project symbols main`
5. Ask a grounded question: `project ask "How does startup handle --help and doctor?"`
6. Check candidate unused code (for manual review only): `project find unused`

### Workflow 4 — Asking an AI Agent to Perform a Multi-Step Task
1. Preview a plan without executing anything: `agent plan "Inspect architecture, dependencies, and circular imports"`
2. Run it interactively: `agent run "Inspect architecture, dependencies, and circular imports"`
3. Review the DAG steps, risk levels, and permissions, then approve the plan.
4. Check history or resume later: `agent tasks`, `agent status <run_id>`, `agent history`.

### Workflow 5 — Safely Modifying Source Code
1. Plan the change: `agent code plan "Add guard for empty input in helper"`
2. Generate the patch proposal: `agent code propose <task_id>`
3. Inspect the exact unified diff and warnings: `agent code review <task_id>`
4. Apply only when satisfied (type `APPLY PATCH`): `agent code apply <task_id>`
5. Run approved tests (type `RUN TESTS`): `agent code test <task_id>`
6. If something breaks or was interrupted: `agent code debug <task_id>`, `agent code reconcile <task_id>`, or `agent code rollback <task_id>` (type `ROLLBACK`).

### Workflow 6 — Checking Computer Health
1. Quick summary: `system overview`
2. Check memory-heavy processes: `system processes --sort memory --limit 10`
3. Run deterministic diagnostics: `system health`
4. Monitor sustained usage for 10 seconds: `system monitor --interval 2 --duration 10`
5. Re-run `system health` to see sustained 3-sample analysis in the same session.

### Workflow 7 — Finding Duplicate Files
1. Scan read-only: `duplicates scan <FOLDER_PATH>`
2. Review duplicate groups, SHA-256 prefixes, and reclaimable space.
3. Preview cleanup keeping the shortest path: `duplicates clean <FOLDER_PATH> --keep shortest`
4. Verify every `KEEP` and `DELETE` line; type `DELETE` only if you want permanent removal (or press Enter to cancel).

### Workflow 8 — Downloading and Extracting a File
1. Preview the download (checks HTTPS/SSRF without writing): `downloads preview https://example.com/archive.tar.gz --dest ./downloads`
2. Download with an optional independent checksum (type `DOWNLOAD FILE`): `downloads get https://example.com/archive.tar.gz --dest ./downloads --sha256 <EXPECTED_HEX>`
3. Inspect the archive read-only: `archives inspect ./downloads/archive.tar.gz`
4. Preview extraction: `archives preview-extract ./downloads/archive.tar.gz --dest ./extracted`
5. Extract separately (type `EXTRACT ARCHIVE`): `archives extract ./downloads/archive.tar.gz --dest ./extracted`

### Workflow 9 — Installing Software via OS Package Manager
1. Check available managers: `install status`
2. Search: `install search ripgrep`
3. Inspect exact ID: `install info BurntSushi.ripgrep.MSVC` (Windows example)
4. Preview exact command arguments, scope, and warnings: `install preview BurntSushi.ripgrep.MSVC --scope user`
5. Execute only if safe and approved (type `INSTALL PACKAGE`): `install run BurntSushi.ripgrep.MSVC --scope user`

### Workflow 10 — Using the One-Click Voice Panel (Online & Offline)
1. Optional one-time offline model prep: install `requirements-voice-local.txt` (`--no-cache-dir`) and run `voice prepare-local` inside NeuroShell to populate `C:\AI-Models\faster-whisper\small`.
2. Launch the Voice Panel: run `.\neuroshell-voice.bat` (or `.\.venv\Scripts\python.exe main.py --voice-ui`, or `voice ui` inside the REPL).
3. Select `AUTO`, `CLOUD`, or `LOCAL` in the top mode bar (or toggle **Disable cloud recognition** if you want strictly local speech recognition).
4. Click the microphone button (**Click to Speak**). On first cloud use, review the privacy disclosure and choose **Enable Cloud & Continue** (or **Use Local Only (Disable Cloud)**).
5. Speak a command or question. Recording automatically stops after `1.5s` of post-speech silence (or click **Stop & Transcribe**, or **Cancel** to discard without uploading).
6. Review the auto-submitted transcript and NeuroShell output. If the command triggers a sensitive operation (such as `clean project`), type the exact confirmation token inside the keyboard-only **Awaiting security approval** modal.
7. Spoken mode switching: click the microphone and say `"Use local recognition."` or `"Switch to offline mode."` to switch to `LOCAL` for subsequent recordings, or `"Switch back to automatic mode."` to return to `AUTO`.

*(Legacy CLI workflow: `voice devices`, `voice setup`, `voice enable`, `voice start --mode push_to_talk`, `voice ptt`, `voice stop`.)*

---

## 7. AI Providers and Configuration

### Installing vs. Configuring vs. Available vs. Live Execution
NeuroShell treats these four states as distinct:
- **Installed:** The package or binary exists on your computer.
- **Configured:** You provided an API key, model name, or path.
- **Available:** Local offline checks confirm the binary/SDK/config looks ready (`doctor` reports `AVAILABLE` — it does **not** send network probes).
- **Live-verified:** A real inference or audio operation actually succeeded.

### Provider Matrix

| Provider | Purpose | Optional? | Prerequisites | Privacy Impact | If Unavailable |
|---|---|---|---|---|---|
| **Local AI (Ollama)** | Chat, command plans, local project analysis | Yes | Running Ollama daemon + pulled model (`llama3`) | Stays local (`127.0.0.1`) | Clear error; no silent cloud upload |
| **Cloud AI (Gemini)** | Chat, command plans, `--cloud` features | Yes | `GEMINI_API_KEY` + consent for file/telemetry sends | Sends prompt/redacted context to Google Gemini | Falls back to Ollama or reports error |
| **Local Embeddings (Ollama)** | Semantic memory & code search | Yes | Running Ollama + `nomic-embed-text` | Stays local | Reports unavailable; no silent cloud fallback |
| **Cloud Embeddings (Gemini)** | Semantic search with `--cloud` | Yes | `GEMINI_API_KEY` + typed `SEND` | Sends redacted chunks/queries to Gemini | Cancelled unless approved |
| **Local STT (Faster-Whisper Small)** | Offline speech-to-text (multilingual CPU INT8) | Yes | Optional `requirements-voice-local.txt` + `voice prepare-local` (`C:\AI-Models\faster-whisper\small`) | Audio stays 100% local | Reports `NOT_CONFIGURED` / `UNAVAILABLE`; error or text-only |
| **Local STT (Legacy engines)** | Offline CLI/WAV speech-to-text | Yes | External `whisper` / `whisper-cli` / `vosk` + local model | Audio stays local | Reports `UNAVAILABLE`; text-only fallback |
| **Cloud STT (Gemini)** | Cloud speech-to-text (`gemini-3.5-flash-lite`) | Yes | `GEMINI_API_KEY` + UI click auth (with first-use disclosure) or CLI `SEND AUDIO` | Sends WAV audio over TLS to Google Gemini | Auto-falls back in `AUTO` only on offline/network drop |
| **Local TTS** | Offline text-to-speech | Yes | External `pyttsx3`, `piper` (+ model), `espeak-ng`, or `espeak` | Text stays local | Reports `UNAVAILABLE`; text-only output |
| **Cloud TTS (`CloudTTSProvider`)** | Cloud text-to-speech | Yes | **Not configured (stub):** needs explicit TLS transport wired in code | Would send redacted text only after `SEND TEXT` | Reports `NOT_CONFIGURED` / unavailable |

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `GEMINI_API_KEY` | *(unset)* | API key for optional Gemini cloud features (stripped from non-AI child processes) |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Override Gemini chat/analysis model |
| `OLLAMA_MODEL` | `llama3` | Override local Ollama model |
| `GEMINI_EMBED_MODEL` | `gemini-embedding-001` | Override Gemini embedding model |
| `OLLAMA_EMBED_MODEL` | `nomic-embed-text` | Override local Ollama embedding model |
| `GEMINI_TIMEOUT_SECONDS` | `30` (from `30_000 ms`) | Gemini timeout override |
| `OLLAMA_TIMEOUT_SECONDS` | `90` | Ollama inference timeout (clamped `1`–`600s`) |
| `DISK_SCAN_TIMEOUT_SECONDS` | `15.0` | Disk/duplicate scan timeout (clamped `1`–`600s`) |
| `NEUROSHELL_MEMORY_DB` | `neuroshell_memory.db` | Custom SQLite database path |
| `NEUROSHELL_DEBUG` | *(off)* | Set to `1` to show redacted traceback summaries in errors |
| `GITLEAKS_PATH` | *(resolved from `PATH`)* | Explicit path to external Gitleaks binary |
| `NEUROSHELL_VOICE_*` | See below | Override voice config (`defaults < saved prefs < env`; `store_audio` stays `False`) |

### Voice Configuration Defaults (`NEUROSHELL_VOICE_*`)
All voice defaults are privacy-first:
- `enabled = False` (`NEUROSHELL_VOICE_ENABLED`)
- `interaction_mode = push_to_talk` (`NEUROSHELL_VOICE_MODE`)
- `sample_rate_hz = 16000` (`NEUROSHELL_VOICE_SAMPLE_RATE_HZ`), `channels = 1` (`NEUROSHELL_VOICE_CHANNELS`)
- `max_ptt_seconds = 60.0` (`NEUROSHELL_VOICE_MAX_PTT_SECONDS`), `silence_timeout_seconds = 1.5` (`NEUROSHELL_VOICE_SILENCE_TIMEOUT_SECONDS`), `max_continuous_seconds = 120.0` (`NEUROSHELL_VOICE_MAX_CONTINUOUS_SECONDS`), `max_session_seconds = 1800.0` (`NEUROSHELL_VOICE_MAX_SESSION_SECONDS`), `max_audio_buffer_bytes = 20971520` (`NEUROSHELL_VOICE_MAX_AUDIO_BUFFER_BYTES`)
- `require_transcription_confirmation = True` (`NEUROSHELL_VOICE_REQUIRE_CONFIRMATION`)
- `store_audio = False` (`NEUROSHELL_VOICE_STORE_AUDIO` — **enforced fail-closed; cannot be turned on**)
- `store_transcriptions = False` (`NEUROSHELL_VOICE_STORE_TRANSCRIPTIONS`)
- `allow_cloud_audio = False` (`NEUROSHELL_VOICE_ALLOW_CLOUD_AUDIO`), `allow_cloud_text = False` (`NEUROSHELL_VOICE_ALLOW_CLOUD_TEXT`)
- `language = auto` (`NEUROSHELL_VOICE_LANGUAGE`), `stt_provider = local` (`NEUROSHELL_VOICE_STT_PROVIDER`), `tts_provider = local` (`NEUROSHELL_VOICE_TTS_PROVIDER`)
- `tts_voice = default` (`NEUROSHELL_VOICE_TTS_VOICE`), `tts_rate = 1.0` (`NEUROSHELL_VOICE_TTS_RATE`), `tts_volume = 1.0` (`NEUROSHELL_VOICE_TTS_VOLUME`)
- `input_device_id = ""` (`NEUROSHELL_VOICE_INPUT_DEVICE_ID`), `output_device_id = ""` (`NEUROSHELL_VOICE_OUTPUT_DEVICE_ID`)
- `min_confidence = 0.55` (`NEUROSHELL_VOICE_MIN_CONFIDENCE`), `auto_speak_responses = False` (`NEUROSHELL_VOICE_AUTO_SPEAK`)
- `stt_mode = auto` (`NEUROSHELL_VOICE_STT_MODE` — `auto | cloud | local`)
- `local_stt_model_path = C:\AI-Models\faster-whisper\small` (`NEUROSHELL_VOICE_LOCAL_MODEL_PATH`)
- `stt_beam_size = 5` (`NEUROSHELL_VOICE_BEAM_SIZE`, 1–10)
- `stt_vad_filter = True` (`NEUROSHELL_VOICE_VAD_FILTER`)
- `stt_temperature = 0.0` (`NEUROSHELL_VOICE_TEMPERATURE`, 0.0–1.0)
- `stt_condition_on_previous_text = False` (`NEUROSHELL_VOICE_CONDITION_ON_PREVIOUS_TEXT`)
- `stt_initial_prompt = ""` (`NEUROSHELL_VOICE_INITIAL_PROMPT`, optional max 300 chars)
- `cloud_stt_enabled = True` (`NEUROSHELL_VOICE_CLOUD_STT_ENABLED`), `cloud_privacy_acknowledged = False` (`NEUROSHELL_VOICE_CLOUD_PRIVACY_ACKNOWLEDGED`)

---

## 8. Security and Privacy for Users

Security prompts in NeuroShell are intentional safeguards, not errors.

- **Default-Deny Commands:** AI output is treated as untrusted text. Commands must match strict JSON argv format, pass the allowlist, and run with `shell=False` and a secret-stripped environment (`build_safe_subprocess_env()`).
- **Separate, Single-Use Typed Approvals:** One approval never covers another action or a second run.

| Approval Token | Required For |
|---|---|
| `CREATE` | Creating a directory (`mkdir` or `optimize project` `logs` folder) |
| `DELETE` | Junk-directory cleanup or duplicate-file deletion |
| `CLEAR` | Clearing all conversation sessions (`memory clear all`) or voice history |
| `INIT GIT` | Initializing a Git repository |
| `REVIEWED COMMIT` | Committing **pre-staged** Git changes after Gitleaks passes |
| `LOCAL` | Sending redacted project excerpts to local Ollama |
| `SEND` | Sending redacted project files, search chunks, telemetry, or metadata to Gemini cloud |
| `SEND AUDIO` | Sending audio to a cloud STT provider via CLI (`voice transcribe --cloud` / `voice ptt` / `ToolRegistry`; the one-click Voice Panel uses single-use click-scoped `CloudAudioAuthorization` + first-use disclosure instead) |
| `SEND TEXT` | Sending redacted text to a cloud TTS provider (separate from `SEND AUDIO`) |
| `APPLY PATCH` | Applying an approved Phase 5 code patch |
| `DELETE FILE` | Deleting a file inside an approved Phase 5 patch |
| `MODIFY STAGED FILE` | Modifying a file that has staged Git changes |
| `MODIFY MANIFEST` | Modifying a dependency manifest/lockfile via patch |
| `RUN TESTS` | Executing a validation/test command for a Phase 5 task |
| `ROLLBACK` | Restoring a reversible cleanup snapshot or code patch |
| `DOWNLOAD FILE` | Downloading one validated HTTPS URL to one destination |
| `EXTRACT ARCHIVE` | Extracting one inspected archive into a staging directory |
| `INSTALL PACKAGE` | Executing one previewed OS package-manager install |

- **Spoken Words Are Never Authorization:** Voice transcriptions cannot satisfy any typed approval token, and AI agents cannot activate the microphone, change voice privacy settings, or delete voice history.
- **Secret Protection:** API keys, `.env` values, tokens, private keys, and HTTP auth headers are redacted before previews, cloud transmission, database persistence, exports, and error messages, and stripped from child subprocess environments. Heuristic redaction is strong defense-in-depth, **not** a 100% guarantee against every custom/obfuscated secret.
- **Git Safety:** NeuroShell never runs `git add .`, `git push`, `git reset`, `git clean`, or `git rebase`. Commits check staged tree stability (`git write-tree`) and require a passing `gitleaks git --staged --redact` scan.
- **Download & Archive Safety:** No SSRF into private/local/cloud-metadata IPs, DNS-pinned TLSv1.2+, no automatic archive extraction or installer execution, and no automatic privilege escalation.
- **No Hidden Background Activity:** Startup never activates the microphone, makes cloud calls, indexes your disk, or installs packages.

---

## 9. Troubleshooting and FAQ

| Issue | Symptoms | Likely Cause | How to Diagnose | Safe Corrective Action |
|---|---|---|---|---|
| **NeuroShell does not launch** | `python` not found or `ModuleNotFoundError` | Virtual environment not created/used | Check `.\.venv\Scripts\python.exe --version` | Recreate `.venv` and install from `requirements-lock.txt` |
| **Dependency errors** | Broken package versions | Packages installed/upgraded outside lockfile | Run `.\.venv\Scripts\python.exe -m pip check` | Reinstall exact pins via `pip install -r requirements-lock.txt` |
| **Unknown CLI flag (exit `2`)** | Usage text printed immediately | Unsupported flag passed on command line | Run `neuroshell --help` | Use `--help`, `--version`, `doctor [--json]`, or launch without args |
| **AI provider unavailable** | Error explaining cloud/local failed | Neither Gemini key nor Ollama is reachable | Run `neuroshell doctor` | Configure `.env` `GEMINI_API_KEY` or start local Ollama |
| **Ollama not running** | Connection refused / local model error | Ollama daemon stopped or model not pulled | Run `ollama list` in a normal terminal | Start Ollama and run `ollama pull llama3` |
| **Cloud API key missing** | `cloud_ai` reports `NOT_CONFIGURED` | `GEMINI_API_KEY` unset | Run `neuroshell doctor` | Add `GEMINI_API_KEY=<YOUR_API_KEY>` to `.env` or environment |
| **Semantic search unavailable** | No embedder / connection error | `nomic-embed-text` not pulled or Ollama down | Run `memory semantic status` | Pull `nomic-embed-text`, or explicitly use `--cloud` (`SEND`) |
| **Project indexing errors / limits hit** | `Limits reached: ...` or skipped files | Large repo, `.gitignore`, credential file, or symlink | Run `project index status` | Expected safety bound; index a smaller target subdirectory |
| **Permission denied** | `services` or directory reports `PERMISSION_DENIED` | Non-admin OS restriction | Check `system services` / `doctor` output | Normal non-admin behavior; run read-only commands without elevating |
| **Command rejected by security policy** | `Blocked` message for shell/pipe/script | Unsupported operator, interpreter, or unsafe arg | Review the policy reason printed | Use built-in NeuroShell commands or run complex shell scripts yourself |
| **Approval required / cancelled** | Operation prints `Cancelled.` | Typed token did not match exactly | Re-read the exact uppercase token requested | Re-run and type the exact token only after reviewing the preview |
| **Git commit blocked** | `Commit blocked: ...` | Gitleaks missing, secret found, or nothing staged | Run `neuroshell doctor` and `git diff --cached` | Install Gitleaks externally, remove fake/real secrets, stage changes manually |
| **Package manager unavailable** | `winget`/`apt`/`dnf`/`pacman`/`flatpak` missing | Binary absent from safe `PATH` | Run `install status` or `doctor` | Install/enable the OS manager separately, or download files manually |
| **Download blocked** | SSRF, HTTP, IP-literal, or checksum error | Non-HTTPS URL, private IP, proxy env, or hash mismatch | Run `downloads preview <url>` | Use a verified public `https://` URL and verify the expected SHA-256 |
| **Archive extraction rejected** | `extraction_eligible=False` | Traversal, symlink, device, collision, encryption, or bomb limit | Run `archives inspect <archive>` | Inspect externally; never extract untrusted archives with links/traversal |
| **Microphone unavailable** | `voice devices` lists `(none detected)` or `mic_status=unavailable` | No mic attached or OS mic permission denied | Run `voice devices`, `voice setup`, or `neuroshell doctor --json` | Enable OS microphone permission, plug in a mic, or use text-only mode |
| **Wrong microphone selected** | Recording captures silence or wrong input device | Multiple input devices; OS default differs from desired headset | Run `voice devices` to inspect device IDs and `*` default | Set `voice.input_device_id` via `voice settings set input_device_id <id>` |
| **Missing `model.bin` / local model not prepared** | `faster_whisper_local` reports `NOT_CONFIGURED` or `model.bin is missing` | `C:\AI-Models\faster-whisper\small` has not been populated yet | Run `voice setup` or `neuroshell doctor --json` | Run `voice prepare-local` (or point `voice.local_stt_model_path` to an existing `Systran/faster-whisper-small` directory) |
| **Python 3.13 Windows CPU INT8 / `faster_whisper` missing** | `faster_whisper_local` reports `UNAVAILABLE` (`faster_whisper` or `ctranslate2` missing) | Optional local STT wheels not installed in `.venv` | Run `voice providers` or `neuroshell doctor --json` | Install `.\.venv\Scripts\python.exe -m pip install --no-cache-dir -r requirements-voice-local.txt` (CPU INT8, no CUDA/FFmpeg needed) |
| **Offline mode / network drop in `AUTO` mode** | Notification shows automatic fallback to Faster-Whisper Local, or error if local model missing | Internet unreachable or connection dropped mid-request | Check `voice status` and `voice setup` | Expected in `AUTO` when local model is ready; run `voice prepare-local` when online or switch to `LOCAL` |
| **Gemini auth / quota / config error (`401`/`403`/`429`/`400`)** | Error displayed in `AUTO` or `CLOUD` without switching to Faster-Whisper | Invalid/missing `GEMINI_API_KEY`, exhausted quota, or invalid config | Run `neuroshell doctor --json` (`gemini_cloud_stt`) | Fix `GEMINI_API_KEY`/billing, or explicitly switch to `LOCAL` mode (by design, non-network API errors never silently fall back) |
| **Cloud recognition disabled** | `Mode set to CLOUD, but cloud recognition remains disabled` | **Disable cloud recognition** toggle (`cloud_stt_enabled=False`) is active | Run `voice privacy` or check top bar toggle in Voice Panel | Uncheck **Disable cloud recognition** in the Voice Panel (or `voice settings set cloud_stt_enabled true`) to re-enable |
| **Legacy STT / TTS unavailable** | `local_stt` / `local_tts` `UNAVAILABLE` | External legacy CLI/TTS binaries not installed | Run `voice providers` and `doctor` | Install `whisper-cli`/`piper`/`espeak-ng`/`pyttsx3` manually, or use Faster-Whisper / text mode |
| **Database errors** | `Persistent memory unavailable` | Corrupted DB, read-only path, or symlinked DB file | Run `neuroshell doctor` (check `sqlite_memory`) | Check `NEUROSHELL_MEMORY_DB` points to a regular writable file; back up before repair |

### Frequently Asked Questions
- **Does NeuroShell send my code or voice to the cloud automatically?** No. File analysis, embeddings, telemetry explanations, and CLI `voice transcribe --cloud` / `voice speak --cloud` require explicit typed consent (`SEND`, `SEND AUDIO`, `SEND TEXT`). In the one-click Voice Panel, Gemini Cloud is only used when `AUTO` or `CLOUD` selects it *and* you have acknowledged the first-use privacy disclosure (with a single-use click-scoped authorization per mic click), and you can turn on **Disable cloud recognition** or switch to `LOCAL` at any time.
- **Why did `install run` refuse to install a machine-wide package on Windows?** NeuroShell never triggers UAC, `runas`, or `sudo`. On Windows, automatic execution is permitted only when user-scope installation can be confirmed; otherwise run the previewed command yourself.
- **Where can I see more technical detail?** See `README.md` and the architecture/phase reports under `docs/` (starting with `docs/FINAL_INTEGRATION_ARCHITECTURE.md` and `docs/PHASE_10_COMPLETION_REPORT.md`).

---

## 10. Complete Feature Timeline & Capability Matrix

### Feature Timeline (Original Baseline → Phase 10)

| Stage | What Was Delivered |
|---|---|
| **Original Baseline & Hardening** | Interactive Rich CLI, `neuroshell.bat`, intent router, strict JSON command plans (`shell=False`), default-deny allowlist, `command_memory.json` autocomplete, Gemini + Ollama hybrid fallback, `analyze project` (redacted, `SEND`/`LOCAL`), `organize project`, bounded `scan disk`, `clean project` (`DELETE`), `optimize project` prototype, legacy 8-step `agent <goal>`, Git pre-staged commits (`INIT GIT`/`REVIEWED COMMIT`), Gitleaks `8.30.1` fail-closed scanning, AST dependency check, clean `.venv` (`requirements-lock.txt`, `0` CVEs at audit). |
| **Phase 1 — Persistent Memory** | Versioned SQLite (`memory/`, `neuroshell_memory.db`), multi-session history, rolling context summarization, isolated per-project memories, preferences, enable/disable, search, edit/delete/clear (`CLEAR`), atomic export, read-only legacy `command_memory.json` migration. |
| **Phase 2 — Semantic Search** | Provider-independent `intelligence/` embeddings (local Ollama default, optional Gemini `--cloud` with `SEND`), packed `float32` SQLite vector store, model-version tracking, incremental hashing, pruning, orphan cleanup. |
| **Phase 3 — Project Intelligence** | Multi-language read-only indexing (Python exact `ast`; C/C++/Java/JS/TS/HTML/CSS/SQL heuristic), 8 manifest parsers, circular dependency detection, candidate unused/duplicate code, architecture summaries, grounded `file:line` Q&A. |
| **Phase 4 — Agentic AI** | Checkpointed DAG orchestrator (`agent plan/run/tasks/status/resume/cancel/history/rollback`), `ToolRegistry`, independent permission validation, dynamic replanning, loop/retry budgets, crash reconciliation, cleanup rollback snapshots (`<= 10 MiB`). |
| **Phase 5 & 5.1 — Software Engineering & Patch Recovery** | `engineering/` (`agent code ...`) with path/reparse/hardlink/ADS/credential/manifest guards, single-use hash-bound approvals, atomic UTF-8/BOM/CRLF-preserving writes, durable Schema `v6` raw-byte crash-recovery intents, test runner, traceback debugger, conflict-checked rollback. |
| **Phase 6 — System Intelligence** | Read-only `system_intelligence/` (`system ...`), Windows Win32 `ctypes` (host-verified) & Linux `/proc`/`/sys` (mock-verified) adapters, TTL caching, bounded in-memory monitoring (`deque(maxlen=300)`), deterministic health analysis, `SEND`-gated explanations. |
| **Phase 7 — Duplicate File Finder** | Bounded 3-stage `agent/duplicate_finder.py` (`duplicates scan\|clean ...`, `find duplicates ...`), hardlink inode deduplication, credential/`.git`/`*.env` exclusion, SHA-256 + surviving-kept-copy TOCTOU checks, `DELETE`-gated cleanup. |
| **Phase 8 — Safe Downloads & Installation Manager** | `download_manager/` (`downloads ...`, `archives ...`, `install ...`): HTTPS-only DNS-pinned TLSv1.2+ transport, SSRF blocklist, manual redirect revalidation, SHA-256 trust distinction, bounded store, manual ZIP/TAR extraction (no `extractall()`), `winget`/`apt`/`dnf`/`pacman`/`flatpak` adapters with zero auto-elevation and zero installer auto-exec. |
| **Phase 9–10+ — Dual-Provider Voice Terminal & One-Click Panel** | Modular `voice_terminal/` (`voice ...` CLI + companion Tkinter Voice Panel via `neuroshell-voice.bat` / `--voice-ui`): dual-provider STT combining Gemini Cloud (`gemini-3.5-flash-lite`) + lazy-loaded local `FasterWhisperSTTProvider` (`Systran/faster-whisper-small` CPU INT8 in shared `C:\AI-Models\faster-whisper\small`, `789.70 MB` measured under `< 1 GB` budget), tuned decoding (`beam_size=5`, `vad_filter=True` + fallback, `temperature=0.0`, `condition_on_previous_text=False`, optional `stt_initial_prompt`), local-only audio preprocessing, quick language selector (`auto \| en \| hi \| bn`), unified `AUTO \| CLOUD \| LOCAL` selector with offline/network-drop fallback, spoken mode-switching phrases, VAD auto-stop + Cancel, 8 UI states, single-use click-scoped cloud auth + privacy disclosure + disable-cloud toggle, zero TTS in one-click UI, typed-approval isolation, opt-in transcription history (no audio stored), 5 restricted agent tools (`57` total). |
| **Phase 10 — Final Integration & Hardening** | `--help`/`--version`/`--voice-ui`/`doctor [--json]`, exit codes `0`/`1`/`2`, `shutdown_runtime()`, shared `_get_system_collector()`, `build_safe_subprocess_env()`, redacted `cat`/`type` & `_format_user_error()` (`NEUROSHELL_DEBUG=1`), `agent code propose`/`reconcile`, DB symlink guard & `health_check()`, `LOCAL_PACKAGES` update, `60` integration/security matrix tests (`395` at Phase 10; `427` after dual-STT & Faster-Whisper Small; `475` after Unified Interactive Home Menu & final release hardening), honest capability matrix. |
| **Unified Interactive Home Menu (`navigation/`)** | Default zero-arg startup menu with `12` top-level categories + `4` nested submenus covering `57/57` `ToolRegistry` tools and `16/16` `COMMAND_REGISTRY` handlers, keyboard/number/natural-language/optional-`[M]` voice navigation, dynamic `doctor`-sourced availability badges, zero TTS, zero background recording, and keyboard-only typed approvals. |

### Honest Capability Matrix

| Capability / Subsystem | Status | Enabled by Default? | Works Offline? | Notes / Prerequisites |
|---|---|---|---|---|
| Core CLI (`--help`, `--version`, `doctor [--json]`), REPL, lifecycle | `IMPLEMENTED`, `HOST_VERIFIED` | Yes | Yes | Diagnostics never create `neuroshell_memory.db` |
| Default-deny command execution (`shell=False`, safe env) | `IMPLEMENTED`, `HOST_VERIFIED` | Yes | Yes | POSIX signal/path paths `MOCK_VERIFIED` |
| Legacy `command_memory.json` autocomplete | `IMPLEMENTED`, `HOST_VERIFIED` | Yes | Yes | Approval still required on reuse |
| Persistent SQLite memory (`SCHEMA_VERSION = 6`) | `IMPLEMENTED`, `HOST_VERIFIED` | Yes (disableable) | Yes | POSIX case-sensitive IDs `MOCK_VERIFIED` |
| Semantic search & local embeddings (Ollama) | `IMPLEMENTED`, `MOCK_VERIFIED`, `OPTIONAL_SETUP_REQUIRED` | No (on command) | Yes (with Ollama) | Pull `nomic-embed-text` in Ollama |
| Multi-language project intelligence | `IMPLEMENTED`, `HOST_VERIFIED` | No (on command) | Yes | Python AST exact; 8 other languages heuristic |
| Agentic DAG orchestration (`57` tools, `6` categories) | `IMPLEMENTED`, `HOST_VERIFIED` | No (on command) | Yes (tool-dependent) | Independent permissions; typed mutation approvals |
| Software engineering & Phase 5.1 patch recovery | `IMPLEMENTED`, `HOST_VERIFIED` | No (on command) | Yes (local mode) | Durable raw-byte intents; Schema `v6` |
| System intelligence (Windows 11) | `IMPLEMENTED`, `HOST_VERIFIED` | No (on command) | Yes | Non-admin gaps on CPU/NVMe thermals, process CPU%, battery health |
| System intelligence / package / audio adapters (Linux) | `IMPLEMENTED`, `MOCK_VERIFIED` | Platform-dependent | Yes | Tested via synthetic mocks on Windows |
| Duplicate file finder & safe cleanup | `IMPLEMENTED`, `HOST_VERIFIED`, `KNOWN_LIMITATION` | No (on command) | Yes | `os.link()` blocked in Windows sandbox (`2` skips; mocked tests pass) |
| Safe HTTPS downloads & manual archive extraction | `IMPLEMENTED`, `HOST_VERIFIED`, `MOCK_VERIFIED` | No (on command) | Archives: Yes | Remote HTTP/redirects `MOCK_VERIFIED` offline |
| OS package manager (`winget` / Linux managers) | `IMPLEMENTED`, `HOST_VERIFIED` (detection) | No (on command) | Manager-dependent | Zero auto-elevation; user scope preferred on Windows |
| Git status / init / pre-staged commit + Gitleaks `8.30.1` | `IMPLEMENTED`, `HOST_VERIFIED` | No (on command) | Yes | Requires external Gitleaks binary |
| Gemini Cloud AI / Embeddings / Cloud STT (`gemini-3.5-flash-lite`) | `IMPLEMENTED`, `MOCK_VERIFIED`, `NOT_CONFIGURED` | No (AI/UI consent gated) | No | Needs `GEMINI_API_KEY`; UI uses first-use disclosure + click-scoped `CloudAudioAuthorization`; CLI uses typed `SEND` / `SEND AUDIO` |
| Unified Interactive Home Menu & Navigation (`navigation/`) | `IMPLEMENTED`, `HOST_VERIFIED` | Yes (default interactive startup) | Yes | Covers `57/57` `ToolRegistry` tools & `16/16` CLI handlers; optional `[M]` voice turn; keyboard-only approvals |
| Local STT — Faster-Whisper Small (`Systran/faster-whisper-small`, CPU INT8) | `IMPLEMENTED`, `HOST_VERIFIED` | No (`AUTO` fallback / `LOCAL` mode) | Yes (after `voice prepare-local`) | Optional `requirements-voice-local.txt` + `C:\AI-Models\faster-whisper\small` (`789.70 MB` measured under `< 1 GB` budget); real spoken WER/CER awaits user WAV recordings |
| Local STT (legacy engines) / Local TTS (`whisper*`, `vosk`, `piper`, `espeak*`, `pyttsx3`) | `IMPLEMENTED`, `MOCK_VERIFIED`, `OPTIONAL_SETUP_REQUIRED` | No | Yes (when installed) | External binaries/models not bundled |
| Cloud TTS (`CloudTTSProvider`) | `PARTIALLY_IMPLEMENTED`, `NOT_CONFIGURED` | No | No | Transport-pluggable stub (`is_available() == False`) |
| Voice Terminal session, `winmm` discovery & Tkinter One-Click Voice Panel | `IMPLEMENTED`, `HOST_VERIFIED` (discovery) | CLI: **Disabled**; UI: On launch | Yes (`LOCAL` / text fallback) | Live mic capture/playback & cloud STT calls `MOCK_VERIFIED` unless verified on host |
| Web UI, plugins, auto-installers | Not implemented | N/A | N/A | Companion Tkinter Voice Panel covers one-click desktop voice input only |

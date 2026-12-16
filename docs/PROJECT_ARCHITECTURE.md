# NeuroShell Project Architecture

**Implementation update:** 2026-12-16 (final hardening pass). Historical audit details are in [BUGS_AND_SECURITY_AUDIT.md](BUGS_AND_SECURITY_AUDIT.md) and [ANTIGRAVITY_INDEPENDENT_AUDIT.md](ANTIGRAVITY_INDEPENDENT_AUDIT.md).

## Runtime flow

```text
main.py
  -> token-aware intent routing
  -> built-in handler or hybrid Gemini/Ollama provider
  -> strict JSON command plan
  -> default-deny policy
  -> exact command preview and approval
  -> internal scoped operation or subprocess runner (shell=False)
```

The application treats provider output as untrusted data. AI command plans must be a JSON object with exactly `executable` and `args`; free-form shell text, shell operators, shell interpreters, scripts, unknown executables, and destructive commands are denied. The reviewed policy supports a small set of read-only commands plus a scoped directory-creation operation. External commands run with an argument array, a project working directory, a timeout, and cancellation handling.

`core/shell_adapter.py` reports Windows or POSIX argument conventions for the prompt and command preview. NeuroShell deliberately does not parse or execute shell scripts. This narrows command coverage while keeping the execution boundary simple to review.

## Main modules

| Module | Current responsibility |
|---|---|
| `main.py` | CLI loop, intent dispatch, command preview/approval, status and error reporting. Project analysis requires `SEND` (cloud) or `LOCAL` (local-only Ollama) after listing files, byte counts, and redaction counts; disk scanning prints structured scan statistics and limit notices. |
| `core/ai_engine.py` | Lazy Gemini client, bounded Gemini/Ollama calls, sanitized provider errors, configured model names, local-only project analysis (`analyze_project_local`), and the hybrid fallback. |
| `core/process_runner.py` | Starts subprocesses with `shell=False`, `NoDefaultCurrentDirectoryInExePath=1` on Windows, safe `PATH`-only executable resolution (`resolve_safe_executable`), bounded timeouts, process-group termination, cancellation, and optional captured output. |
| `core/security_validator.py` | Strict command-plan parser, path scoping, Windows trailing-space/dot normalization, credential-path checks (including `.secrets` and `*.secret`), argument/flag sanitization (`--output=`, `hostname`/`whoami`/`uname`), host-aware policy, and default-deny decisions. |
| `core/command_executor.py` | Rechecks policy at the execution boundary; implements scoped `dir`/`ls`, `pwd`, `cat`/`type`, and `mkdir`; sends other allowed programs resolved via `resolve_safe_executable` to the process runner. |
| `core/memory_engine.py` | Bounded JSON command memory at a stable project-root path, duplicate-key/schema validation, a thread lock, and atomic replacement. Remembered plans still require approval. |
| `core/intent_detector.py` | Token- and phrase-based intent routing. |
| `agent/agent_loop.py` | Bounded tool loop. Every mutating action asks for its own typed approval (`DELETE`, `INIT GIT`, `REVIEWED COMMIT`); project analysis redacts secret-like patterns and lists selected files before `SEND` (cloud) or `LOCAL` (Ollama-only). |
| `agent/cleanup_agent.py` | Finds known junk directories under a project root, previews relative paths, and deletes only after approval. |
| `agent/disk_scanner.py` | Deterministic, bounded (`max_files`, `max_depth`, `timeout_seconds`), `O(top_n)`-memory disk scanner with symlink/junction/root-boundary protection, `onerror` handling, cancellation support, and structured `DiskScanReport`. |
| `agent/git_agent.py` | Git status/init and commits of already staged changes. NeuroShell never stages files; committing verifies staged tree stability (`git write-tree`) across the Gitleaks scan and `REVIEWED COMMIT` confirmation. |
| `agent/security_scanner.py` | Resolves Gitleaks safely (never from repo/cwd), runs Gitleaks on staged Git changes, and fails closed if the CLI is missing, times out, finds a secret, or fails. |
| `agent/project_analyzer.py` | Collects bounded, sorted Python excerpts while skipping configured exclusions (including `.secrets`), links, and credential paths, and redacts common secret patterns, credential URLs, dict/env assignments, JWTs, and high-entropy literals before preview/transmission. |
| `agent/dependency_agent.py` | Parses imports, maps imports to distributions such as `google.genai` to `google-genai`, and safely checks Gitleaks availability using `resolve_safe_executable`. |

## Data and configuration

- `GEMINI_API_KEY` may come from the process environment or `.env`; process values take precedence because dotenv does not override existing values.
- `GEMINI_MODEL`, `OLLAMA_MODEL`, `GEMINI_TIMEOUT_SECONDS`, and `OLLAMA_TIMEOUT_SECONDS` configure provider behavior. Built-in defaults live in `core/config.py`.
- Command memory is stored in `command_memory.json` beside the application. It is ignored by the retained broad `*.json` Git rule.
- Project analysis supports cloud sharing (`SEND`) and local-only Ollama analysis (`LOCAL`, or `"analyze this project locally"`). The CLI lists each selected path, byte count, and redaction count before running either mode.
- `.gitignore` is UTF-8 and excludes environment files, common key/certificate files, `.aws`, `.ssh`, and local JSON artifacts. A user can still explicitly stage an ignored file; protected credential paths and the staged scanner then block commits.

## Dependencies and external tools

Python runtime dependencies are pinned in `requirements.txt`; `requirements-lock.txt` records the transitive dependency closure audited on Windows with Python 3.13.12 (`pip-audit 2.10.1` clean as of 2026-12-16; see [DEPENDENCY_SECURITY_AUDIT.md](DEPENDENCY_SECURITY_AUDIT.md)).

Git commit assistance requires the external Gitleaks CLI on `PATH` or `GITLEAKS_PATH` (verified with Gitleaks 8.30.1 on Windows; see [GITLEAKS_VERIFICATION.md](GITLEAKS_VERIFICATION.md)). Ollama and Gemini calls were not tested against live services.
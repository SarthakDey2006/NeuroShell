# NeuroShell Feature Inventory

**Implementation update:** 2026-12-16 (final hardening pass). Statuses describe the current source and checks in [TESTING_REPORT.md](TESTING_REPORT.md), [GITLEAKS_VERIFICATION.md](GITLEAKS_VERIFICATION.md), and [ANTIGRAVITY_INDEPENDENT_AUDIT.md](ANTIGRAVITY_INDEPENDENT_AUDIT.md).

| Feature | Status | Current behavior and limits |
|---|---|---|
| Interactive terminal and exit | Implemented | Rich CLI, EOF and Ctrl+C handling. Startup and `exit` were smoke-tested. |
| Built-in intent routing | Implemented with heuristic limits | Token boundaries and explicit phrases avoid substring matches; routing is not a language model or full intent parser. |
| Natural-language command proposal | Implemented with restricted coverage | Providers must return strict JSON argv. Unsupported shell workflows and unknown commands are denied. |
| Command authorization and execution | Implemented | Exact Windows/POSIX-formatted preview; confirmation before execution; scoped internal filesystem operations; external programs use `shell=False`. Default-deny policy intentionally supports a small command set. |
| Gemini cloud provider | Implemented; live service unverified | Lazy client, configurable model, timeout/retry settings, sanitized authentication/network errors. No live request was made for this phase. |
| Ollama local provider | Implemented; live inference unverified | Executable lookup, configurable model, timeout, cancellation, and nonzero-exit handling. No live inference was made for this phase. |
| Hybrid provider fallback | Implemented | Uses cloud first and local fallback; final errors do not contain provider response details or credentials. |
| Command memory | Implemented prototype | Stable project-root storage, bounded entries, duplicate/schema checks, atomic writes, and approval on reuse. It is not multi-process locked or a managed history UI. |
| Project analysis | Implemented with disclosure, redaction, and local mode | Bounded and sorted file selection; exclusions (including `.secrets`) and credential filenames are skipped; common patterns, dict/env assignments, credential URLs, JWTs, and high-entropy literals are redacted before preview; paths, byte counts, and redaction counts are shown; user must type `SEND` (cloud) or `LOCAL` (Ollama-only, verified never to call Gemini). Heuristic redaction cannot guarantee catching every obfuscated secret. |
| Project organization suggestions | Implemented | Read-only, project-scoped scan; reports virtual environments before skipping them and ignores links/junctions. Suggestions are simple. |
| Disk scan | Implemented with bounded limits and cancellation | Deterministic, `O(top_n)`-memory scan with `max_files` (50,000), `max_depth` (20), `timeout_seconds` (15s), `cancel_event`/`should_cancel`/`KeyboardInterrupt` cancellation, symlink/junction/root-boundary protection, `onerror` handling, and structured reporting (root, scanned/visited/skipped/error counts, limit reasons). |
| Cleanup | Implemented | Finds configured junk directories, shows project-relative candidates, requires `DELETE`, and renders ASCII-safe status paths. Tests use temporary projects. |
| Optimization plan | Prototype | Fixed planning logic; writes such as creating `logs` require a separate `CREATE`. It does not validate optimization outcomes. |
| Agent workflows | Implemented with restricted tools | Strict JSON decisions, known actions only, eight-step bound, repeat protection, action-level approval (`DELETE`, `INIT GIT`, `REVIEWED COMMIT`), and project-root scoping. |
| Git status/init/commit | Implemented with restrictions | Init needs `INIT GIT`. Commit uses only pre-staged changes, verifies staged tree stability (`write-tree`) across approval, blocks protected paths, checks whitespace, runs staged Gitleaks, and needs `REVIEWED COMMIT`. NeuroShell does not run `git add`. |
| Secret scanning | Implemented and live-verified | Gitleaks staged scan with `--redact` and fail-closed errors. Verified live with Gitleaks 8.30.1 against real temp Git repos (Google, AWS, GitHub, generic high-entropy, RSA PEM, clean files) plus missing/spoofed/error/timeout gates. |
| Dependency check | Implemented | AST import scan, import-to-distribution mapping, and safe `resolve_safe_executable` Gitleaks availability check. |
| Windows/POSIX support | Implemented for direct execution | Host-specific previews/prompts; no implicit shell. The Windows launcher uses paths relative to its own location. |
| Voice, desktop/web UI, plugins | Not implemented | Outside the current Phase 2 scope. |

Priority 3 and Priority 4 roadmap work was not started.
# NeuroShell Independent Engineering & Security Audit

**Audit Date:** 2026-12-16  
**Host:** Windows (Python 3.13.12, Git 2.53.0.1, Gitleaks 8.30.1)  
**Baseline Commit:** `568ef25` (`main`; `origin/main` is ahead by 1 commit `bb29027` adding an older remote `README.md`)

---

## Section 1: Executive Summary

NeuroShell has transitioned from an unvalidated, `shell=True` prototype into a structured, default-deny CLI terminal assistant with strict JSON command plans, `shell=False` subprocess execution, typed approval gates, atomic command memory, and fail-closed Gitleaks integration.

During this independent engineering review, **several real security bypasses and functional bugs** were uncovered in Codex's Phase 2 implementation and resolved in place:

1. **Windows CWD / `PATHEXT` Binary Hijacking (High — Fixed):** `shutil.which` on Windows searches `.` (`cwd`) first and matches `.bat`/`.cmd` scripts, allowing a malicious repository containing `git.bat`, `gitleaks.bat`, or `rg.bat` to hijack execution or spoof a clean Gitleaks exit.
2. **Windows Trailing-Space / Trailing-Dot Credential Path Bypass (High — Fixed):** `cat .env ` (with a trailing space) bypassed `is_credential_path` while Windows opened `.env`. `.secrets/` and `*.secret` were also missing from credential path checks.
3. **Git `=`-Form Flag Bypass (High — Fixed):** `git diff --output=file` and similar `--flag=value` variants bypassed exact-match membership checks in `_DANGEROUS_GIT_ARGS`, allowing file overwrites.
4. **Unguarded System Info Arguments (Medium — Fixed):** `hostname`, `whoami`, and `uname` accepted arbitrary arguments (e.g., `hostname newname`).
5. **Project Analysis Cloud Secret Exposure (High — Mitigated):** Added deterministic regex redaction for common API keys, tokens, private keys, and password assignments before preview/transmission, plus `.secrets` directory exclusion.
6. **Git Index TOCTOU Across Approval (Medium — Fixed):** Added `git write-tree` snapshots before scan/preview and right after approval to block commits if `.git/index` changes mid-approval.
7. **Agent Commit Approval Token Mismatch (Medium — Fixed):** `agent/agent_loop.py` prompted for `"COMMIT"` while `agent/git_agent.py` instructed the user to type `"REVIEWED COMMIT"`.

**Overall Readiness:** With the above fixes and follow-up hardening applied, **all 59 automated tests pass (0 failed, 0 skipped)**, including live Gitleaks 8.30.1 staged-secret integration tests, `pip-audit 2.10.1` returned **0 known vulnerabilities** after updating `requirements-lock.txt`, and `venv/` (`207.70 MB`) was safely replaced by `.venv/` (`63.10 MB`, reclaiming `~144.63 MB`). Live Gemini API and live Ollama daemon inference remain unexecuted (mocked in tests). Do **not** merge or pull `origin/main` blindly—see Section 10.

---

## Section 2: Codex Implementation Verification

| Codex Phase 2 Claim | Verdict | Independent Verification Evidence |
|---|---|---|
| Strict JSON argv command plans & rejection of raw shell syntax | **Verified** | `core/security_validator.py` (`parse_command_plan`) enforces `{"executable", "args"}`, rejects duplicate keys, extra keys, control chars, and >64 args. |
| Default-deny policy & `shell=False` execution | **Partially Verified -> Hardened** | `shell=False` is enforced in `core/process_runner.py`. However, `shutil.which` Windows CWD hijacking, `git diff --output=`, trailing-space credential paths, and `hostname`/`whoami`/`uname` arguments bypassed the policy until fixed in this audit. |
| Typed approvals for mutating operations & previews | **Partially Verified -> Fixed** | `mkdir` (`CREATE`), cleanup (`DELETE`), `git init` (`INIT GIT`), and analysis (`SEND`) worked. `agent_loop.py` had a token mismatch (`COMMIT` vs `REVIEWED COMMIT`), now fixed. |
| Staged-only Git commits without automatic `git add` | **Verified -> Hardened** | No `git add` exists anywhere in the codebase. Added `git write-tree` TOCTOU verification across the approval prompt. |
| Gitleaks integration & fail-closed behavior | **Verified (Live 8.30.1)** | Installed Gitleaks 8.30.1 externally via WinGet. Verified `--staged --no-banner --redact --timeout 60 --exit-code 1` live against clean files and synthetic Google, AWS (base32), GitHub, generic high-entropy, and RSA PEM fixtures in real temp Git repos, plus fail-closed missing/error/timeout/spoofing gates. |
| Improved `.gitignore` & credential exclusions | **Verified -> Hardened** | `.gitignore` is UTF-8 and excludes `.env*`, `.aws/`, `.ssh/`, `.secrets/`, `*.pem`, `*.key`, `*.secret`, `*.json`. Added `.secrets/` and `*.secret` to `is_credential_path` and `IGNORE_DIRS`. |
| Provider/subprocess timeouts, cancellation & error sanitization | **Verified** | Verified `HttpOptions(timeout=30000, retryOptions=HttpRetryOptions(attempts=1))` against `google-genai==2.7.0`, `run_process` process-group termination, and sanitized `AIError` messages. Fixed `AIProviderCancelled` masking in `hybrid_ai_router`. |
| Dependency declarations, lockfile & clean venv install | **Verified** | Independently installed `requirements-lock.txt` into a fresh temporary venv (`62.39 MB`), verified `pip check`, ran all tests, and verified startup/exit. |
| 36 passing tests & portable `neuroshell.bat` startup | **Verified** | Reproduced 36/36 baseline tests (now expanded to 48/48) and verified `neuroshell.bat` exits cleanly with code 0. |

---

## Section 3: Security Findings

### Fixed During This Independent Audit

1. **Windows CWD / `PATHEXT` Binary Hijacking (`core/process_runner.py`, `core/command_executor.py`, `agent/git_agent.py`, `agent/security_scanner.py`, `core/ai_engine.py`)**
   - **Risk:** High. `shutil.which` on Windows searches `os.curdir` before `PATH` and resolves `.bat`/`.cmd` files.
   - **Fix:** Added `resolve_safe_executable()` which strips relative/cwd/project-root entries from `PATH`, rejects Windows script wrappers (`.bat`, `.cmd`, `.ps1`, `.vbs`, etc.), and sets `NoDefaultCurrentDirectoryInExePath=1` on child environments.
2. **Windows Trailing-Space / Trailing-Dot Credential Path Bypass (`core/security_validator.py`)**
   - **Risk:** High. `cat .env ` passed `is_credential_path` and resolved to `.env` on Windows.
   - **Fix:** Normalized path segments by stripping trailing spaces/dots in `is_credential_path()`, added `.secrets` and `*.secret`, and rejected trailing space/dot path components in `resolve_project_path()` on Windows.
3. **Git Equals-Form Flag & Subcommand Argument Bypasses (`core/security_validator.py`)**
   - **Risk:** High. `git diff --output=file` bypassed exact-string checks in `_DANGEROUS_GIT_ARGS`. `hostname` and `whoami` allowed arbitrary arguments.
   - **Fix:** Split `--flag=value` on `=` before checking `_DANGEROUS_GIT_ARGS` and `_FORBIDDEN_SCRIPT_ARGS`; added `-c`, `--config-env`, `--exec-path`, `--git-dir`, `--work-tree`, `--resolve-git-dir` to blocked Git flags; restricted `hostname` and `whoami` to 0 arguments and `uname` to safe POSIX flags.
4. **Cloud Project Analysis Secret Exposure (`agent/project_analyzer.py`, `core/config.py`, `main.py`, `agent/agent_loop.py`)**
   - **Risk:** High (previously acknowledged limitation). Embedded secrets in `.py` files were transmitted unredacted if the user typed `SEND`.
   - **Fix:** Added `redact_secrets()` (redacting PEM private keys, Google `AIza...`, AWS `AKIA`/`ASIA...`, GitHub `ghp_`/`github_pat_...`, `sk-...`, Slack `xox...`, `Bearer` tokens, and `api_key`/`token`/`secret`/`password` literal assignments) before preview and transmission, reported redaction counts, added `.secrets` to `IGNORE_DIRS`, and checked full paths with `is_credential_path(path)`.
5. **Staged Git Tree TOCTOU (`agent/git_agent.py`)**
   - **Risk:** Medium. Staged index contents could change between Gitleaks scan/preview and `git commit`.
   - **Fix:** Snapshot `git write-tree` before scanning and abort commit if `git write-tree` differs after approval.
6. **Agent Commit Approval Token Mismatch (`agent/agent_loop.py`)**
   - **Risk:** Medium. `commit_code` prompted for `COMMIT` instead of `REVIEWED COMMIT`.
   - **Fix:** Updated `_typed_approval` token to `"REVIEWED COMMIT"`.

### Follow-Up Hardening (2026-12-16 Final Pass)

Following the initial independent audit, the remaining hardening items were addressed:

- **Disk Scanner Bounds (`agent/disk_scanner.py`, `core/config.py`, `main.py`):** Added `max_files` (`50,000`), `max_depth` (`20`), `timeout_seconds` (`15.0s`), `cancel_event`/`should_cancel`/`KeyboardInterrupt` cancellation, `O(top_n)` heap memory bound, `os.walk` `onerror` counting, root-boundary checks, and full CLI reporting (`DiskScanReport`).
- **Project-Analysis Privacy (`agent/project_analyzer.py`, `core/ai_engine.py`, `main.py`, `agent/agent_loop.py`):** Added dict/JSON/env assignment redaction (plus idempotency fix so `redaction_count` reports accurately), credential-bearing URL, JWT, Stripe, and base64-PEM patterns, high-entropy literal detection, and optional local-only Ollama analysis (`LOCAL` / `analyze_project_local`).
- **Gitleaks & Dependency Hardening (`agent/security_scanner.py`, `agent/dependency_agent.py`):** Fixed `dependency_agent.py` to use `resolve_safe_executable` for Gitleaks checks, handled quoted `GITLEAKS_PATH` and invalid `repo_root` fail-closed, and added real temporary Git repository regression tests (`tests/test_final_hardening.py`, bringing the suite to 56 tests: 55 passed, 1 skipped due to missing host `gitleaks`).
- **Outstanding External Actions:** See [GITLEAKS_VERIFICATION.md](GITLEAKS_VERIFICATION.md), [DEPENDENCY_SECURITY_AUDIT.md](DEPENDENCY_SECURITY_AUDIT.md), [FINAL_CLEANUP_REPORT.md](FINAL_CLEANUP_REPORT.md), and [NEUROSHELL_FINAL_RELEASE_READINESS.md](NEUROSHELL_FINAL_RELEASE_READINESS.md).

- **Additional Bug Fixes (Verification Review Pass):** Fixed `NaN`/non-finite timeout bypasses (`core/config.py`, `core/process_runner.py`, `agent/disk_scanner.py`), excluded NeuroShell's own application root (`_APP_ROOT`) and pre-resolution symlinks in `resolve_safe_executable()` (`core/process_runner.py`), added directory check in `security_scanner.py` and NUL-byte rejection in `git_agent.py` commit messages, added triple-quoted secret, truncated PEM, `Basic` header preservation, and GitLab/HuggingFace/PyPI/Google-OAuth/Slack-webhook redaction (`agent/project_analyzer.py`), and fixed punctuation/quoted-path CLI parsing in `main.py`.

### Remaining / Accepted Limitations

- **Gitleaks External Dependency:** Gitleaks `8.30.1` is installed externally via WinGet on this host and verified live; it is not bundled in the Git repository, so future target hosts still require Gitleaks on `PATH` or `GITLEAKS_PATH` (commits fail closed when absent).
- **Heuristic Redaction Scope:** `redact_secrets()` relies on regexes and Shannon entropy for common formats; custom, split, or low-entropy obfuscated secrets in `.py` files can still evade detection. Optional local-only Ollama analysis (`LOCAL` / `analyze_project_local`) is available and verified not to call Gemini.
- **Live AI Providers Untested:** Gemini (`google-genai`) and Ollama inference were verified using mocked responses and client-options inspection, not live API/network calls.
- **Disk Scanner Bounds:** `agent/disk_scanner.py` enforces `max_files` (`50,000`), `max_depth` (`20`), finite `timeout_seconds` (`15s` default), cancellation, `O(top_n)` heap memory, `onerror` counting, and symlink/junction/root-boundary checks.
- **Automated CVE Scan (`pip-audit`):** `pip-audit 2.10.1` passed (`No known vulnerabilities found`) on `requirements.txt` and the remediated `requirements-lock.txt` (after upgrading 5 transitive dependencies: `anyio`, `certifi`, `cryptography`, `urllib3`, `pyasn1`; see [DEPENDENCY_SECURITY_AUDIT.md](DEPENDENCY_SECURITY_AUDIT.md)).

---

## Section 4: Functional Testing

All checks below were executed after the final code changes:

| Check | Environment | Result | Details |
|---|---|---|---|
| Clean lockfile install | `.venv` (`63.10 MB`) | **Passed** | Installed 30 patched packages from `requirements-lock.txt`, replacing stale `207.70 MB` `venv/`. |
| `pip check` & `pip-audit 2.10.1` | `.venv` & `requirements-lock.txt` | **Passed** | `No broken requirements found.` and `No known vulnerabilities found` (0 CVEs). |
| Python syntax check | `.venv` | **Passed** | `python -B -m compileall -q main.py core agent tests` exited 0. |
| Full automated test suite | `.venv` | **Passed (59/59; 0 skipped)** | 36 baseline + 12 security audit + 11 final hardening tests (including live Gitleaks 8.30.1). |
| Real temporary Git TOCTOU test | Fresh venv + `git.exe` 2.53.0.1 | **Passed** | Confirmed `git write-tree` blocks mid-approval index mutation and preserves unstaged files on clean commit (Gitleaks mocked). |
| CLI startup & exit (`main.py`) | Fresh venv | **Passed** | `exit` input returned exit code 0 cleanly. |
| Portable launcher (`neuroshell.bat`) | Fresh venv / Windows `cmd` | **Passed** | Startup and `exit` returned exit code 0 cleanly. |

---

## Section 5: Dependency Health

- **`requirements.txt`:** Pins the 3 direct runtime dependencies (`google-genai==2.7.0`, `python-dotenv==1.2.2`, `rich==15.0.0`). Every non-stdlib import across `main.py`, `core/`, and `agent/` maps cleanly to these 3 distributions.
- **`requirements-lock.txt`:** Pins all 30 packages in the transitive closure for Windows / Python 3.13.12 and installs cleanly with `pip check` passing.
- **Workspace `venv/` Observation:** The existing workspace `venv/` (`207.7 MB`) contains leftover pre-Phase-2 packages (`openai==2.38.0`, `google-api-python-client==2.197.0`, `google-ai-generativelanguage==0.11.0`, `typer==0.26.3`, `prompt_toolkit==3.0.52`, `grpcio==1.80.0`, etc.) that are no longer used. Recreating `venv/` from `requirements-lock.txt` reduces it to `~62.4 MB`.

---

## Section 6: Code Quality

- Module boundaries are clear (`core/` for routing, security validation, execution, memory, config; `agent/` for bounded agent workflows and tools; `tests/` for regression tests).
- Fixed bare `except:` in `agent/disk_scanner.py` -> `except OSError:`.
- Fixed `memory_engine.get_command()` whitespace normalization to match `learn_command()`.
- Fixed `main.py:handle_optimize_project` unhandled `OSError` on `logs_path.mkdir()`.
- Fixed `agent_loop.py` swallowing sanitized `AIError` messages during reasoner failures.
- Eliminated duplicate `shutil.which` usage patterns across 4 modules by centralizing `resolve_safe_executable()` in `core/process_runner.py`.

---

## Section 7: Cleanup Report

### Category A — Safe to Delete (Automatically Removed)

- `__pycache__/` (1 `.pyc` file)
- `agent/__pycache__/` (9 `.pyc` files)
- `core/__pycache__/` (9 `.pyc` files)
- `tests/__pycache__/` (2 `.pyc` files)

*(Total removed: 4 directories, 21 files, 184,765 bytes before final `-B` test verification.)*

### Category B — Probably Unnecessary (Preserved; Awaiting User Approval)

1. `utils/` — Empty untracked directory (0 bytes). Only referenced in `agent/dependency_agent.py` (`LOCAL_PACKAGES`).
2. `voice/` — Empty untracked directory (0 bytes). Only referenced in `agent/dependency_agent.py` (`LOCAL_PACKAGES`) and marked unimplemented in `docs/FEATURE_INVENTORY.md`.
3. `core/ai_router.py` — 256 bytes, tracked in Git. Compatibility wrapper `route_query()` not imported anywhere (`core/ai_engine.py` also exposes `route_query()`).
4. `neuro.bot.txt` — 200 bytes, tracked in Git. Former hardcoded launcher replaced with a 3-line deprecation notice pointing to `neuroshell.bat`.

### Category C — Must Preserve (Retained Untouched)

- `LOGO.jpeg` (`215,185` bytes — original asset)
- `.env` (`58` bytes), `neuroshell-key.json` (`2,402` bytes), `command_memory.json` (`189` bytes) — local credentials and user memory (all ignored by `.gitignore`)
- `.git/`, `.gitignore`, `LICENSE`, `CONTRIBUTING.md`, `requirements.txt`, `requirements-lock.txt`, `neuroshell.bat`
- All source code in `main.py`, `core/`, `agent/`, tests in `tests/`, and documentation in `README.md`, `docs/*.md`

### Category D — Virtual Environment Replacement (`venv/` -> `.venv/`)

- Replaced stale `venv/` (`217,786,601` bytes / `207.70 MB`) with clean `.venv/` (`66,165,774` bytes / `63.10 MB`) after full verification (`pip check`, `pip-audit`, `59/59` tests, `main.py`, `neuroshell.bat`).

---

## Section 8: Disk-Space Report

| Metric | Value | Notes |
|---|---|---|
| Initial workspace size (total) | `218,623,831` bytes (`208.50 MB`) | Includes stale `venv/` (`207.70 MB`) and `__pycache__/`. |
| Final workspace size (total) | `66,971,171` bytes (`63.87 MB`) | Includes clean `.venv/` (`63.10 MB`), `.git/` (`0.34 MB`), and source/docs/tests/assets (`0.43 MB`). |
| Total space reclaimed | `151,652,660` bytes (`~144.63 MB`) | Reclaimed from `venv/` replacement and cache cleanup (`0` `__pycache__` outside `.venv`/`.git`). |
| Git repository impact | `0` bytes reduced by `.venv/` or `__pycache__/` removal | Neither `venv/`/`.venv/` nor `__pycache__/` is tracked in Git history (`.git/` is `353,483` bytes). |

---

## Section 9: Remaining Issues

1. **Resolve `origin/main` divergence (`bb29027`) carefully before pushing:** `origin/main` has 1 remote commit (`bb29027`) containing an outdated draft `README.md` (with `google-generativeai` and pasted prompt instructions). Do **not** blindly run `git pull` and overwrite local files; integrate or supersede `bb29027` deliberately.
2. **Decide on Category B cleanup candidates** (`utils/`, `voice/`, `core/ai_router.py`, `neuro.bot.txt`).
3. **Optional live AI checks:** Verify live `GEMINI_API_KEY` and local Ollama inference interactively when ready.

---

## Section 10: GitHub Readiness

- **Code, Dependencies, Gitleaks & Tests:** **Ready for manual commit** (`59/59` tests pass including live Gitleaks 8.30.1, `pip-audit` clean, `pip check` clean, no tracked secrets, `.gitignore` verified, `LOGO.jpeg` and user data preserved).
- **Important Push Caveat:** `origin/main` (`bb29027`) contains an older remote `README.md`; resolve that divergence deliberately when pushing rather than running a blind `git pull`.

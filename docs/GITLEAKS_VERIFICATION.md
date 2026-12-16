# NeuroShell Gitleaks Verification Report

**Verification Date:** 2026-12-16  
**Host OS / Runtime:** Windows (Python 3.13.12, Git 2.53.0.1, Gitleaks 8.30.1)  
**Integration Modules:** `agent/security_scanner.py`, `agent/git_agent.py`, `agent/dependency_agent.py`, `core/process_runner.py`

---

## 1. Host Installation & Configuration

| Check | Result | Notes |
|---|---|---|
| Installation method | `winget install --id Gitleaks.Gitleaks -e` | Official Gitleaks Windows x64 package (`Gitleaks.Gitleaks` v8.30.1), installer hash verified by WinGet. |
| Executable location | `C:\Users\Sarthak\AppData\Local\Microsoft\WinGet\Packages\Gitleaks.Gitleaks_Microsoft.Winget.Source_8wekyb3d8bbwe\gitleaks.exe` | Installed externally outside the NeuroShell repository; never committed to Git. |
| Version verified | `8.30.1` | Confirmed via `gitleaks.exe version`. |
| NeuroShell discovery | `resolve_safe_executable()` in `core/process_runner.py` | Locates `gitleaks` via sanitized `PATH` or explicit `GITLEAKS_PATH`, excluding `cwd`, `project_root`, `_APP_ROOT`, symlinks into the repo, and Windows script wrappers (`.bat`, `.cmd`, `.ps1`, etc.). |

*(Note: Because `winget` modifies the user `PATH` for new terminals, ensure your terminal session was opened after installation, or set `GITLEAKS_PATH` to the executable path above.)*

---

## 2. Security & Hardening Verification of Integration Code

1. **Path & Binary Hijack Prevention (`core/process_runner.py`, `agent/security_scanner.py`, `agent/dependency_agent.py`):**
   - `resolve_safe_executable()` strips relative entries, `.`, `..`, `cwd`, `project_root`, and NeuroShell's application root (`_APP_ROOT`) from `PATH`, rejects Windows script wrappers, checks both lexical and resolved targets on `allow_explicit_path=True`, and sets `NoDefaultCurrentDirectoryInExePath=1`.
   - `agent/dependency_agent.py` uses `resolve_safe_executable()` with the same safety boundaries as `security_scanner.py`.
   - `agent/security_scanner.py` catches `OSError` when resolving `repo_root` and rejects non-directory targets, failing closed cleanly on invalid repository paths.
2. **Staged-Only Scanning & CLI Flags (`agent/security_scanner.py`):**
   - Invokes: `[executable, "git", "--staged", "--no-banner", "--redact", "--timeout", "60", "--exit-code", "1", str(root)]` with `timeout=70` and `shell=False`.
   - Confirmed against live `gitleaks.exe` 8.30.1: `--staged` scans staged Git changes (`0 commits scanned`, inspects staged bytes only).
   - Never prints or returns `stdout` or `stderr` from Gitleaks; all failures (`returncode != 0`, `ProcessTimeoutError`, `OSError`, missing binary) return static redacted messages and block the commit.
3. **Commit Gate & TOCTOU Protection (`agent/git_agent.py`):**
   - Never stages files (`git add` is absent).
   - Blocks protected credential paths (`.env*`, `.secrets/`, `*.secret`, `*.pem`, `*.key`, `id_rsa`, `neuroshell-key.json`, Windows trailing-space/dot variants) before approval.
   - Snapshots `git write-tree` before scanning/approval and aborts if the staged tree changes before `git commit`.

---

## 3. Live & Regression Integration Test Results

Executed `.\.venv\Scripts\python.exe -B -X utf8 -m unittest tests.test_final_hardening -v` with `gitleaks.exe` 8.30.1 on `PATH`:

| Test Case | Execution Mode | Result |
|---|---|---|
| Live Gitleaks clean staged file (`clean.py`) | Real temp Git repo + Gitleaks 8.30.1 | **Passed** |
| Live Gitleaks staged Google API key (`AIzaSyD-ExampleFakeKey1234567890abcdef1`) | Real temp Git repo + Gitleaks 8.30.1 | **Passed (blocked commit, zero secret exposure)** |
| Live Gitleaks staged AWS access key (`AWS_ACCESS_KEY_ID=AKIAW7Q3E5R2T6Y4U2I3`) | Real temp Git repo + Gitleaks 8.30.1 | **Passed (blocked commit, zero secret exposure)** |
| Live Gitleaks staged GitHub token (`ghp_ExampleFakeToken1234567890abcdef1234`) | Real temp Git repo + Gitleaks 8.30.1 | **Passed (blocked commit, zero secret exposure)** |
| Live Gitleaks staged generic high-entropy API key (`API_KEY = "aB9kL2mP5qR8tV1xZ4cF7hJ0nM3pQ6sW"`) | Real temp Git repo + Gitleaks 8.30.1 | **Passed (blocked commit, zero secret exposure)** |
| Live Gitleaks staged RSA private key (`-----BEGIN RSA PRIVATE KEY-----...`) | Real temp Git repo + Gitleaks 8.30.1 | **Passed (blocked commit, zero secret exposure)** |
| Missing Gitleaks & repo-local `gitleaks.bat` via `PATH` / `GITLEAKS_PATH` | Real temp Git repo | **Passed (fail-closed blocked)** |
| Staged `.secrets/api.txt` credential path blocked before approval | Real temp Git repo | **Passed** |
| Scanner error (`returncode=2`), finding (`returncode=1`), and timeout (`ProcessTimeoutError`) | Real temp Git repo + mocked `run_process` | **Passed (blocked, zero secret output)** |
| Staged tree TOCTOU mutation across approval blocked via `git write-tree` | Real temp Git repo | **Passed** |
| Invalid `repo_root` (missing or regular file) & app-root/symlink spoofing | Unit test | **Passed** |

All temporary test repositories were cleaned up automatically by `tempfile.TemporaryDirectory`, and zero files were staged or modified in the real NeuroShell Git repository during testing.

---

## 4. Remaining Limitations

- **Default Gitleaks Rule Sensitivity:** Gitleaks' built-in rules enforce realistic secret formats and thresholds (e.g., 39-character GCP keys, base32 `[A-Z2-7]{16}` AWS access keys, Shannon entropy thresholds on generic API keys, and multi-character PEM bodies). Short or low-entropy dummy passwords in source code may not trigger default Gitleaks rules without custom `.gitleaks.toml` rules.
- **Repository `.gitleaks.toml` Behavior:** `gitleaks git --staged` auto-loads a target repository's `.gitleaks.toml` if present; if untrusted repositories will be scanned, consider passing an explicit `--config` in a future enhancement.

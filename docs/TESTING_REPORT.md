# Testing and Quality Report

**Final hardening verification:** 2026-12-16. Tests ran on Windows with Python 3.13.12 and Gitleaks 8.30.1 in the clean replacement `.venv` (`63.10 MB`) built from the updated `requirements-lock.txt`.

## Results

| Check | Result | Details |
|---|---|---|
| Dependency install from a clean virtual environment | Passed | Created clean `.venv` (`63.10 MB`), installed patched `requirements-lock.txt` (30 packages), and replaced the stale `207.70 MB` `venv/`. |
| Dependency vulnerability scan (`pip-audit 2.10.1`) | Passed (0 CVEs) | Audited `requirements.txt` (0 CVEs) and remediated 24 transitive CVEs across `anyio`, `certifi`, `cryptography`, `urllib3`, `pyasn1`; post-fix `pip-audit -r requirements-lock.txt` returned `No known vulnerabilities found`. |
| Standard-library unit & live Gitleaks suite | Passed: 59/59 (0 skipped) | `.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -v` (36 baseline + 12 security audit + 11 final hardening tests, including live Gitleaks 8.30.1 staged secret checks). |
| Dependency consistency | Passed | `.\.venv\Scripts\python.exe -m pip check` reported `No broken requirements found.` |
| CLI startup and exit | Passed | Piped `exit` into `main.py` and `neuroshell.bat` (with `PYTHONDONTWRITEBYTECODE=1`); both exited with code 0. |
| Source import and syntax | Passed | `python -m compileall -q main.py core agent tests` and test imports completed with 0 errors. |
| Command policy | Passed | Verified JSON parser rejection, shell operators, interpreters, Python `-v`, Windows CWD/PATHEXT hijack blocking, trailing-space/dot credential bypass blocking, `git --output=` blocking, `hostname`/`whoami`/`uname` restrictions, and typed `mkdir`. |
| Agent mutations | Passed in temporary projects/mocks | Verified cleanup cancellation, Git init approval, `REVIEWED COMMIT` token enforcement, `write-tree` TOCTOU protection in a real temporary Git repo, analysis consent + redaction, and unknown action rejection. |
| Cleanup encoding | Passed | Status path conversion is ASCII-safe; cleanup tests delete candidates only in temporary directories. |
| Memory | Passed | Atomic round trip against a temporary memory path; malformed duplicate-key memory is rejected and left unchanged. |
| Project/dependency scan & disk scanner | Passed | Exclusion, size-limit, `max_files`, `max_depth`, `timeout_seconds` (including `NaN`/`inf` rejection), `cancel_event`, `should_cancel`, `KeyboardInterrupt`, symlink/junction/root-boundary, `onerror`, quoted-path CLI parsing, triple-quoted/truncated-PEM/idempotent redaction, and local-only Ollama analysis tests pass. |
| Provider handling | Passed with mocks | Structured response parsing, sanitized provider exception, local-only project analysis isolation, and timeout/cancellation behavior. No live Gemini or Ollama request was made. |
| Gitleaks | Passed (live CLI + real Git gates) | Installed Gitleaks 8.30.1 externally via WinGet. Real temporary Git repo tests verified live detection of Google, AWS (base32), GitHub, generic high-entropy, and RSA private-key fixtures, clean file pass, missing/spoofed wrapper blocking, app-root/symlink rejection, credential paths, scanner errors/timeouts, and secret-free messages. |

## Reproduction

Run from the project root after installing the pinned environment:

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -v
```

Or use the fresh environment setup in [CONTRIBUTING.md](../CONTRIBUTING.md). The test suite uses temporary directories and temporary Git repositories for mutation and live Gitleaks tests, and mocks Gemini/Ollama API calls so it never transmits project source externally or mutates the NeuroShell repository.

## Limits

The lockfile was generated and audited on Windows/Python 3.13.12 (`pip-audit 2.10.1` clean as of 2026-12-16). Gemini/Ollama live connectivity and authentication remain unverified against external services.

# Bugs and Security Audit

**Final hardening update:** 2026-12-16. This file records the original confirmed findings, Phase 2 changes, and hardening updates documented in [ANTIGRAVITY_INDEPENDENT_AUDIT.md](ANTIGRAVITY_INDEPENDENT_AUDIT.md), [GITLEAKS_VERIFICATION.md](GITLEAKS_VERIFICATION.md), and [DEPENDENCY_SECURITY_AUDIT.md](DEPENDENCY_SECURITY_AUDIT.md). Verification evidence is in [TESTING_REPORT.md](TESTING_REPORT.md).

## Critical security findings

| Finding | Status | Resolution and remaining limit |
|---|---|---|
| SEC-001: shell validation bypass | Resolved for supported commands | Strict JSON argv plans; raw shell syntax, operators, interpreters, destructive tools, and unknown programs are denied. Independent audit also closed Windows CWD/PATHEXT binary hijacking (`resolve_safe_executable`), equals-form Git flags (`--output=`), and unguarded `hostname`/`whoami`/`uname` args. |
| SEC-002: agent mutations lack approval | Resolved for exposed agent tools | Every mutation has typed action approval (`DELETE`, `INIT GIT`, `REVIEWED COMMIT`); cleanup lists scoped relative paths; init is explicit; commits operate only on pre-staged changes, verify `git write-tree` across approval, and require `REVIEWED COMMIT`. |
| SEC-003 / SEC-014: secret detection is incomplete | Resolved (external Gitleaks 8.30.1 verified) | Gitleaks scans staged changes with `--redact` and fail-closed outcomes; Windows CWD/app-root/symlink wrapper spoofing is blocked in `security_scanner.py` and `dependency_agent.py`. Credential paths (`.env*`, `.secrets/`, `*.secret`, trailing-space/dot variants) are blocked at commit. Live Gitleaks 8.30.1 staged detection verified against Google, AWS, GitHub, generic high-entropy, and RSA private-key fixtures. |
| SEC-013: project source disclosure | Mitigated with redaction, consent, and local mode | Both CLI and agent skip `.secrets`/credential paths, redact common patterns (including GitLab/HuggingFace/PyPI/Google-OAuth/Slack-webhook prefixes, `Bearer`/`Basic` headers, triple-quoted secrets, truncated PEM blocks, dict/JSON/env assignments, credential URLs, JWTs, and high-entropy literals) before preview, display paths, byte counts, and accurate redaction counts, and require `SEND` (cloud) or `LOCAL` (Ollama-only, verified never to initialize Gemini). Heuristic redaction cannot guarantee catching every custom or split secret. |
| SEC-021: dotenv overrides process credentials | Resolved | `load_dotenv(override=False)` preserves process-level values; Gemini client creation is lazy. |

## Priority 1 reliability and behavior findings

| Finding | Status | Resolution and remaining limit |
|---|---|---|
| BUG-004: unbounded AI/process calls | Resolved in code | Gemini HTTP timeout/retry and bounded Ollama/command/Git/Gitleaks processes; timeout and cancellation handling are tested. Live providers were not called. |
| BUG-005: cleanup Unicode output crash | Resolved | Cleanup status paths are ASCII-escaped; results are recorded before rendering. |
| BUG-006: `__pycache__` cleanup exclusion | Resolved | Cleanup candidates are identified before general ignored-directory pruning; temporary-tree test covers `build`, `.pytest_cache`, and `__pycache__`. |
| BUG-007/008: dependency mismatch and stale model | Resolved for declared runtime | Direct requirements now pin `google-genai`, `python-dotenv`, and `rich`; a transitive lock was installed in a clean Windows/Python 3.13 environment. Gemini model is configurable with a current default. |
| BUG-009: host command mismatch | Resolved for direct argv commands | Prompt and preview reflect Windows or POSIX argument conventions; shell syntax is not generated/executed. No platform-specific shell parser is used. |
| BUG-010: substring intent matches | Resolved | Phrase and token boundaries replace raw substring checks; regression cases cover `forget` and `get`. |
| BUG-011: broken alternate router | Resolved | `route_query()` delegates to the one hybrid router. |
| BUG-012: subprocess lifecycle/results | Resolved for synchronous calls | Process groups, timeout/cancellation, return-code handling, and output handling use one runner. Streaming output is not implemented. |
| BUG-015: project scan exclusions/limits | Resolved | Project analysis uses deterministic deep scan, configured ignored directories, credential filenames, link checks, and size caps. `agent/disk_scanner.py` now enforces `max_files`, `max_depth`, `timeout_seconds`, cancellation, root-boundary checks, `O(top_n)` heap memory, and structured error/limit reporting. |
| BUG-016: incomplete Google namespace dependency check | Resolved | AST scan maps `google.genai` to the `google-genai` distribution and checks the exact module. |
| BUG-017: fragile persistent memory | Resolved for single-process CLI use | Stable project path, bounded schema, duplicate detection, thread lock, atomic replacement; corrupt files remain untouched. No cross-process lock or history-management UI. |
| BUG-018: fixed launcher and ignore encoding | Resolved | Portable `neuroshell.bat`; `.gitignore` rewritten as UTF-8 and excludes common credentials while preserving the broad `*.json` rule. |
| BUG-019: inaccurate risk classification | Resolved for supported commands | Allowlist/default-deny policy and argument-aware checks replace substring labels. Python `-v` is denied because it opens an interactive interpreter. |
| BUG-020: agent analysis only counts files | Resolved | Agent sends bounded excerpts to analysis only after displaying the file list and receiving `SEND`. |

## Remaining risks and known limits

- Gitleaks is not bundled in the repository and must be installed on the target host (`PATH` or `GITLEAKS_PATH`); commit assistance stays fail-closed when missing. Gitleaks 8.30.1 was installed via WinGet and verified live on this host.
- Project analysis performs regex and high-entropy literal redaction before preview/upload plus an optional local-only Ollama mode (`LOCAL`), but custom, split, or low-entropy obfuscated secrets may still evade heuristic detection; users should inspect the listed files before typing `SEND`.
- Gemini and Ollama service connectivity, model availability, and authentication were not tested live.
- The allowlist intentionally rejects general shell syntax and most arbitrary commands. Broader command support needs a separately reviewed policy design.
- Memory locking is within one process only; provider output is not streamed.
- `pip-audit 2.10.1` passed (`0` known CVEs) on `requirements.txt` and the updated `requirements-lock.txt` as of 2026-12-16; periodic re-audits are recommended as new advisories are published.

Priority 3 and Priority 4 roadmap features were not implemented.
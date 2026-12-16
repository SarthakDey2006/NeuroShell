# NeuroShell Development Roadmap

**Phase 2 update:** 2026-12-16. Work follows the audited Priority 1 items. Advanced Priority 3 and Priority 4 features remain unstarted.

## Priority 1 - Essential

| Improvement | Status | Evidence / remaining work |
|---|---|---|
| Command execution policy and approval | Implemented for supported commands | JSON argv only, shell-free execution, default-deny allowlist, exact preview, typed mutation approval, regression tests. |
| Agent capability and mutation approvals | Implemented | Known-action parsing, bounded loop, scoped cleanup, init approval, pre-staged-only commit, reviewed-commit confirmation. |
| Reproducible install and dependency correction | Implemented and verified (`pip-audit` clean) | Direct pins plus updated transitive lock passed `pip check` and `pip-audit 2.10.1` (`0` CVEs across 30 packages); stale `207.70 MB` `venv/` safely replaced with `63.10 MB` `.venv/`. |
| Bounded process and API lifecycle | Implemented in code | Configurable Gemini/Ollama/process timeouts, cancellation, sanitized failures. Live provider behavior remains unverified. |
| Secret handling and commit gate | Implemented and live-verified | Gitleaks staged scan, redaction flags, fail-closed errors, `write-tree` TOCTOU guard, and ignored/protected credential paths verified live with Gitleaks 8.30.1 on Windows. |

## Priority 2 - Reliability and usability

| Improvement | Status | Next useful step |
|---|---|---|
| Shell/platform adapter | Implemented for direct executable arguments | Run supported Windows/Linux smoke checks; broader shell workflows require a separate security review. |
| Provider/model configuration | Implemented | Validate live credentials/model availability when a configured provider is available. |
| Command execution results and controls | Implemented baseline | Add streaming only if needed; current calls report exit status and support cancellation. |
| Memory and history lifecycle | Partially implemented | Add user-facing disable/delete/export controls and cross-process coordination if history becomes shared. |
| Project-analysis privacy and context | Implemented with redaction and local-only mode | Consent, limits, regex + high-entropy redaction, and optional local-only Ollama analysis (`LOCAL`) implemented; heuristic detection limits documented. |
| Intent and error handling | Implemented baseline | Expand a fixture set and measure heuristic misroutes before adding model-based classification. |
| Baseline test and CI coverage | Unit tests implemented; CI absent | Add CI configuration in a later task. |

## Priority 3 - Deferred

Checkpointed plans, project indexing, reversible disk cleanup, structured organization changes, contextual suggestions, and policy profiles remain unimplemented.

## Priority 4 - Deferred

Transactions/rollback, plugin APIs, local-first privacy mode, team policy exports, and voice interaction remain unimplemented.
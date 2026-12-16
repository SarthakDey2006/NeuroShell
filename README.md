# NeuroShell

NeuroShell is an interactive, default-deny AI-powered terminal assistant built in Python. It translates natural-language requests into structured JSON command plans, executes approved commands without an implicit shell (`shell=False`), provides bounded agentic workflows with typed user approvals, and supports cloud inference via Google Gemini (`google-genai`) with local fallback via Ollama.

## Key Capabilities

- **Structured Command Execution (Default-Deny):** AI command proposals must conform to a strict `{"executable": "...", "args": [...]}` JSON schema. Shell strings, shell operators, interpreters, and unapproved executables are blocked.
- **Interactive Preview & Typed Approvals:** Every command is formatted for the host OS (`Windows` or `POSIX`) and previewed before execution. Mutating operations (`mkdir`, directory cleanup, `git init`, `git commit`, cloud project analysis) require explicit typed confirmation tokens (`CREATE`, `DELETE`, `INIT GIT`, `REVIEWED COMMIT`, `SEND`).
- **Hybrid AI Routing:** Uses Google Gemini (`GEMINI_MODEL`, default `gemini-3.5-flash-lite`) with lazy client initialization and bounded timeouts, falling back to local Ollama (`OLLAMA_MODEL`, default `llama3`) when cloud assistance is unavailable.
- **Project & Workspace Tools:** Bounded Python project analysis with credential-path exclusions, regex and high-entropy secret redaction before preview, and optional local-only Ollama analysis (`LOCAL` or `"analyze this project locally"`); project organization suggestions; bounded, cancellable disk scanning with depth/file/timeout limits; and junk-directory cleanup (`__pycache__`, `.pytest_cache`, `build`, `dist`).
- **Git & Secret Protection:** Commits operate strictly on changes already staged by the user (`git diff --cached`), verify staged tree stability across approval, block protected credential paths, and require a passing `gitleaks git --staged --redact` scan (fail-closed when Gitleaks is missing or fails).
- **Command Memory:** Atomic, schema-validated local persistence in `command_memory.json` with prefix suggestions and policy re-validation on reuse.

## Setup

Requires Python 3.10 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\neuroshell.bat
```

On Linux/macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-lock.txt
.venv/bin/python main.py
```

### Configuration

- `GEMINI_API_KEY`: Set in your process environment or a local `.env` file (process environment values take precedence).
- `GEMINI_MODEL`, `OLLAMA_MODEL`, `GEMINI_TIMEOUT_SECONDS`, `OLLAMA_TIMEOUT_SECONDS`: Optional runtime overrides (see `core/config.py`).
- `GITLEAKS_PATH`: Optional explicit path to the Gitleaks binary (otherwise resolved from `PATH`). Git commit assistance fails closed unless Gitleaks is installed.

## Testing

Run the unit and security regression suite without internet access:

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -v
```

## Documentation

- [Project Architecture](docs/PROJECT_ARCHITECTURE.md)
- [Feature Inventory](docs/FEATURE_INVENTORY.md)
- [Bugs and Security Audit](docs/BUGS_AND_SECURITY_AUDIT.md)
- [Testing Report](docs/TESTING_REPORT.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [Independent Engineering Audit](docs/ANTIGRAVITY_INDEPENDENT_AUDIT.md)
- [Gitleaks Verification](docs/GITLEAKS_VERIFICATION.md)
- [Dependency Security Audit](docs/DEPENDENCY_SECURITY_AUDIT.md)
- [Final Cleanup Report](docs/FINAL_CLEANUP_REPORT.md)
- [Final Release Readiness](docs/NEUROSHELL_FINAL_RELEASE_READINESS.md)
- [Contributing](CONTRIBUTING.md)

## License

Available under the MIT License; see [LICENSE](LICENSE).

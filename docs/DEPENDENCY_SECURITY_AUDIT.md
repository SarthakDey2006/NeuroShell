# NeuroShell Dependency Security Audit

**Audit Date:** 2026-12-16  
**Scanner:** `pip-audit 2.10.1` (run inside an isolated temporary tooling venv, never added to runtime dependencies)  
**Target Environment:** Windows, Python 3.13.12 (`requirements.txt`, `requirements-lock.txt`, and `.venv/`)

---

## 1. Initial `pip-audit 2.10.1` Findings

### Direct Runtime Dependencies (`requirements.txt`)
- `google-genai==2.7.0`, `python-dotenv==1.2.2`, `rich==15.0.0`
- **Initial `pip-audit -r requirements.txt` result:** `No known vulnerabilities found` (0 direct CVEs; Python 3.13 compatible).

### Transitive Lockfile (`requirements-lock.txt` before remediation)
- **Initial `pip-audit -r requirements-lock.txt` result:** **Found 24 known vulnerabilities across 5 transitive packages** (all transitive via `google-genai==2.7.0` -> `google-auth`, `httpx`, `requests`, `anyio`, `pyasn1-modules`):

| Package | Old Locked Version | Direct / Transitive | Advisory ID(s) | Summary | Patched Version Selected |
|---|---|---|---|---|---|
| `anyio` | `4.13.0` | Transitive (`httpx` -> `google-genai`) | `PYSEC-2026-4024`, `PYSEC-2026-4025` | Process-pool stderr pipe deadlock / IDN handling issue | `4.16.0` (fix >= `4.14.2`) |
| `certifi` | `2026.5.20` | Transitive (`requests`, `httpx` -> `google-genai`) | `PYSEC-2026-4320` | Bundles compromised `emSign ECC Root CA - G3` root certificate | `2026.11.20` (fix >= `2026.10.18`) |
| `cryptography` | `48.0.0` | Transitive (`google-auth` -> `google-genai`) | `GHSA-537c-gmf6-5ccf`, `PYSEC-2026-3552`, `PYSEC-2026-3553`, `PYSEC-2026-3554` | Bundled OpenSSL issue, PKCS7 decrypt side-channel/output leak, X.509 constrained-CA & self-signed chain validation flaws | `51.0.1` (fix >= `50.0.0`) |
| `urllib3` | `2.7.0` | Transitive (`requests` -> `google-genai`) | `PYSEC-2026-4175`, `PYSEC-2026-4176`, `PYSEC-2026-4177` | Streaming API & HTTPS proxy TLS configuration flaws | `2.8.1` (fix >= `2.8.0`) |
| `pyasn1` | `0.6.3` | Transitive (`pyasn1-modules` -> `google-auth`) | `PYSEC-2026-3455`, `PYSEC-2026-3456`, `PYSEC-2026-3457`, `CVE-2026-119194`, `CVE-2026-119195`, `CVE-2026-119196`, `CVE-2026-119197` | BER/CER/DER decoder DoS (long-form tags, quadratic OIDs, constructed BIT/OCTET STRING, large `REAL` mantissa) | `0.6.5` (fix >= `0.6.5`, `<0.7.0`) |

---

## 2. Remediation & Verification

1. Preserved exact direct runtime pins in `requirements.txt` (`google-genai==2.7.0`, `python-dotenv==1.2.2`, `rich==15.0.0`).
2. Resolved updated transitive closure in a clean temporary Python 3.13.12 virtual environment with minimum safe transitive floors (`anyio>=4.14.2`, `certifi>=2026.10.18`, `cryptography>=50.0.0`, `urllib3>=2.8.0`, `pyasn1>=0.6.5,<0.7.0`), producing compatible updates (`cffi==2.1.1`, `pycparser==3.12`, `google-auth==2.63.7`, `httpx==0.29.0`, `pydantic==2.14.4`, `pydantic_core==2.50.5`, `idna==3.22`, `charset-normalizer==3.5.3`, `Pygments==2.21.0`, `markdown-it-py==4.3.0`, `annotated-types==0.8.0`, `typing_extensions==4.16.0`, `typing-inspection==0.4.5`, `websockets==16.1.1`).
3. Regenerated `requirements-lock.txt` (30 pinned packages).
4. Replaced the stale workspace `venv/` (`207.70 MB`) with a clean `.venv/` (`63.10 MB`) installed strictly from `requirements-lock.txt`.
5. **Post-remediation `pip check`:** `No broken requirements found.` (exit code `0`).
6. **Post-remediation `pip-audit 2.10.1 -r requirements-lock.txt`:** **`No known vulnerabilities found`** (exit code `0`).
7. **Post-remediation regression suite:** `59/59` unit & live Gitleaks tests passed, `compileall` passed, and `main.py` / `neuroshell.bat` startup exited with code `0`.

---

## 3. Remaining Limitations

- Dependency vulnerability status reflects the PyPI/OSV advisory database as of **2026-12-16**. Future advisories should be checked periodically using `pip-audit -r requirements-lock.txt` in CI or a temporary scanner environment.
- `requirements-lock.txt` was generated and verified on Windows / Python 3.13.12; Linux/macOS environments should verify `pip check` after installing.

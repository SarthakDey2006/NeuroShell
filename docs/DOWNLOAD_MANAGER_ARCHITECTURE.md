# NeuroShell Safe Downloads & Installation Manager Architecture (Phase 8)

**Status:** Implemented (2026-12-21)  
**Model:** Defense-in-depth HTTPS-only DNS-pinned download manager, manual staging-isolated archive inspector/extractor, and privilege-guarded OS package manager integration  
**Dependencies Added:** `0` (pure Python 3.13 standard library + existing NeuroShell internal modules; SQLite `SCHEMA_VERSION = 6` preserved)

---

## 1. Package & Module Architecture

The `download_manager/` package separates URL validation, network transport, filename/path policy, integrity verification, approvals, archive inspection/extraction, and OS package installation into focused modules:

| Module | Responsibility |
|---|---|
| `download_manager/__init__.py` | Public exports across all Phase 8 subsystems (`DownloadManager`, `ArchiveExtractor`, `PackageInstallationManager`, typed models, exceptions, validators, and platform adapters). |
| `download_manager/models.py` | Exception hierarchy (`DownloadError`, `UrlValidationError`, `SSRFBlockedError`, `TransportError`, `DownloadSizeError`, `ChecksumMismatchError`, `DownloadPathError`, `ArchiveError`, `ArchiveSecurityError`, `PackageManagerError`, `ApprovalError`), `DownloadStatus` / `ChecksumTrustLevel` / `ApprovalAction` enums, frozen limits (`DownloadLimits`, `ArchiveLimits`), frozen operation records (`ValidatedUrl`, `PinnedResolution`, `HttpResponseHead`, `ChecksumVerification`, `DownloadPreview`, `ProgressEvent`, `DownloadRecord`, `DownloadResult`, `ArchiveEntryInfo`, `ArchiveInspectionReport`, `ExtractionPreview`, `ExtractionResult`), `sanitize_untrusted_text()`, and `redact_url_for_display()`. |
| `download_manager/url_validator.py` | Strict HTTPS-only `validate_url()`, IDNA ASCII normalization, authority/credential/port checks, IP-literal and obfuscated IPv4 rejection, `validate_ip_address()` SSRF blocklist with recursive IPv4-mapped/6to4/Teredo unwrapping, and fail-closed `resolve_and_validate_host()`. |
| `download_manager/network_transport.py` | `PinnedHTTPSConnection` (`http.client.HTTPSConnection` subclass connecting directly to pre-validated numeric sockets with TLSv1.2+ / `CERT_REQUIRED` / `check_hostname=True` / explicit SNI) and `PinnedHttpTransport` (manual hop-by-hop redirect revalidation, HTTPS downgrade block, env-proxy refusal, strict HTTP `200` download check, `HEAD` `405`/`501` fallback, streaming byte enforcement, bounded retries, zero automatic `Range` resume). |
| `download_manager/filename_policy.py` | Strict `validate_user_filename()`, untrusted `sanitize_filename()`, RFC 6266 `extract_content_disposition_filename()`, `extract_url_filename()`, `choose_safe_filename()`, and `classify_executable_extension()`. |
| `download_manager/path_guard.py` | `validate_destination_dir()`, `verify_parent_chain_safe()`, `is_protected_or_credential_path()`, `resolve_download_target()`, `create_controlled_temp_file()` (`O_CREAT \| O_EXCL \| O_WRONLY`, `0o600`), `atomic_finalize_temp_file()` (no-overwrite `os.rename` on Windows / `os.link` + `os.unlink` on POSIX with zero `os.replace` fallback), and `cleanup_owned_temp_file()` (verifying `(st_dev, st_ino)` ownership). |
| `download_manager/integrity.py` | `normalize_sha256()`, incremental `StreamingSha256`, `compute_file_sha256()`, and `verify_checksum()` distinguishing `CALCULATED_LOCAL_ONLY` from `INDEPENDENT_VERIFIED` and `INDEPENDENT_MISMATCH`. |
| `download_manager/approval.py` | `SingleUseApprovalManager`, `ApprovalTokenRequest`, and `compute_approval_digest()` enforcing SHA-256 parameter binding, single-use consumption/rejection tracking, and `300s` TTL staleness checks. |
| `download_manager/download_store.py` | `DownloadStore`: thread-safe, bounded (`max_entries=100`), secret-redacted metadata store; in-memory by default (`store_path=None`) with optional atomic JSON persistence (zero SQLite schema changes). |
| `download_manager/download_engine.py` | `DownloadManager`: concurrency-bounded (`BoundedSemaphore(1)`) orchestrator exposing read-only `preview_download()`, approved `download_file()`, `verify_file()`, and `get_status()`. |
| `download_manager/archive_inspector.py` | Read-only inspector (`inspect_archive()`, `detect_archive_format()`, `normalize_and_check_entry_name()`, `verify_archive_file_path()`) for `.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, `.tar.xz`/`.txz`; bounded decompressed TAR stream metering (`_BoundedDecompressedStream`); preflight security & bomb checks. |
| `download_manager/archive_extractor.py` | `ArchiveExtractor`, `preview_extraction()`, and `verify_staging_tree_post_extract()`: manual entry-by-entry extraction into an exclusive staging directory (never `extractall()` / `TarFile.extract()`), streaming ratio/size enforcement, inert nested archives, and post-extraction tree verification. |
| `download_manager/installation_models.py` | `PackageManagerName`, `InstallScope`, `PackageLimits`, `PackageManagerStatus`, `PackageSearchResult`, `PackageInfo`, `InstallPreview`, and `InstallResult`. |
| `download_manager/platform_adapters/base.py` | `PackageManagerAdapter` protocol, `UnsupportedPackageManagerAdapter`, `validate_package_id()`, `validate_search_query()`, `resolve_manager_executable()` (via `core.process_runner.resolve_safe_executable`), `sanitized_package_env()`, `bound_and_sanitize_output()`, and `is_installer_file()`. |
| `download_manager/platform_adapters/windows.py` | `WindowsWingetAdapter`: read-only `winget` status/search/show, deterministic user-scope confirmation check, fixed `argv`, `shell=False`, zero UAC/`runas` auto-elevation. |
| `download_manager/platform_adapters/linux.py` | `LinuxPackageManagerAdapter`: probes `apt`, `dnf`, `pacman`, `flatpak` in fixed order; read-only search/info; `--user` default for `flatpak`; refuses system installs when `geteuid() != 0`; zero `sudo`/`su`/`doas`/`pkexec`. |
| `download_manager/platform_adapters/__init__.py` | `get_package_adapter()` OS/manager factory. |
| `download_manager/package_manager.py` | `PackageInstallationManager` and `format_install_preview()`: preflight preview, pre-execution revalidation, forbidden wrapper defense, `INSTALL PACKAGE` single-use approval, bounded execution. |

---

## 2. DNS-Pinned HTTPS Transport & SSRF Protection

### 2.1 Strict URL & DNS Validation (`url_validator.py`)

- **Scheme & Authority Policy:** Only `https://` URLs up to `2048` characters are accepted (`http://`, `file://`, `ftp://`, `data:`, `javascript:`, embedded `username:password@`, backslashes in scheme/authority, invalid ports outside `1..65535`, and NUL/control/bidi characters raise `UrlValidationError`).
- **Hostname & IP-Literal Policy:** Hostnames are normalized via IDNA ASCII lowercase (`<= 253` chars, valid DNS label syntax). `localhost`, `local`, `internal`, `*.localhost`, `*.local`, `*.internal`, raw IPv4/IPv6 literals, and obfuscated IPv4 shorthands (decimal integers, hex, octal, short dotted forms, `socket.inet_aton`-parseable hosts) are rejected by default.
- **SSRF IP Blocklist (`validate_ip_address`):** Rejects with `SSRFBlockedError` any address that is non-global, private, loopback, link-local, multicast, unspecified, reserved, or site-local, explicitly covering `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16` (cloud metadata `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`, `::/96`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/32`, `2001:2::/48`, `2001:db8::/32`, `2002::/16`, `fc00::/7` (including `fd00:ec2::254`), `fe80::/10`, `fec0::/10`, and `ff00::/8`. IPv6-mapped IPv4, 6to4, and Teredo addresses are unwrapped and recursively validated.
- **Mixed-DNS Fail-Closed Resolution:** `resolve_and_validate_host()` validates **every** address returned by `getaddrinfo()` (across IPv4 and IPv6). If any single resolved address is non-public, the entire resolution raises `SSRFBlockedError`. No environment variable or production flag can disable SSRF validation.

### 2.2 Stdlib DNS-Pinned Transport (`network_transport.py`)

- **`PinnedHTTPSConnection`:** Subclasses `http.client.HTTPSConnection` and overrides `connect()` directly, never calling `super().connect()` or `socket.create_connection()`. It iterates pre-validated `(family, socktype, proto, sockaddr, ip_str)` entries, opens `socket.socket(family, socktype, proto)` to the **numeric pinned IP** (`connect_timeout=15s`, then `read_timeout=30s`), asserts `ssl_context.check_hostname is True`, `verify_mode == ssl.CERT_REQUIRED`, and `minimum_version >= TLSv1_2`, and wraps the socket with `server_hostname=ascii_host` (setting both TLS SNI and OpenSSL certificate SAN/CN verification).
- **Proxy Isolation:** `http.client.HTTPSConnection` does not consult `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`, and `set_tunnel()` / `_tunnel_host` are explicitly blocked (`_NonRetryableTransportError`).
- **Manual Redirect Revalidation & Bounded Retries:** Redirects (`301`, `302`, `303`, `307`, `308`) are never followed automatically: each hop closes the prior socket, resolves relative `Location` via `urljoin`, blocks any non-`https` downgrade, revalidates URL + DNS + IPs, and caps at `max_redirects = 5`. Downloads require strict HTTP `200` (no `206` / automatic `Range` resume), validate `Content-Length` before streaming, enforce `max_download_bytes = 1 GiB` against actual streamed `64 KiB` chunks, verify EOF against declared `Content-Length`, and retry transient errors at most `max_retries = 2` times with bounded backoff (`0.5s`, `1.0s`, capped at `5.0s`) and fresh SHA-256 / temp-file state per attempt.
- **Documented Stdlib Limitations:**
  1. Keep-alive connection pooling across hops is intentionally omitted because each hop revalidates DNS and pins a fresh socket.
  2. Cancellation checks run before connect, before response headers, and between `64 KiB` read chunks (blocking socket reads are bounded by `read_timeout_seconds = 30.0`).
  3. Default TLS trust uses the OS certificate store via `ssl.create_default_context()`.

---

## 3. Filename, Path Guard, Integrity & Bounded Store

- **Untrusted vs User Filenames (`filename_policy.py`):** Remote filenames (`Content-Disposition` RFC 6266 `filename*`/`filename` or URL path basename) are neutralized via `sanitize_filename()` (falling back to `"download.bin"`). User-provided `--name` / `filename` arguments are strictly validated via `validate_user_filename()`, raising `DownloadPathError` on path separators, `..`, drive prefixes, UNC paths, NTFS ADS (`:`), Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`9`, `LPT1`–`9`), trailing spaces/dots, NUL/control/bidi chars, non-NFC Unicode, or credential names. Executable extensions (`.exe`, `.msi`, `.msix`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.jse`, `.wsf`, `.sh`, `.deb`, `.rpm`, `.appimage`, `.py`, `.dll`, `.so`) surface a clear warning and are never auto-executed.
- **Path & Atomic Placement Guards (`path_guard.py`):** Reuses `core.security_validator.is_credential_path()` and `engineering.path_guard.is_reparse_point()`. Rejects symlinks, NTFS junctions, reparse points along the entire parent chain, hardlinks (`st_nlink > 1`), case-insensitive collisions, and existing targets (default `allow_overwrite=False`). Streams into an exclusive `0o600` temp file (`O_CREAT | O_EXCL | O_WRONLY`, plus `O_NOFOLLOW` where available) inside the validated destination directory, verifies unchanged parent `(st_dev, st_ino)` and temp `(st_dev, st_ino)`, calls `os.fsync()`, and finalizes atomically via `os.rename()` (Windows) or `os.link()` + `os.unlink()` (POSIX) with **no** `os.replace()` fallback when `allow_overwrite=False`. `cleanup_owned_temp_file()` unlinks only when `os.lstat()` confirms regular file `(st_dev, st_ino)` ownership.
- **Integrity & Trust Reporting (`integrity.py`):** Computes SHA-256 incrementally (`StreamingSha256`) during streaming; rejects expected-checksum mismatches before finalization and removes only the owned temp file. Explicitly distinguishes `ChecksumTrustLevel.CALCULATED_LOCAL_ONLY` (not independently verified), `INDEPENDENT_VERIFIED` (matches user-supplied SHA-256; checksum match only, not a cryptographic publisher signature), `INDEPENDENT_MISMATCH`, and `NOT_AVAILABLE`.
- **Bounded Store (`download_store.py`):** Retains at most `100` `DownloadRecord` entries in memory by default (`store_path=None`), or persists atomically via temp file + `os.replace()` when an explicit path is supplied. Redacts URL credentials/sensitive query parameters (`token`, `key`, `api_key`, `secret`, `password`, `sig`, `sas`, `x-amz-signature`, etc.) and strips ANSI/control/secret patterns before storing.

---

## 4. Archive Inspection & Manual Extraction

- **Supported Formats (`archive_inspector.py`):** `.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, and `.tar.xz`/`.txz` via Python stdlib (`zipfile`, `tarfile`, `gzip`, `bz2`, `lzma`). Unsupported formats (e.g., `.7z`, `.rar`, `.iso`) return structured `ArchiveInspectionReport(..., supported=False, extraction_eligible=False)` without external dependencies.
- **Read-Only Inspection & Security Checks:** Verifies archive path is a regular file (not symlink/junction/reparse point or `st_nlink > 1`), computes `archive_sha256`, iterates TAR entries lazily via `TarFile.next()` wrapped in `_BoundedDecompressedStream`, and rejects:
  - Absolute paths, `..` traversal, drive/UNC prefixes, NTFS ADS `:`, Windows reserved names, NUL/control/bidi chars, trailing spaces/dots.
  - Symlinks (TAR `issym()` and ZIP Unix `S_ISLNK` mode bits), hard links (`islnk()`), devices/FIFOs/sockets/special TAR types (`not in {REGTYPE, AREGTYPE, DIRTYPE}`). (Benign top-level `.` or `./` directory entries in TAR archives are safely skipped; non-directory `.` is rejected.)
  - Duplicate paths, case-insensitive collisions (`foo/A.txt` vs `foo/a.txt`), file/directory name conflicts, encrypted ZIP entries, and unsupported ZIP compression methods.
  - Preflight and streaming bomb limits (`ArchiveLimits`): max `10,000` entries, max `2 GiB` total uncompressed size, max `512 MiB` individual file, max `100:1` compression ratio (including spoofed ZIP headers where actual streamed bytes exceed declared `file_size` or ratio), max path depth `20`, max path length `260`.
- **Manual Staging Extraction (`archive_extractor.py`):** Never calls `ZipFile.extractall()`, `TarFile.extractall()`, or `TarFile.extract()`. `preview_extraction()` binds a unique staging directory (`dest_dir / ".extract-<stem>-<hex8>"`) into the `EXTRACT ARCHIVE` approval digest. After approval and SHA-256 re-verification, `extract_archive()` creates the staging directory with `mkdir(mode=0o700, exist_ok=False)`, streams each entry manually with `os.O_CREAT | os.O_EXCL | os.O_WRONLY` (`0o600`), strips TAR ownership/setuid/setgid/permissive modes, keeps nested archives inert, verifies the resulting staging tree (`verify_staging_tree_post_extract()`), and cleans up **only** the newly created staging directory on failure or cancellation.

---

## 5. OS Package Manager Integration & Privilege Policy

- **Platform Adapters (`platform_adapters/`):**
  - **Windows (`WindowsWingetAdapter`):** Resolves `winget` safely via `resolve_manager_executable()` -> `core.process_runner.resolve_safe_executable()` (blocking `cwd`/repo binaries and `.bat`/`.ps1` wrappers). Read-only `--version`, `source list`, `search`, and `show --id ... --exact --disable-interactivity`. Defaults to `--scope user`; verifies package metadata deterministically confirms `InstallScope.USER` before allowing non-admin execution, refusing ambiguous or machine-only installers rather than triggering a UAC prompt. Refuses `--scope system` unless `IsUserAnAdmin()` is already true. Never passes `--accept-package-agreements`, `--accept-source-agreements`, `--silent`, `--force`, `--override`, or custom `--source`.
  - **Linux (`LinuxPackageManagerAdapter`):** Probes `apt` (`apt-get` + `apt-cache`), `dnf`, `pacman`, and `flatpak` in fixed order using safe executable resolution. Uses fixed argument arrays (no `apt-get update`/`upgrade`, no `dnf upgrade`/`--refresh`, no `pacman -Sy`/`-Syu`/`-U`). Defaults `flatpak` to `--user`; requires `geteuid() == 0` for system installs (`apt`, `dnf`, `pacman`, or `flatpak --system`). Never invokes `sudo`, `su`, `doas`, `pkexec`, or `runas`.
  - **Unsupported OS (`UnsupportedPackageManagerAdapter`):** Returns structured `supported_on_os=False` / `available=False` statuses and refuses installation cleanly.
- **Execution & Installer Safeguards (`package_manager.py`):** Strict identifier regex validation (`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`; reverse-DNS for Flatpak), single-line non-option search queries, `shell=False`, secret-stripped environment (`_SAFE_ENV_KEYS` subset, excluding `GEMINI_API_KEY`), `120s` command / `20s` info timeouts, UTF-8 byte-safe `1 MiB` output cap + `sanitize_untrusted_text()`, and `is_installer_file()` blocking automatic execution of `.exe`, `.msi`, `.msix`, `.deb`, `.rpm`, `.sh`, `.bat`, `.cmd`, `.ps1`, `.py`, `.vbs`, `.appimage`.

---

## 6. Approval Architecture, Tool Registry & CLI Integration

- **Single-Use Parameter-Bound Approvals (`approval.py`):** `SingleUseApprovalManager` binds typed confirmation tokens (`DOWNLOAD FILE`, `EXTRACT ARCHIVE`, `INSTALL PACKAGE`) to `SHA-256(canonical_json(action, params))` with `300s` TTL and single-use consumption. Any drift in URL, destination, filename, checksum, archive SHA-256, staging path, manager, package ID, scope, or `argv` invalidates the approval (`ApprovalError`).
- **`ToolRegistry` (`agent/tool_registry.py`):** Registers **12 Phase 8 tools** (bringing the registry from `40` to **`52` total tools**):
  - **Read-only (`READ_ONLY`, `required_permission="none"`):** `download_preview`, `download_status`, `download_verify`, `inspect_archive`, `extract_archive_preview`, `package_manager_status`, `search_packages`, `inspect_package`, `install_package_preview`.
  - **Mutating (`mutating=True`, `idempotent=False`, separate typed approval):** `download_file` (`MEDIUM`, `"DOWNLOAD FILE"`, `project_scoped=True`, `300s`), `extract_archive` (`MEDIUM`, `"EXTRACT ARCHIVE"`, `project_scoped=True`, `180s`), `install_package` (`HIGH`, `"INSTALL PACKAGE"`, `project_scoped=False`, `150s`).
  - `ToolContext` includes optional `download_store: Any | None = None` for isolated or shared `DownloadStore` state while preserving full backward compatibility.
- **Intent Routing & CLI (`core/intent_detector.py`, `main.py`):** Routes `^downloads?(?:\b|$)`, `^archives?(?:\b|$)`, and `^install(?:\b|$)` without disturbing existing routes (e.g., `"Please get the latest log file"` -> `"general_command"`):

```text
downloads help
downloads preview <url> [--dest DIR] [--name FILE] [--sha256 HEX] [--explain [--cloud]]
downloads get <url> [--dest DIR] [--name FILE] [--sha256 HEX]
downloads status [id]
downloads verify <file_path> [expected_sha256]

archives help
archives inspect <archive_path> [--explain [--cloud]]
archives preview-extract <archive_path> [--dest DIR]
archives extract <archive_path> [--dest DIR]

install help
install status [--manager M]
install search <query> [--manager M]
install info <package_id> [--manager M] [--explain [--cloud]]
install preview <package_id> [--manager M] [--scope user|system]
install run <package_id> [--manager M] [--scope user|system]
```

All `--explain [--cloud]` commands fence sanitized/redacted metadata inside `=== UNTRUSTED ... ===` delimiters and require explicit typed `SEND` confirmation before calling `cloud_ai`.

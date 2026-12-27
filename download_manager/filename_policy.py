"""Strict filename policy, RFC 6266 Content-Disposition parsing, and executable classification."""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote, urlsplit

from core.security_validator import is_credential_path
from engineering.path_guard import _WINDOWS_RESERVED
from download_manager.models import DownloadPathError


EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset({
    ".exe",
    ".msi",
    ".msix",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jse",
    ".wsf",
    ".sh",
    ".deb",
    ".rpm",
    ".appimage",
    ".py",
    ".dll",
    ".so",
})

_PROTECTED_SPECIAL_NAMES: frozenset[str] = frozenset({
    ".git",
    ".ssh",
    ".aws",
    ".secrets",
    ".hg",
    ".svn",
})

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_CONTROL_OR_DEL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORBIDDEN_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*]')
_BIDI_CODEPOINTS: frozenset[int] = frozenset({
    0x200E,
    0x200F,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
})


def _contains_bidi_or_format_chars(value: str) -> bool:
    for ch in value:
        if ord(ch) in _BIDI_CODEPOINTS or unicodedata.category(ch) == "Cf":
            return True
    return False


def _strip_bidi_and_format_chars(value: str) -> str:
    return "".join(
        ch for ch in value
        if ord(ch) not in _BIDI_CODEPOINTS and unicodedata.category(ch) != "Cf"
    )


def _is_windows_reserved_name(name: str) -> bool:
    stem = name.split(".", 1)[0].rstrip(" ").casefold()
    return stem in _WINDOWS_RESERVED


def validate_user_filename(filename: str) -> str:
    """Strictly validate a user-provided filename; raise DownloadPathError on any violation."""
    if not isinstance(filename, str) or not filename:
        raise DownloadPathError("Filename must be a non-empty string.")
    if filename != filename.strip():
        raise DownloadPathError("Filename must not have leading or trailing whitespace.")
    if filename.endswith("."):
        raise DownloadPathError("Filename must not end with a trailing dot.")
    if _CONTROL_OR_DEL_RE.search(filename):
        raise DownloadPathError("Filename contains NUL or control characters.")
    if _contains_bidi_or_format_chars(filename):
        raise DownloadPathError("Filename contains forbidden Unicode directional or invisible format characters.")
    if filename != unicodedata.normalize("NFC", filename):
        raise DownloadPathError("Filename must be in normalized Unicode NFC form.")
    if filename.startswith(("\\\\", "//")) or _DRIVE_PREFIX_RE.match(filename):
        raise DownloadPathError("Drive-qualified, drive-relative, and UNC filenames are not allowed.")
    if "/" in filename or "\\" in filename:
        raise DownloadPathError("Filename must be a single basename without path separators.")
    if ":" in filename:
        raise DownloadPathError("Colon / NTFS alternate data stream syntax (':') is not allowed in filenames.")
    if _FORBIDDEN_WIN_CHARS_RE.search(filename):
        raise DownloadPathError("Filename contains forbidden filesystem characters (< > : \" / \\ | ? *).")
    if filename in {".", ".."}:
        raise DownloadPathError("Relative traversal names ('.' or '..') are not allowed as filenames.")
    if _is_windows_reserved_name(filename):
        raise DownloadPathError(f"Reserved Windows device name {filename!r} is not allowed.")
    if filename.casefold() in _PROTECTED_SPECIAL_NAMES or is_credential_path(filename):
        raise DownloadPathError(f"Protected or credential filename {filename!r} is not allowed.")
    if len(filename) > 255 or len(filename.encode("utf-8")) > 255:
        raise DownloadPathError("Filename exceeds maximum length (255 bytes/chars).")
    return filename


def sanitize_filename(raw_name: str, *, default: str = "download.bin") -> str:
    """Sanitize an untrusted remote filename to a safe basename or fallback to default."""
    if not isinstance(raw_name, str) or not raw_name.strip():
        return default

    cleaned = _strip_bidi_and_format_chars(raw_name)
    cleaned = _CONTROL_OR_DEL_RE.sub("", cleaned)
    cleaned = unicodedata.normalize("NFC", cleaned).strip()
    if not cleaned:
        return default

    # Strip leading drive qualifier (e.g., C:evil.exe or C:\dir\evil.exe) before splitting.
    if _DRIVE_PREFIX_RE.match(cleaned):
        cleaned = cleaned[2:]

    # Take final non-empty segment across both POSIX and Windows separators.
    parts = [p for p in re.split(r"[\\/]+", cleaned) if p]
    if not parts:
        return default
    candidate = parts[-1]

    # Neutralize NTFS alternate data streams (e.g. file.txt:stream.exe -> file.txt).
    if ":" in candidate:
        candidate = candidate.split(":", 1)[0]

    candidate = _FORBIDDEN_WIN_CHARS_RE.sub("_", candidate)
    candidate = candidate.lstrip().rstrip(" .")
    if not candidate or candidate in {".", ".."}:
        return default

    if _is_windows_reserved_name(candidate):
        candidate = f"_{candidate}"

    if candidate.casefold() in _PROTECTED_SPECIAL_NAMES or is_credential_path(candidate):
        return default

    # Bound length cleanly while preserving file extension when possible.
    max_len = 200
    if len(candidate) > max_len:
        dot = candidate.rfind(".")
        if 0 < dot < len(candidate) - 1 and (len(candidate) - dot) <= 20:
            ext = candidate[dot:]
            candidate = candidate[: max_len - len(ext)].lstrip().rstrip(" .") + ext
        else:
            candidate = candidate[:max_len].lstrip().rstrip(" .")
        if not candidate or candidate in {".", ".."}:
            return default

    if len(candidate.encode("utf-8")) > 255:
        encoded = candidate.encode("utf-8")[:200]
        candidate = encoded.decode("utf-8", errors="ignore").lstrip().rstrip(" .")
        if not candidate or candidate in {".", ".."}:
            return default

    return candidate


def _split_semicolon_params(header_value: str) -> list[str]:
    """Split a header value on semicolons outside quoted strings."""
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    for ch in header_value:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            buf.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
            continue
        if ch == ";" and not in_quotes:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def _unquote_header_value(raw_val: str) -> str:
    val = raw_val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        val = val[1:-1]
        val = re.sub(r'\\(.)', r'\1', val)
    return val


def extract_content_disposition_filename(header_value: str) -> str:
    """Parse RFC 6266 Content-Disposition filename*/filename safely as untrusted input."""
    if not isinstance(header_value, str) or not header_value.strip():
        return ""

    filename_star: str = ""
    filename_plain: str = ""

    for segment in _split_semicolon_params(header_value):
        if "=" not in segment:
            continue
        key, raw_val = segment.split("=", 1)
        param_name = key.strip().casefold()
        if param_name == "filename*" and not filename_star:
            val = _unquote_header_value(raw_val)
            if "'" in val:
                pieces = val.split("'", 2)
                if len(pieces) == 3:
                    charset, _lang, encoded = pieces
                    enc = charset.strip() or "utf-8"
                    try:
                        filename_star = unquote(encoded, encoding=enc, errors="replace")
                    except LookupError:
                        filename_star = unquote(encoded, encoding="utf-8", errors="replace")
                else:
                    filename_star = unquote(val, encoding="utf-8", errors="replace")
            else:
                filename_star = unquote(val, encoding="utf-8", errors="replace")
        elif param_name == "filename" and not filename_plain:
            filename_plain = _unquote_header_value(raw_val)

    raw_candidate = filename_star or filename_plain
    if not raw_candidate:
        return ""
    return sanitize_filename(raw_candidate, default="")


def extract_url_filename(url: str) -> str:
    """Extract and sanitize the final path segment of a URL, defaulting to 'download.bin'."""
    if not isinstance(url, str) or not url.strip():
        return "download.bin"
    try:
        parsed = urlsplit(url)
        path = parsed.path
    except ValueError:
        path = url.split("?", 1)[0].split("#", 1)[0]

    trimmed = path.rstrip("/")
    if not trimmed:
        return "download.bin"
    segment = trimmed.rsplit("/", 1)[-1]
    unquoted = unquote(segment, encoding="utf-8", errors="replace")
    return sanitize_filename(unquoted, default="download.bin")


def choose_safe_filename(
    url: str,
    content_disposition: str = "",
    user_filename: str | None = None,
) -> str:
    """Choose a safe target filename: strictly validate user input, or sanitize remote names."""
    if user_filename is not None:
        return validate_user_filename(user_filename)

    cd_name = extract_content_disposition_filename(content_disposition)
    if cd_name:
        return cd_name
    return extract_url_filename(url)


def classify_executable_extension(filename: str) -> str | None:
    """Return an explicit safety warning if filename has an executable/installer extension."""
    if not isinstance(filename, str) or not filename:
        return None
    lowered = filename.strip().casefold()
    for ext in sorted(EXECUTABLE_EXTENSIONS, key=len, reverse=True):
        if lowered.endswith(ext):
            return (
                f"Executable or installer file ({ext}) detected: NeuroShell will NEVER execute "
                "downloaded files automatically. Inspect and verify provenance before running."
            )
    return None

"""Bounded, deterministic project excerpt collection with secret redaction."""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from pathlib import Path

from core.config import (
    IGNORE_DIRS,
    PROJECT_MAX_FILES,
    PROJECT_MAX_FILE_BYTES,
    PROJECT_MAX_TOTAL_BYTES,
)
from core.security_validator import is_credential_path


_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[^\"'\r\n]|[\r\n](?!\s*[\r\n]))*"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bLS0tLS1CRUdJTi[A-Za-z0-9+/=]{12,}"), "[REDACTED_ENCODED_PEM]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_GOOGLE_OAUTH_SECRET]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_GITLAB_TOKEN]"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "[REDACTED_HF_TOKEN]"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_PYPI_TOKEN]"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}"),
        "[REDACTED_SLACK_WEBHOOK]",
    ),
    (re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}"), r"\1 [REDACTED_TOKEN]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@:]{1,128}:[^\s/@]{1,128})(@)"),
        r"\1[REDACTED_CREDENTIALS]\3",
    ),
    (
        re.compile(
            r"(?i)([\"'][A-Z0-9_]*(?:api_key|apikey|secret_key|client_secret|private_key|"
            r"auth_token|access_token|refresh_token|authorization|password|passwd|secret|token|credential)[\"'])"
            r"(\s*(?:\]\s*=|:)\s*)(\"\"\"|''')(?!\s*\3|\[REDACTED)([\s\S]{4,}?)\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:api_key|apikey|secret_key|client_secret|private_key|"
            r"auth_token|access_token|refresh_token|password|passwd|secret|token|credential))\b"
            r"(\s*[:=]\s*)(\"\"\"|''')(?!\s*\3|\[REDACTED)([\s\S]{4,}?)\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
    (
        re.compile(
            r"(?i)([\"'][A-Z0-9_]*(?:api_key|apikey|secret_key|client_secret|private_key|"
            r"auth_token|access_token|refresh_token|authorization|password|passwd|secret|token|credential)[\"'])"
            r"(\s*(?:\]\s*=|:)\s*)([\"'])(?!\s*\3|\[REDACTED)([^\"'\r\n]{4,})\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:api_key|apikey|secret_key|client_secret|private_key|"
            r"auth_token|access_token|refresh_token|password|passwd|secret|token|credential))\b"
            r"(\s*[:=]\s*)([\"'])(?!\s*\3|\[REDACTED)([^\"'\r\n]{4,})\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
    (
        re.compile(
            r"\b(?=[A-Z_])([A-Z0-9_]*(?:API_?KEY|APIKEY|SECRET_?KEY|CLIENT_?SECRET|PRIVATE_?KEY|"
            r"AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|AUTHORIZATION|PASSWORD|PASSWD|SECRET|TOKEN|CREDENTIAL))="
            r"(?!\[REDACTED|(?:None|True|False|null|true|false)\b|\d+(?:\.\d+)?(?=\s|$|#))"
            r"([^\s\"'`.()\[\]{},;#=]{4,})(?=\s|$|#)"
        ),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b((?:X-[A-Za-z0-9-]*(?:Api-?Key|Auth-?Token|Secret-?Key|Access-?Token|Secret|Token|Key)"
            r"|(?:Proxy-)?Authorization))(\s*:\s*)"
            r"(?!(?:Token|ApiKey|Api-Key|Digest|Bearer|Basic)\s+\[REDACTED|\[REDACTED|"
            r"(?:None|True|False|null|true|false|str|int|bool|bytes|Any)\b|\d+(?:\.\d+)?(?=\s|$))"
            r"((?:(?:Token|ApiKey|Api-Key|Digest|Bearer|Basic)\s+)?)"
            r"(?!\[REDACTED)"
            r"([^\s\"'`.()\[\]{},;#=]{4,})(?=\s|$|#)"
        ),
        r"\1\2\3[REDACTED]",
    ),
)

_QUOTED_LITERAL_RE = re.compile(r"([\"'])([^\"'\r\n]{20,})\1")
_TRIPLE_QUOTED_TOKEN_RE = re.compile(r"(\"\"\"|''')([A-Za-z0-9+/=_-]{24,})\1")
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_COMPACT_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{24,}$")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _character_classes(value: str) -> int:
    has_upper = any("A" <= ch <= "Z" for ch in value)
    has_lower = any("a" <= ch <= "z" for ch in value)
    has_digit = any("0" <= ch <= "9" for ch in value)
    has_symbol = any(ch in "+/=_-." for ch in value)
    return int(has_upper) + int(has_lower) + int(has_digit) + int(has_symbol)


def _redact_high_entropy_literals(content: str) -> tuple[str, int]:
    count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        quote, literal = match.group(1), match.group(2)
        if literal.startswith("[REDACTED"):
            return match.group(0)
        if _HEX_TOKEN_RE.fullmatch(literal) and _shannon_entropy(literal) >= 3.0:
            count += 1
            return f"{quote}[REDACTED_HEX_SECRET]{quote}"
        if (
            _COMPACT_TOKEN_RE.fullmatch(literal)
            and _character_classes(literal) >= 3
            and _shannon_entropy(literal) >= 4.2
        ):
            count += 1
            return f"{quote}[REDACTED_HIGH_ENTROPY_SECRET]{quote}"
        return match.group(0)

    redacted = _QUOTED_LITERAL_RE.sub(_replace, content)
    redacted = _TRIPLE_QUOTED_TOKEN_RE.sub(_replace, redacted)
    return redacted, count


def redact_secrets(content: str) -> tuple[str, int]:
    """Redact common embedded secret-like and high-entropy patterns before transmission."""
    redacted = content
    total_count = 0
    for pattern, replacement in _SECRET_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        total_count += count
    redacted, entropy_count = _redact_high_entropy_literals(redacted)
    total_count += entropy_count
    return redacted, total_count


def _is_link_or_junction(path: Path) -> bool:
    try:
        junction = path.is_junction()
    except (AttributeError, OSError):
        junction = False
    try:
        symlink = path.is_symlink()
    except OSError:
        symlink = False
    return symlink or junction


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve(strict=False).relative_to(root)
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def collect_project_excerpts(
    base_path: str | os.PathLike[str] = ".",
    limit: int = PROJECT_MAX_FILES,
    *,
    max_file_bytes: int = PROJECT_MAX_FILE_BYTES,
    max_total_bytes: int = PROJECT_MAX_TOTAL_BYTES,
) -> tuple[list[tuple[str, str]], int]:
    """Collect sorted, secret-redacted Python excerpts and redaction count."""
    root = Path(base_path).resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Project root is not a directory: {root}")
    if limit <= 0 or max_file_bytes <= 0 or max_total_bytes <= 0:
        return [], 0

    ignored = {name.casefold() for name in IGNORE_DIRS}
    collected: list[tuple[str, str]] = []
    total_bytes = 0
    redaction_count = 0

    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        if not _is_within_root(current_path, root):
            dirs[:] = []
            continue
        dirs[:] = [
            name
            for name in sorted(dirs, key=str.casefold)
            if name.casefold() not in ignored
            and not _is_link_or_junction(current_path / name)
            and _is_within_root(current_path / name, root)
        ]
        for filename in sorted(files, key=str.casefold):
            path = current_path / filename
            if not filename.casefold().endswith(".py") or is_credential_path(path):
                continue
            try:
                if (
                    _is_link_or_junction(path)
                    or not _is_within_root(path, root)
                    or not path.is_file()
                ):
                    continue
                size = path.stat().st_size
                if size > max_file_bytes or total_bytes + size > max_total_bytes:
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            redacted, count = redact_secrets(content)
            redaction_count += count
            relative = path.relative_to(root).as_posix()
            collected.append((relative, redacted))
            total_bytes += size
            if len(collected) >= limit:
                return collected, redaction_count

    return collected, redaction_count


def collect_project_files(
    base_path: str | os.PathLike[str] = ".",
    limit: int = PROJECT_MAX_FILES,
    *,
    max_file_bytes: int = PROJECT_MAX_FILE_BYTES,
    max_total_bytes: int = PROJECT_MAX_TOTAL_BYTES,
) -> list[tuple[str, str]]:
    """Collect sorted, secret-redacted Python excerpts while excluding credentials."""
    files, _count = collect_project_excerpts(
        base_path,
        limit=limit,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    return files

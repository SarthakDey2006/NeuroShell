"""Strict HTTPS URL validation, IDNA normalization, SSRF IP blocklist, and DNS pinning."""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from download_manager.models import (
    DownloadLimits,
    PinnedResolution,
    SSRFBlockedError,
    TransportError,
    UrlValidationError,
    ValidatedUrl,
)


ResolverFn = Callable[[str, int, int, int], list[Any]]

_CONTROL_OR_WHITESPACE_RE = re.compile(r"[\x00-\x20\x7f-\x9f\s]")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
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

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset({
    "localhost",
    "local",
    "internal",
})
_BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
)

_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),          # "This" network
    ipaddress.IPv4Network("10.0.0.0/8"),         # RFC 1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),      # RFC 6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),        # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),     # Link-local / cloud metadata (169.254.169.254)
    ipaddress.IPv4Network("172.16.0.0/12"),      # RFC 1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),     # Deprecated 6to4 relay anycast
    ipaddress.IPv4Network("192.168.0.0/16"),     # RFC 1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),      # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),        # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),        # Reserved / future use
    ipaddress.IPv4Network("255.255.255.255/32"), # Limited broadcast
)

_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/96"),              # Unspecified, loopback ::1, IPv4-compatible
    ipaddress.IPv6Network("::ffff:0:0/96"),      # IPv4-mapped IPv6
    ipaddress.IPv6Network("64:ff9b::/96"),       # NAT64 well-known prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),     # NAT64 local-use
    ipaddress.IPv6Network("100::/64"),           # Discard-only
    ipaddress.IPv6Network("2001::/32"),          # Teredo
    ipaddress.IPv6Network("2001:2::/48"),        # Benchmarking
    ipaddress.IPv6Network("2001:db8::/32"),      # Documentation
    ipaddress.IPv6Network("2002::/16"),          # 6to4
    ipaddress.IPv6Network("fc00::/7"),           # Unique local addresses (incl. fd00:ec2::254)
    ipaddress.IPv6Network("fe80::/10"),          # Link-local
    ipaddress.IPv6Network("fec0::/10"),          # Deprecated site-local
    ipaddress.IPv6Network("ff00::/8"),           # Multicast
)


def _contains_forbidden_unicode_or_controls(value: str) -> bool:
    if _CONTROL_OR_WHITESPACE_RE.search(value):
        return True
    for ch in value:
        if ord(ch) in _BIDI_CODEPOINTS or unicodedata.category(ch) == "Cf":
            return True
    return False


def _is_inet_aton_parseable(host: str) -> bool:
    if not host:
        return False
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def _is_obfuscated_ipv4_form(host: str) -> bool:
    if not host:
        return False
    if _is_inet_aton_parseable(host):
        return True
    labels = host.split(".")
    if 1 <= len(labels) <= 4 and all(_NUMERIC_IPV4_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return True
    return False


def _parse_authority(netloc: str) -> tuple[str, int, bool]:
    """Parse strict authority (no credentials, valid host, optional valid port 1..65535)."""
    if not netloc:
        raise UrlValidationError("URL must include a non-empty host.")
    if "@" in netloc:
        raise UrlValidationError("URL credentials are not allowed.")
    if "\\" in netloc:
        raise UrlValidationError("Backslashes are not allowed in URL authority.")

    if netloc.startswith("["):
        end_idx = netloc.find("]")
        if end_idx == -1:
            raise UrlValidationError("Malformed bracketed IPv6 authority in URL.")
        raw_host = netloc[1:end_idx]
        if not raw_host or "%" in raw_host or "[" in raw_host:
            raise UrlValidationError("Malformed or zoned IPv6 literal in URL authority.")
        remainder = netloc[end_idx + 1 :]
        if remainder == "":
            return raw_host, 443, True
        if not remainder.startswith(":") or len(remainder) == 1:
            raise UrlValidationError("Malformed port after IPv6 authority in URL.")
        port_str = remainder[1:]
        if not (port_str.isascii() and port_str.isdigit()):
            raise UrlValidationError("URL port must be a valid decimal integer.")
        port = int(port_str)
        if port < 1 or port > 65535:
            raise UrlValidationError("URL port must be in range 1..65535.")
        return raw_host, port, True

    if "[" in netloc or "]" in netloc:
        raise UrlValidationError("Mismatched brackets in URL authority.")

    if ":" in netloc:
        if netloc.count(":") > 1:
            raise UrlValidationError("Malformed authority with multiple colons; IPv6 literals must be bracketed.")
        raw_host, port_str = netloc.split(":", 1)
        if not raw_host:
            raise UrlValidationError("URL authority has empty host before port.")
        if not port_str or not (port_str.isascii() and port_str.isdigit()):
            raise UrlValidationError("URL port must be a non-empty integer in range 1..65535.")
        port = int(port_str)
        if port < 1 or port > 65535:
            raise UrlValidationError("URL port must be in range 1..65535.")
        return raw_host, port, False

    return netloc, 443, False


def validate_url(
    url: str,
    *,
    max_url_length: int = DownloadLimits.max_url_length,
    allow_ip_literals: bool = False,
) -> ValidatedUrl:
    """Validate and normalize a strict HTTPS URL.

    Note: ``allow_ip_literals`` is strictly internal to ``url_validator`` for
    low-level unit-test fixtures and must never be exposed on ``DownloadManager``,
    ``ToolRegistry``, CLI flags, or environment variables.
    """
    if not isinstance(url, str) or not url:
        raise UrlValidationError("URL must be a non-empty string.")
    if len(url) > max_url_length:
        raise UrlValidationError(f"URL exceeds maximum allowed length ({max_url_length} characters).")
    if url != url.strip() or _contains_forbidden_unicode_or_controls(url):
        raise UrlValidationError("URL contains whitespace, NUL, control, or directional format characters.")
    if "\\" in url:
        raise UrlValidationError("Backslashes are not allowed in URLs.")

    # Reject scheme-relative or non-standard authority separators before urlsplit.
    if "://" not in url:
        raise UrlValidationError("URL must include an explicit 'https://' scheme and authority.")
    scheme_prefix, rest_after_scheme = url.split("://", 1)
    if scheme_prefix.lower() != "https":
        raise UrlValidationError(
            f"Unsupported URL scheme {scheme_prefix!r}; only 'https://' is allowed."
        )
    if not rest_after_scheme or rest_after_scheme.startswith("/"):
        raise UrlValidationError("URL authority must not be empty.")

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise UrlValidationError(f"Malformed URL syntax: {exc}") from exc

    if parsed.scheme.lower() != "https":
        raise UrlValidationError("Only 'https://' URLs are allowed.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise UrlValidationError("URL credentials are not allowed.")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise UrlValidationError(f"Invalid URL port: {exc}") from exc

    raw_host, port, is_bracketed = _parse_authority(parsed.netloc)
    if parsed_port is not None and parsed_port != port:
        raise UrlValidationError("Ambiguous port in URL authority.")

    # Check whether raw_host is an IP literal or obfuscated IPv4 form.
    canonical_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        canonical_ip = ipaddress.ip_address(raw_host)
    except ValueError:
        canonical_ip = None

    if is_bracketed and canonical_ip is None:
        raise UrlValidationError("Bracketed URL authority must contain a valid IPv6 literal.")
    if is_bracketed and not isinstance(canonical_ip, ipaddress.IPv6Address):
        raise UrlValidationError("Bracketed URL authority must contain an IPv6 address.")

    if canonical_ip is not None:
        if not allow_ip_literals:
            raise UrlValidationError("IP-literal URLs are not allowed.")
        ascii_host = str(canonical_ip)
        display_host = ascii_host
        netloc_norm = f"[{ascii_host}]" if isinstance(canonical_ip, ipaddress.IPv6Address) else ascii_host
    else:
        if _is_obfuscated_ipv4_form(raw_host):
            raise UrlValidationError("IP-literal and obfuscated IPv4 hostnames are not allowed.")

        if raw_host.startswith(".") or raw_host.endswith(".") or ".." in raw_host:
            raise UrlValidationError("Ambiguous leading, trailing, or consecutive dots in hostname.")

        try:
            ascii_host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise UrlValidationError(f"Invalid internationalized hostname: {exc}") from exc

        if not ascii_host or len(ascii_host) > 253:
            raise UrlValidationError("Hostname length is invalid after IDNA normalization.")
        if ascii_host.startswith(".") or ascii_host.endswith(".") or ".." in ascii_host:
            raise UrlValidationError("Ambiguous dots in normalized hostname.")

        # Re-check obfuscated IPv4 after IDNA normalization (e.g., fullwidth digits).
        try:
            if ipaddress.ip_address(ascii_host) is not None:
                raise UrlValidationError("IP-literal hostnames are not allowed.")
        except ValueError:
            pass
        if _is_obfuscated_ipv4_form(ascii_host):
            raise UrlValidationError("Obfuscated IPv4 hostnames are not allowed.")

        labels = ascii_host.split(".")
        for label in labels:
            if not _DNS_LABEL_RE.fullmatch(label):
                raise UrlValidationError(f"Invalid DNS label {label!r} in hostname.")

        if ascii_host in _BLOCKED_HOSTNAMES or ascii_host.endswith(_BLOCKED_HOSTNAME_SUFFIXES):
            raise UrlValidationError(f"Blocked local/internal hostname {ascii_host!r}.")

        display_host = raw_host.lower()
        netloc_norm = ascii_host

    if port != 443:
        netloc_norm = f"{netloc_norm}:{port}"

    clean_path = parsed.path or "/"
    path_and_query = f"{clean_path}?{parsed.query}" if parsed.query else clean_path
    normalized_url = urlunsplit(("https", netloc_norm, clean_path, parsed.query, ""))

    return ValidatedUrl(
        original_url=url,
        normalized_url=normalized_url,
        scheme="https",
        ascii_host=ascii_host,
        display_host=display_host,
        port=port,
        path_and_query=path_and_query,
    )


def validate_ip_address(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that an IP address is strictly global/public; raise SSRFBlockedError otherwise."""
    if not isinstance(ip_str, str) or not ip_str.strip():
        raise SSRFBlockedError("Empty or invalid IP address.")
    cleaned = ip_str.strip()
    if "%" in cleaned:
        raise SSRFBlockedError(f"Scoped/zoned IP address blocked: {cleaned!r}.")

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise SSRFBlockedError(f"Unparseable IP address {cleaned!r}: {exc}") from exc

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            validate_ip_address(str(ip.ipv4_mapped))
            raise SSRFBlockedError(f"IPv4-mapped IPv6 address blocked: {ip}")
        if ip.sixtofour is not None:
            validate_ip_address(str(ip.sixtofour))
            raise SSRFBlockedError(f"6to4 IPv6 transition address blocked: {ip}")
        if ip.teredo is not None:
            server_v4, client_v4 = ip.teredo
            validate_ip_address(str(server_v4))
            validate_ip_address(str(client_v4))
            raise SSRFBlockedError(f"Teredo IPv6 transition address blocked: {ip}")

        for net6 in _BLOCKED_IPV6_NETWORKS:
            if ip in net6:
                raise SSRFBlockedError(f"Blocked non-public IPv6 address {ip} (range {net6}).")
    else:
        for net4 in _BLOCKED_IPV4_NETWORKS:
            if ip in net4:
                raise SSRFBlockedError(f"Blocked non-public IPv4 address {ip} (range {net4}).")

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or getattr(ip, "is_site_local", False)
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address: {ip}.")

    return ip


def resolve_and_validate_host(
    validated: ValidatedUrl,
    *,
    resolver_fn: ResolverFn | None = None,
) -> PinnedResolution:
    """Resolve host once via resolver_fn and fail closed if ANY returned IP is unsafe."""
    if not isinstance(validated, ValidatedUrl):
        raise UrlValidationError("validated must be a ValidatedUrl instance.")

    resolve = resolver_fn or socket.getaddrinfo
    try:
        records = resolve(validated.ascii_host, validated.port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError as exc:
        raise TransportError(
            f"DNS resolution failed for {validated.ascii_host}:{validated.port}: {exc}"
        ) from exc

    if not records:
        raise TransportError(f"DNS resolution returned no addresses for {validated.ascii_host}.")

    pinned_entries: list[tuple[int, int, int, tuple[Any, ...], str]] = []
    seen: set[tuple[int, tuple[Any, ...], str]] = set()

    for entry in records:
        if not isinstance(entry, (tuple, list)) or len(entry) < 5:
            raise TransportError(f"Malformed DNS resolution record for {validated.ascii_host}.")
        family = int(entry[0])
        socktype = int(entry[1]) or socket.SOCK_STREAM
        proto = int(entry[2])
        sockaddr = entry[4]
        if not isinstance(sockaddr, tuple) or not sockaddr:
            raise TransportError(f"Malformed socket address returned for {validated.ascii_host}.")

        raw_ip = str(sockaddr[0])
        validated_ip = validate_ip_address(raw_ip)
        ip_str = str(validated_ip)

        dedup_key = (family, sockaddr, ip_str)
        if dedup_key not in seen:
            seen.add(dedup_key)
            pinned_entries.append((family, socktype, proto, sockaddr, ip_str))

    if not pinned_entries:
        raise TransportError(f"No usable addresses resolved for {validated.ascii_host}.")

    return PinnedResolution(
        hostname=validated.ascii_host,
        port=validated.port,
        addresses=tuple(pinned_entries),
    )

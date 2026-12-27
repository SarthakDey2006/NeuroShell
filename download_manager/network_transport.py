"""DNS-pinned HTTPS connection, manual redirect revalidation, and bounded streaming transport."""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from download_manager.models import (
    DownloadLimits,
    DownloadSizeError,
    HttpResponseHead,
    PinnedResolution,
    SSRFBlockedError,
    TransportError,
    UrlValidationError,
    sanitize_untrusted_text,
)
from download_manager.url_validator import (
    ResolverFn,
    resolve_and_validate_host,
    validate_url,
)


_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_TRANSIENT_HTTP_STATUSES: frozenset[int] = frozenset({500, 502, 503, 504})
_DIGITS_RE = re.compile(r"^\d+$")

ConnectionFactory = Callable[..., http.client.HTTPSConnection]


class DownloadCancelledError(TransportError):
    """Raised internally when a cancel_event is triggered during network operations."""


class _RetryableTransportError(TransportError):
    """Transient connection, timeout, 5xx, or truncated EOF failure eligible for bounded retry."""


class _NonRetryableTransportError(TransportError):
    """Non-retryable transport/TLS/HTTP-status failure."""


def _build_default_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _validate_ssl_context(ctx: ssl.SSLContext) -> None:
    if getattr(ctx, "check_hostname", None) is not True:
        raise _NonRetryableTransportError(
            "TLS SSLContext must have check_hostname=True; refusing insecure connection."
        )
    if getattr(ctx, "verify_mode", None) != ssl.CERT_REQUIRED:
        raise _NonRetryableTransportError(
            "TLS SSLContext must enforce verify_mode=ssl.CERT_REQUIRED; refusing insecure connection."
        )
    min_ver = getattr(ctx, "minimum_version", None)
    tls12 = getattr(getattr(ssl, "TLSVersion", None), "TLSv1_2", None)
    min_supported = getattr(getattr(ssl, "TLSVersion", None), "MINIMUM_SUPPORTED", None)
    if min_ver is not None and tls12 is not None and min_ver != min_supported:
        try:
            if int(min_ver) < int(tls12):
                raise _NonRetryableTransportError(
                    "TLS SSLContext minimum_version must be at least TLSv1.2."
                )
        except (TypeError, ValueError):
            pass


def _close_quietly(obj: Any) -> None:
    if obj is None:
        return
    try:
        obj.close()
    except Exception:
        pass


def _check_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise DownloadCancelledError("Download cancelled.")


def _parse_content_length(headers_list: list[tuple[str, str]], max_bytes: int) -> int | None:
    raw_values = [v.strip() for k, v in headers_list if k.lower() == "content-length" and v.strip()]
    if not raw_values:
        return None
    parsed_vals: set[int] = set()
    for raw in raw_values:
        for piece in raw.split(","):
            token = piece.strip()
            if not _DIGITS_RE.fullmatch(token):
                raise _NonRetryableTransportError(
                    f"Invalid Content-Length header value: {sanitize_untrusted_text(raw, 80)!r}."
                )
            parsed_vals.add(int(token))
    if len(parsed_vals) != 1:
        raise _NonRetryableTransportError("Conflicting Content-Length headers received.")
    content_length = next(iter(parsed_vals))
    if content_length > max_bytes:
        raise DownloadSizeError(
            f"Declared Content-Length ({content_length} bytes) exceeds maximum allowed "
            f"download size ({max_bytes} bytes)."
        )
    return content_length


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects exclusively to pre-validated pinned IP addresses.

    Overrides ``connect()`` directly using ``socket.socket`` + ``ssl_context.wrap_socket``
    with ``server_hostname=sni_hostname``. Never invokes ``super().connect()``,
    ``socket.create_connection()``, proxy tunnels, or secondary DNS lookups.
    """

    def __init__(
        self,
        pinned_resolution: PinnedResolution,
        *,
        sni_hostname: str,
        connect_timeout: float = DownloadLimits.connect_timeout_seconds,
        read_timeout: float = DownloadLimits.read_timeout_seconds,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if not isinstance(pinned_resolution, PinnedResolution) or not pinned_resolution.addresses:
            raise _NonRetryableTransportError("PinnedHTTPSConnection requires non-empty PinnedResolution.")
        if not sni_hostname or not isinstance(sni_hostname, str):
            raise _NonRetryableTransportError("PinnedHTTPSConnection requires a valid sni_hostname.")

        ctx = ssl_context if ssl_context is not None else _build_default_ssl_context()
        _validate_ssl_context(ctx)

        self._pinned_resolution = pinned_resolution
        self._sni_hostname = sni_hostname
        self._connect_timeout = float(connect_timeout)
        self._read_timeout = float(read_timeout)
        super().__init__(
            host=sni_hostname,
            port=pinned_resolution.port,
            timeout=self._read_timeout,
            context=ctx,
        )

    def set_tunnel(
        self,
        host: str,
        port: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        raise _NonRetryableTransportError(
            "HTTP proxy tunneling is forbidden on PinnedHTTPSConnection."
        )

    def connect(self) -> None:
        if self._tunnel_host is not None:
            raise _NonRetryableTransportError(
                "HTTP proxy tunneling (_tunnel_host) is forbidden on PinnedHTTPSConnection."
            )

        last_os_error: OSError | None = None
        for family, socktype, proto, sockaddr, ip_str in self._pinned_resolution.addresses:
            raw_sock: socket.socket | None = None
            try:
                raw_sock = socket.socket(family, socktype, proto)
                raw_sock.settimeout(self._connect_timeout)
                raw_sock.connect(sockaddr)
                raw_sock.settimeout(self._read_timeout)
                self.sock = self._context.wrap_socket(
                    raw_sock,
                    server_hostname=self._sni_hostname,
                )
                return
            except ssl.SSLError as exc:
                _close_quietly(raw_sock)
                raise _NonRetryableTransportError(
                    f"TLS handshake/certificate verification failed for {self._sni_hostname} "
                    f"(pinned IP {ip_str}): {exc}"
                ) from exc
            except OSError as exc:
                _close_quietly(raw_sock)
                last_os_error = exc
                continue

        raise _RetryableTransportError(
            f"Failed to connect to pinned address(es) for {self._sni_hostname}:"
            f"{self._pinned_resolution.port}: {last_os_error}"
        ) from last_os_error


class PinnedHttpTransport:
    """Strict DNS-pinned HTTPS transport with manual redirect revalidation and zero proxy use."""

    def __init__(
        self,
        *,
        resolver_fn: ResolverFn | None = None,
        connection_factory: ConnectionFactory | None = None,
        ssl_context: ssl.SSLContext | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._resolver_fn = resolver_fn
        self._connection_factory = connection_factory or PinnedHTTPSConnection
        self._ssl_context = ssl_context
        self._sleep_fn = sleep_fn
        if self._ssl_context is not None:
            _validate_ssl_context(self._ssl_context)

    def _open_connection(
        self,
        pinned: PinnedResolution,
        limits: DownloadLimits,
    ) -> http.client.HTTPSConnection:
        return self._connection_factory(
            pinned,
            sni_hostname=pinned.hostname,
            connect_timeout=limits.connect_timeout_seconds,
            read_timeout=limits.read_timeout_seconds,
            ssl_context=self._ssl_context,
        )

    def _sleep_backoff(
        self,
        delay: float,
        cancel_event: threading.Event | None,
    ) -> None:
        _check_cancelled(cancel_event)
        if delay <= 0:
            return
        if self._sleep_fn is not None:
            self._sleep_fn(delay)
            _check_cancelled(cancel_event)
            return
        if cancel_event is not None:
            if cancel_event.wait(delay):
                raise DownloadCancelledError("Download cancelled during retry backoff.")
            return
        time.sleep(delay)

    def request_with_redirects(
        self,
        url: str,
        *,
        method: str = "GET",
        limits: DownloadLimits | None = None,
        cancel_event: threading.Event | None = None,
        max_redirects: int | None = None,
    ) -> tuple[HttpResponseHead, PinnedResolution, Any, Any]:
        """Validate URL, pin DNS, and manually follow HTTPS redirects up to max_redirects.

        Returns ``(HttpResponseHead, PinnedResolution, connection, response)``.
        Caller owns closing ``response`` and ``connection``.
        """
        eff_limits = limits or DownloadLimits()
        eff_max_redirects = (
            eff_limits.max_redirects if max_redirects is None else int(max_redirects)
        )
        if eff_max_redirects < 0:
            raise ValueError("max_redirects must be non-negative.")

        req_method = method.upper()
        if req_method not in {"GET", "HEAD"}:
            raise ValueError(f"Unsupported HTTP method {method!r}; only GET and HEAD are allowed.")

        _check_cancelled(cancel_event)
        validated = validate_url(url, max_url_length=eff_limits.max_url_length)
        pinned = resolve_and_validate_host(validated, resolver_fn=self._resolver_fn)

        redirect_chain: list[str] = [validated.normalized_url]
        current_method = req_method
        head_fallback_used = False

        while True:
            _check_cancelled(cancel_event)
            conn: Any = None
            resp: Any = None
            try:
                conn = self._open_connection(pinned, eff_limits)
                host_header = (
                    validated.ascii_host
                    if validated.port == 443
                    else f"{validated.ascii_host}:{validated.port}"
                )
                req_headers = {
                    "Host": host_header,
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                    "User-Agent": "NeuroShell-Downloader/1.0",
                }
                conn.request(current_method, validated.path_and_query, headers=req_headers)
                resp = conn.getresponse()
                _check_cancelled(cancel_event)
            except (DownloadCancelledError, SSRFBlockedError, UrlValidationError, DownloadSizeError):
                _close_quietly(resp)
                _close_quietly(conn)
                raise
            except _NonRetryableTransportError:
                _close_quietly(resp)
                _close_quietly(conn)
                raise
            except ssl.SSLError as exc:
                _close_quietly(resp)
                _close_quietly(conn)
                raise _NonRetryableTransportError(f"TLS verification error: {exc}") from exc
            except (OSError, http.client.HTTPException) as exc:
                _close_quietly(resp)
                _close_quietly(conn)
                raise _RetryableTransportError(f"Network transport error: {exc}") from exc

            status = int(resp.status)

            if status in _REDIRECT_STATUSES:
                location = resp.getheader("Location")
                _close_quietly(resp)
                _close_quietly(conn)

                if not location or not location.strip():
                    raise _NonRetryableTransportError(
                        f"HTTP {status} redirect response missing Location header."
                    )
                if len(redirect_chain) - 1 >= eff_max_redirects:
                    raise _NonRetryableTransportError(
                        f"Exceeded maximum redirects ({eff_max_redirects})."
                    )

                next_url = urljoin(validated.normalized_url, location.strip())
                next_scheme = urlsplit(next_url).scheme.lower()
                if next_scheme != "https":
                    raise UrlValidationError(
                        f"Blocked insecure redirect downgrade to scheme {next_scheme!r}."
                    )

                validated = validate_url(next_url, max_url_length=eff_limits.max_url_length)
                pinned = resolve_and_validate_host(validated, resolver_fn=self._resolver_fn)
                redirect_chain.append(validated.normalized_url)
                continue

            if current_method == "HEAD" and status in (405, 501) and not head_fallback_used:
                _close_quietly(resp)
                _close_quietly(conn)
                current_method = "GET"
                head_fallback_used = True
                continue

            raw_headers = list(resp.getheaders())
            headers_map: dict[str, str] = {}
            for k, v in raw_headers:
                lk = k.lower()
                if lk in headers_map:
                    headers_map[lk] = f"{headers_map[lk]}, {v}"
                else:
                    headers_map[lk] = v

            try:
                content_length = _parse_content_length(raw_headers, eff_limits.max_download_bytes)
            except Exception:
                _close_quietly(resp)
                _close_quietly(conn)
                raise

            head = HttpResponseHead(
                status_code=status,
                final_url=validated.normalized_url,
                headers=headers_map,
                content_length=content_length,
                content_type=sanitize_untrusted_text(headers_map.get("content-type", ""), max_chars=128),
                content_disposition=headers_map.get("content-disposition", ""),
                redirect_chain=tuple(redirect_chain),
            )
            return head, pinned, conn, resp

    def preview_head(
        self,
        url: str,
        *,
        limits: DownloadLimits | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[HttpResponseHead, PinnedResolution]:
        """Perform a read-only HEAD (with safe headers-only GET fallback) preview."""
        eff_limits = limits or DownloadLimits()
        head, pinned, conn, resp = self.request_with_redirects(
            url,
            method="HEAD",
            limits=eff_limits,
            cancel_event=cancel_event,
        )
        try:
            if not (200 <= head.status_code < 300):
                raise TransportError(
                    f"Preview request failed with HTTP status {head.status_code}."
                )
            return head, pinned
        finally:
            _close_quietly(resp)
            _close_quietly(conn)

    def stream_download(
        self,
        url: str,
        *,
        on_chunk: Callable[[bytes], None],
        on_attempt_start: Callable[[int, HttpResponseHead], None] | None = None,
        limits: DownloadLimits | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[HttpResponseHead, PinnedResolution, int]:
        """Download URL via strict HTTP 200 streaming with bounded retries and zero Range resume."""
        eff_limits = limits or DownloadLimits()
        last_exc: Exception | None = None

        for attempt in range(eff_limits.max_retries + 1):
            _check_cancelled(cancel_event)
            if attempt > 0:
                delay = min(eff_limits.retry_backoff_seconds * (2 ** (attempt - 1)), 5.0)
                self._sleep_backoff(delay, cancel_event)

            conn: Any = None
            resp: Any = None
            try:
                head, pinned, conn, resp = self.request_with_redirects(
                    url,
                    method="GET",
                    limits=eff_limits,
                    cancel_event=cancel_event,
                )
                if head.status_code != 200:
                    if head.status_code in _TRANSIENT_HTTP_STATUSES:
                        err = _RetryableTransportError(
                            f"Transient HTTP status {head.status_code} received."
                        )
                        err.status_code = head.status_code  # type: ignore[attr-defined]
                        raise err
                    err = _NonRetryableTransportError(
                        f"Download requires HTTP 200 OK; received HTTP {head.status_code}."
                    )
                    err.status_code = head.status_code  # type: ignore[attr-defined]
                    raise err

                if on_attempt_start is not None:
                    on_attempt_start(attempt, head)

                bytes_read = 0
                while True:
                    _check_cancelled(cancel_event)
                    chunk = resp.read(eff_limits.chunk_size_bytes)
                    _check_cancelled(cancel_event)
                    if not chunk:
                        break
                    bytes_read += len(chunk)
                    if bytes_read > eff_limits.max_download_bytes:
                        raise DownloadSizeError(
                            f"Streamed bytes ({bytes_read}) exceed maximum allowed "
                            f"download size ({eff_limits.max_download_bytes} bytes)."
                        )
                    on_chunk(chunk)

                if head.content_length is not None and bytes_read != head.content_length:
                    raise _RetryableTransportError(
                        f"Unexpected EOF: expected {head.content_length} bytes, received {bytes_read}."
                    )

                return head, pinned, bytes_read

            except (
                DownloadCancelledError,
                SSRFBlockedError,
                UrlValidationError,
                DownloadSizeError,
                _NonRetryableTransportError,
            ):
                raise
            except _RetryableTransportError as exc:
                last_exc = exc
                if attempt >= eff_limits.max_retries:
                    err = TransportError(str(exc))
                    if hasattr(exc, "status_code"):
                        err.status_code = exc.status_code  # type: ignore[attr-defined]
                    raise err from exc
            except (OSError, http.client.HTTPException) as exc:
                last_exc = exc
                if attempt >= eff_limits.max_retries:
                    raise TransportError(
                        f"Download failed after {attempt + 1} attempt(s): {exc}"
                    ) from exc
            finally:
                _close_quietly(resp)
                _close_quietly(conn)

        raise TransportError(f"Download failed: {last_exc}")

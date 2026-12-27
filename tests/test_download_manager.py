"""Comprehensive security and unit tests for Phase 8 Safe Download Manager."""

from __future__ import annotations

import hashlib
import http.client
import io
import os
import socket
import ssl
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from download_manager import path_guard
from download_manager.approval import ApprovalTokenRequest, SingleUseApprovalManager
from download_manager.download_engine import DownloadManager
from download_manager.download_store import DownloadStore
from download_manager.filename_policy import (
    choose_safe_filename,
    classify_executable_extension,
    extract_content_disposition_filename,
    extract_url_filename,
    sanitize_filename,
    validate_user_filename,
)
from download_manager.integrity import (
    StreamingSha256,
    compute_file_sha256,
    normalize_sha256,
    verify_checksum,
)
from download_manager.models import (
    ApprovalAction,
    ApprovalError,
    ChecksumTrustLevel,
    DownloadError,
    DownloadLimits,
    DownloadPathError,
    DownloadRecord,
    DownloadSizeError,
    DownloadStatus,
    PinnedResolution,
    SSRFBlockedError,
    TransportError,
    UrlValidationError,
    redact_url_for_display,
    sanitize_untrusted_text,
)
from download_manager.network_transport import PinnedHTTPSConnection, PinnedHttpTransport
from download_manager.url_validator import (
    resolve_and_validate_host,
    validate_ip_address,
    validate_url,
)


def _public_resolver(ip: str = "93.184.216.34"):
    def _resolve(host: str, port: int, family: int, socktype: int):
        af = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, port, 0, 0) if ":" in ip else (ip, port)
        return [(af, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]

    return _resolve


class _FakeHttpResponse:
    def __init__(
        self,
        status: int,
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"",
        *,
        chunk_override: list[bytes] | None = None,
    ) -> None:
        self.status = status
        self._headers = list(headers or [])
        self._stream = io.BytesIO(body)
        self._chunk_override = list(chunk_override) if chunk_override is not None else None
        self.closed = False

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def getheader(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for k, v in self._headers:
            if k.lower() == target:
                return v
        return default

    def read(self, amt: int | None = None) -> bytes:
        if self._chunk_override is not None:
            if not self._chunk_override:
                return b""
            return self._chunk_override.pop(0)
        if amt is None or amt < 0:
            return self._stream.read()
        return self._stream.read(amt)

    def close(self) -> None:
        self.closed = True


class _FakePinnedConn:
    def __init__(
        self,
        pinned: PinnedResolution,
        *,
        sni_hostname: str,
        connect_timeout: float,
        read_timeout: float,
        ssl_context: ssl.SSLContext | None,
        handler,
    ) -> None:
        self.pinned = pinned
        self.sni_hostname = sni_hostname
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.ssl_context = ssl_context
        self._handler = handler
        self._tunnel_host = None
        self.closed = False
        self.last_request: tuple[str, str, dict[str, str]] | None = None

    def request(self, method: str, url: str, headers: dict[str, str] | None = None) -> None:
        self.last_request = (method, url, dict(headers or {}))

    def getresponse(self) -> _FakeHttpResponse:
        assert self.last_request is not None
        method, path, headers = self.last_request
        return self._handler(self, method, path, headers)

    def close(self) -> None:
        self.closed = True


def _make_record(download_id: str, url: str, sha: str = "a" * 64) -> DownloadRecord:
    return DownloadRecord(
        download_id=download_id,
        original_url=url,
        final_url=url,
        sanitized_filename="file.bin",
        destination_path="C:/tmp/file.bin",
        bytes_written=10,
        sha256=sha,
        http_status=200,
        content_type="application/octet-stream",
        status=DownloadStatus.COMPLETED,
        checksum_verification=verify_checksum(sha),
        executable_warning="",
        created_at="2026-12-19T00:00:00+00:00",
    )


class DownloadManagerSecurityTests(unittest.TestCase):
    def test_01_url_validator_rejects_schemes_credentials_and_malformed_authorities(self) -> None:
        bad_urls = [
            "",
            "   ",
            "http://example.com/file.bin",
            "file:///etc/passwd",
            "ftp://example.com/file.bin",
            "data:text/plain;base64,SGVsbG8=",
            "javascript:alert(1)",
            "https://user:pass@example.com/file.bin",
            "https://user@example.com/file.bin",
            "https://example.com:0/file.bin",
            "https://example.com:65536/file.bin",
            "https://example.com:abc/file.bin",
            "https://example.com:/file.bin",
            "https://[2001:db8::1/file.bin",
            "https://example.com]/file.bin",
            "https://example.com\\evil/file.bin",
            "https://example.com/file\n.bin",
            "https://example.com/file\x00.bin",
            "https://example.com./file.bin",
            "https://a..b.example.com/file.bin",
            "https://" + ("a" * 2050) + ".com/file.bin",
        ]
        for bad in bad_urls:
            with self.subTest(url=bad[:60]):
                with self.assertRaises(UrlValidationError):
                    validate_url(bad)

    def test_02_url_validator_rejects_ip_literals_obfuscated_ipv4_and_local_hosts(self) -> None:
        blocked = [
            "https://127.0.0.1/file.bin",
            "https://93.184.216.34/file.bin",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/file.bin",
            "https://[::1]/file.bin",
            "https://2130706433/file.bin",
            "https://0x7f000001/file.bin",
            "https://0177.0.0.1/file.bin",
            "https://127.1/file.bin",
            "https://localhost/file.bin",
            "https://api.localhost/file.bin",
            "https://printer.local/file.bin",
            "https://metadata.internal/file.bin",
        ]
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(UrlValidationError):
                    validate_url(url)

        norm = validate_url("HTTPS://Bücher.EXAMPLE.com:8443/path/file.bin#frag")
        self.assertEqual(norm.scheme, "https")
        self.assertEqual(norm.ascii_host, "xn--bcher-kva.example.com")
        self.assertEqual(norm.port, 8443)
        self.assertEqual(norm.normalized_url, "https://xn--bcher-kva.example.com:8443/path/file.bin")

    def test_03_ssrf_ip_blocklist_and_mixed_dns_fail_closed(self) -> None:
        blocked_ips = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fe80::1%eth0",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "2002:7f00:0001::",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        ]
        for ip_str in blocked_ips:
            with self.subTest(ip=ip_str):
                with self.assertRaises(SSRFBlockedError):
                    validate_ip_address(ip_str)

        self.assertEqual(str(validate_ip_address("93.184.216.34")), "93.184.216.34")
        self.assertEqual(
            str(validate_ip_address("2606:2800:220:1:248:1893:25c8:1946")),
            "2606:2800:220:1:248:1893:25c8:1946",
        )

        validated = validate_url("https://cdn.example.com/archive.tar.gz")

        def _mixed_dns(host, port, af, st):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port)),
            ]

        with self.assertRaises(SSRFBlockedError):
            resolve_and_validate_host(validated, resolver_fn=_mixed_dns)

    def test_04_pinned_https_connection_connects_directly_without_create_connection_or_fallback(self) -> None:
        pinned = PinnedResolution(
            hostname="cdn.example.com",
            port=443,
            addresses=((socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, ("93.184.216.34", 443), "93.184.216.34"),),
        )
        ctx = ssl.create_default_context()

        fake_raw = unittest.mock.MagicMock(spec=socket.socket)
        fake_tls = unittest.mock.MagicMock(spec=ssl.SSLSocket)
        connect_calls: list[tuple] = []
        wrap_calls: list[dict] = []

        def _fake_socket(family, socktype, proto):
            return fake_raw

        def _fake_connect(addr):
            connect_calls.append(addr)

        fake_raw.connect.side_effect = _fake_connect

        with patch("download_manager.network_transport.socket.socket", side_effect=_fake_socket), patch(
            "download_manager.network_transport.socket.create_connection",
            side_effect=AssertionError("socket.create_connection must NEVER be called"),
        ), patch.object(
            ctx,
            "wrap_socket",
            side_effect=lambda sock, server_hostname=None: (wrap_calls.append({"sock": sock, "sni": server_hostname}) or fake_tls),
        ):
            conn = PinnedHTTPSConnection(
                pinned,
                sni_hostname="cdn.example.com",
                connect_timeout=5.0,
                read_timeout=10.0,
                ssl_context=ctx,
            )
            conn.connect()

        self.assertEqual(connect_calls, [("93.184.216.34", 443)])
        self.assertEqual(wrap_calls[0]["sni"], "cdn.example.com")
        self.assertIs(conn.sock, fake_tls)

        # Insecure SSLContext rejected fail-closed.
        insecure_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure_ctx.check_hostname = False
        insecure_ctx.verify_mode = ssl.CERT_NONE
        with self.assertRaises(TransportError):
            PinnedHTTPSConnection(pinned, sni_hostname="cdn.example.com", ssl_context=insecure_ctx)

        # Proxy tunneling forbidden.
        with self.assertRaises(TransportError):
            conn.set_tunnel("proxy.example.com", 8080)

        # TLS verification error never falls back silently.
        with patch("download_manager.network_transport.socket.socket", return_value=fake_raw), patch.object(
            ctx,
            "wrap_socket",
            side_effect=ssl.SSLCertVerificationError("hostname mismatch"),
        ):
            conn2 = PinnedHTTPSConnection(pinned, sni_hostname="cdn.example.com", ssl_context=ctx)
            with self.assertRaises(TransportError):
                conn2.connect()

    def test_05_dns_rebinding_attack_defeated_by_pinning(self) -> None:
        dns_calls = 0
        observed_ips: list[str] = []

        def _rebinding_resolver(host, port, af, st):
            nonlocal dns_calls
            dns_calls += 1
            ip = "93.184.216.34" if dns_calls == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

        def _conn_factory(pinned, **kwargs):
            observed_ips.append(pinned.addresses[0][4])
            return _FakePinnedConn(
                pinned,
                handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "4")], b"data"),
                **kwargs,
            )

        transport = PinnedHttpTransport(resolver_fn=_rebinding_resolver, connection_factory=_conn_factory)
        received = bytearray()
        head, pinned, total = transport.stream_download(
            "https://rebind.example.com/file.bin",
            on_chunk=received.extend,
        )
        self.assertEqual(dns_calls, 1)
        self.assertEqual(observed_ips, ["93.184.216.34"])
        self.assertEqual(pinned.addresses[0][4], "93.184.216.34")
        self.assertEqual(bytes(received), b"data")
        self.assertEqual(total, 4)
        self.assertEqual(head.status_code, 200)

    def test_06_redirects_revalidated_downgrade_and_private_ip_blocked_and_proxy_ignored(self) -> None:
        def _dns_by_host(host, port, af, st):
            if host == "public.example.com":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            if host == "private-redir.example.com":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port))]

        def _make_transport(handler):
            return PinnedHttpTransport(
                resolver_fn=_dns_by_host,
                connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=handler, **kw),
            )

        # 1. HTTPS -> HTTP downgrade blocked even with proxy env vars set.
        with patch.dict(
            os.environ,
            {
                "HTTP_PROXY": "http://127.0.0.1:8888",
                "HTTPS_PROXY": "http://127.0.0.1:8888",
                "ALL_PROXY": "socks5://127.0.0.1:9999",
            },
            clear=False,
        ):
            t_down = _make_transport(
                lambda c, m, p, h: _FakeHttpResponse(302, [("Location", "http://public.example.com/downgrade")])
            )
            with self.assertRaises(UrlValidationError):
                t_down.preview_head("https://public.example.com/start")

            # 2. Redirect to private IP blocked.
            t_priv = _make_transport(
                lambda c, m, p, h: _FakeHttpResponse(302, [("Location", "https://private-redir.example.com/secret")])
            )
            with self.assertRaises(SSRFBlockedError):
                t_priv.preview_head("https://public.example.com/start")

            # 3. Valid multi-hop redirect succeeds and ignores proxy env vars (_tunnel_host stays None).
            seen_tunnels: list[object] = []

            def _hop_handler(conn, m, p, h):
                seen_tunnels.append(conn._tunnel_host)
                if conn.pinned.hostname == "public.example.com":
                    return _FakeHttpResponse(301, [("Location", "https://cdn.example.com/final.bin")])
                return _FakeHttpResponse(200, [("Content-Length", "12"), ("Content-Type", "application/octet-stream")], b"")

            t_ok = _make_transport(_hop_handler)
            head, _pinned = t_ok.preview_head("https://public.example.com/start")
            self.assertEqual(head.final_url, "https://cdn.example.com/final.bin")
            self.assertEqual(
                head.redirect_chain,
                ("https://public.example.com/start", "https://cdn.example.com/final.bin"),
            )
            self.assertEqual(seen_tunnels, [None, None])

        # 4. Exceeding max_redirects=5 fails.
        hop_count = 0

        def _loop_handler(conn, m, p, h):
            nonlocal hop_count
            hop_count += 1
            return _FakeHttpResponse(302, [("Location", f"/hop{hop_count}")])

        t_loop = _make_transport(_loop_handler)
        with self.assertRaises(TransportError):
            t_loop.preview_head("https://public.example.com/hop0", limits=DownloadLimits(max_redirects=5))
        self.assertEqual(hop_count, 6)

    def test_07_head_405_fallback_and_non_200_rejected(self) -> None:
        methods_seen: list[str] = []

        def _handler(conn, method, path, headers):
            methods_seen.append(method)
            if method == "HEAD":
                return _FakeHttpResponse(405)
            return _FakeHttpResponse(200, [("Content-Length", "5")], b"hello")

        transport = PinnedHttpTransport(
            resolver_fn=_public_resolver(),
            connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_handler, **kw),
        )
        head, _ = transport.preview_head("https://example.com/item.txt")
        self.assertEqual(methods_seen, ["HEAD", "GET"])
        self.assertEqual(head.status_code, 200)

        # 206 Partial Content and 404 rejected on download_file; 404 rejected on preview.
        for status in (206, 404, 403):
            with self.subTest(status=status):
                t_bad = PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, st=status, **kw: _FakePinnedConn(
                        pinned,
                        handler=lambda _c, m, p, h: _FakeHttpResponse(st, [("Content-Length", "3")], b"err"),
                        **kw,
                    ),
                )
                with self.assertRaises(TransportError):
                    t_bad.stream_download("https://example.com/item.txt", on_chunk=lambda _b: None)

    def test_08_size_limits_declared_streamed_lied_and_unexpected_eof(self) -> None:
        limits = DownloadLimits(max_download_bytes=10, chunk_size_bytes=4, max_retries=0)

        # 1. Oversized Content-Length aborted pre-stream.
        t_cl = PinnedHttpTransport(
            resolver_fn=_public_resolver(),
            connection_factory=lambda pinned, **kw: _FakePinnedConn(
                pinned,
                handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "11")], b"x" * 11),
                **kw,
            ),
        )
        with self.assertRaises(DownloadSizeError):
            t_cl.stream_download("https://example.com/big.bin", on_chunk=lambda _b: None, limits=limits)

        # 2. Lied/absent Content-Length still aborts when streamed bytes exceed limit.
        t_stream = PinnedHttpTransport(
            resolver_fn=_public_resolver(),
            connection_factory=lambda pinned, **kw: _FakePinnedConn(
                pinned,
                handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "5")], b"0123456789ABCDEF"),
                **kw,
            ),
        )
        with self.assertRaises(DownloadSizeError):
            t_stream.stream_download("https://example.com/lied.bin", on_chunk=lambda _b: None, limits=limits)

        # 3. Unexpected EOF (truncated stream vs Content-Length) aborts with TransportError.
        t_eof = PinnedHttpTransport(
            resolver_fn=_public_resolver(),
            connection_factory=lambda pinned, **kw: _FakePinnedConn(
                pinned,
                handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "10")], b"1234"),
                **kw,
            ),
        )
        with self.assertRaises(TransportError):
            t_eof.stream_download("https://example.com/eof.bin", on_chunk=lambda _b: None, limits=limits)

    def test_09_bounded_retries_fresh_hasher_and_owned_temp_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            foreign = dest / "foreign.part"
            foreign.write_bytes(b"keep-me")

            attempts = 0
            sleeps: list[float] = []
            payload = b"final-clean-payload"
            expected_sha = hashlib.sha256(payload).hexdigest()

            def _handler(conn, method, path, headers):
                nonlocal attempts
                if method == "HEAD":
                    return _FakeHttpResponse(200, [("Content-Length", str(len(payload)))])
                attempts += 1
                if attempts < 3:
                    # Truncated stream on first 2 GET attempts -> triggers retry and fresh SHA-256!
                    return _FakeHttpResponse(
                        200,
                        [("Content-Length", str(len(payload)))],
                        chunk_override=[b"corrupt-prefix", b""],
                    )
                return _FakeHttpResponse(200, [("Content-Length", str(len(payload)))], payload)

            transport = PinnedHttpTransport(
                resolver_fn=_public_resolver(),
                connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_handler, **kw),
                sleep_fn=sleeps.append,
            )
            dm = DownloadManager(
                transport=transport,
                limits=DownloadLimits(max_retries=2, retry_backoff_seconds=0.5, chunk_size_bytes=8),
            )
            res = dm.download_file(
                "https://example.com/artifact.bin",
                dest,
                expected_sha256=expected_sha,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            self.assertTrue(res.ok)
            self.assertEqual(attempts, 3)
            self.assertEqual(sleeps, [0.5, 1.0])
            self.assertEqual(res.record.sha256, expected_sha)
            self.assertEqual((dest / "artifact.bin").read_bytes(), payload)
            self.assertTrue(foreign.exists())
            self.assertEqual([p.name for p in dest.iterdir()], sorted(["artifact.bin", "foreign.part"]))

            # Exhausting max_retries=2 stops after 3 GET attempts.
            fail_attempts = 0

            def _always_fail(conn, method, path, headers):
                nonlocal fail_attempts
                if method == "HEAD":
                    return _FakeHttpResponse(200, [("Content-Length", "10")])
                fail_attempts += 1
                return _FakeHttpResponse(503, [])

            dm2 = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_always_fail, **kw),
                    sleep_fn=lambda _d: None,
                ),
                limits=DownloadLimits(max_retries=2, retry_backoff_seconds=0.1),
            )
            res2 = dm2.download_file(
                "https://example.com/outage.bin",
                dest,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            self.assertFalse(res2.ok)
            self.assertEqual(fail_attempts, 3)
            self.assertEqual(res2.error_code, "http_error")
            self.assertFalse((dest / "outage.bin").exists())

    def test_10_mid_stream_cancellation_and_owned_cleanup_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            foreign = dest / ".neuroshell-dl-foreign.part"
            foreign.write_bytes(b"untouched")
            cancel_event = threading.Event()
            progress: list[int] = []

            def _handler(conn, method, path, headers):
                if method == "HEAD":
                    return _FakeHttpResponse(200, [("Content-Length", "16")])
                return _FakeHttpResponse(200, [("Content-Length", "16")], b"0123456789ABCDEF")

            def _on_progress(ev):
                progress.append(ev.bytes_downloaded)
                cancel_event.set()

            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_handler, **kw),
                ),
                limits=DownloadLimits(chunk_size_bytes=4),
            )
            res = dm.download_file(
                "https://example.com/cancel.bin",
                dest,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
                progress_cb=_on_progress,
                cancel_event=cancel_event,
            )
            self.assertFalse(res.ok)
            self.assertTrue(res.cancelled)
            self.assertEqual(res.error_code, "cancelled")
            self.assertEqual(progress, [4])
            self.assertFalse((dest / "cancel.bin").exists())
            self.assertEqual([p.name for p in dest.iterdir()], [".neuroshell-dl-foreign.part"])

    def test_11_filename_policy_user_strict_vs_remote_sanitization(self) -> None:
        invalid_user = [
            "",
            "../evil.txt",
            "sub/evil.txt",
            "sub\\evil.txt",
            "C:evil.txt",
            "\\\\server\\share\\x.txt",
            "file.txt:stream.exe",
            "CON",
            "NUL.txt",
            "COM1",
            "trailing. ",
            "trailing.",
            "nul\x00.txt",
            "bidi\u202etxt.exe",
            "e\u0301.txt",  # non-NFC
            ".env",
        ]
        for name in invalid_user:
            with self.subTest(user_filename=name):
                with self.assertRaises(DownloadPathError):
                    validate_user_filename(name)

        self.assertEqual(sanitize_filename("../../evil\\CON"), "_CON")
        self.assertEqual(sanitize_filename("C:report.txt:hidden.exe"), "report.txt")
        self.assertEqual(sanitize_filename("bad\u202ename.pdf . "), "badname.pdf")
        self.assertEqual(sanitize_filename(".env"), "download.bin")

        self.assertEqual(
            extract_content_disposition_filename("attachment; filename=\"../bad.exe\"; filename*=UTF-8''safe%20report.pdf"),
            "safe report.pdf",
        )
        self.assertEqual(extract_url_filename("https://example.com/"), "download.bin")
        self.assertEqual(
            choose_safe_filename("https://example.com/a/b.txt", content_disposition='attachment; filename="../../CON.txt"'),
            "_CON.txt",
        )
        self.assertIsNotNone(classify_executable_extension("setup.exe"))
        self.assertIsNone(classify_executable_extension("readme.txt"))

    def test_12_path_guards_reparse_hardlink_collision_credentials_and_no_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            safe_dir = root / "downloads"
            safe_dir.mkdir()

            # Credential / protected paths blocked.
            for cred in (".env", ".git", ".ssh", ".aws", ".secrets", "neuroshell-key.json"):
                with self.subTest(cred=cred):
                    with self.assertRaises(DownloadPathError):
                        path_guard.resolve_download_target(safe_dir, cred)
                    bad_dir = root / cred
                    bad_dir.mkdir(exist_ok=True)
                    with self.assertRaises(DownloadPathError):
                        path_guard.validate_destination_dir(bad_dir)

            # Case-insensitive collision blocked.
            (safe_dir / "Report.bin").write_bytes(b"existing")
            with self.assertRaises(DownloadPathError):
                path_guard.resolve_download_target(safe_dir, "report.bin")
            # No-overwrite default blocks exact match.
            with self.assertRaises(DownloadPathError):
                path_guard.resolve_download_target(safe_dir, "Report.bin", allow_overwrite=False)

            # Reparse/symlink/junction target blocked via mocked is_reparse_point.
            target_probe = safe_dir / "symlinked.bin"
            with patch.object(
                path_guard,
                "is_reparse_point",
                side_effect=lambda p: Path(p) == target_probe,
            ):
                with self.assertRaises(DownloadPathError):
                    path_guard.resolve_download_target(safe_dir, "symlinked.bin")

            # Hardlinked target (st_nlink > 1) blocked via mocked lstat.
            hl_target = safe_dir / "hardlinked.bin"
            hl_target.write_bytes(b"hl")
            real_lstat = os.lstat

            def _hl_lstat(p):
                st = real_lstat(p)
                if Path(p) == hl_target:
                    return SimpleNamespace(
                        st_mode=st.st_mode,
                        st_ino=st.st_ino,
                        st_dev=st.st_dev,
                        st_nlink=2,
                        st_size=st.st_size,
                        st_file_attributes=0,
                    )
                return st

            with patch("download_manager.path_guard.os.lstat", side_effect=_hl_lstat):
                with self.assertRaises(DownloadPathError):
                    path_guard.resolve_download_target(safe_dir, "hardlinked.bin", allow_overwrite=True)

    def test_13_atomic_finalize_parent_substitution_and_no_replace_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            dest.mkdir()
            dest_inode = path_guard.get_dev_ino(dest)

            t_path, t_fd = path_guard.create_controlled_temp_file(dest, expected_dest_inode=dest_inode)
            t_ino = path_guard.get_fd_dev_ino(t_fd)
            os.write(t_fd, b"abc")
            target = dest / "final.bin"

            # Parent directory substitution (inode mismatch) must block finalization.
            wrong_inode = (dest_inode[0], dest_inode[1] + 9999)
            with self.assertRaises(DownloadPathError):
                path_guard.atomic_finalize_temp_file(
                    t_path, t_ino, target, wrong_inode, allow_overwrite=False, fd=t_fd
                )
            self.assertFalse(target.exists())
            self.assertTrue(path_guard.cleanup_owned_temp_file(t_path, t_ino))

            # allow_overwrite=False must never call os.replace.
            t_path2, t_fd2 = path_guard.create_controlled_temp_file(dest, expected_dest_inode=dest_inode)
            t_ino2 = path_guard.get_fd_dev_ino(t_fd2)
            os.write(t_fd2, b"xyz")
            with patch("download_manager.path_guard.os.replace", side_effect=AssertionError("os.replace forbidden")):
                placed = path_guard.atomic_finalize_temp_file(
                    t_path2, t_ino2, target, dest_inode, allow_overwrite=False, fd=t_fd2
                )
            self.assertEqual(placed.read_bytes(), b"xyz")

    def test_14_integrity_verification_and_trust_distinction(self) -> None:
        payload = b"trusted-bytes"
        digest = hashlib.sha256(payload).hexdigest()

        stream_hasher = StreamingSha256()
        stream_hasher.update(payload[:5])
        stream_hasher.update(payload[5:])
        self.assertEqual(stream_hasher.hexdigest(), digest)
        self.assertEqual(stream_hasher.bytes_hashed, len(payload))

        local_only = verify_checksum(digest)
        self.assertEqual(local_only.trust_level, ChecksumTrustLevel.CALCULATED_LOCAL_ONLY)
        self.assertIsNone(local_only.matched)
        self.assertIn("NOT independently verified", local_only.note)

        matched = verify_checksum(digest, digest.upper())
        self.assertEqual(matched.trust_level, ChecksumTrustLevel.INDEPENDENT_VERIFIED)
        self.assertTrue(matched.matched)
        self.assertIn("not a cryptographic publisher signature", matched.note)

        mismatch = verify_checksum(digest, "0" * 64)
        self.assertEqual(mismatch.trust_level, ChecksumTrustLevel.INDEPENDENT_MISMATCH)
        self.assertFalse(mismatch.matched)

        with self.assertRaises(DownloadError):
            normalize_sha256("not-hex")

        with tempfile.TemporaryDirectory() as tmp:
            fpath = Path(tmp) / "sample.bin"
            fpath.write_bytes(payload)
            self.assertEqual(compute_file_sha256(fpath, allowed_root=tmp), digest)

    def test_15_checksum_mismatch_aborts_before_finalize_and_deletes_temp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            payload = b"real-server-bytes"

            def _handler(conn, method, path, headers):
                if method == "HEAD":
                    return _FakeHttpResponse(200, [("Content-Length", str(len(payload)))])
                return _FakeHttpResponse(200, [("Content-Length", str(len(payload)))], payload)

            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_handler, **kw),
                )
            )
            res = dm.download_file(
                "https://example.com/pkg.zip",
                dest,
                expected_sha256="f" * 64,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            self.assertFalse(res.ok)
            self.assertEqual(res.error_code, "checksum_mismatch")
            self.assertEqual(res.record.status, DownloadStatus.FAILED)
            self.assertEqual(list(dest.iterdir()), [])

    def test_16_download_store_bounded_atomic_persistence_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_file = Path(tmp) / "history.json"
            store = DownloadStore(store_file, max_entries=3)
            for idx in range(5):
                store.record(
                    _make_record(
                        f"id-{idx}",
                        f"https://alice:supersecret@example.com/f{idx}.bin?token=tok{idx}&ok=1#frag",
                    )
                )

            self.assertEqual(len(store), 3)
            recent = store.list_recent(limit=10)
            self.assertEqual([r.download_id for r in recent], ["id-4", "id-3", "id-2"])
            self.assertIsNone(store.get("id-0"))
            raw_json = store_file.read_text(encoding="utf-8")
            self.assertNotIn("supersecret", raw_json)
            self.assertNotIn("tok4", raw_json)
            self.assertNotIn("#frag", raw_json)
            self.assertIn("[REDACTED]", recent[0].original_url)

            reloaded = DownloadStore(store_file, max_entries=3)
            self.assertEqual([r.download_id for r in reloaded.list_recent(10)], ["id-4", "id-3", "id-2"])

        redacted = redact_url_for_display("https://u:pw@example.com/a?api_key=XYZ&page=2#sec")
        self.assertNotIn("pw", redacted)
        self.assertNotIn("XYZ", redacted)
        self.assertIn("page=2", redacted)
        cleaned = sanitize_untrusted_text("ok\x1b[31m\x00\u202ebad\nline")
        self.assertEqual(cleaned, "okbad line")

    def test_17_single_use_download_approval_replay_drift_expiry_and_cancel(self) -> None:
        now = [100.0]
        mgr = SingleUseApprovalManager(ttl_seconds=30.0, clock_fn=lambda: now[0])
        dm = DownloadManager(
            transport=PinnedHttpTransport(
                resolver_fn=_public_resolver(),
                connection_factory=lambda pinned, **kw: _FakePinnedConn(
                    pinned,
                    handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "2")], b"ok"),
                    **kw,
                ),
            ),
            approval_manager=mgr,
        )

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            # 1. Missing/wrong token cancels cleanly without writing file.
            res_cancel = dm.download_file(
                "https://example.com/a.bin",
                dest,
                approve_token=lambda _tok, _prev: False,
            )
            self.assertFalse(res_cancel.ok)
            self.assertTrue(res_cancel.cancelled)
            self.assertEqual(res_cancel.record.status, DownloadStatus.REJECTED)
            self.assertFalse((dest / "a.bin").exists())

            # 2. Parameter drift after preview raises ApprovalError.
            preview = dm.preview_download("https://example.com/a.bin", dest)
            req = dm.create_approval_request("https://example.com/a.bin", preview)
            with self.assertRaises(ApprovalError):
                dm.download_file(
                    "https://example.com/b.bin",
                    dest,
                    preview=preview,
                    approval_request=req,
                    approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
                )

            # 3. Valid single-use approval succeeds once, replay raises ApprovalError.
            res_ok = dm.download_file(
                "https://example.com/a.bin",
                dest,
                preview=preview,
                approval_request=req,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            self.assertTrue(res_ok.ok)
            with self.assertRaises(ApprovalError):
                dm.download_file(
                    "https://example.com/a.bin",
                    dest,
                    filename="a2.bin",
                    preview=preview,
                    approval_request=req,
                    approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
                )

            # 4. Expired approval request raises ApprovalError.
            preview2 = dm.preview_download("https://example.com/c.bin", dest)
            req2 = dm.create_approval_request("https://example.com/c.bin", preview2)
            now[0] += 31.0
            with self.assertRaises(ApprovalError):
                dm.download_file(
                    "https://example.com/c.bin",
                    dest,
                    preview=preview2,
                    approval_request=req2,
                    approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
                )

    def test_18_filename_policy_edge_cases_and_executable_classification(self) -> None:
        self.assertEqual(sanitize_filename("..."), "download.bin")
        self.assertEqual(sanitize_filename("LPT1.exe"), "_LPT1.exe")
        self.assertEqual(len(sanitize_filename("a" * 240 + ".tar.gz")) <= 200, True)
        self.assertTrue(sanitize_filename("a" * 240 + ".tar.gz").endswith(".gz"))
        for ext in (".exe", ".msi", ".deb", ".rpm", ".sh", ".ps1", ".py"):
            self.assertIsNotNone(classify_executable_extension(f"installer{ext}"))

    def test_19_url_validator_rejects_non_string_and_oversized_and_allows_valid_query(self) -> None:
        with self.assertRaises(UrlValidationError):
            validate_url(None)  # type: ignore[arg-type]
        v = validate_url("https://downloads.example.org/v1/app.zip?arch=x64&v=1")
        self.assertEqual(v.path_and_query, "/v1/app.zip?arch=x64&v=1")
        self.assertEqual(v.port, 443)

    def test_20_ssrf_blocks_cgnat_benchmark_testnet_and_6to4_teredo(self) -> None:
        for ip_str in ("100.127.255.254", "192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1", "64:ff9b::8.8.8.8"):
            with self.subTest(ip=ip_str):
                with self.assertRaises(SSRFBlockedError):
                    validate_ip_address(ip_str)

    def test_21_transport_ignores_invalid_and_conflicting_content_length(self) -> None:
        for headers in (
            [("Content-Length", "-5")],
            [("Content-Length", "10"), ("Content-Length", "20")],
            [("Content-Length", "abc")],
        ):
            with self.subTest(headers=headers):
                t = PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, hdrs=headers, **kw: _FakePinnedConn(
                        pinned,
                        handler=lambda _c, m, p, h: _FakeHttpResponse(200, hdrs, b""),
                        **kw,
                    ),
                )
                with self.assertRaises(TransportError):
                    t.preview_head("https://example.com/a.bin")

    def test_22_download_manager_concurrency_limit_blocks_overlapping_transfer(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        def _slow_handler(conn, method, path, headers):
            if method == "HEAD":
                return _FakeHttpResponse(200, [("Content-Length", "2")])
            entered.set()
            release.wait(timeout=5.0)
            return _FakeHttpResponse(200, [("Content-Length", "2")], b"ok")

        dm = DownloadManager(
            transport=PinnedHttpTransport(
                resolver_fn=_public_resolver(),
                connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_slow_handler, **kw),
            ),
            limits=DownloadLimits(max_concurrent_downloads=1),
        )
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            results: list = []
            t = threading.Thread(
                target=lambda: results.append(
                    dm.download_file(
                        "https://example.com/one.bin",
                        dest,
                        approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
                    )
                )
            )
            t.start()
            self.assertTrue(entered.wait(timeout=3.0))
            second = dm.download_file(
                "https://example.com/two.bin",
                dest,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            release.set()
            t.join(timeout=3.0)
            self.assertFalse(second.ok)
            self.assertEqual(second.error_code, "concurrency_limit")
            self.assertTrue(results[0].ok)

    def test_23_download_manager_allowed_root_blocks_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "proj"
            outside = base / "outside"
            proj.mkdir()
            outside.mkdir()
            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, **kw: _FakePinnedConn(
                        pinned,
                        handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "1")], b"x"),
                        **kw,
                    ),
                )
            )
            with self.assertRaises(DownloadPathError):
                dm.preview_download("https://example.com/a.bin", outside, allowed_root=proj)

    def test_24_download_manager_executable_warning_surfaced_without_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, **kw: _FakePinnedConn(
                        pinned,
                        handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "4")], b"MZ\x90\x00"),
                        **kw,
                    ),
                )
            )
            preview = dm.preview_download("https://example.com/setup.exe", dest)
            self.assertIn("NEVER execute", preview.executable_warning)
            res = dm.download_file(
                "https://example.com/setup.exe",
                dest,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            self.assertTrue(res.ok)
            self.assertIn("NEVER execute", res.record.executable_warning)

    def test_25_cleanup_owned_temp_file_refuses_foreign_inode_or_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "other.part"
            f.write_bytes(b"stay")
            real_ino = path_guard.get_dev_ino(f)
            self.assertFalse(path_guard.cleanup_owned_temp_file(f, (real_ino[0], real_ino[1] + 1)))
            self.assertTrue(f.exists())
            with patch.object(path_guard, "is_reparse_point", return_value=True):
                self.assertFalse(path_guard.cleanup_owned_temp_file(f, real_ino))
            self.assertTrue(f.exists())

    def test_26_verify_file_distinguishes_local_vs_match_vs_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "data.bin"
            data = b"verify-me"
            target.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()

            dm = DownloadManager()
            v_local = dm.verify_file(target, allowed_root=tmp)
            self.assertEqual(v_local.trust_level, ChecksumTrustLevel.CALCULATED_LOCAL_ONLY)

            v_match = dm.verify_file(target, expected_sha256=digest, allowed_root=tmp)
            self.assertEqual(v_match.trust_level, ChecksumTrustLevel.INDEPENDENT_VERIFIED)
            self.assertTrue(v_match.matched)

            v_bad = dm.verify_file(target, expected_sha256="1" * 64, allowed_root=tmp)
            self.assertEqual(v_bad.trust_level, ChecksumTrustLevel.INDEPENDENT_MISMATCH)
            self.assertFalse(v_bad.matched)

    def test_27_approval_manager_tamper_and_unknown_action_rejected(self) -> None:
        mgr = SingleUseApprovalManager()
        req = mgr.create_request(
            ApprovalAction.DOWNLOAD_FILE,
            "target",
            {"url": "https://example.com/a.bin"},
            "preview",
        )
        tampered = ApprovalTokenRequest(
            action=ApprovalAction.DOWNLOAD_FILE,
            target_summary=req.target_summary,
            binding_digest="f" * 64,
            preview_text=req.preview_text,
            created_at=req.created_at,
            request_id=req.request_id,
        )
        with self.assertRaises(ApprovalError):
            mgr.authorize(tampered, lambda _t, _p: True)

    def test_28_validate_destination_dir_rejects_reparse_point_before_dotdot_collapse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            proj.mkdir()
            link_dir = proj / "link"
            link_dir.mkdir()
            (proj / "sub").mkdir()

            with patch.object(
                path_guard,
                "is_reparse_point",
                side_effect=lambda p: Path(p) == link_dir,
            ):
                with self.assertRaises(DownloadPathError):
                    path_guard.validate_destination_dir(
                        proj / "link" / ".." / "sub",
                        allowed_root=proj,
                        must_exist=True,
                    )

    def test_29_adversarial_url_ipv6_redirects_content_length_and_filename_edge_cases(self) -> None:
        # Transition / mapped / compatible / zoned IPv6 forms blocked
        for ip_str in (
            "::ffff:8.8.8.8",
            "::ffff:7f00:1",
            "0:0:0:0:0:ffff:7f00:1",
            "::127.0.0.1",
            "::8.8.8.8",
            "2002:0808:0808::",
            "2001::",
            "64:ff9b:1::1",
            "100::1",
            "2001:2::1",
            "fe80::1%25eth0",
        ):
            with self.subTest(ip=ip_str):
                with self.assertRaises(SSRFBlockedError):
                    validate_ip_address(ip_str)

        # IDNA dot/fullwidth digit smuggling & port/control edge cases blocked
        for bad_url in (
            "https://127\u30020\u30020\u30021/a",
            "https://\uff11\uff12\uff17.\uff10.\uff10.\uff11/a",
            "https://evil\u3002localhost/a",
            "https://example.com\u200b/a",
            "https://example.com:+443/a",
            "https://user@evil.com#@good.com/",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(UrlValidationError):
                    validate_url(bad_url)

        # Relative redirect, 304/206 rejection, comma-separated conflicting Content-Length, partial-read retry cleanup
        def _rel_handler(conn, method, path, headers):
            if path == "/dir/start":
                return _FakeHttpResponse(302, [("Location", "../v2/out.bin?x=1#frag")])
            return _FakeHttpResponse(200, [("Content-Length", "2")], b"ok")

        t_rel = PinnedHttpTransport(
            resolver_fn=_public_resolver(),
            connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_rel_handler, **kw),
        )
        received = bytearray()
        head, _, total = t_rel.stream_download("https://example.com/dir/start", on_chunk=received.extend)
        self.assertEqual(head.final_url, "https://example.com/v2/out.bin?x=1")
        self.assertEqual((bytes(received), total), (b"ok", 2))

        t_cl_csv = PinnedHttpTransport(
            resolver_fn=_public_resolver(),
            connection_factory=lambda pinned, **kw: _FakePinnedConn(
                pinned, handler=lambda _c, m, p, h: _FakeHttpResponse(200, [("Content-Length", "10, 20")], b""), **kw
            ),
        )
        with self.assertRaises(TransportError):
            t_cl_csv.preview_head("https://example.com/a")

        t_304 = PinnedHttpTransport(
            resolver_fn=_public_resolver(),
            connection_factory=lambda pinned, **kw: _FakePinnedConn(
                pinned, handler=lambda _c, m, p, h: _FakeHttpResponse(304, [], b""), **kw
            ),
        )
        with self.assertRaises(TransportError):
            t_304.stream_download("https://example.com/a", on_chunk=lambda _b: None)

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            foreign = dest / ".neuroshell-dl-foreign.part"
            foreign.write_bytes(b"keep")
            attempts = 0

            def _partial_then_503(conn, method, path, headers):
                nonlocal attempts
                if method == "HEAD":
                    return _FakeHttpResponse(200, [("Content-Length", "10")])
                attempts += 1
                if attempts == 1:
                    return _FakeHttpResponse(200, [("Content-Length", "10")], chunk_override=[b"123", b""])
                return _FakeHttpResponse(503, [])

            dm = DownloadManager(
                transport=PinnedHttpTransport(
                    resolver_fn=_public_resolver(),
                    connection_factory=lambda pinned, **kw: _FakePinnedConn(pinned, handler=_partial_then_503, **kw),
                    sleep_fn=lambda _d: None,
                ),
                limits=DownloadLimits(max_retries=2),
            )
            res = dm.download_file(
                "https://example.com/fail.bin",
                dest,
                approve_token=lambda tok, _p: tok == "DOWNLOAD FILE",
            )
            self.assertFalse(res.ok)
            self.assertEqual(res.error_code, "http_error")
            self.assertEqual([p.name for p in dest.iterdir()], [".neuroshell-dl-foreign.part"])

        # RFC 6266 & Windows reserved spacing/multi-ext filenames + UTF-8 byte cap
        self.assertEqual(extract_content_disposition_filename('attachment; filename="NUL .txt"'), "_NUL .txt")
        self.assertEqual(extract_content_disposition_filename('attachment; filename="COM1.tar.gz"'), "_COM1.tar.gz")
        self.assertEqual(extract_content_disposition_filename("attachment; filename*=unknown-cs''safe%20file.txt"), "safe file.txt")
        with self.assertRaises(DownloadPathError):
            validate_user_filename("NUL .txt")
        with self.assertRaises(DownloadPathError):
            validate_user_filename("COM1.tar.gz")
        self.assertLessEqual(len(sanitize_filename("€" * 100).encode("utf-8")), 255)


if __name__ == "__main__":
    unittest.main()

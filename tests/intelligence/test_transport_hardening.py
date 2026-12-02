"""Regression tests for Patch 02: hardened updater HTTPS transport."""

from __future__ import annotations

from typing import Any

import pytest

from sentinel.engine.errors import UpdateError, ValidationError
from sentinel.engine.intelligence.transport import (
    HardenedUpdateTransport,
    _PinnedHTTPSConnection,
    assert_public_ip,
)


def test_assert_public_ip_rejects_private_loopback_and_link_local() -> None:
    assert_public_ip("93.184.216.34", "example.com")
    for blocked in ("127.0.0.1", "::1", "10.0.0.5", "172.16.1.10", "192.168.1.1", "169.254.169.254"):
        with pytest.raises(UpdateError):
            assert_public_ip(blocked, "updates.example.com")


def test_pinned_https_connection_connects_to_pinned_ip_not_hostname() -> None:
    connected_targets: list[tuple[str, int]] = []

    class _FakeSSLContext:
        check_hostname = False
        verify_mode = None
        minimum_version = None

        def wrap_socket(self, sock, server_hostname=None):
            assert server_hostname == "cdn.example.com"
            return sock

    def _fake_sock_factory(addr: tuple[str, int], timeout: float):
        connected_targets.append(addr)
        return object()

    conn = _PinnedHTTPSConnection(
        connect_ip="93.184.216.34",
        server_hostname="cdn.example.com",
        port=443,
        context=_FakeSSLContext(),  # type: ignore[arg-type]
        socket_factory=_fake_sock_factory,  # type: ignore[arg-type]
    )
    conn.connect()
    assert connected_targets == [("93.184.216.34", 443)]


def test_transport_rejects_bad_scheme_ports_and_private_redirects() -> None:
    transport = HardenedUpdateTransport(
        dns_resolver=lambda host, port: ["93.184.216.34"]
        if host == "cdn.example.com"
        else ["127.0.0.1"]
    )

    with pytest.raises((UpdateError, ValidationError)):
        transport.validate_and_resolve("http://cdn.example.com/manifest.json")

    with pytest.raises((UpdateError, ValidationError)):
        transport.validate_and_resolve("https://cdn.example.com:8443/manifest.json")

    with pytest.raises((UpdateError, ValidationError)):
        transport.validate_and_resolve("https://internal.example.com/manifest.json")

    # Simulate session returning redirect to private metadata IP
    class _FakeResp:
        def __init__(self, status: int, headers: dict[str, str], chunks: list[bytes]) -> None:
            self.status_code = status
            self.headers = headers
            self._chunks = chunks

        def iter_content(self, chunk_size: int = 8192):
            yield from self._chunks

        def close(self) -> None:
            pass

    class _FakeSession:
        def get(self, url: str, **kwargs: Any) -> _FakeResp:
            assert kwargs.get("allow_redirects") is False
            return _FakeResp(
                302,
                {"Location": "https://metadata.example.local/manifest.json"},
                [],
            )

    with pytest.raises((UpdateError, ValidationError)):
        transport.fetch("https://cdn.example.com/manifest.json", session=_FakeSession())


def test_transport_enforces_response_size_and_redirect_loop_limits() -> None:
    transport = HardenedUpdateTransport(
        dns_resolver=lambda host, port: ["93.184.216.34"],
        max_redirects=2,
    )

    class _LoopResp:
        def __init__(self, status: int, headers: dict[str, str], chunks: list[bytes]) -> None:
            self.status_code = status
            self.headers = headers
            self._chunks = chunks

        def iter_content(self, chunk_size: int = 8192):
            yield from self._chunks

        def close(self) -> None:
            pass

    class _LoopSession:
        def get(self, url: str, **kwargs: Any) -> _LoopResp:
            return _LoopResp(302, {"Location": "https://cdn.example.com/next"}, [])

    with pytest.raises((UpdateError, ValidationError)):
        transport.fetch("https://cdn.example.com/start", session=_LoopSession())

    class _OversizedHeaderSession:
        def get(self, url: str, **kwargs: Any) -> _LoopResp:
            return _LoopResp(200, {"Content-Length": "9999999"}, [b"{}"])

    with pytest.raises((UpdateError, ValidationError)):
        transport.fetch(
            "https://cdn.example.com/big",
            max_bytes=1024,
            session=_OversizedHeaderSession(),
        )

    class _OversizedStreamSession:
        def get(self, url: str, **kwargs: Any) -> _LoopResp:
            return _LoopResp(200, {}, [b"A" * 600, b"B" * 600])

    with pytest.raises((UpdateError, ValidationError)):
        transport.fetch(
            "https://cdn.example.com/stream-bomb",
            max_bytes=1024,
            session=_OversizedStreamSession(),
        )

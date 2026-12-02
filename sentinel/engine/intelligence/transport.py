"""Hardened connection-bound HTTPS transport for threat definition updates."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from sentinel.engine.errors import UpdateError

DEFAULT_MAX_MANIFEST_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap
DEFAULT_MAX_REDIRECT_HOPS = 3
DEFAULT_CONNECT_TIMEOUT = 15.0

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".arpa", ".lan", ".home")

# Carrier-Grade NAT RFC 6598 (100.64.0.0/10) and IPv6 benchmarking/ULA edge ranges
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def assert_public_ip(ip_str: str, raw_host: str) -> str:
    """Validate that an IP literal or resolved address is strictly globally routable."""
    normalized = str(ip_str).strip().split("%", 1)[0]
    ip = ipaddress.ip_address(normalized)
    mapped = getattr(ip, "ipv4_mapped", None)
    sixtofour = getattr(ip, "sixtofour", None)
    teredo = getattr(ip, "teredo", None)

    candidates = [ip]
    if mapped is not None:
        candidates.append(mapped)
    if sixtofour is not None:
        candidates.append(sixtofour)
    if teredo is not None:
        candidates.extend(teredo)

    for candidate in candidates:
        if (
            candidate.is_loopback
            or candidate.is_private
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
            or not candidate.is_global
            or (isinstance(candidate, ipaddress.IPv4Address) and candidate in _CGNAT_NETWORK)
        ):
            raise UpdateError(
                f"Blocked non-public destination IP ({candidate}) resolved for host {raw_host!r}"
            )
    return str(ip)


def default_dns_resolver(host: str, port: int) -> list[str]:
    """Resolve host via OS resolver and deduplicate returned IP addresses preserving order."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for _fam, _type, _proto, _canon, sockaddr in infos:
        if sockaddr and sockaddr[0]:
            ip_val = str(sockaddr[0]).split("%", 1)[0]
            if ip_val not in seen:
                seen.add(ip_val)
                ips.append(ip_val)
    return ips


@dataclass(frozen=True)
class ValidatedDestination:
    """Validated HTTPS target pinned to resolved public IP addresses."""

    url: str
    host: str
    port: int
    path_and_query: str
    resolved_ips: tuple[str, ...]

    @property
    def pinned_ip(self) -> Optional[str]:
        return self.resolved_ips[0] if self.resolved_ips else None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects TCP directly to a pre-validated IP while verifying TLS against hostname."""

    def __init__(
        self,
        *,
        connect_ip: str,
        server_hostname: str,
        port: int = 443,
        timeout: float = DEFAULT_CONNECT_TIMEOUT,
        context: Optional[ssl.SSLContext] = None,
        socket_factory: Optional[Callable[[tuple[str, int], float], socket.socket]] = None,
    ) -> None:
        ssl_ctx = context or ssl.create_default_context()
        ssl_ctx.check_hostname = True
        ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        if hasattr(ssl, "TLSVersion"):
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(
            host=server_hostname,
            port=port,
            timeout=timeout,
            context=ssl_ctx,
        )
        self._connect_ip = connect_ip
        self._server_hostname = server_hostname
        self._socket_factory = socket_factory

    def connect(self) -> None:
        # Connect strictly to the already-validated IP address to eliminate DNS rebinding TOCTOU.
        if self._socket_factory is not None:
            raw_sock = self._socket_factory((self._connect_ip, self.port), float(self.timeout or 15.0))
        else:
            raw_sock = socket.create_connection(
                (self._connect_ip, self.port), timeout=float(self.timeout or 15.0)
            )
        if self._tunnel_host:
            raise UpdateError("HTTP tunnels/proxies are disabled for pinned definition transport.")
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)


@dataclass(frozen=True)
class TransportResponse:
    """Bounded response payload returned by HardenedUpdateTransport."""

    status_code: int
    final_url: str
    pinned_ip: Optional[str]
    headers: dict[str, str]
    body: bytes


class HardenedUpdateTransport:
    """
    HTTPS transport enforcing:
    1. HTTPS-only on port 443 without embedded credentials.
    2. Pre-connection DNS validation rejecting loopback, private, link-local, CGNAT, and reserved IPs.
    3. Connection-bound DNS pinning: TCP connects directly to the validated IP with TLS SNI/cert verification.
    4. Manual redirect handling with per-hop validation, loop rejection, and bounded redirect count.
    5. Strict Content-Length pre-check and streaming read byte limits.
    """

    def __init__(
        self,
        *,
        dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
        max_redirects: int = DEFAULT_MAX_REDIRECT_HOPS,
        ssl_context: Optional[ssl.SSLContext] = None,
        socket_factory: Optional[Callable[[tuple[str, int], float], socket.socket]] = None,
        connection_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        self._dns_resolver = dns_resolver or default_dns_resolver
        self.max_redirects = max(0, int(max_redirects))
        self._ssl_context = ssl_context
        self._socket_factory = socket_factory
        self._connection_factory = connection_factory

    def validate_and_resolve(self, url: str, *, strict_dns: bool = False) -> ValidatedDestination:
        raw = str(url or "").strip()
        if not raw:
            raise UpdateError("Definition update URL cannot be empty.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise UpdateError("Definition update URL contains invalid control characters.")

        parsed = urlparse(raw)
        if parsed.scheme.lower() != "https":
            raise UpdateError(f"Definition updates require HTTPS transport (got {parsed.scheme!r}).")
        if parsed.username or parsed.password:
            raise UpdateError("Definition update URL must not contain embedded credentials.")
        if parsed.fragment:
            raise UpdateError("Definition update URL must not contain fragments.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise UpdateError(f"Invalid port in definition update URL: {exc}") from exc
        if port not in (None, 443):
            raise UpdateError(f"Definition updates require standard HTTPS port 443 (got {port}).")

        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise UpdateError("Definition update URL must include a valid hostname.")
        if host in _BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
            raise UpdateError(f"Blocked internal or loopback update host: {host!r}")

        path_part = parsed.path or "/"
        if parsed.query:
            path_part = f"{path_part}?{parsed.query}"

        try:
            validated_literal = assert_public_ip(host, host)
            return ValidatedDestination(
                url=raw,
                host=host,
                port=443,
                path_and_query=path_part,
                resolved_ips=(validated_literal,),
            )
        except ValueError:
            pass

        try:
            resolved_ips = self._dns_resolver(host, port or 443)
        except OSError as exc:
            if strict_dns:
                raise UpdateError(f"DNS resolution failed for update host {host!r}: {exc}") from exc
            resolved_ips = []

        if strict_dns and not resolved_ips:
            raise UpdateError(f"DNS resolution returned no addresses for update host {host!r}.")

        validated_ips: list[str] = []
        for ip_str in resolved_ips:
            try:
                validated_ips.append(assert_public_ip(ip_str, host))
            except ValueError as exc:
                raise UpdateError(
                    f"DNS resolution returned invalid IP address {ip_str!r} for {host!r}"
                ) from exc

        return ValidatedDestination(
            url=raw,
            host=host,
            port=443,
            path_and_query=path_part,
            resolved_ips=tuple(validated_ips),
        )

    def _read_bounded_body(self, response: Any, max_bytes: int) -> bytes:
        headers_obj = getattr(response, "headers", {}) or {}
        content_length_raw = None
        if hasattr(headers_obj, "get"):
            content_length_raw = headers_obj.get("Content-Length") or headers_obj.get("content-length")
        if content_length_raw is not None:
            try:
                declared_len = int(str(content_length_raw).strip())
            except ValueError as exc:
                raise UpdateError(f"Malformed Content-Length header: {content_length_raw!r}") from exc
            if declared_len < 0:
                raise UpdateError("Negative Content-Length header rejected.")
            if declared_len > max_bytes:
                raise UpdateError(
                    f"Definition manifest Content-Length ({declared_len} bytes) exceeds limit ({max_bytes} bytes)."
                )

        chunks: list[bytes] = []
        total_read = 0
        if hasattr(response, "iter_content"):
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total_read += len(chunk)
                if total_read > max_bytes:
                    raise UpdateError(
                        f"Definition manifest exceeds maximum allowed size ({max_bytes} bytes)."
                    )
                chunks.append(chunk)
            return b"".join(chunks)

        if hasattr(response, "read"):
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > max_bytes:
                    raise UpdateError(
                        f"Definition manifest exceeds maximum allowed size ({max_bytes} bytes)."
                    )
                chunks.append(chunk)
            return b"".join(chunks)

        raw_bytes = bytes(getattr(response, "content", b""))
        if len(raw_bytes) > max_bytes:
            raise UpdateError(
                f"Definition manifest exceeds maximum allowed size ({max_bytes} bytes)."
            )
        return raw_bytes

    def _perform_pinned_request(
        self,
        dest: ValidatedDestination,
        *,
        headers: dict[str, str],
        timeout: float,
    ) -> Any:
        if not dest.resolved_ips:
            raise UpdateError(f"No validated IP address available to connect to {dest.host!r}.")
        connect_ip = dest.resolved_ips[0]
        if self._connection_factory is not None:
            conn = self._connection_factory(
                connect_ip=connect_ip,
                server_hostname=dest.host,
                port=dest.port,
                timeout=timeout,
            )
        else:
            conn = _PinnedHTTPSConnection(
                connect_ip=connect_ip,
                server_hostname=dest.host,
                port=dest.port,
                timeout=timeout,
                context=self._ssl_context,
                socket_factory=self._socket_factory,
            )
        try:
            req_headers = dict(headers)
            req_headers["Host"] = dest.host
            req_headers.setdefault("Connection", "close")
            conn.request("GET", dest.path_and_query, headers=req_headers)
            resp = conn.getresponse()
            return conn, resp
        except UpdateError:
            conn.close()
            raise
        except Exception:
            conn.close()
            raise

    def fetch(
        self,
        url: str,
        *,
        timeout: float = DEFAULT_CONNECT_TIMEOUT,
        max_bytes: int = DEFAULT_MAX_MANIFEST_BYTES,
        session: Optional[Any] = None,
        strict_dns: Optional[bool] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> TransportResponse:
        """Fetch an HTTPS resource with connection-bound DNS pinning, redirect validation, and byte caps."""
        if timeout <= 0:
            raise UpdateError("Definition fetch timeout must be positive.")
        if max_bytes <= 0:
            raise UpdateError("Definition max_bytes limit must be positive.")

        enforce_dns = (session is None) if strict_dns is None else bool(strict_dns)
        req_headers = dict(
            headers
            or {
                "Accept": "application/json",
                "User-Agent": "Sentinel-Updater/1.2",
            }
        )

        current_url = url
        visited_urls: set[str] = set()

        for _hop in range(self.max_redirects + 1):
            dest = self.validate_and_resolve(current_url, strict_dns=enforce_dns)
            if dest.url in visited_urls:
                raise UpdateError("Redirect loop detected while fetching definition manifest.")
            visited_urls.add(dest.url)

            conn = None
            resp = None
            try:
                if session is not None:
                    resp = session.get(
                        dest.url,
                        headers=req_headers,
                        timeout=float(timeout),
                        allow_redirects=False,
                        verify=True,
                        stream=True,
                    )
                    status = int(getattr(resp, "status_code", 0))
                    resp_headers = {
                        str(k): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()
                    }
                else:
                    conn, resp = self._perform_pinned_request(
                        dest, headers=req_headers, timeout=float(timeout)
                    )
                    status = int(getattr(resp, "status", 0))
                    resp_headers = {
                        str(k): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()
                    }

                if status in (301, 302, 303, 307, 308):
                    location = ""
                    for hk, hv in resp_headers.items():
                        if hk.lower() == "location":
                            location = hv
                            break
                    if not location:
                        raise UpdateError("Definition server returned redirect without Location header.")
                    next_url = urljoin(dest.url, location.strip())
                    # Pre-validate redirect target immediately
                    self.validate_and_resolve(next_url, strict_dns=enforce_dns)
                    current_url = next_url
                    continue

                if status < 200 or status >= 300:
                    raise UpdateError(f"Definition server returned HTTP {status}.")

                body = self._read_bounded_body(resp, max_bytes)
                return TransportResponse(
                    status_code=status,
                    final_url=dest.url,
                    pinned_ip=dest.pinned_ip,
                    headers=resp_headers,
                    body=body,
                )
            except UpdateError:
                raise
            except Exception as exc:
                raise UpdateError(f"Failed fetching definition manifest: {exc}") from exc
            finally:
                if resp is not None and hasattr(resp, "close"):
                    try:
                        resp.close()
                    except Exception:
                        pass
                if conn is not None and hasattr(conn, "close"):
                    try:
                        conn.close()
                    except Exception:
                        pass

        raise UpdateError("Exceeded maximum HTTPS redirect hops fetching definition manifest.")

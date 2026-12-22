"""SSRF-safe outbound networking.

The API fetches attacker-chosen URLs (anyone can submit a URL to /analyze), so
every outbound connection must be guarded against Server-Side Request Forgery:

* only http/https, only ports 80/443
* the hostname is resolved ONCE, every resolved address must be public, and the
  socket connects to that exact vetted IP (no second DNS lookup -> no DNS
  rebinding window)
* redirects are followed manually and every hop is re-validated
* hard caps on time and response size
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import config


class BlockedDestination(Exception):
    """Raised when a URL points at a non-public / disallowed destination."""


ALLOWED_PORTS = {"http": 80, "https": 443}


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_public_ip(str(addr.ipv4_mapped))
        if addr.sixtofour is not None or addr.teredo is not None:
            return False
    return addr.is_global and not addr.is_multicast


def resolve_public(host: str, port: int) -> list[str]:
    """Resolve host and return its addresses; raise if ANY of them is non-public."""
    if not host:
        raise BlockedDestination("empty host")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedDestination(f"cannot resolve {host}") from exc
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise BlockedDestination(f"no addresses for {host}")
    for ip in ips:
        if not is_public_ip(ip.split("%")[0]):
            raise BlockedDestination(f"{host} resolves to non-public address")
    return ips


def check_url(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_PORTS:
        raise BlockedDestination(f"scheme {scheme!r} not allowed")
    host = parts.hostname
    if not host:
        raise BlockedDestination("missing host")
    try:
        port = parts.port or ALLOWED_PORTS[scheme]
    except ValueError as exc:
        raise BlockedDestination("bad port") from exc
    if port != ALLOWED_PORTS[scheme]:
        raise BlockedDestination("non-standard port not fetched")
    return scheme, host, port


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip
        self._ctx = context

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(raw, server_hostname=self.host)


@dataclass
class FetchResult:
    final_url: str
    status: int
    body: bytes
    redirects: list[str] = field(default_factory=list)
    content_type: str = ""


def safe_get(url: str, *, timeout: float | None = None, max_bytes: int | None = None,
             max_redirects: int | None = None, verify_tls: bool = True) -> FetchResult:
    timeout = timeout or config.FETCH_TIMEOUT
    max_bytes = max_bytes or config.FETCH_MAX_BYTES
    max_redirects = config.FETCH_MAX_REDIRECTS if max_redirects is None else max_redirects
    deadline = time.monotonic() + timeout
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    redirects: list[str] = []
    current = url
    for _ in range(max_redirects + 1):
        if time.monotonic() > deadline:
            raise TimeoutError("fetch budget exceeded")
        scheme, host, port = check_url(current)
        ip = resolve_public(host, port)[0]
        remaining = max(0.2, deadline - time.monotonic())
        if scheme == "https":
            conn = _PinnedHTTPSConnection(host, ip, port, remaining, ctx)
        else:
            conn = _PinnedHTTPConnection(host, ip, port, remaining)
        parts = urlsplit(current)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        try:
            conn.request("GET", path, headers={
                "Host": host,
                "User-Agent": config.FETCH_USER_AGENT,
                "Accept": "text/html,*/*;q=0.5",
                "Accept-Encoding": "identity",
                "Connection": "close",
            })
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                resp.close()
                if not location:
                    return FetchResult(current, resp.status, b"", redirects)
                current = urljoin(current, location)
                redirects.append(current)
                continue
            body = resp.read(max_bytes + 1)[:max_bytes]
            return FetchResult(current, resp.status, body, redirects,
                               resp.getheader("Content-Type", "") or "")
        finally:
            conn.close()
    raise BlockedDestination("too many redirects")


def get_peer_certificate(host: str, timeout: float | None = None) -> tuple[bytes, bool]:
    """Return (DER certificate, chain_verified) for host:443, SSRF-guarded."""
    timeout = timeout or config.FETCH_TIMEOUT
    ip = resolve_public(host, 443)[0]

    def grab(verify: bool) -> bytes:
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, 443), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return tls.getpeercert(binary_form=True)

    try:
        return grab(True), True
    except ssl.SSLError:
        return grab(False), False

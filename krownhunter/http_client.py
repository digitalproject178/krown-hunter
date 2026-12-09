"""A deliberately polite HTTP client.

Design constraints (these are features, not limitations):

* GET requests only — KrownHunter never sends payloads.
* A minimum delay between requests (default 1 second) so scans are gentle
  on the target and stay well inside typical program rate limits.
* An honest ``User-Agent`` that names the tool and carries a contact
  placeholder, so a site operator can identify the traffic and reach out.
* Standard library only. Two transports are supported:
    - the usual ``urllib`` stack (honors ``HTTP(S)_PROXY`` env vars), and
    - a small hand-rolled HTTPS-over-CONNECT transport used when a proxy
      is configured, which is more reliable in sandboxes/CI whose egress
      proxies mangle urllib's requests.
* Transient failures (dropped connections, 502/503/504) are retried once.
"""

from __future__ import annotations

import base64
import os
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

# Identify ourselves honestly. Replace the contact address with your own
# before running scans so site operators can reach you.
USER_AGENT = (
    "KrownHunter/1.0 (open-source security research tool; "
    "+https://github.com/digitalproject178/krown-hunter) "
    "contact: digitalproject178@gmail.com"
)

_RETRY_STATUSES = {502, 503, 504}
_MAX_REDIRECTS = 5


@dataclass
class Response:
    """A minimal HTTP response record used as scan evidence."""

    url: str
    status: int | None  # None when the request failed entirely
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    body: bytes = b""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is not None and self.error is None

    def body_text(self, limit: int = 4000) -> str:
        return self.body[:limit].decode("utf-8", errors="replace")


def _proxy_for_https() -> urllib.parse.ParseResult | None:
    """Return the configured HTTPS proxy URL, if any."""
    raw = (
        os.environ.get("https_proxy")
        or os.environ.get("HTTPS_PROXY")
        or os.environ.get("all_proxy")
        or os.environ.get("ALL_PROXY")
    )
    if not raw:
        return None
    parsed = urllib.parse.urlparse(raw)
    return parsed if parsed.hostname and parsed.port else None


class PoliteClient:
    """GET-only client with a floor on the time between requests."""

    def __init__(self, min_delay: float = 1.0, timeout: float = 20.0) -> None:
        if min_delay < 0:
            raise ValueError("min_delay cannot be negative")
        self.min_delay = min_delay
        self.timeout = timeout
        self._last_request_at: float = 0.0
        self.request_count = 0

    # -- public API -------------------------------------------------------

    def get(self, url: str, timeout: float | None = None) -> Response:
        """Fetch ``url`` with a GET, following redirects, retrying once."""
        timeout = timeout or self.timeout
        current = url
        for _ in range(_MAX_REDIRECTS + 1):
            resp = self._get_once(current, timeout)
            if resp.status in (301, 302, 303, 307, 308) and "location" in resp.headers:
                current = urllib.parse.urljoin(current, resp.headers["location"])
                resp.url = current
                continue
            return resp
        return resp

    # -- internals ----------------------------------------------------------

    def _throttle(self) -> None:
        wait = self.min_delay - (time.monotonic() - self._last_request_at)
        if wait > 0:
            time.sleep(wait)

    def _get_once(self, url: str, timeout: float) -> Response:
        last: Response | None = None
        for attempt in (1, 2):  # one retry for transient failures
            self._throttle()
            try:
                last = self._fetch(url, timeout)
            finally:
                self._last_request_at = time.monotonic()
                self.request_count += 1
            if last.ok and last.status not in _RETRY_STATUSES:
                return last
            if attempt == 1:
                time.sleep(1.0)  # brief pause before the single retry
        assert last is not None
        return last

    def _fetch(self, url: str, timeout: float) -> Response:
        parsed = urllib.parse.urlparse(url)
        proxy = _proxy_for_https() if parsed.scheme == "https" else None
        if proxy is not None:
            try:
                return self._fetch_via_tunnel(url, proxy, timeout)
            except Exception:
                pass  # fall through to urllib — belt and braces
        return self._fetch_via_urllib(url, timeout)

    # -- urllib transport ---------------------------------------------------

    def _fetch_via_urllib(self, url: str, timeout: float) -> Response:
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return self._record(url, resp.status, resp.headers, resp.read())
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read()
            except Exception:
                body = b""
            return self._record(url, exc.code, exc.headers, body)
        except Exception as exc:  # DNS, TLS, timeout, dropped connection, ...
            return Response(url=url, status=None, error=f"{type(exc).__name__}: {exc}")

    # -- CONNECT-tunnel transport (for proxied environments) -----------------

    def _fetch_via_tunnel(
        self, url: str, proxy: urllib.parse.ParseResult, timeout: float
    ) -> Response:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        sock = socket.create_connection((proxy.hostname, proxy.port), timeout=timeout)
        try:
            lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
            if proxy.username:
                creds = (
                    f"{urllib.parse.unquote(proxy.username)}:"
                    f"{urllib.parse.unquote(proxy.password or '')}"
                )
                token = base64.b64encode(creds.encode()).decode()
                lines.append(f"Proxy-Authorization: Basic {token}")
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
            buffer = b""
            while b"\r\n\r\n" not in buffer:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("proxy closed the CONNECT tunnel")
                buffer += chunk
            status_line = buffer.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            if " 200 " not in status_line and not status_line.endswith(" 200"):
                raise ConnectionError(f"proxy refused CONNECT: {status_line}")

            ctx = ssl.create_default_context()
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                request = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: {USER_AGENT}\r\n"
                    "Accept: */*\r\n"
                    "Accept-Encoding: identity\r\n"
                    "Connection: close\r\n\r\n"
                )
                tls.sendall(request.encode())
                raw = b""
                while True:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    raw += chunk
        except Exception as exc:
            return Response(url=url, status=None, error=f"{type(exc).__name__}: {exc}")

        head, _, body = raw.partition(b"\r\n\r\n")
        head_lines = head.decode("latin-1", "replace").split("\r\n")
        try:
            status = int(head_lines[0].split(" ", 2)[1])
        except (IndexError, ValueError):
            return Response(url=url, status=None, error="unparseable HTTP response")
        headers: dict[str, str] = {}
        cookies: list[str] = []
        for line in head_lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key, value = key.strip().lower(), value.strip()
            if key == "set-cookie":
                cookies.append(value)
            else:
                headers[key] = value
        if headers.get("transfer-encoding", "").lower() == "chunked":
            body = _dechunk(body)
        return Response(
            url=url, status=status, headers=headers, set_cookies=cookies, body=body
        )

    # -- shared ---------------------------------------------------------------

    @staticmethod
    def _record(url: str, status: int, headers, body: bytes) -> Response:
        flat: dict[str, str] = {}
        cookies: list[str] = []
        if headers is not None:
            for key, value in headers.items():
                if key.lower() == "set-cookie":
                    cookies.append(value)
                else:
                    flat[key.lower()] = value
        return Response(
            url=url, status=status, headers=flat, set_cookies=cookies, body=body
        )


def _dechunk(data: bytes) -> bytes:
    """Decode an HTTP chunked transfer body."""
    out = bytearray()
    pos = 0
    while pos < len(data):
        end = data.find(b"\r\n", pos)
        if end == -1:
            break
        try:
            size = int(data[pos:end].split(b";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        start = end + 2
        out += data[start : start + size]
        pos = start + size + 2  # skip chunk data + trailing CRLF
    return bytes(out)

"""Passive, non-intrusive checks.

Every check in this module observes what a target already publishes to the
public internet: DNS answers, certificate-transparency logs, TLS handshake
metadata, response headers, cookies set on a normal page load, and a small
set of well-known public files (``robots.txt``, ``security.txt``).

There is deliberately NO exploitation, fuzzing, brute forcing, directory
brute-forcing, or credential testing anywhere in KrownHunter.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .http_client import PoliteClient, Response, USER_AGENT
from .scope import Target

# Severity levels, ordered least → most serious.
SEVERITIES = ["Info", "Low", "Medium", "High", "Critical"]


@dataclass
class Finding:
    """A single observation, with the evidence that backs it."""

    check: str  # which check produced this finding
    title: str
    severity: str  # one of SEVERITIES (rule-based first guess)
    detail: str  # what was observed
    evidence: str = ""  # raw evidence snippet (header, cert field, ...)
    remediation: str = ""  # how the asset owner can fix it


@dataclass
class ScanResult:
    target: Target
    started_at: datetime
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # non-finding observations
    subdomains: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def check_dns(result: ScanResult) -> None:
    """Resolve the target host and record the addresses it publishes."""
    host = result.target.host
    try:
        infos = socket.getaddrinfo(host, None)
        addrs = sorted({info[4][0] for info in infos})
        result.notes.append(f"DNS: {host} resolves to {', '.join(addrs)}")
    except Exception as exc:
        result.findings.append(
            Finding(
                check="dns",
                title="Hostname does not resolve via DNS",
                severity="Info",
                detail=f"DNS resolution for {host} failed: {exc}",
                remediation="If the asset is meant to be public, fix its DNS records.",
            )
        )


# --------------------------------------------------------------------------
# Certificate transparency (public data from crt.sh)
# --------------------------------------------------------------------------

def check_certificate_transparency(result: ScanResult, client: PoliteClient) -> None:
    """Enumerate subdomains of the target host from crt.sh logs.

    The query is deliberately scoped to subdomains *of the target host*
    (``%.<host>``) so the scan never wanders onto unrelated assets that
    merely share a parent domain.
    """
    host = result.target.host
    query = urllib.parse.quote(f"%.{host}")
    url = f"https://crt.sh/?q={query}&output=json"
    resp = client.get(url, timeout=45.0)  # crt.sh can be slow
    if not resp.ok or resp.status != 200:
        result.notes.append(
            f"Certificate transparency: crt.sh lookup unavailable "
            f"(status={resp.status}, error={resp.error}); skipped."
        )
        return
    try:
        rows = json.loads(resp.body_text(limit=2_000_000))
    except (ValueError, TypeError):
        result.notes.append("Certificate transparency: crt.sh returned non-JSON; skipped.")
        return

    names: set[str] = set()
    for row in rows:
        for field_name in ("name_value", "common_name"):
            value = row.get(field_name) or ""
            for name in value.splitlines():
                name = name.strip().lower().lstrip("*.")
                if name and (name == host or name.endswith("." + host)):
                    names.add(name)
    result.subdomains = sorted(names)
    if result.subdomains:
        result.notes.append(
            f"Certificate transparency: {len(result.subdomains)} subdomain(s) of "
            f"{host} appear in public CT logs: {', '.join(result.subdomains[:20])}"
            + (" …" if len(result.subdomains) > 20 else "")
        )
    else:
        result.notes.append(
            f"Certificate transparency: no subdomains of {host} found in CT logs."
        )


# --------------------------------------------------------------------------
# TLS / certificate
# --------------------------------------------------------------------------

def _proxy_connect_socket(host: str, port: int, timeout: float) -> socket.socket | None:
    """Open a TCP tunnel to ``host:port`` through the env-configured proxy.

    Needed in sandboxes/CI where direct outbound TCP is intercepted but an
    HTTP(S) egress proxy is provided via environment variables.
    """
    proxy = (
        os.environ.get("https_proxy")
        or os.environ.get("HTTPS_PROXY")
        or os.environ.get("http_proxy")
        or os.environ.get("HTTP_PROXY")
    )
    if not proxy:
        return None
    parsed = urllib.parse.urlparse(proxy)
    if not parsed.hostname or not parsed.port:
        return None
    sock = socket.create_connection((parsed.hostname, parsed.port), timeout=timeout)
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
    if parsed.username:
        creds = f"{urllib.parse.unquote(parsed.username)}:{urllib.parse.unquote(parsed.password or '')}"
        token = base64.b64encode(creds.encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            return None
        buffer += chunk
    status_line = buffer.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if " 200 " not in status_line and not status_line.endswith(" 200"):
        sock.close()
        return None
    return sock


def _get_certificate(host: str, timeout: float = 10.0) -> dict | None:
    """Fetch the peer certificate dict for ``host`` (direct, then via proxy)."""
    ctx = ssl.create_default_context()
    # 1) Direct connection — the normal case on a researcher's machine.
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return {"cert": tls.getpeercert(), "protocol": tls.version()}
    except Exception:
        pass
    # 2) Through the configured egress proxy (CONNECT tunnel).
    try:
        raw = _proxy_connect_socket(host, 443, timeout)
        if raw is None:
            return None
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            return {"cert": tls.getpeercert(), "protocol": tls.version()}
    except Exception:
        return None


def check_tls(result: ScanResult) -> None:
    """Inspect the TLS handshake and certificate for the target host."""
    host = result.target.host
    info = _get_certificate(host)
    if info is None:
        result.notes.append(
            "TLS: could not complete a TLS handshake to inspect the "
            "certificate (network path may require a proxy); skipped."
        )
        return

    cert = info["cert"] or {}
    protocol = info["protocol"] or "unknown"
    result.notes.append(f"TLS: negotiated protocol {protocol} for {host}")

    if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        result.findings.append(
            Finding(
                check="tls",
                title=f"Deprecated TLS protocol negotiated ({protocol})",
                severity="Medium",
                detail=f"The server negotiated {protocol}, which is deprecated "
                "and has known weaknesses.",
                evidence=f"Negotiated protocol: {protocol}",
                remediation="Disable TLS versions below 1.2 (prefer 1.3).",
            )
        )

    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_left = (expiry - datetime.now(timezone.utc)).days
            issuer = ", ".join(
                f"{k}={v}" for part in cert.get("issuer", ()) for k, v in part
            )
            result.notes.append(
                f"TLS: certificate issued by {issuer or 'unknown issuer'}, "
                f"expires {not_after} ({days_left} day(s) left)."
            )
            if days_left < 0:
                result.findings.append(
                    Finding(
                        check="tls",
                        title="TLS certificate is expired",
                        severity="High",
                        detail=f"The certificate for {host} expired on {not_after}.",
                        evidence=f"notAfter: {not_after}",
                        remediation="Renew and redeploy the certificate immediately.",
                    )
                )
            elif days_left <= 30:
                result.findings.append(
                    Finding(
                        check="tls",
                        title="TLS certificate expires within 30 days",
                        severity="Medium",
                        detail=f"The certificate for {host} expires on {not_after} "
                        f"({days_left} day(s) left).",
                        evidence=f"notAfter: {not_after}",
                        remediation="Renew the certificate or enable auto-renewal.",
                    )
                )
        except ValueError:
            result.notes.append(f"TLS: certificate notAfter value: {not_after}")


# --------------------------------------------------------------------------
# HTTP security headers + tech fingerprint
# --------------------------------------------------------------------------

# header -> (title, severity, remediation)
_HEADER_RULES: dict[str, tuple[str, str, str]] = {
    "content-security-policy": (
        "Missing Content-Security-Policy header",
        "Low",
        "Add a Content-Security-Policy header to restrict where resources "
        "can be loaded from and reduce XSS impact.",
    ),
    "strict-transport-security": (
        "Missing Strict-Transport-Security (HSTS) header",
        "Low",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
        "so browsers always use HTTPS for this host.",
    ),
    "x-frame-options": (
        "Missing X-Frame-Options / frame-ancestors clickjacking protection",
        "Low",
        "Add 'X-Frame-Options: DENY' (or SAMEORIGIN), or a CSP "
        "frame-ancestors directive, to prevent clickjacking.",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options header",
        "Low",
        "Add 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing.",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy header",
        "Info",
        "Add a Referrer-Policy (e.g. 'strict-origin-when-cross-origin') to "
        "control how much URL information leaks to other sites.",
    ),
    "permissions-policy": (
        "Missing Permissions-Policy header",
        "Info",
        "Add a Permissions-Policy header to disable browser features the "
        "site does not need (camera, microphone, geolocation, ...).",
    ),
}


def check_headers_and_fingerprint(result: ScanResult, home: Response) -> None:
    """Audit the security headers on the target's home page response."""
    if not home.ok:
        result.findings.append(
            Finding(
                check="headers",
                title="Home page could not be fetched",
                severity="Info",
                detail=f"GET {result.target.base_url}/ failed: {home.error}",
                remediation="",
            )
        )
        return

    headers = home.headers
    result.notes.append(
        f"HTTP: GET {result.target.base_url}/ returned status {home.status}."
    )

    for header, (title, severity, remediation) in _HEADER_RULES.items():
        # frame-ancestors inside a CSP also satisfies the framing rule.
        if header == "x-frame-options" and "frame-ancestors" in headers.get(
            "content-security-policy", ""
        ):
            continue
        if header not in headers:
            result.findings.append(
                Finding(
                    check="headers",
                    title=title,
                    severity=severity,
                    detail=f"The response to GET / did not include a "
                    f"'{header}' header.",
                    evidence=f"Response headers seen: {sorted(headers) or 'none'}",
                    remediation=remediation,
                )
            )

    # Fingerprinting: version banners help attackers target known CVEs.
    for header in ("server", "x-powered-by"):
        value = headers.get(header)
        if value:
            result.technologies.append(f"{header}: {value}")
            if any(ch.isdigit() for ch in value):
                result.findings.append(
                    Finding(
                        check="fingerprint",
                        title=f"Version information disclosed in '{header}' header",
                        severity="Info",
                        detail=f"The '{header}' header reveals software version "
                        f"details ({value!r}), which helps attackers match the "
                        "site against known vulnerabilities.",
                        evidence=f"{header}: {value}",
                        remediation=f"Remove version details from the '{header}' "
                        "header or suppress the header entirely.",
                    )
                )


# --------------------------------------------------------------------------
# Cookie flags
# --------------------------------------------------------------------------

def check_cookies(result: ScanResult, home: Response) -> None:
    """Inspect Set-Cookie flags on the home page response."""
    if not home.set_cookies:
        result.notes.append("Cookies: the home page set no cookies.")
        return
    for raw in home.set_cookies:
        name = raw.split("=", 1)[0].strip() or "(unnamed)"
        lowered = raw.lower()
        missing = []
        if "secure" not in lowered:
            missing.append("Secure")
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if missing:
            result.findings.append(
                Finding(
                    check="cookies",
                    title=f"Cookie '{name}' missing flag(s): {', '.join(missing)}",
                    severity="Low",
                    detail=(
                        "Missing Secure allows the cookie over plain HTTP; "
                        "missing HttpOnly lets scripts read it (XSS impact); "
                        "missing SameSite weakens CSRF protection. "
                        f"This cookie is missing: {', '.join(missing)}."
                    ),
                    evidence=f"Set-Cookie: {raw}",
                    remediation="Set the Secure, HttpOnly, and SameSite=Lax "
                    "(or Strict) attributes on cookies, especially session cookies.",
                )
            )
        else:
            result.notes.append(f"Cookies: '{name}' sets Secure, HttpOnly and SameSite.")


# --------------------------------------------------------------------------
# Well-known public files (GET only)
# --------------------------------------------------------------------------

_WELL_KNOWN_PATHS = ["/robots.txt", "/.well-known/security.txt", "/security.txt"]
_SENSITIVE_ROBOTS_TOKENS = ("/admin", "/api", "/backup", "/config", "/private", "/internal")


def check_well_known_files(result: ScanResult, client: PoliteClient) -> None:
    """Fetch robots.txt and security.txt — public files meant to be read."""
    base = result.target.base_url
    seen_security_txt = False
    for path in _WELL_KNOWN_PATHS:
        resp = client.get(base + path)
        if path == "/robots.txt":
            if resp.ok and resp.status == 200:
                text = resp.body_text()
                result.notes.append(
                    "robots.txt: present (first lines): "
                    + " | ".join(text.splitlines()[:5])
                )
                for line in text.splitlines():
                    low = line.lower()
                    if low.startswith("disallow:") and any(
                        token in low for token in _SENSITIVE_ROBOTS_TOKENS
                    ):
                        result.findings.append(
                            Finding(
                                check="well-known",
                                title="robots.txt discloses a sensitive path",
                                severity="Low",
                                detail="robots.txt is public; listing sensitive "
                                "paths in it advertises them to attackers. "
                                "Note: robots.txt is not an access control.",
                                evidence=line.strip(),
                                remediation="Remove sensitive paths from robots.txt "
                                "and protect them with real authentication instead.",
                            )
                        )
                        break
            else:
                result.notes.append(f"robots.txt: not present (status={resp.status}).")
        else:  # security.txt (either location counts)
            if resp.ok and resp.status == 200 and not seen_security_txt:
                seen_security_txt = True
                result.notes.append(
                    f"security.txt: present at {path} — good practice (RFC 9116)."
                )
    if not seen_security_txt:
        result.findings.append(
            Finding(
                check="well-known",
                title="No security.txt published",
                severity="Info",
                detail="No /.well-known/security.txt (or /security.txt) was "
                "found, so security researchers have no published contact "
                "for responsible disclosure.",
                evidence="GET /.well-known/security.txt and /security.txt did not return 200.",
                remediation="Publish a security.txt per RFC 9116 with a "
                "security contact address.",
            )
        )


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def run_all_checks(target: Target, client: PoliteClient) -> ScanResult:
    """Run every passive check against ``target`` and collect the results."""
    result = ScanResult(target=target, started_at=datetime.now(timezone.utc))
    check_dns(result)
    check_certificate_transparency(result, client)
    check_tls(result)
    home = client.get(target.base_url + "/")
    check_headers_and_fingerprint(result, home)
    check_cookies(result, home)
    check_well_known_files(result, client)
    # Highest severity first, then by check name, for a stable report order.
    result.findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.check, f.title))
    return result

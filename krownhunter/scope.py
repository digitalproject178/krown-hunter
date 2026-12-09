"""Scope allowlist handling — the safety core of KrownHunter.

KrownHunter will only scan hosts that appear in a plain-text scope file
(one domain per line, ``#`` comments allowed). A target is in scope when it
is exactly a listed domain or a subdomain of one. Anything else is refused
before a single packet is sent.

The scope file is the operator's attestation that they are authorized to
test those assets — their own systems, or assets listed as in-scope by a
bug bounty program they participate in.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

# A conservative hostname pattern: labels of letters/digits/hyphens + dots.
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class OutOfScopeError(Exception):
    """Raised when a target is not present in the scope allowlist."""


@dataclass(frozen=True)
class Target:
    """A normalized scan target."""

    host: str
    base_url: str  # e.g. https://example.com (no trailing slash)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.base_url


def normalize_target(raw: str) -> Target:
    """Turn user input (bare domain or URL) into a :class:`Target`.

    Accepts ``example.com``, ``https://example.com/path`` and similar.
    Raises ``ValueError`` for anything that is not a plain hostname.
    """
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")

    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower()
        scheme = parsed.scheme.lower() or "https"
    else:
        host = raw.split("/")[0].split(":")[0].lower()
        scheme = "https"

    host = host.rstrip(".")
    if not _HOST_RE.match(host):
        raise ValueError(f"{raw!r} does not look like a valid hostname")
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {scheme!r}")
    return Target(host=host, base_url=f"{scheme}://{host}")


def load_scope(path: str) -> list[str]:
    """Load the allowlist from ``path``; returns a list of bare domains."""
    entries: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Be forgiving: allow URLs in the scope file too.
            entries.append(normalize_target(line).host)
    if not entries:
        raise ValueError(f"scope file {path!r} contains no domains")
    return entries


def assert_in_scope(target: Target, scope_entries: list[str]) -> str:
    """Return the scope entry that authorizes ``target``.

    Raises :class:`OutOfScopeError` if no entry covers the target host.
    A target is covered when it equals an entry or is a subdomain of one.
    """
    for entry in scope_entries:
        if target.host == entry or target.host.endswith("." + entry):
            return entry
    raise OutOfScopeError(
        f"target host {target.host!r} is NOT in the scope allowlist "
        f"({', '.join(scope_entries)}). KrownHunter refuses to scan "
        "out-of-scope targets. If you are authorized to test this asset, "
        "add its domain to your scope file first."
    )

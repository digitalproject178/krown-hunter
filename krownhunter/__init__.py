"""KrownHunter — an AI-assisted, scope-locked, passive bug bounty research tool.

KrownHunter only runs non-intrusive, passive checks (DNS, certificate
transparency, TLS, HTTP security headers, cookie flags, and a small set of
well-known public files). It refuses to touch any target that is not listed
in the operator's ``scope.txt`` allowlist.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]

"""Severity triage for findings.

Rule-based triage is the default and always runs: every check assigns a
conservative base severity plus a plain-language rationale. Most passive
findings are *hardening* issues, and KrownHunter says so honestly — header
gaps are real but they are not the same as an exploitable vulnerability.

Optional AI triage: if ``ANTHROPIC_API_KEY`` or ``OPENAI_API_KEY`` is set
in the environment (and ``--ai`` is passed), findings are sent to the model
for a second opinion on severity and a short executive summary. Keys are
read from the environment only — never hardcode a key in this file.
"""

from __future__ import annotations

import json
import os
import urllib.request

from .checks import SEVERITIES, Finding

# Plain-language rationale per check family, used in reports.
RATIONALE: dict[str, str] = {
    "headers": "Missing hardening headers rarely qualify for a bounty on "
    "their own, but they are standard, cheap to fix, and frequently "
    "accepted as informational/low findings.",
    "cookies": "Cookie flag gaps matter most on session cookies: they widen "
    "the impact of other bugs (XSS, network interception, CSRF).",
    "tls": "TLS weaknesses directly affect the confidentiality and "
    "integrity of traffic and are taken seriously by most programs.",
    "fingerprint": "Version disclosure is reconnaissance help for an "
    "attacker; informational on its own.",
    "well-known": "Disclosure-hygiene issues: they shape how easily real "
    "bugs get reported and found.",
    "dns": "Basic reachability/DNS hygiene.",
}


def rule_based_triage(findings: list[Finding]) -> dict[str, int]:
    """Return a severity histogram after rule-based sanity adjustments."""
    counts: dict[str, int] = {sev: 0 for sev in SEVERITIES}
    for finding in findings:
        if finding.severity not in counts:
            finding.severity = "Info"
        counts[finding.severity] += 1
    return counts


def _findings_payload(findings: list[Finding]) -> str:
    return json.dumps(
        [
            {
                "check": f.check,
                "title": f.title,
                "rule_severity": f.severity,
                "detail": f.detail,
                "evidence": f.evidence[:500],
            }
            for f in findings
        ],
        indent=2,
    )


_AI_PROMPT = (
    "You are triaging passive web security findings for a bug bounty "
    "report. Be conservative and honest: missing hardening headers are "
    "usually informational/low. Given the JSON findings, reply with a "
    "short executive summary (3-5 sentences) and then, per finding title, "
    "a suggested severity (Info/Low/Medium/High/Critical) with a one-line "
    "justification. Do not invent findings or evidence.\n\nFindings:\n"
)


def ai_triage(findings: list[Finding]) -> str | None:
    """Ask an LLM for a second-opinion triage, if a key is configured.

    Returns the model's text, or ``None`` when no key is set or the call
    fails (callers fall back to rule-based triage without drama).
    """
    prompt = _AI_PROMPT + _findings_payload(findings)
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY")
    openai_key = os.environ.get("OPENAI_API_KEY")
    try:
        if anthropic_key:
            model = os.environ.get("KROWNHUNTER_AI_MODEL", "claude-sonnet-4-5")
            body = json.dumps(
                {
                    "model": model,
                    "max_tokens": 1200,
                    "messages": [{"role": "user", "content": prompt}],
                }
            ).encode()
            req = urllib.request.Request(
                "https://api.anthropic.com/v1/messages",
                data=body,
                method="POST",
                headers={
                    "content-type": "application/json",
                    "x-api-key": anthropic_key,
                    "anthropic-version": "2023-06-01",
                },
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read())
            return "".join(
                block.get("text", "")
                for block in data.get("content", [])
                if block.get("type") == "text"
            ).strip() or None
        if openai_key:
            model = os.environ.get("KROWNHUNTER_AI_MODEL", "gpt-4o-mini")
            body = json.dumps(
                {
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 1200,
                }
            ).encode()
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=body,
                method="POST",
                headers={
                    "content-type": "application/json",
                    "authorization": f"Bearer {openai_key}",
                },
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read())
            return data["choices"][0]["message"]["content"].strip() or None
    except Exception:
        return None
    return None

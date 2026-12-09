"""KrownHunter command-line interface.

Usage:
    python -m krownhunter <target> [--scope scope.txt] [--out reports]
                            [--delay 1.0] [--ai]

The target may be a bare domain or a URL. It MUST be covered by the scope
allowlist or the scan is refused before any traffic is sent.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone

from .checks import run_all_checks
from .http_client import PoliteClient
from .report import render_report
from .scope import OutOfScopeError, assert_in_scope, load_scope, normalize_target
from .triage import ai_triage, rule_based_triage

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_OUT_OF_SCOPE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="krownhunter",
        description="Scope-locked, passive, AI-assisted bug bounty research tool.",
    )
    parser.add_argument("target", help="domain or URL to scan (must be in scope)")
    parser.add_argument(
        "--scope",
        default="scope.txt",
        help="path to the scope allowlist file (default: scope.txt)",
    )
    parser.add_argument(
        "--out",
        default="reports",
        help="directory for Markdown reports (default: reports/)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="minimum seconds between HTTP requests (default: 1.0)",
    )
    parser.add_argument(
        "--ai",
        action="store_true",
        help="also run AI triage (needs ANTHROPIC_API_KEY or OPENAI_API_KEY)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # --- Normalize the target -------------------------------------------
    try:
        target = normalize_target(args.target)
    except ValueError as exc:
        print(f"[!] Invalid target: {exc}", file=sys.stderr)
        return EXIT_ERROR

    # --- Load scope and enforce it BEFORE any network traffic ------------
    try:
        scope_entries = load_scope(args.scope)
    except (OSError, ValueError) as exc:
        print(f"[!] Could not load scope file: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        matched = assert_in_scope(target, scope_entries)
    except OutOfScopeError as exc:
        print("=" * 72, file=sys.stderr)
        print("⛔  OUT OF SCOPE — SCAN REFUSED", file=sys.stderr)
        print("=" * 72, file=sys.stderr)
        print(str(exc), file=sys.stderr)
        return EXIT_OUT_OF_SCOPE

    print(f"[+] Target {target.base_url} is in scope (matched: {matched}).")
    print("[+] Running passive checks only. See RULES.md for the rules of engagement.")

    # --- Run the checks ---------------------------------------------------
    client = PoliteClient(min_delay=max(args.delay, 0.0))
    result = run_all_checks(target, client)
    counts = rule_based_triage(result.findings)

    # --- Optional AI triage ----------------------------------------------
    ai_text = None
    if args.ai:
        if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("OPENAI_API_KEY"):
            print("[+] AI triage requested; asking the model for a second opinion…")
            ai_text = ai_triage(result.findings)
            if ai_text is None:
                print("[!] AI triage call failed; continuing with rule-based triage.")
        else:
            print(
                "[!] --ai passed but neither ANTHROPIC_API_KEY nor "
                "OPENAI_API_KEY is set; using rule-based triage only."
            )

    # --- Write the report ---------------------------------------------------
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    report_path = os.path.join(args.out, f"{target.host}-{stamp}.md")
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(render_report(result, counts, ai_text))

    print(
        f"[+] Done: {len(result.findings)} finding(s) "
        f"({counts['High']} High, {counts['Medium']} Medium, "
        f"{counts['Low']} Low, {counts['Info']} Info) "
        f"across {client.request_count} polite request(s)."
    )
    print(f"[+] Report written to {report_path}")
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

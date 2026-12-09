# Rules of Engagement

KrownHunter is a research tool for **authorized** security testing only.
By running it, you agree to all of the following.

## 1. Scope is law

- Only scan assets listed in your `scope.txt`. The tool enforces this, but
  the responsibility for what goes *into* the scope file is yours.
- A domain belongs in your scope file only if:
  - you own it, or
  - it is explicitly listed as **in scope** by a bug bounty / vulnerability
    disclosure program you are participating in, and that program's rules
    permit the kind of checking this tool performs.
- Never add a whole parent domain just to reach one host you are allowed to
  test — list the specific host instead.

## 2. Follow each program's rules

- Bug bounty programs differ. Some **forbid automated scanning entirely**;
  others restrict request rates, testing windows, or specific asset types.
  Read the program's rules of engagement before every scan and obey the
  strictest applicable rule.
- If a program forbids automation, do not run this tool against its assets.
  The checks here are passive, but "passive" is not a loophole — the
  program's word governs.
- Respect rate limits. KrownHunter's built-in minimum delay (1s) is a
  floor, not a target: slow down further if a program asks for it.

## 3. Non-intrusive means non-intrusive

- KrownHunter performs passive observation only: DNS, certificate
  transparency logs, TLS metadata, response headers, cookie flags, and
  well-known public files (`robots.txt`, `security.txt`).
- Do **not** modify this tool to add exploitation, fuzzing, brute forcing,
  credential testing, or payload delivery and still call it KrownHunter.
  Those techniques are out of scope for this project and, without explicit
  written authorization, may be illegal.

## 4. Responsible disclosure only

- Report findings privately to the asset owner or through the program you
  found them under. Never disclose publicly before the owner has had a
  reasonable chance to fix the issue, and follow the program's disclosure
  policy where one exists.
- Verify every finding by hand before submitting. Automated output is a
  first guess; a sloppy report wastes the triage team's time and your
  reputation.
- If you stumble onto data that is not yours (someone else's personal data,
  credentials, internal systems), stop, do not dig further, and report it
  immediately through the proper channel.

## 5. Be a good citizen of the internet

- The tool identifies itself with an honest `User-Agent` including a
  contact placeholder — replace it with a real contact address before
  scanning, so operators can reach you.
- One polite scan is research. Repeated hammering is abuse. Don't.

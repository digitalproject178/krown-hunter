# 👑 KrownHunter

**A free, open-source, AI-assisted bug bounty research tool — scope-locked and passive by design.**

KrownHunter helps security researchers do the boring first hour of bug
bounty recon properly: it checks what a target already publishes to the
public internet, triages what it finds, and drafts program-ready reports —
while **refusing to touch anything you haven't explicitly put in scope**.

> ⚠️ **Authorized testing only.** Read [RULES.md](RULES.md) before you scan
> anything. Some bug bounty programs forbid automated scanning entirely —
> their rules override this tool's design.

## Why KrownHunter?

Most "AI bug hunter" tools will happily point themselves at anything.
KrownHunter is built around the opposite idea:

- 🔒 **Scope allowlist, enforced.** Targets must be listed in `scope.txt`
  (your own assets, or a program's in-scope assets). Anything else is
  refused loudly, before a single packet is sent.
- 🕊️ **Passive + non-intrusive checks only.** No exploitation, no fuzzing,
  no brute forcing, no credential attacks — ever. See the check list below.
- 🤖 **AI triage when you want it.** With an API key set, findings get an
  LLM second opinion; without one, the built-in rule-based triage still
  produces a complete report.
- 📝 **Submission-ready drafts.** Every finding comes with a report draft in
  the format programs expect: Summary / Steps to Reproduce / Impact.
- 🐍 **Zero dependencies.** Pure Python 3 standard library. Clone and run.

## Checks performed (all passive)

| Check | What it does |
|---|---|
| DNS | Resolves the target host and records published addresses |
| Certificate transparency | Enumerates subdomains *of the target host* from public crt.sh logs |
| TLS | Handshake + certificate inspection (protocol version, expiry) |
| Security headers | Audits CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Cookie flags | Checks `Secure` / `HttpOnly` / `SameSite` on cookies set by the home page |
| Well-known files | GETs `robots.txt`, `/.well-known/security.txt`, `/security.txt` (flags sensitive paths leaked via robots.txt; notes a missing security.txt) |
| Fingerprinting | Flags version disclosure in `Server` / `X-Powered-By` headers |

Requests are GET-only, rate-limited (minimum 1s apart by default), and carry
an honest `User-Agent` identifying the tool — set your own contact in
`krownhunter/http_client.py` before scanning.

## Quick start

```bash
git clone https://github.com/digitalproject178/krown-hunter.git
cd krown-hunter

# 1. Put ONLY assets you are authorized to test in scope.txt
$EDITOR scope.txt

# 2. Run a scan (no install, no dependencies)
python -m krownhunter bookaura.pythonanywhere.com
# …or equivalently:
python krownhunter.py bookaura.pythonanywhere.com

# 3. Read the report
ls reports/
```

Optional install (adds a `krownhunter` command):

```bash
pip install -e .
krownhunter example.com --scope scope.txt --out reports --delay 1.0
```

### AI triage (optional)

```bash
export ANTHROPIC_API_KEY=sk-...        # or OPENAI_API_KEY
python -m krownhunter example.com --ai
```

Keys are read from the environment only — never hardcode one. Without a
key (or without `--ai`), KrownHunter runs fully on rule-based triage.

## Out-of-scope targets are refused

```text
$ python -m krownhunter example.org
========================================================================
⛔  OUT OF SCOPE — SCAN REFUSED
========================================================================
target host 'example.org' is NOT in the scope allowlist
(bookaura.pythonanywhere.com). KrownHunter refuses to scan
out-of-scope targets. If you are authorized to test this asset,
add its domain to your scope file first.
```

(Real captured output: see `examples/out-of-scope-refusal.txt`.)

## Example output

A real scan of the author's own site lives in
[`examples/bookaura-scan-report.md`](examples/bookaura-scan-report.md) —
headers audit, cookie flags, TLS details, well-known files, and
submission-ready drafts for every finding.

## Project layout

```
krownhunter/
├── cli.py          # command-line interface
├── scope.py        # the allowlist + enforcement (the safety core)
├── http_client.py  # polite GET-only client (rate limit, honest UA)
├── checks.py       # all passive checks
├── triage.py       # rule-based triage + optional AI second opinion
└── report.py       # Markdown report + submission drafts
scope.txt           # YOUR allowlist — the only targets the tool will touch
RULES.md            # rules of engagement (binding)
examples/           # real captured output
```

## Roadmap (v2 ideas)

- Multiple targets per run from the scope file
- Screenshot/evidence capture for header findings
- Diff mode: re-scan and show what changed since last time
- More passive checks (SPF/DMARC, CORS *observation* on own assets)

## License

MIT — see [LICENSE](LICENSE). The license covers the code, not other
people's systems: you are responsible for having authorization for every
target in your scope file.

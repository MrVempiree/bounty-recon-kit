# bounty-recon-kit

[![CI](https://github.com/MrVempiree/bounty-recon-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/MrVempiree/bounty-recon-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

By [Lavish Gangwar](https://mrvempiree.github.io/portfolio/lavish-gangwar.html) ([@MrVempiree](https://github.com/MrVempiree)), Cybersecurity Researcher.

**Bug-bounty recon pipeline — subdomains, live hosts, tech detection and redirect-param discovery in one CLI.**

## What it does

One command, one authorized target domain. `bounty-recon-kit` runs the
first 20 minutes of a bug-bounty hunt for you:

1. **Subdomain enumeration** — resolves `<word>.<target>` from a wordlist
   (built-in small list, or your own with `--wordlist`) using stdlib DNS.
2. **Live-host probing** — fetches each resolved host, records HTTP status,
   page title and the full redirect chain.
3. **Tech detection** — fingerprints `Server` / `X-Powered-By` headers,
   `<meta name="generator">`, and JS library hints (jQuery, React, Vue…).
4. **Redirect-param discovery** — scans same-domain links and forms for
   `next`, `redirect`, `returnUrl`, `callback` and similar parameters —
   the classic open-redirect surface.
5. **Prioritized output** — ranks the targets: live hosts with a login
   surface and redirect parameters first, so you know where to look first.

## Why

Recon is where most bounty hunts are won or lost, and it is also the most
repetitive part. This tool turns "open the target, guess subdomains, click
around, note the login pages" into a single repeatable command whose output
is a ranked list you can work through top to bottom.

## Install

Python 3.11+ required. No third-party dependencies — stdlib only.

```bash
git clone https://github.com/MrVempiree/bounty-recon-kit.git
cd bounty-recon-kit
python3 -m bounty_recon_kit example.com
```

Or install it as a command:

```bash
pip install .
bounty-recon-kit example.com
```

## Usage

```bash
# Basic run against a target in scope
python3 -m bounty_recon_kit example.com

# Your own wordlist, slower rate, JSON output for later triage
python3 -m bounty_recon_kit example.com --wordlist words.txt --delay 0.5 --json recon.json

# See all options
python3 -m bounty_recon_kit --help
```

Exit codes: `0` = done, `2` = error (bad domain, unreadable wordlist,
unwritable JSON file).

### Example output

Real output from a run against a local test fixture (a tiny HTTP server
standing in for `example.test`; the `127.0.0.1:<port>` final URL is the
fixture's ephemeral port — against a real target it shows the real URL):

```text
Target: example.test
Subdomains resolved: 4
Live hosts: 4

Ranked targets (live hosts with login surfaces and redirect params first):

  [1] https://login.example.test/  (score 19)
      status: 200  title: Sign in - Example
      final URL: http://127.0.0.1:39667/
      tech: Server: nginx/1.24, X-Powered-By: PHP/8.2
      redirect params: next
      login surface: yes

  [2] https://app.example.test/  (score 17)
      status: 200  title: Example Home
      final URL: http://127.0.0.1:39667/
      tech: Server: nginx/1.24, X-Powered-By: PHP/8.2, Generator: WordPress 6.4, jQuery
      redirect params: next, returnUrl

  [3] https://www.example.test/  (score 17)
      status: 200  title: Example Home
      final URL: http://127.0.0.1:39667/
      tech: Server: nginx/1.24, X-Powered-By: PHP/8.2, Generator: WordPress 6.4, jQuery
      redirect params: next, returnUrl

  [4] https://api.example.test/  (score 11)
      status: 200  title: Plain
      final URL: http://127.0.0.1:39667/
      tech: Server: nginx/1.24, X-Powered-By: PHP/8.2
```

With `--json recon.json` you also get the full ranked report as JSON:

```json
{
  "url": "https://login.example.test/",
  "final_url": "http://127.0.0.1:39667/",
  "status": 200,
  "error": null,
  "redirect_chain": [],
  "title": "Sign in - Example",
  "tech": [
    "Server: nginx/1.24",
    "X-Powered-By: PHP/8.2"
  ],
  "redirect_params": [
    "next"
  ],
  "login_surface": true,
  "score": 19,
  "host": "login.example.test",
  "ip": "127.0.0.1"
}
```

### How ranking works

| Signal | Points |
| --- | --- |
| Host is live (HTTP response) | +10 |
| Login surface (password field, or login hint in URL/title) | +5 |
| Each redirect parameter found | +3 (max +9) |
| Tech fingerprint found | +1 |

Ties break alphabetically by URL, so output is stable run to run.

## How it differs from my other recon tools

- **nightcrawl** is a recon *checklist planner* — it plans the recon, it does
  not execute it. `bounty-recon-kit` actually runs the pipeline.
- **crimson-recon** is an *offline* review of nmap evidence you already
  collected. `bounty-recon-kit` goes out and collects live evidence itself.
- **fang-bounty** is an *offline* workflow toolkit (scope checks, dedupe,
  CVSS scoring, report drafts). `bounty-recon-kit` is the live execution
  step that happens before any of that.

In short: nightcrawl plans, crimson-recon reviews, fang-bounty organizes —
**bounty-recon-kit executes, live, against the target.**

## Scope and limitations

- **Authorized targets only.** Run this only against domains you own or
  have explicit permission to test (a bug-bounty program scope, a VDP, or
  written authorization). Recon without authorization can get you banned
  from a program or worse.
- **One domain per run.** The tool refuses to probe anything outside the
  target domain — out-of-scope URLs raise an error and are never fetched.
- **Read-only.** It only sends GET requests. No exploitation, no form
  submission, no parameter fuzzing, no mass scanning.
- **Low rate by design.** Default delay is 0.2 s between requests
  (`--delay` to go slower). Do not hammer targets.
- **Wordlist DNS only.** Subdomain discovery is wordlist-based resolution —
  it will not find subdomains that are not in your wordlist. Use a bigger
  wordlist for deeper coverage.
- **HTTP(S) only, root path only.** Probing fetches `/` on each host (https
  first, then http). It does not crawl the whole site.
- **Fingerprints are hints, not proof.** A `Server` header or a generator
  meta tag can be spoofed or stale — verify before reporting anything.

## Tests

Tests run fully offline (stdlib `unittest`, no pytest needed): DNS is
monkeypatched and HTTP goes to a local in-process fixture server with a
login page and redirect-parameter links.

```bash
python3 -m unittest discover -s tests -v
```

```text
Ran 11 tests in 0.960s

OK
```

## Keywords

Bug bounty recon, subdomain enumeration, attack surface discovery, live
host probing, tech detection, redirect parameter discovery, open redirect
surface, AppSec tooling, web pentesting, Python security CLI, bug bounty
automation, reconnaissance pipeline.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.

## Author

Author: [Lavish Gangwar](https://mrvempiree.github.io/portfolio/lavish-gangwar.html) — Cybersecurity Researcher, also known as Mr Vempire ([@MrVempiree on GitHub](https://github.com/MrVempiree)). Portfolio: [mrvempiree.github.io/portfolio](https://mrvempiree.github.io/portfolio/).

# reconx

**Fast, staged web reconnaissance for authorised bug-bounty and red-team work.**

One command takes a domain or a HackerOne/Bugcrowd scope export through passive
and active subdomain discovery, live-host probing, URL and JavaScript analysis,
a security-posture audit, and a written report.

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-linux-lightgrey)
[![CI](https://github.com/sudosheggs/recon-x/actions/workflows/ci.yml/badge.svg)](https://github.com/sudosheggs/recon-x/actions/workflows/ci.yml)

**[Demo page](https://sudosheggs.github.io/recon-x/)** — recorded run, feature tour.

> **Authorised testing only.** `reconx` sends real DNS queries and HTTP
> requests, including brute force and exposure probes. Use it only against
> assets you own or have explicit permission to test, and respect each
> program's rules. See [SECURITY.md](SECURITY.md).

> **Official repository.** `github.com/sudosheggs/recon-x` is the only upstream
> maintained by the author. Forks and copies published elsewhere are not
> reviewed by me — get releases from this repository or the
> [releases page](https://github.com/sudosheggs/recon-x/releases).

---

## Demo

Recorded run against `example.com` (22,251 passive names → 2 live hosts → audit → report):

![reconx run against example.com](docs/demo.svg)

```console
$ reconx run -t demo.owasp-juice.shop --mode normal
▶ scope ──────────────────────────────────────────────────────
[   0.0s] INFO    scope: 1 include rules, 0 exclusions
[   0.0s] INFO    roots: demo.owasp-juice.shop

▶ passive subdomains (1 roots) ───────────────────────────────
▶ active subdomains ──────────────────────────────────────────
[   3.8s] OK      brute: 0 live hosts
[   3.9s] OK      permute: 0 live hosts

▶ http probe ─────────────────────────────────────────────────
[   5.5s] OK      live: 1 hosts

▶ url discovery ──────────────────────────────────────────────
[   6.4s] OK      urls: 9 unique, 0 api

▶ javascript analysis ────────────────────────────────────────
[  10.6s] OK      js: 4 bundles, 120 endpoints, 1 secret candidates

▶ security audit ─────────────────────────────────────────────
[  11.4s] OK      audit: info 1, low 1, medium 2

[  11.5s] INFO    subdomains   1  (passive 1, brute 0, permute 0)
[  11.5s] INFO    live hosts   1
[  11.5s] INFO    findings     0 critical, 0 high, 2 medium, 1 low
[  11.5s] OK      report       /home/you/hunts/demo.owasp-juice.shop/report.md
```

Extracted from the JavaScript bundles of that run:

```
/accounting             /api/BasketItems          /rest/products
/rest/user/login        /rest/wallet/balance      /rest/user/whoami
```

## Features

- **Passive discovery** — crt.sh, certspotter, hackertarget, rapiddns,
  alienvault, urlscan, wayback, anubis, threatminer, Chaos, plus a bulk
  `subfinder` pass.
- **Active discovery** — raw-UDP DNS brute force, wildcard detection, name
  permutations, and a second round from TLS certificate SANs.
- **Probing** — HTTPS with HTTP fallback, redirect chains, TLS issuer/SAN/expiry,
  ~100 technology fingerprints, body-clustering hashes to find default pages.
- **Security audit** — HSTS, CSP, clickjacking, MIME sniffing, referrer and
  permissions policies, cookie attributes, version/debug leakage, stack traces,
  CORS reflection, confirmed exposures (`/.git/HEAD`, `/.env`, actuators,
  Swagger, `/.DS_Store`…), and an A–F grade per host.
- **JavaScript analysis** — endpoints, GraphQL/WebSocket routes, source maps,
  related hosts, and 25+ secret patterns with high-entropy fallback.
- **URL surface** — page links, katana crawl, gau and waybackurls history,
  classified into API / auth / admin / upload / redirect / IDOR buckets.
- **Reports** — Markdown, JSON and CSV, with secrets masked and evidence kept.
- **Workflow** — scope files enforced, resumable runs, passive `watch` diffs,
  a `doctor` environment check, and conservative rate limits.

## Install

Requires Python 3.10+ and Linux. The optional external tools below are detected
at runtime; missing ones are skipped rather than failing the run.

```bash
# from a clone (editable, recommended while developing)
git clone https://github.com/sudosheggs/recon-x.git
cd recon-x
python3 -m pip install -e .

# or isolated
pipx install git+https://github.com/sudosheggs/recon-x.git
```

Optional tools: `subfinder`, `katana`, `gau`, `waybackurls`, `naabu`, `nuclei`,
`ffuf`. The tool prefers `~/go/bin/httpx` over `/usr/bin/httpx` — the latter is
the Python `httpx` CLI, not ProjectDiscovery's binary. `reconx doctor` warns you
if the wrong one is first on `PATH`.

## Quick start

```bash
reconx doctor                                   # dependencies + DNS health
reconx run -t example.com                       # full pipeline
reconx run -s examples/scope.txt -o hunts/acme  # scope file decides the roots
reconx run -s h1_scope.csv -t acme.com          # HackerOne CSV export
reconx run -t example.com --mode stealth        # gentle rate limits
reconx run -t example.com --no-crawl --no-brute # passive + probe + audit only
reconx watch -t example.com                     # passive diff, cron friendly
reconx report -t example.com                    # re-render from findings.json
```

### Commands

| Command | Purpose |
|---|---|
| `reconx run` | Full staged pipeline (default). |
| `reconx watch` | Passive-only diff against previous results; prints new hosts. |
| `reconx report` | Re-render Markdown/CSV from an existing `findings.json`. |
| `reconx doctor` | Check Python deps, external tools, and resolver health. |

### Common flags

| Flag | Effect |
|---|---|
| `--mode stealth\|normal\|aggressive` | Concurrency/rate presets, auto-scaled to the machine. |
| `-s, --scope FILE` | Scope file (`.txt` or HackerOne/Bugcrowd `.csv`), repeatable. |
| `--exclude HOST` | Extra exclusion rule; exclusions always win. |
| `--resume` | Reuse artifacts from an interrupted run. |
| `--no-passive`, `--no-active`, `--no-brute`, `--no-permute` | Stage switches. |
| `--no-crawl`, `--no-historical`, `--no-js`, `--no-exposures`, `--no-cors` | Feature switches. |
| `--ports` | naabu top-100 scan; open ports become URLs. |
| `--proxy`, `--header 'K: V'`, `--cookie 'k=v'` | Authenticated or proxied runs. |
| `--max-words`, `--js-limit`, `--url-limit`, `--max-hosts`, `--exposure-limit` | Cost caps. |
| `--rate`, `--concurrency`, `--dns-concurrency`, `--per-host` | Manual tuning. |
| `--json-only` | Write machine-readable findings without `report.md`. |

Run `reconx run --help` for the complete list.

## How it works

```
scope → passive → brute/permute → resolve → probe → cert-SAN feedback
      → URL discovery → JS analysis → security audit → report
```

Each stage persists its artifacts before the next one starts, so you can stop,
inspect, and continue with `--resume`. See
[docs/architecture.md](docs/architecture.md) for module responsibilities and
design decisions.

### Scope semantics

```text
example.com          apex: the host and all subdomains
*.example.com        wildcard: subdomains only
api.example.com      single host
10.0.0.0/24          CIDR
!dev.example.com     exclusion (also '-dev.example.com')
```

HackerOne/Bugcrowd CSV rows with `eligible_for_submission=false` are skipped
and reported. Enumeration roots stay minimal: listing `app.atlassian.net`
never causes enumeration of `atlassian.net`.

## Output

```
hunts/<target>/
├── report.md              human-readable report
├── scope.txt              effective scope actually used
├── state.json             counts, stage timings, signature
├── subs/                  passive.txt, brute.txt, permuted.txt,
│                          resolved.txt, all.txt, out_of_scope.txt
├── live/                  live.txt, live.json (headers, TLS, tech, redirects)
├── urls/                  all.txt, classified.json, links.txt
├── js/                    files/, manifest.json, endpoints.txt, secrets.txt
├── audit/                 audit.json, audit.md, body_findings.json
└── findings/              findings.json, hosts.csv
```

Secrets are masked in `js/secrets.txt` and in the report; full values stay in
`findings/findings.json`. Treat that file as sensitive and rotate anything you
validate.

## Performance

- Raw DNS client with pipelined UDP queries and resolver health checks:
  **~180 qps** sustained mixed lookups and **~900 qps** on live-name bursts on a
  4-core box.
- HTTP probing is bounded by a global token bucket **and** a per-host limiter,
  so a run stays wide without hammering one target.
- Bodies are parsed immediately after each probe and then released, keeping
  memory flat across thousands of hosts.
- Server throttling is respected: `429`/`503` triggers one short backoff and
  retry, exposure checks stop after a per-host time budget.

## Extending

Sources, fingerprints, exposure checks, secret patterns and URL categories are
plain data structures with a documented shape. Start with
[CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/architecture.md](docs/architecture.md).

## Roadmap

- [ ] Optional JSONL storage for very large scopes.
- [ ] Diff reports between runs (not just new hostnames).
- [ ] Screenshot capture via gowitness.
- [ ] YAML profile files for per-program rate limits and headers.

## Contributing

Issues and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) and keep changes scoped and tested.

## Security

See [SECURITY.md](SECURITY.md) for the authorised-use policy and how to report a
vulnerability in the tool itself.

## License

[MIT](LICENSE) © 2026 sudosheggs

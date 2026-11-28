# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-11-28

First public release.

### Added

- `reconx run` pipeline: scope → passive → active → resolve → probe → TLS SAN
  feedback → URL discovery → JS analysis → audit → report.
- Scope engine for plain-text lists and HackerOne/Bugcrowd CSV exports, with
  apex/wildcard/host/IP/CIDR rules, exclusions, and ineligible-row filtering.
- Passive discovery from crt.sh, certspotter, hackertarget, rapiddns,
  alienvault, urlscan, wayback, anubis, threatminer and Chaos, plus a bulk
  `subfinder` pass.
- Raw-UDP DNS client with pipelining, resolver health checks and answer/name
  validation; used for brute force, permutations and resolution.
- Async HTTP prober with HTTPS→HTTP fallback, redirect chains, TLS certificate
  details, ~100 technology fingerprints and body-clustering hashes.
- Security audit: HSTS, CSP, X-Frame-Options, XCTO, Referrer-Policy,
  Permissions-Policy, version/debug disclosure, cookie attributes, TLS expiry,
  stack-trace and error-page leakage, CORS reflection, and confirmed exposure
  paths with a soft-404 baseline.
- JavaScript analysis: bundle download with SHA-256 de-duplication, endpoint and
  GraphQL/WebSocket extraction, source-map discovery, and secret detection for
  25+ provider patterns plus high-entropy assignments.
- URL discovery from page links, katana, gau and waybackurls, with API / auth /
  admin / upload / redirect / graphql / backup / IDOR classification.
- Reports in Markdown, JSON and CSV, with masked secrets and per-host A–F
  security grades.
- `watch` mode for passive-only diffs, `doctor` for environment and DNS checks,
  `report` for re-rendering artifacts, and `--resume` for interrupted runs.
- `--ports` (naabu), proxy/header/cookie authentication, and per-stage cost caps.
- Packaging via `pyproject.toml` with a `reconx` console script.

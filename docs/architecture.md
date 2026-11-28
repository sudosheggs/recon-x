# Architecture

`reconx` is a staged pipeline. Each stage writes its artifacts to the
workspace, so a run can be inspected mid-flight and resumed without repeating
network work.

```
scope ──> passive ──> active (brute + permutations) ──> resolve
                                                        │
                                                        v
                                               probe HTTP(S) + TLS
                                                        │
                              ┌─────────────────────────┼─────────────────────┐
                              v                         v                     v
                     certificate SANs            page links/scripts     headers, cookies
                     (second discovery round)            │                (body findings)
                                                        v
                                             urls (katana/gau/wayback)
                                                        │
                                                        v
                                              javascript analysis
                                                        │
                                                        v
                                                security audit
                                                        │
                                                        v
                                        report.md / findings.json / hosts.csv
```

## Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Argument parsing, subcommands, settings assembly. |
| `pipeline.py` | Stage orchestration, locking, resume, state, aggregate data. |
| `scope.py` | Rule model (apex/wildcard/host/IP/CIDR), CSV parsing, enforcement. |
| `passive.py` | Keyless passive sources and bulk `subfinder`. |
| `rawdns.py` | DNS wire encoding/decoding, UDP client, pipelining, health. |
| `resolver.py` | Resolver pool, wildcard detection, brute force, permutations. |
| `probe.py` | Async HTTP probe, redirects, TLS, fingerprints, clustering. |
| `urls.py` | Link extraction, katana/gau/wayback, naabu, classification. |
| `jsext.py` | Bundle download, endpoint/secret/source-map extraction. |
| `audit.py` | Header/cookie/TLS/CORS/exposure checks, grading. |
| `report.py` | Markdown, JSON and CSV renderers. |
| `config.py` | Settings, presets/autotune, workspace paths, resolvers. |
| `util.py` | Logging, bounded pools, rate/host limiters, sinks, helpers. |

## Design decisions

**Raw DNS instead of a resolver library.** The brute-force stage is limited by
query throughput. A small wire-format client with an in-flight map, per-resolver
health tracking and UDP receive-buffer tuning sustains ~180 qps mixed and ~900
qps on live bursts on a 4-core machine, where a high-level resolver capped out
around 80 qps.

**Answers are validated against the question.** Under concurrency, late or
colliding responses can be attributed to the wrong query ID. Every response's
question name must match the pending query, otherwise it is dropped. A
resolver that returns a different answer for a control name is a sinkhole, not
a data point — the default resolver list is curated for this reason.

**Scope roots are not registrable domains.** If a program lists
`app.atlassian.net`, expanding to `atlassian.net` would enumerate a third
party. Enumeration roots are therefore the minimal rule values not already
covered by a shorter rule.

**Two limiters, not one.** A global token bucket keeps the overall run wide; a
per-host limiter prevents a single target from being hammered. Both are
required for a tool that runs across hundreds of hosts.

**Bodies are parsed once, then dropped.** Probe results keep headers, TLS and
metadata, but the body is used immediately for links, scripts and
disclosure checks and then released, keeping memory flat on large runs.

**Findings need proof.** Exposure checks compare against a random-path baseline
to defeat soft-404s; validators look for unique markers (`swaggeruibundle`,
`propertySources`, `ref:`) rather than status codes or generic words.

**Bounded work.** Passive sources have per-source timeouts and concurrency
limits; exposure checks have a per-host time budget; JS downloads retry once on
`429`/`503` and then give up. Nothing loops unboundedly on a hostile target.

## Extension points

- Passive source: add a coroutine to `reconx/passive.py` and register it in `SOURCES`.
- Fingerprint: append to `FINGERPRINTS` in `reconx/probe.py`.
- Exposure check: append to `_EXPOSURES` in `reconx/audit.py`.
- Secret pattern: append to `SECRET_PATTERNS` in `reconx/jsext.py`.
- URL category: append to `CATEGORY_PATTERNS` in `reconx/urls.py`.

## Artifacts

```
hunts/<target>/
├── report.md                 human-readable report
├── scope.txt                 effective scope after parsing
├── state.json                counts, stage timings, signature
├── subs/                     passive.txt, brute.txt, permuted.txt,
│                             resolved.txt, all.txt, out_of_scope.txt
├── live/                     live.txt, live.json
├── urls/                     all.txt, classified.json, links.txt
├── js/                       files/, manifest.json, endpoints.txt, secrets.txt
├── audit/                    audit.json, audit.md, body_findings.json
└── findings/                 findings.json, hosts.csv
```

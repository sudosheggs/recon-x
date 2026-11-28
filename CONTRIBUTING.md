# Contributing

Thanks for considering a contribution. This project stays deliberately small:
standard library first, `httpx` and `cryptography` as the only runtime
dependencies, and no framework.

## Development setup

```bash
git clone https://github.com/sudosheggs/recon-x.git
cd recon-x
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Run the tool against a domain you are allowed to test:

```bash
reconx doctor
reconx run -t example.com --max-words 100 --no-historical
```

## Ground rules

- **Python 3.10+**, type hints on public functions, `from __future__ import annotations`.
- Do not add runtime dependencies unless there is no reasonable stdlib option.
- Every network loop must be bounded: use the existing `async_pool`,
  `RateLimiter`, `HostLimiter` and per-source timeouts. No unbounded
  `asyncio.gather` over user input.
- Scanners must be safe by default: no destructive requests, no payload
  delivery, no writes to the target.
- Keep findings evidence-based. A finding needs a response that proves it; a
  header being absent is evidence, a guessed framework version is not.
- Never commit engagement data, real target lists, cookies, or tokens.

## Tests

```bash
pytest              # offline suite
ruff check reconx tests
```

Add a test for any parsing or classification logic you change. Tests must not
touch the network.

## Adding a passive source

1. Write an async function `async def source(client: httpx.AsyncClient, root: str) -> set[str]`
   in `reconx/passive.py` that returns hostnames.
2. Register it in `SOURCES`.
3. Add its timeout to `_SOURCE_TIMEOUT` if it is slow, and to `_SLOW` if it
   rate-limits.
4. Filter results through `normalize_host` and `is_valid_host`; the caller
   enforces scope.

Sources must be keyless or use an environment variable. No hardcoded keys.

## Adding a technology fingerprint

Append `(name, "header" | "cookie" | "body", regex)` to `FINGERPRINTS` in
`reconx/probe.py`. Prefer specific markers (`__NEXT_DATA__`, `ng-version=`)
over generic words; false positives are worse than missed detections.

## Adding an exposure check

Add a `(path, title, severity, validator)` entry to `_EXPOSURES` in
`reconx/audit.py`. The validator receives `(status, content_type, body)` and
must return `True` only on positive proof. Remember that the soft-404 baseline
already filters generic "200 for every path" apps — still, prefer unique
markers over status codes.

## Pull requests

- One logical change per pull request.
- Describe the recon scenario it improves and how you tested it.
- `pytest` and `ruff check` should pass.
- If you change the CLI surface, update `README.md` and `CHANGELOG.md`.

"""JavaScript analysis: download bundles, extract endpoints, secrets, source maps."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urljoin, urlsplit

import httpx

from .util import Log, RateLimiter, is_valid_host, mask, normalize_host, registrable_domain

# --------------------------------------------------------------------------- #
# extraction patterns
# --------------------------------------------------------------------------- #

ABS_URL = re.compile(r"""https?://[^\s"'`<>()\\^{}\[\]|]+""", re.I)
WS_URL = re.compile(r"""wss?://[^\s"'`<>()\\^{}\[\]|]+""", re.I)
REL_PATH = re.compile(r"""["'`](/(?:[A-Za-z0-9_.\-~]+/){0,6}[A-Za-z0-9_.\-~]*(?:\?[^"'`\s]*)?)["'`]""")
GRAPHQL_PATH = re.compile(r"""["'`]([^"'`\s]*graphql[^"'`\s]*)["'`]""", re.I)
SOURCE_MAP = re.compile(r"""(?://[#@]\s*sourceMappingURL=|/\*[#@]\s*sourceMappingURL=)\s*(\S+?)(?:\s*\*/)?$""", re.M)
TEMPLATE_VAR = re.compile(r"^/(?:public|assets|static|_next|_nuxt|dist|build)/", re.I)

_IGNORE_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".css", ".map", ".mp4", ".webm",
    ".mp3", ".wav", ".pdf", ".zip", ".gz", ".br",
)
_IGNORE_SUBSTR = (
    "node_modules/", "webpack://", "react-dom", "polyfill", "sockjs-node",
    "webpack-dev-server", "//www.w3.org", "schema.org", "gstatic.com",
    "fonts.googleapis", "cdnjs.cloudflare.com", "unpkg.com", "jsdelivr.net",
    "localhost", "127.0.0.1", "{{", "}}", "${", "&#",
)

_API_HINTS = (
    "/api", "/v1", "/v2", "/v3", "/v4", "/graphql", "/gql", "/rest", "/rpc",
    "/auth", "/oauth", "/login", "/token", "/admin", "/internal", "/user",
    "/account", "/upload", "/file", "/pay", "/billing", "/order", "/cart",
    "/search", "/query", "/webhook", "/callback", "/invite", "/reset",
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


@dataclass
class SecretHit:
    kind: str
    severity: str
    value: str
    context: str = ""
    source_url: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "value_masked": mask(self.value),
            "value": self.value,
            "context": self.context[:200],
            "source_url": self.source_url,
        }


@dataclass
class JSFile:
    url: str
    path: str = ""
    size: int = 0
    sha: str = ""
    status: int = 0
    error: str | None = None
    endpoints: list[str] = field(default_factory=list)
    api_endpoints: list[str] = field(default_factory=list)
    secrets: list[SecretHit] = field(default_factory=list)
    sourcemaps: list[str] = field(default_factory=list)
    related_hosts: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url, "path": self.path, "size": self.size, "sha": self.sha,
            "status": self.status, "error": self.error,
            "endpoints": self.endpoints, "api_endpoints": self.api_endpoints,
            "secrets": [s.as_dict() for s in self.secrets],
            "sourcemaps": self.sourcemaps, "related_hosts": self.related_hosts,
        }


# --------------------------------------------------------------------------- #
# secret patterns
# --------------------------------------------------------------------------- #

SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("AWS access key", "high", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"),
    ("AWS secret key", "high", r"(?i)aws_?secret_?(?:access_?)?key[\"'\s:=]+([A-Za-z0-9/+=]{40})"),
    ("Google API key", "medium", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("Google OAuth client", "low", r"\b\d{10,14}-[a-z0-9]{32}\.apps\.googleusercontent\.com\b"),
    ("Stripe secret key", "critical", r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
    ("Stripe test key", "low", r"\b(?:sk|rk)_test_[0-9a-zA-Z]{20,}\b"),
    ("Slack token", "high", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    ("Slack webhook", "medium", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    ("GitHub token", "high", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("GitLab token", "high", r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    ("npm token", "high", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", "high", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b"),
    ("SendGrid key", "high", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("Twilio key", "high", r"\bSK[0-9a-f]{32}\b"),
    ("Mailgun key", "medium", r"\bkey-[0-9a-zA-Z]{32}\b"),
    ("OpenAI key", "critical", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}\b"),
    ("Anthropic key", "critical", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    ("Private key", "critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("Azure storage key", "high", r"AccountKey=[A-Za-z0-9+/=]{40,}"),
    ("Discord webhook", "medium", r"https://discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+"),
    ("Telegram bot token", "medium", r"\b\d{8,10}:AA[\w\-]{33}\b"),
    ("Firebase API key", "medium", r"(?i)api_?key[\"'\s:=]+[\"'](AIza[0-9A-Za-z_\-]{35})[\"']"),
    ("Mapbox token", "low", r"\bpk\.[A-Za-z0-9]{60,}\b"),
    ("Sentry DSN", "low", r"https://[a-f0-9]{32}@[\w.\-]+/\d+"),
    ("JWT", "info", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("Basic auth in URL", "high", r"[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@[^\s/]+"),
]

_COMPILED_SECRETS = [(name, sev, re.compile(p)) for name, sev, p in SECRET_PATTERNS]

GENERIC_ASSIGN = re.compile(
    r"(?i)\b(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|"
    r"auth[_-]?token|password|passwd|private[_-]?key)\b[\"'\s]{0,4}[:=][\"'\s]{0,4}"
    r"[\"']([A-Za-z0-9_\-./+=]{16,80})[\"']"
)
_GENERIC_IGNORE = {
    "application/json", "text/plain", "undefined", "null", "true", "false",
    "xxxxxxxxxxxxxxxx", "changeme", "password", "your_api_key_here",
}

# Common third-party origins seen in bundles; excluded from "sibling domains"
# so the list only surfaces domains the target may actually own.
THIRD_PARTY_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "googletagmanager.com", "google-analytics.com", "doubleclick.net",
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "twitter.com", "x.com", "facebook.com", "instagram.com", "linkedin.com",
    "youtube.com", "tiktok.com", "reddit.com", "medium.com",
    "cloudflare.com", "cloudfront.net", "fastly.net", "akamai.net",
    "amazonaws.com", "azureedge.net", "azurewebsites.net", "herokuapp.com",
    "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "bootstrapcdn.com",
    "jquery.com", "w3.org", "schema.org", "w3schools.com", "mozilla.org",
    "sentry.io", "segment.com", "segment.io", "mixpanel.com", "hotjar.com",
    "stripe.com", "paypal.com", "braintreegateway.com", "recaptcha.net",
    "fontawesome.com", "typekit.net", "adobe.com", "adobedtm.com",
    "hubspot.com", "intercom.io", "zendesk.com", "drift.com", "crisp.chat",
    "socket.io", "angular.dev", "reactjs.org", "vuejs.org", "svelte.dev",
    "blockchain.info", "etherscan.io", "opensea.io", "coinbase.com",
    "bsky.app", "mastodonshare.com", "gravatar.com", "vimeo.com",
    "leanpub.com", "spreadshirt.com", "spreadshirt.de", "stickeryou.com",
    "freeprivacypolicy.com", "cookiesandyou.com", "sec.gov",
    "simplewebauthn.dev", "ponzico.win",
}


# --------------------------------------------------------------------------- #
# extraction
# --------------------------------------------------------------------------- #


def _normalise_endpoint(raw: str) -> str | None:
    raw = raw.strip().strip("\"'`,;")
    if not raw or len(raw) < 3:
        return None
    low = raw.lower()
    if any(low.endswith(ext) for ext in _IGNORE_EXT):
        return None
    if any(sub in low for sub in _IGNORE_SUBSTR):
        return None
    if raw.startswith("data:") or raw.startswith("blob:"):
        return None
    return raw


def _is_api(path: str) -> bool:
    low = path.lower()
    return any(h in low for h in _API_HINTS)


def extract_endpoints(text: str) -> tuple[set[str], set[str]]:
    """Return (absolute/relative endpoints, related hosts)."""
    endpoints: set[str] = set()
    hosts: set[str] = set()

    for m in ABS_URL.finditer(text):
        url = m.group(0).rstrip(".,;)\"'`")
        norm = _normalise_endpoint(url)
        if norm:
            endpoints.add(norm)
        h = normalize_host(url)
        if h and is_valid_host(h):
            hosts.add(h)

    for m in WS_URL.finditer(text):
        norm = _normalise_endpoint(m.group(0))
        if norm:
            endpoints.add(norm)

    for m in REL_PATH.finditer(text):
        norm = _normalise_endpoint(m.group(1))
        if norm and len(norm) > 1:
            endpoints.add(norm)

    for m in GRAPHQL_PATH.finditer(text):
        norm = m.group(1).strip()
        if norm and "/" in norm:
            endpoints.add(norm)

    # strip pure asset paths from the endpoint set but keep API-looking ones
    cleaned: set[str] = set()
    for ep in endpoints:
        if ep.startswith("/") and TEMPLATE_VAR.match(ep) and not _is_api(ep):
            continue
        cleaned.add(ep)
    return cleaned, hosts


def extract_secrets(text: str, source_url: str = "") -> list[SecretHit]:
    hits: list[SecretHit] = []
    seen: set[str] = set()
    for name, severity, pattern in _COMPILED_SECRETS:
        for m in pattern.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if not value or value in seen:
                continue
            if name == "JWT" and len(value) < 40:
                continue
            seen.add(value)
            start = max(0, m.start() - 40)
            ctx = text[start : m.end() + 40].replace("\n", " ")
            hits.append(SecretHit(name, severity, value, ctx, source_url))

    for m in GENERIC_ASSIGN.finditer(text):
        key, value = m.group(1), m.group(2)
        if value.lower() in _GENERIC_IGNORE or any(value in s for s in seen):
            continue
        if shannon_entropy(value) < 3.5:
            continue
        if re.fullmatch(r"[0-9.]+", value) or len(set(value)) < 8:
            continue
        seen.add(value)
        hits.append(SecretHit(
            f"High-entropy {key}", "medium", value,
            text[max(0, m.start() - 30) : m.end() + 30].replace("\n", " "),
            source_url,
        ))
    return hits


def extract_sourcemaps(text: str, base_url: str) -> list[str]:
    out: list[str] = []
    for m in SOURCE_MAP.finditer(text):
        ref = m.group(1).strip().strip("\"'")
        if ref.startswith("data:"):
            continue
        out.append(urljoin(base_url, ref))
    return out


# --------------------------------------------------------------------------- #
# download
# --------------------------------------------------------------------------- #


def safe_name(url: str, sha: str) -> str:
    base = urlsplit(url).path.rsplit("/", 1)[-1] or "bundle.js"
    base = re.sub(r"[^A-Za-z0-9_.\-]", "_", base)[:80]
    if not base.endswith(".js"):
        base += ".js"
    return f"{sha[:12]}_{base}"


def collect_script_urls(pages: Iterable[Any], base_urls: Iterable[str]) -> list[str]:
    """Pull <script src> from probed bodies plus explicit .js URLs."""
    out: set[str] = set()
    for res in pages:
        body = getattr(res, "body", "") or ""
        if not body:
            continue
        for m in re.finditer(r"""<script[^>]+src=["']([^"']+)["']""", body, re.I):
            src = m.group(1).strip()
            if src.startswith("//"):
                src = "https:" + src
            if src.startswith(("http://", "https://")):
                out.add(src)
            elif src.startswith("/"):
                u = urlsplit(getattr(res, "final_url", "") or getattr(res, "url", ""))
                out.add(f"{u.scheme}://{u.netloc}{src}")
        for m in re.finditer(r"""["']((?:https?:)?//[^"']+?\.js(?:\?[^"']*)?)["']""", body):
            out.add(m.group(1).replace("//", "https://", 1) if m.group(1).startswith("//") else m.group(1))
    for url in base_urls:
        if ".js" in urlsplit(url).path.lower():
            out.add(url)
    return sorted(u for u in out if u.startswith(("http://", "https://")))


async def download_js(
    client: httpx.AsyncClient,
    url: str,
    outdir: Path,
    limiter: RateLimiter,
    *,
    max_bytes: int = 6 * 1024 * 1024,
) -> JSFile:
    item = JSFile(url=url)
    chunks: list[bytes] = []
    size = 0
    for attempt in range(2):
        await limiter.acquire()
        try:
            async with client.stream("GET", url) as resp:
                item.status = resp.status_code
                ctype = (resp.headers.get("content-type") or "").lower()
                if resp.status_code in (429, 503) and attempt == 0:
                    # transient throttling: brief, polite backoff then one retry
                    await asyncio.sleep(1.5)
                    continue
                if resp.status_code != 200:
                    item.error = f"HTTP {resp.status_code}"
                    return item
                if ctype and not any(t in ctype for t in ("javascript", "ecmascript", "text/", "json", "octet-stream")):
                    item.error = f"unexpected content-type {ctype}"
                    return item
                async for chunk in resp.aiter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= max_bytes:
                        break
                break
        except Exception as exc:  # noqa: BLE001
            item.error = f"{type(exc).__name__}: {exc}"[:160]
            return item
    if item.status != 200 and not chunks:
        item.error = item.error or f"HTTP {item.status or 'throttled'}"
        return item
    raw = b"".join(chunks)[:max_bytes]
    item.size = len(raw)
    item.sha = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8", "ignore")
    item.path = str(outdir / safe_name(url, item.sha))
    try:
        outdir.mkdir(parents=True, exist_ok=True)
        Path(item.path).write_bytes(raw)
    except OSError as exc:
        item.error = f"write failed: {exc}"
    endpoints, hosts = extract_endpoints(text)
    item.endpoints = sorted(endpoints)
    item.api_endpoints = sorted(e for e in endpoints if _is_api(e))
    item.secrets = extract_secrets(text, url)
    item.sourcemaps = extract_sourcemaps(text, url)
    item.related_hosts = sorted(hosts)
    return item


# --------------------------------------------------------------------------- #
# aggregation
# --------------------------------------------------------------------------- #


def scan_summary(files: list[JSFile], target_domain: str | None = None) -> dict[str, Any]:
    endpoints: set[str] = set()
    api: set[str] = set()
    secrets: list[dict[str, Any]] = []
    maps: set[str] = set()
    hosts: set[str] = set()
    seen_secret: set[str] = set()

    for f in files:
        endpoints.update(f.endpoints)
        api.update(f.api_endpoints)
        maps.update(f.sourcemaps)
        hosts.update(f.related_hosts)
        for s in f.secrets:
            key = (s.kind, s.value)
            if key in seen_secret:
                continue
            seen_secret.add(key)
            secrets.append(s.as_dict())

    api_out = []
    for e in sorted(api):
        api_out.append(e if len(e) <= 300 else e[:300] + "…")

    result: dict[str, Any] = {
        "files": len([f for f in files if not f.error]),
        "failed": len([f for f in files if f.error]),
        "bytes": sum(f.size for f in files),
        "endpoints": sorted(endpoints),
        "api_endpoints": api_out,
        "secrets": sorted(secrets, key=lambda s: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(s["severity"], 9)),
        "sourcemaps": sorted(maps),
        "related_hosts": sorted(h for h in hosts if is_valid_host(h)),
    }
    if target_domain:
        base = registrable_domain(target_domain)
        siblings = {
            h for h in hosts
            if is_valid_host(h)
            and registrable_domain(h) != base
            and registrable_domain(h) not in THIRD_PARTY_DOMAINS
        }
        result["sibling_domains"] = sorted(siblings)
    return result


def write_artifacts(ws, summary: dict[str, Any], files: list[JSFile]) -> None:
    """Persist endpoints/secrets/manifest into the workspace."""
    from .util import atomic_write, atomic_write_json

    atomic_write(ws.js_endpoints, "\n".join(summary.get("endpoints", [])) + "\n")
    secret_lines = []
    for s in summary.get("secrets", []):
        secret_lines.append(
            f"[{s['severity']:<8}] {s['kind']:<28} {s['value_masked']:<20} {s['source_url']}"
        )
    atomic_write(ws.js_secrets, "\n".join(secret_lines) + ("\n" if secret_lines else ""))
    atomic_write_json(ws.js_manifest, {
        "summary": summary,
        "files": [f.as_dict() for f in files],
    })

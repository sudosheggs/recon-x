"""URL discovery: page links, katana crawl, historical archives, classification."""

from __future__ import annotations

import asyncio
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

from .util import Log, compact_url, ensure_tool, normalize_host

# --------------------------------------------------------------------------- #
# classification
# --------------------------------------------------------------------------- #

INTERESTING_PARAMS = {
    "id", "uid", "user", "userid", "user_id", "account", "account_id", "tenant",
    "company", "org", "organization", "member", "customer", "email", "phone",
    "file", "filename", "path", "dir", "folder", "document", "doc", "attachment",
    "url", "uri", "link", "redirect", "redirect_uri", "next", "return", "returnurl",
    "returnto", "dest", "destination", "continue", "callback", "target", "src",
    "source", "proxy", "host", "domain", "site", "feed", "image", "img", "avatar",
    "photo", "upload", "download", "token", "access_token", "refresh_token",
    "api_key", "apikey", "key", "secret", "password", "passwd", "pwd", "auth",
    "session", "jwt", "code", "state", "debug", "test", "admin", "role", "is_admin",
    "cmd", "exec", "command", "query", "q", "search", "filter", "sort", "order",
    "page", "view", "template", "lang", "locale", "format", "type", "action",
    "method", "invoice", "order_id", "payment", "amount", "price", "currency",
    "webhook", "endpoint", "service", "config", "setting", "env", "version",
}

CATEGORY_PATTERNS: dict[str, re.Pattern[str]] = {
    "api": re.compile(r"/(?:api|rest|graphql|gql|rpc|v\d+|odata|swagger|openapi)(?:/|$|\?)", re.I),
    "auth": re.compile(r"/(?:auth|oauth|oidc|sso|saml|login|logout|signin|signup|register|password|reset|token|session|mfa|2fa|otp)(?:/|$|\?)", re.I),
    "admin": re.compile(r"/(?:admin|administrator|manage|management|console|dashboard|panel|internal|staff|backstage|debug)(?:/|$|\?)", re.I),
    "upload": re.compile(r"/(?:upload|uploads|file|files|attachment|attachments|media|image|images|avatar|document|documents|import|export)(?:/|$|\?)", re.I),
    "redirect": re.compile(r"[?&](?:url|uri|redirect|redirect_uri|next|return|returnto|dest|destination|continue|callback|target|src)=|/(?:redirect|out|link|goto)(?:/|$|\?)", re.I),
    "graphql": re.compile(r"graphql|/gql(?:/|$|\?)", re.I),
    "websocket": re.compile(r"^wss?://", re.I),
    "js": re.compile(r"\.js(?:$|\?)", re.I),
    "file": re.compile(r"\.(?:pdf|docx?|xlsx?|csv|zip|tar|gz|bak|sql|env|config|xml|json|txt|log)(?:$|\?)", re.I),
    "backup": re.compile(r"\.(?:bak|old|orig|save|swp|sql|tar|gz|zip)(?:$|\?)|/(?:backup|backups|dump|dumps)(?:/|$|\?)", re.I),
    "idor": re.compile(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$|\?)", re.I),
}


def classify(urls: Iterable[str]) -> dict[str, Any]:
    buckets: dict[str, list[str]] = defaultdict(list)
    params: dict[str, int] = defaultdict(int)
    seen: set[str] = set()
    total = 0
    for raw in urls:
        url = compact_url(raw)
        if not url or url in seen:
            continue
        seen.add(url)
        total += 1
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        for name, pattern in CATEGORY_PATTERNS.items():
            if pattern.search(url):
                buckets[name].append(url)
        if parts.query:
            for key in parse_qs(parts.query, keep_blank_values=True):
                params[key.lower()] += 1
                if key.lower() in INTERESTING_PARAMS:
                    buckets["interesting"].append(url)
                    break
        if "?" in url:
            buckets["with_params"].append(url)
    interesting_params = sorted(
        ((k, v) for k, v in params.items() if k in INTERESTING_PARAMS),
        key=lambda kv: -kv[1],
    )
    return {
        "total": total,
        "buckets": {k: sorted(set(v)) for k, v in sorted(buckets.items())},
        "params": dict(sorted(params.items(), key=lambda kv: -kv[1])[:200]),
        "interesting_params": interesting_params,
    }


# --------------------------------------------------------------------------- #
# page link extraction
# --------------------------------------------------------------------------- #

_LINK_RE = re.compile(r"""(?:href|src|action|data-url|data-href)=["']([^"'#][^"']*)["']""", re.I)
_ABS_RE = re.compile(r"""["'](https?://[^"'<>\\\s]+)["']""", re.I)


def links_from_body(body: str, base_url: str) -> list[str]:
    from urllib.parse import urljoin

    out: set[str] = set()
    if not body:
        return []
    for m in _LINK_RE.finditer(body[:500_000]):
        raw = m.group(1).strip()
        if not raw or raw.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            continue
        out.add(urljoin(base_url, raw))
    for m in _ABS_RE.finditer(body[:500_000]):
        raw = m.group(1).strip().rstrip(".,;)\"'")
        if " " not in raw:
            out.add(raw)
    return sorted(out)


# --------------------------------------------------------------------------- #
# external collectors
# --------------------------------------------------------------------------- #


async def _run_tool(cmd: list[str], *, timeout: float, stdin_data: str | None = None,
                    limit: int = 200_000) -> list[str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except (FileNotFoundError, PermissionError):
        return []
    if stdin_data is not None and proc.stdin:
        try:
            proc.stdin.write(stdin_data.encode())
            await proc.stdin.drain()
            proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass

    lines: list[str] = []

    async def reader() -> None:
        assert proc.stdout is not None
        while len(lines) < limit:
            line = await proc.stdout.readline()
            if not line:
                break
            text = line.decode("utf-8", "ignore").strip()
            if text:
                lines.append(text)

    try:
        await asyncio.wait_for(reader(), timeout=timeout)
    except asyncio.TimeoutError:
        pass
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            pass
    return lines


async def katana(live_urls: list[str], *, depth: int = 2, concurrency: int = 10,
                 timeout: float = 180.0, log: Log | None = None) -> list[str]:
    binary = ensure_tool("katana")
    if not binary or not live_urls:
        return []
    tmp = Path("/tmp") / f"reconx-katana-{abs(hash(tuple(live_urls[:5])))}.txt"
    try:
        tmp.write_text("\n".join(live_urls[:300]))
        cmd = [
            binary, "-list", str(tmp), "-d", str(depth), "-jc", "-kf", "all",
            "-silent", "-nc", "-c", str(max(2, concurrency)), "-timeout", "10",
            "-no-color",
        ]
        lines = await _run_tool(cmd, timeout=timeout, limit=150_000)
        if log:
            log.debug(f"katana: {len(lines)} urls")
        return lines
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


async def gau(roots: list[str], *, timeout: float = 120.0, log: Log | None = None) -> list[str]:
    binary = ensure_tool("gau")
    if not binary or not roots:
        return []
    out: list[str] = []
    sem = asyncio.Semaphore(3)

    async def one(root: str) -> None:
        async with sem:
            lines = await _run_tool([binary, "--subs", root, "--threads", "5"],
                                    timeout=timeout, limit=60_000)
            out.extend(lines)

    await asyncio.gather(*(one(r) for r in roots[:10]))
    if log:
        log.debug(f"gau: {len(out)} urls")
    return out


async def waybackurls(roots: list[str], *, timeout: float = 120.0, log: Log | None = None) -> list[str]:
    binary = ensure_tool("waybackurls")
    if not binary or not roots:
        return []
    out: list[str] = []
    sem = asyncio.Semaphore(3)

    async def one(root: str) -> None:
        async with sem:
            lines = await _run_tool([binary], timeout=timeout, stdin_data=root + "\n", limit=60_000)
            out.extend(lines)

    await asyncio.gather(*(one(r) for r in roots[:10]))
    if log:
        log.debug(f"waybackurls: {len(out)} urls")
    return out


async def port_scan(hosts: list[str], *, top_ports: int = 100, timeout: float = 240.0,
                    log: Log | None = None) -> list[str]:
    binary = ensure_tool("naabu")
    if not binary or not hosts:
        return []
    tmp = Path("/tmp") / "reconx-naabu.txt"
    try:
        tmp.write_text("\n".join(hosts[:500]))
        lines = await _run_tool(
            [binary, "-list", str(tmp), "-top-ports", str(top_ports), "-silent", "-nc"],
            timeout=timeout, limit=100_000,
        )
        if log:
            log.debug(f"naabu: {len(lines)} open host:port")
        return lines
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# orchestrator
# --------------------------------------------------------------------------- #


async def collect_urls(
    pages: list[Any],
    roots: list[str],
    scope,
    settings,
    log: Log,
    extra_urls: Iterable[str] = (),
) -> tuple[list[str], dict[str, list[str]]]:
    """Return (in-scope urls, per-source attribution)."""
    sources: dict[str, list[str]] = {}
    ordered: list[str] = []
    seen: set[str] = set()

    def add(urls: Iterable[str]) -> None:
        for u in urls:
            if u and u not in seen:
                seen.add(u)
                ordered.append(u)

    # highest-signal sources first; truncation keeps the most relevant URLs
    add(extra_urls)

    # 1. links straight from probed pages (cheapest, most relevant)
    page_urls: set[str] = set()
    for res in pages:
        base = getattr(res, "final_url", "") or getattr(res, "url", "")
        for link in links_from_body(getattr(res, "body", ""), base):
            if scope.in_scope_url(link):
                page_urls.add(link)
    sources["pages"] = sorted(page_urls)
    add(sorted(page_urls))

    # 2. JS bundles seen in page/url sets
    js_urls = {u for u in page_urls if ".js" in urlsplit(u).path.lower()}
    sources["js_links"] = sorted(js_urls)
    add(sorted(js_urls))

    # 3-5. crawl, port scan and historical archives all run concurrently, then
    # results are merged in priority order (crawl > ports > history).
    live = [r.url for r in pages if getattr(r, "url", "")]
    crawl_task = asyncio.ensure_future(katana(live, timeout=180.0, log=log)) \
        if settings.crawl and live else None
    port_task = None
    if getattr(settings, "ports", False):
        port_hosts = sorted({normalize_host(r.host) for r in pages if getattr(r, "host", "")})
        if port_hosts:
            port_task = asyncio.ensure_future(port_scan(port_hosts, log=log))
    hist_task = None
    if settings.historical and roots:
        hist_roots = roots[:10]
        hist_task = asyncio.ensure_future(asyncio.gather(
            gau(hist_roots, log=log),
            waybackurls(hist_roots, log=log),
        ))

    if crawl_task is not None:
        crawled = [u for u in await crawl_task if scope.in_scope_url(u)]
        sources["katana"] = sorted(set(crawled))
        add(sorted(set(crawled)))

    if port_task is not None:
        scanned = await port_task
        urls: list[str] = []
        for hp in scanned:
            if ":" not in hp:
                continue
            host, _, port = hp.rpartition(":")
            if not port.isdigit():
                continue
            scheme = "https" if port in ("443", "8443", "9443") else "http"
            urls.append(f"{scheme}://{host}:{port}/")
        urls = [u for u in urls if scope.in_scope_url(u)]
        sources["naabu"] = sorted(set(urls))
        add(sorted(set(urls)))

    # historical is the largest, lowest-signal source — truncation hits it last
    if hist_task is not None:
        gau_res, wb_res = await hist_task
        gau_urls = [u for u in gau_res if scope.in_scope_url(u)]
        wb_urls = [u for u in wb_res if scope.in_scope_url(u)]
        sources["gau"] = sorted(set(gau_urls))
        sources["wayback"] = sorted(set(wb_urls))
        add(sorted(set(gau_urls)))
        add(sorted(set(wb_urls)))

    return ordered[: settings.url_limit], sources


def write_classified(path: Path, urls: list[str], sources: dict[str, list[str]]) -> dict[str, Any]:
    from .util import atomic_write_json

    data = classify(urls)
    data["sources"] = {k: len(v) for k, v in sources.items()}
    atomic_write_json(path, data)
    return data

"""Passive subdomain enumeration.

Keyless sources only (plus optional Chaos / subfinder), each defensive:
a flaky source must degrade to zero results, never abort the run.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from dataclasses import dataclass
from typing import Awaitable, Callable
from urllib.parse import quote

import httpx

from .resolver import cert_names_to_hosts
from .util import Log, ensure_tool, is_valid_host, normalize_host

__all__ = ["SourceResult", "collect", "SOURCES", "AVAILABLE"]

_TIMEOUT = httpx.Timeout(30.0, connect=10.0, read=30.0, write=10.0)


@dataclass
class SourceResult:
    source: str
    root: str
    hosts: set[str]
    error: str | None = None
    elapsed: float = 0.0


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

_TAG_RE = re.compile(r"<[^>]+>")
_HOSTLIKE = re.compile(r"\b([a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+)\b", re.I)


def _extract_hosts_from_text(text: str, root: str) -> set[str]:
    out: set[str] = set()
    for match in _HOSTLIKE.finditer(text):
        h = normalize_host(match.group(1))
        if h and (h == root or h.endswith("." + root)):
            out.add(h)
    return out


def _clean(names: list[str], root: str) -> set[str]:
    out: set[str] = set()
    for h in cert_names_to_hosts(names):
        if h and (h == root or h.endswith("." + root)) and is_valid_host(h):
            out.add(h)
    return out


async def _get(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    allow: tuple[int, ...] = (200,),
) -> httpx.Response:
    r = await client.get(url, headers=headers)
    if r.status_code not in allow:
        raise RuntimeError(f"HTTP {r.status_code}")
    return r


# --------------------------------------------------------------------------- #
# sources
# --------------------------------------------------------------------------- #


async def crtsh(client: httpx.AsyncClient, root: str) -> set[str]:
    """Certificate transparency via crt.sh (slow but highest yield)."""
    urls = [
        f"https://crt.sh/?q=%25.{quote(root)}&output=json",
        f"https://crt.sh/?Identity=%25.{quote(root)}&output=json",
    ]
    last: Exception | None = None
    for url in urls:
        try:
            r = await _get(client, url)
            data = r.json()
            if not isinstance(data, list):
                continue
            names: list[str] = []
            for row in data:
                if not isinstance(row, dict):
                    continue
                for field in ("name_value", "common_name"):
                    val = row.get(field)
                    if val:
                        names.extend(str(val).splitlines())
            hosts = _clean(names, root)
            if hosts:
                return hosts
        except Exception as exc:  # noqa: BLE001
            last = exc
    if last:
        raise RuntimeError(f"crt.sh: {last}")
    return set()


async def certspotter(client: httpx.AsyncClient, root: str) -> set[str]:
    url = (
        "https://api.certspotter.com/v1/issuances"
        f"?domain={quote(root)}&include_subdomains=true&expand=dns_names"
    )
    r = await _get(client, url)
    data = r.json()
    names: list[str] = []
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                names.extend(row.get("dns_names") or [])
    return _clean(names, root)


async def hackertarget(client: httpx.AsyncClient, root: str) -> set[str]:
    r = await _get(client, f"https://api.hackertarget.com/hostsearch/?q={quote(root)}")
    text = r.text
    if "API count exceeded" in text or "error" in text.lower()[:80]:
        raise RuntimeError(text.strip()[:80])
    hosts = set()
    for line in text.splitlines():
        host = line.split(",")[0].strip().lower()
        if host and (host == root or host.endswith("." + root)) and is_valid_host(host):
            hosts.add(host)
    return hosts


async def rapiddns(client: httpx.AsyncClient, root: str) -> set[str]:
    r = await _get(client, f"https://rapiddns.io/subdomain/{quote(root)}?full=1")
    return _extract_hosts_from_text(r.text, root)


async def alienvault(client: httpx.AsyncClient, root: str) -> set[str]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(root)}/passive_dns"
    r = await _get(client, url)
    data = r.json()
    names = [row.get("hostname", "") for row in (data.get("passive_dns") or []) if isinstance(row, dict)]
    return _clean(names, root)


async def urlscan(client: httpx.AsyncClient, root: str) -> set[str]:
    url = f"https://urlscan.io/api/v1/search/?q=domain:{quote(root)}&size=10000"
    r = await _get(client, url)
    data = r.json()
    names: list[str] = []
    for row in data.get("results") or []:
        page = (row or {}).get("page") or {}
        dom = page.get("domain")
        if dom:
            names.append(dom)
    return _clean(names, root)


async def wayback_subs(client: httpx.AsyncClient, root: str) -> set[str]:
    url = (
        "http://web.archive.org/cdx/search/cdx"
        f"?url=*.{quote(root)}/*&output=json&fl=original&collapse=urlkey&limit=20000"
    )
    r = await _get(client, url)
    try:
        rows = r.json()
    except json.JSONDecodeError:
        return set()
    hosts: set[str] = set()
    for row in rows[1:] if rows and isinstance(rows[0], list) else rows:
        if not row:
            continue
        orig = row[0] if isinstance(row, list) else row
        m = re.match(r"^[a-z]+://([^/:]+)", str(orig), re.I)
        if m:
            h = normalize_host(m.group(1))
            if h.endswith("." + root) or h == root:
                hosts.add(h)
    return hosts


async def anubis(client: httpx.AsyncClient, root: str) -> set[str]:
    r = await _get(client, f"https://jldc.me/anubis/subdomains/{quote(root)}")
    data = r.json()
    return _clean(data if isinstance(data, list) else [], root)


async def threatminer(client: httpx.AsyncClient, root: str) -> set[str]:
    r = await _get(client, f"https://api.threatminer.org/v2/domain.php?q={quote(root)}&rt=5")
    data = r.json()
    names = (data.get("results") or []) if isinstance(data, dict) else []
    return _clean([n for n in names if isinstance(n, str)], root)


async def chaos(client: httpx.AsyncClient, root: str) -> set[str]:
    key = os.environ.get("CHAOS_API_KEY", "").strip()
    if not key:
        raise RuntimeError("CHAOS_API_KEY not set")
    url = f"https://dns.projectdiscovery.io/dns/{quote(root)}/subdomains"
    r = await _get(client, url, headers={"Authorization": key})
    data = r.json()
    names = data.get("subdomains") or []
    return _clean([f"{n}.{root}" if not n.endswith(root) else n for n in names], root)


async def subfinder_source(client: httpx.AsyncClient, root: str) -> set[str]:
    binary = ensure_tool("subfinder")
    if not binary:
        raise RuntimeError("subfinder not installed")
    proc = await asyncio.create_subprocess_exec(
        binary, "-d", root, "-silent", "-timeout", "25", "-nc",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("subfinder timeout") from None
    hosts = set()
    for line in out.decode("utf-8", "ignore").splitlines():
        h = normalize_host(line)
        if h and (h == root or h.endswith("." + root)) and is_valid_host(h):
            hosts.add(h)
    return hosts


SOURCES: dict[str, Callable[[httpx.AsyncClient, str], Awaitable[set[str]]]] = {
    "crtsh": crtsh,
    "certspotter": certspotter,
    "hackertarget": hackertarget,
    "rapiddns": rapiddns,
    "alienvault": alienvault,
    "urlscan": urlscan,
    "wayback": wayback_subs,
    "anubis": anubis,
    "threatminer": threatminer,
    "chaos": chaos,
    "subfinder": subfinder_source,
}

# sources that are polite/slow; cap their concurrency
_SLOW = {"crtsh": 2, "certspotter": 1, "wayback": 2}
_SOURCE_TIMEOUT = {"crtsh": 40.0, "wayback": 30.0, "certspotter": 20.0, "subfinder": 90.0}
AVAILABLE = list(SOURCES)


async def subfinder_bulk(roots: list[str]) -> set[str]:
    """One subfinder process for all roots - far cheaper than per-root runs."""
    binary = ensure_tool("subfinder")
    if not binary:
        raise RuntimeError("subfinder not installed")
    args = [binary]
    for root in roots:
        args += ["-d", root]
    args += ["-silent", "-timeout", "20", "-nc"]
    proc = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=max(120, 25 * len(roots)))
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("subfinder timeout") from None
    hosts: set[str] = set()
    for line in out.decode("utf-8", "ignore").splitlines():
        h = normalize_host(line)
        if h and any(h == r or h.endswith("." + r) for r in roots) and is_valid_host(h):
            hosts.add(h)
    return hosts


# --------------------------------------------------------------------------- #
# orchestration
# --------------------------------------------------------------------------- #


async def collect(
    roots: list[str],
    *,
    log: Log,
    sources: list[str] | None = None,
    concurrency: int = 6,
    proxy: str | None = None,
    user_agent: str | None = None,
) -> dict[str, set[str]]:
    """Query every source for every root. Returns {host: {sources}}."""
    selected = [s for s in (sources or AVAILABLE) if s in SOURCES]
    bulk_subfinder = "subfinder" in selected
    selected = [s for s in selected if s != "subfinder"]
    found: dict[str, set[str]] = {}
    stats: dict[str, dict[str, int]] = {}
    errors: list[str] = []

    limits = {
        name: asyncio.Semaphore(n) for name, n in _SLOW.items()
    }
    global_sem = asyncio.Semaphore(concurrency)
    lock = asyncio.Lock()

    headers = {"User-Agent": user_agent or "reconx/1.0", "Accept": "*/*"}

    async with httpx.AsyncClient(
        timeout=_TIMEOUT,
        verify=False,
        follow_redirects=True,
        headers=headers,
        proxy=proxy,
        limits=httpx.Limits(max_connections=concurrency * 3, max_keepalive_connections=concurrency),
    ) as client:

        async def run_one(source: str, root: str) -> None:
            fn = SOURCES[source]
            async with global_sem:
                if source in limits:
                    async with limits[source]:
                        res = await _guard(source, root, fn, client)
                else:
                    res = await _guard(source, root, fn, client)
            async with lock:
                st = stats.setdefault(source, {"queries": 0, "hosts": 0, "errors": 0})
                st["queries"] += 1
                st["hosts"] += len(res.hosts)
                if res.error:
                    st["errors"] += 1
                    errors.append(f"{source}:{root}: {res.error}")
                for h in res.hosts:
                    found.setdefault(h, set()).add(source)

        tasks = [run_one(s, r) for r in roots for s in selected]
        if bulk_subfinder:
            async def run_subfinder() -> None:
                try:
                    hosts = await subfinder_bulk(roots)
                except Exception as exc:  # noqa: BLE001
                    async with lock:
                        stats.setdefault("subfinder", {"queries": 1, "hosts": 0, "errors": 1})
                        errors.append(f"subfinder: {type(exc).__name__}: {exc}"[:120])
                    return
                async with lock:
                    stats["subfinder"] = {"queries": 1, "hosts": len(hosts), "errors": 0}
                    for h in hosts:
                        found.setdefault(h, set()).add("subfinder")

            tasks.append(run_subfinder())
        await asyncio.gather(*tasks)

    for name, st in sorted(stats.items()):
        log.debug(f"passive {name:<12} roots={st['queries']:<3} hosts={st['hosts']:<6} errors={st['errors']}")
    if errors:
        log.debug("passive errors: " + " | ".join(errors[:6]))
    return found


async def _guard(
    source: str,
    root: str,
    fn: Callable[[httpx.AsyncClient, str], Awaitable[set[str]]],
    client: httpx.AsyncClient,
) -> SourceResult:
    import time

    t0 = time.monotonic()
    timeout = _SOURCE_TIMEOUT.get(source, 20.0)
    try:
        hosts = await asyncio.wait_for(fn(client, root), timeout=timeout)
        return SourceResult(source, root, {h for h in hosts if h}, None, time.monotonic() - t0)
    except Exception as exc:  # noqa: BLE001
        return SourceResult(source, root, set(), f"{type(exc).__name__}: {exc}"[:120], time.monotonic() - t0)

"""Asynchronous DNS: raw UDP client pool, wildcard detection, brute, permutation."""

from __future__ import annotations

import asyncio
import random
import socket
import string
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .rawdns import DNSClient
from .util import Log, normalize_host, pool as async_pool

# Prefixes/suffixes used to expand discovered names (alterx-style, curated).
PERM_PREFIXES = [
    "dev", "staging", "stage", "test", "uat", "qa", "preprod", "pre", "prod",
    "beta", "alpha", "demo", "old", "new", "backup", "bak", "tmp", "temp",
    "sandbox", "sbx", "lab", "internal", "external", "intranet", "extranet",
    "api", "api-v2", "admin", "portal", "panel", "console", "dashboard",
    "app", "web", "mobile", "m", "www", "cdn", "static", "assets", "media",
    "vpn", "sso", "auth", "login", "id", "accounts", "oauth", "gateway",
    "proxy", "edge", "lb", "origin", "git", "ci", "cd", "jenkins", "gitlab",
    "grafana", "kibana", "prometheus", "monitoring", "metrics", "db", "sql",
    "redis", "cache", "queue", "worker", "cron", "docs", "wiki", "support",
    "help", "status", "blog", "shop", "store", "pay", "payments", "billing",
    "crm", "erp", "hr", "jobs", "careers", "partner", "vendor", "customer",
    "secure", "files", "upload", "download", "mail", "smtp", "imap", "pop",
]

PERM_SUFFIXES = [
    "-dev", "-staging", "-stage", "-test", "-uat", "-qa", "-preprod", "-pre",
    "-prod", "-beta", "-demo", "-old", "-new", "-backup", "-bak", "-tmp",
    "-temp", "-sandbox", "-sbx", "-v1", "-v2", "-v3", "-api", "-api-v2",
    "-admin", "-internal", "-external", "-app", "-web", "-mobile", "-m",
    "-cdn", "-static", "-assets", "-media", "-vpn", "-sso", "-auth",
    "-login", "-gateway", "-proxy", "-edge", "-origin", "-db", "-files",
    "-upload", "-secure", "1", "2", "3", "01", "02",
]

_ENV_JOINERS = ["-", ".", ""]


@dataclass
class DNSResult:
    name: str
    ips: list[str] = field(default_factory=list)
    cname: str | None = None
    status: str = "nxdomain"  # ok | cname | nxdomain | timeout | error
    elapsed: float = 0.0

    @property
    def alive(self) -> bool:
        return bool(self.ips) or bool(self.cname)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "ips": self.ips,
            "cname": self.cname,
            "status": self.status,
        }


class ResolverPool:
    """N independent UDP DNS clients behind one concurrency gate."""

    def __init__(
        self,
        nameservers: Sequence[str],
        *,
        timeout: float = 4.0,
        concurrency: int = 150,
        retries: int = 1,
        log: Log | None = None,
        sockets: int | None = None,
    ) -> None:
        self.timeout = timeout
        self.retries = max(0, retries)
        self.log = log
        self._ns = [ns for ns in nameservers if ns] or ["1.1.1.1", "8.8.8.8"]
        n = sockets or max(2, min(8, 1 + concurrency // 120))
        self._clients = [
            DNSClient(self._shuffled_ns(), timeout=max(1.2, timeout * 0.5), attempts=2)
            for _ in range(n)
        ]
        self._rr = 0
        self._sem = asyncio.Semaphore(concurrency)
        self._stats = {"queries": 0, "ok": 0, "nxdomain": 0, "timeout": 0, "error": 0}
        self._lock = asyncio.Lock()
        self._prepared = False

    async def prepare(self, log: Log | None = None) -> None:
        """Drop nameservers that don't answer from this network.

        Without this, ~20% of queries sit through the full retry cycle against
        a blackholed resolver and throughput collapses.
        """
        if self._prepared:
            return
        self._prepared = True

        async def check(ns: str) -> bool:
            c = DNSClient([ns], timeout=1.4, attempts=1)
            try:
                ans = await c.resolve("example.com")
                return bool(ans.ips)
            except Exception:  # noqa: BLE001
                return False
            finally:
                c.close()

        results = await asyncio.gather(*(check(ns) for ns in self._ns))
        good = [ns for ns, ok in zip(self._ns, results) if ok]
        if len(good) >= 2:
            for c in self._clients:
                c.close()
            self._ns = good
            n = len(self._clients)
            self._clients = [
                DNSClient(self._shuffled_ns(), timeout=max(1.0, self.timeout * 0.4), attempts=2)
                for _ in range(n)
            ]
            if log:
                log.debug(f"resolvers: {len(good)}/{len(results)} healthy")
        elif log:
            log.warn("fewer than 2 resolvers answered the health check; using all")

    def _shuffled_ns(self) -> list[str]:
        ns = list(self._ns)
        random.shuffle(ns)
        return ns

    # ------------------------------------------------------------------ #
    async def resolve(self, name: str, rtype: str = "A") -> DNSResult:
        name = normalize_host(name)
        t0 = time.monotonic()
        if not name:
            return DNSResult(name, status="error")
        async with self._sem:
            client = self._clients[self._rr % len(self._clients)]
            self._rr += 1
            try:
                raw = await client.resolve(name)
            except Exception:  # noqa: BLE001 - network level
                raw = None
        if raw is None:
            res = DNSResult(name, status="error")
        elif raw.ips:
            res = DNSResult(name, ips=raw.ips, cname=raw.cname, status="ok")
        elif raw.cname:
            res = DNSResult(name, cname=raw.cname, status="cname")
        elif raw.rcode == 3:
            res = DNSResult(name, status="nxdomain")
        elif getattr(raw, "failed", False):
            res = DNSResult(name, status="timeout")
        elif raw.rcode == 0:
            res = DNSResult(name, status="nxdomain")
        else:
            res = DNSResult(name, status="error")
        res.elapsed = time.monotonic() - t0
        async with self._lock:
            self._stats["queries"] += 1
            key = "ok" if res.status in ("ok", "cname") else res.status
            if key in self._stats:
                self._stats[key] += 1
            else:
                self._stats["error"] += 1
        return res

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    def close(self) -> None:
        for c in self._clients:
            c.close()


# --------------------------------------------------------------------------- #
# wildcard handling
# --------------------------------------------------------------------------- #


def random_label(n: int = 12) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


async def detect_wildcard(pool: ResolverPool, zone: str, *, samples: int = 3) -> set[str]:
    """Return the wildcard IP signature for *zone* (empty set if none)."""
    names = [f"{random_label()}.{zone}" for _ in range(samples)]
    results = await asyncio.gather(*(pool.resolve(n) for n in names))
    hits = [r for r in results if r.ips]
    if len(hits) < 2:
        return set()
    sig = set(hits[0].ips)
    for r in hits[1:]:
        sig &= set(r.ips)
    if sig:
        return sig
    union: set[str] = set()
    for r in hits:
        union |= set(r.ips)
    return union


async def wildcard_map(
    pool: ResolverPool, roots: Sequence[str], log: Log | None = None
) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    results = await asyncio.gather(*(detect_wildcard(pool, r) for r in roots))
    for root, sig in zip(roots, results):
        if sig:
            out[root] = sig
            if log:
                log.debug(f"wildcard detected for {root}: {', '.join(sorted(sig)[:3])}")
    return out


def _root_for(name: str, roots: Sequence[str]) -> str | None:
    best = None
    for r in roots:
        if name == r or name.endswith("." + r):
            if best is None or len(r) > len(best):
                best = r
    return best


def permutations(
    known: Iterable[str], roots: Sequence[str], *, limit: int = 6000, per_name: int = 24
) -> list[str]:
    known_set = set(known)
    out: list[str] = []
    out_set: set[str] = set()
    for name in known_set:
        root = _root_for(name, roots)
        if not root or name == root:
            continue
        prefix = name[: -(len(root) + 1)]
        if not prefix:
            continue
        variants_a: list[str] = []
        variants_b: list[str] = []
        for env in PERM_PREFIXES[:20]:
            for joiner in _ENV_JOINERS[:2]:
                variants_a.append(f"{env}{joiner}{prefix}.{root}")
        for suf in PERM_SUFFIXES:
            variants_b.append(f"{prefix}{suf}.{root}")
        if "." in prefix:
            head = prefix.split(".", 1)[0]
            for env in ("dev", "staging", "test", "prod"):
                variants_b.append(f"{head}-{env}.{root}")
                variants_b.append(f"{env}-{head}.{root}")
        variants: list[str] = []
        for i in range(max(len(variants_a), len(variants_b))):
            if i < len(variants_a):
                variants.append(variants_a[i])
            if i < len(variants_b):
                variants.append(variants_b[i])
        count = 0
        for v in variants:
            if v in known_set or v in out_set:
                continue
            out_set.add(v)
            out.append(v)
            count += 1
            if count >= per_name or len(out) >= limit:
                break
        if len(out) >= limit:
            break
    return out


async def bruteforce(
    pool: ResolverPool,
    roots: Sequence[str],
    words: Sequence[str],
    *,
    concurrency: int = 150,
    wildcards: dict[str, set[str]] | None = None,
    log: Log | None = None,
    extra_skip: set[str] | None = None,
) -> list[DNSResult]:
    wildcards = wildcards or {}
    skip = extra_skip or set()
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    for root in roots:
        for word in words:
            w = word.strip().lower()
            if not w or w in skip:
                continue
            name = f"{w}.{root}"
            if name in seen:
                continue
            seen.add(name)
            candidates.append((name, root))

    async def one(item: tuple[str, str]) -> DNSResult | None:
        name, root = item
        res = await pool.resolve(name)
        if not res.alive:
            return None
        if root in wildcards and res.ips and set(res.ips) <= wildcards[root]:
            return None
        return res

    return await async_pool(
        candidates, one, concurrency, label="dns-brute", total=len(candidates), log=log
    )


def load_words(path: Path | None, fallback: Sequence[str] = ()) -> list[str]:
    words: list[str] = []
    if path and Path(path).exists():
        for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                words.append(line)
    if not words:
        words = list(fallback)
    seen: set[str] = set()
    out: list[str] = []
    for w in words:
        if w not in seen:
            seen.add(w)
            out.append(w)
    return out


def cert_names_to_hosts(names: Iterable[str]) -> list[str]:
    """Normalise SAN/CN values: strip wildcards, spaces, emails."""
    out: list[str] = []
    for raw in names:
        for part in str(raw).replace("\n", " ").split():
            p = part.strip().strip("*.")
            p = p.lower().rstrip(".")
            if "@" in p or not p or " " in p:
                continue
            if p.startswith("*."):
                p = p[2:]
            out.append(p)
    return out

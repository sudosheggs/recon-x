"""Pipeline orchestration: scope → subs → resolve → probe → urls → js → audit → report."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import audit as audit_mod
from . import report
from .config import Settings
from .jsext import collect_script_urls, download_js, scan_summary, write_artifacts
from .passive import collect as passive_collect
from .probe import HostResult, make_client, probe_host
from .resolver import (
    DNSResult, ResolverPool, bruteforce, cert_names_to_hosts, load_words,
    permutations, wildcard_map,
)
from .scope import Scope
from .urls import classify, collect_urls, links_from_body
from .util import (
    HostLimiter, Log, RateLimiter, Sink, atomic_write, atomic_write_json,
    human_duration, is_ip, is_valid_host, load_json, normalize_host,
    pool as async_pool,
)

INTERESTING_SUB = re.compile(
    r"(^|[.\-])(dev|staging|stage|test|uat|qa|preprod|prod|beta|demo|old|new|"
    r"admin|internal|intranet|vpn|sso|auth|login|portal|dashboard|panel|console|"
    r"git|gitlab|jenkins|ci|cd|build|deploy|grafana|kibana|prometheus|monitor|"
    r"db|database|sql|redis|mongo|backup|bak|files|upload|download|ftp|"
    r"api|rest|graphql|partner|vendor|staging|sandbox|lab|legacy)([.\-]|$)",
    re.I,
)


@dataclass
class StageInfo:
    name: str
    elapsed: float
    detail: dict[str, Any]


class Pipeline:
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.log = Log(
            level="debug" if settings.verbose else ("error" if settings.quiet else "info"),
            color=settings.color,
        )
        self.ws = settings.paths()
        self.ws.create()
        self.started = time.time()
        self.started_mono = time.monotonic()
        self.stage_times: dict[str, float] = {}
        self.scope: Scope | None = None
        self.roots: list[str] = []
        self.dns: ResolverPool | None = None
        self.rate = RateLimiter(settings.rate)
        self.host_limit = HostLimiter(settings.per_host)

        self.passive_found: dict[str, set[str]] = {}
        self.subs: set[str] = set()
        self.resolved: dict[str, DNSResult] = {}
        self.probed: dict[str, HostResult] = {}
        self.body_findings: dict[str, list[dict[str, Any]]] = {}
        self.scripts: set[str] = set()
        self.links: set[str] = set()
        self.related_hosts: set[str] = set()
        self.url_data: dict[str, Any] = {}
        self.js_summary: dict[str, Any] = {}
        self.audits: list[dict[str, Any]] = []
        self.state: dict[str, Any] = {}
        self._resume = settings.resume

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    def _lock(self) -> None:
        lock = self.ws.root / ".reconx.lock"
        if lock.exists():
            try:
                pid = int(lock.read_text().strip() or "0")
            except ValueError:
                pid = 0
            if pid and Path(f"/proc/{pid}").exists() and not self.s.force:
                raise RuntimeError(f"another reconx run is active (pid {pid}) in {self.ws.root}")
        lock.write_text(str(os.getpid()))

    def _unlock(self) -> None:
        try:
            (self.ws.root / ".reconx.lock").unlink()
        except OSError:
            pass

    def _stage_start(self, name: str) -> None:
        self.log.stage(name)
        self._t0 = time.monotonic()

    def _stage_end(self, name: str) -> None:
        elapsed = time.monotonic() - getattr(self, "_t0", time.monotonic())
        self.stage_times[name] = elapsed
        self.log.debug(f"stage {name} finished in {human_duration(elapsed)}")

    # ------------------------------------------------------------------ #
    async def run(self) -> dict[str, Any]:
        self._lock()
        try:
            self._prepare_scope()
            await self._stage_passive()
            await self._stage_active()
            await self._stage_probe()
            if self.s.cert_round:
                await self._stage_cert_feedback()
            await self._stage_urls()
            await self._stage_js()
            await self._stage_audit()
            data = self._assemble()
            report.write_all(self.ws, data)
            report.print_summary(self.log, data)
            self._save_state(data)
            return data
        finally:
            if self.dns:
                self.dns.close()
            self._unlock()

    # ------------------------------------------------------------------ #
    # scope
    # ------------------------------------------------------------------ #
    def _prepare_scope(self) -> None:
        self._stage_start("scope")
        target = normalize_host(self.s.target) if self.s.target else None
        scope = Scope.from_files([Path(p) for p in self.s.scope_files], target)
        if self.s.exclude:
            for entry in self.s.exclude:
                scope.add(entry, exclude=True, source="--exclude")
        for entry in self.s.extra_hosts:
            scope.add(entry, source="--host")
        self.scope = scope

        roots = scope.apexes
        # prioritise the target's own registrable domain, then shallow roots
        if target:
            base = target
            roots.sort(key=lambda r: (0 if r == base or r.endswith("." + base) else 1, r.count("."), r))
        self.roots = roots[: self.s.max_roots]

        # persist the effective scope for the record
        lines = [f"# reconx effective scope — {time.strftime('%Y-%m-%d %H:%M:%S')}"]
        seen_labels: set[str] = set()
        for r in scope.includes + scope.excludes:
            label = r.label()
            if label in seen_labels:
                continue
            seen_labels.add(label)
            lines.append(label)
        atomic_write(self.ws.scope_copy, "\n".join(lines) + "\n")

        self.log.info(f"scope: {len(scope.includes)} include rules, {len(scope.excludes)} exclusions")
        self.log.info(f"roots: {', '.join(self.roots[:8])}" + (" …" if len(self.roots) > 8 else ""))
        if scope.skipped:
            self.log.debug(f"skipped scope entries: {scope.skipped[:5]}")
        self._stage_end("scope")

    # ------------------------------------------------------------------ #
    # passive
    # ------------------------------------------------------------------ #
    async def _stage_passive(self) -> None:
        if not self.s.passive:
            self.passive_found = self._load_passive()
            return
        if self._resume and self.ws.subs_passive.exists() and self.ws.subs_passive.stat().st_size > 0:
            self.log.stage("passive subdomains (resume)")
            self.passive_found = self._load_passive()
            self.log.info(f"loaded {len(self.passive_found)} hosts from {self.ws.subs_passive}")
            return

        self._stage_start(f"passive subdomains ({len(self.roots)} roots)")
        found = await passive_collect(
            self.roots,
            log=self.log,
            sources=self.s.passive_sources,
            concurrency=self.s.passive_concurrency,
            proxy=self.s.proxy,
            user_agent=self.s.user_agent,
        )
        # keep only in-scope
        self.passive_found = {h: src for h, src in found.items() if self.scope.in_scope(h)}
        with Sink(self.ws.subs_passive) as sink:
            sink.add_many(sorted(self.passive_found))
        attribution = {h: sorted(src) for h, src in self.passive_found.items()}
        atomic_write_json(self.ws.subs / "passive_sources.json", attribution)
        self.log.ok(f"passive: {len(self.passive_found)} unique in-scope hosts")
        self._stage_end("passive")

    def _load_passive(self) -> dict[str, set[str]]:
        from .util import read_lines

        hosts = read_lines(self.ws.subs_passive)
        attribution = load_json(self.ws.subs / "passive_sources.json", {}) or {}
        return {h: set(attribution.get(h, ["passive"])) for h in hosts}

    # ------------------------------------------------------------------ #
    # active
    # ------------------------------------------------------------------ #
    async def _stage_active(self) -> None:
        self._stage_start("active subdomains")
        known: set[str] = set(self.passive_found) | set(self.scope.seed_hosts)

        if not self.s.active:
            self.subs = set(known)
            self._write_all_subs()
            self._stage_end("active")
            return

        self.dns = ResolverPool(
            self.s.resolvers,
            timeout=self.s.dns_timeout,
            concurrency=self.s.dns_concurrency,
            log=self.log,
        )
        await self.dns.prepare(self.log)

        brute_roots = [r for r in self.roots if self.scope.in_scope(r) or self.scope.in_scope("x." + r)][: self.s.brute_roots]
        if not brute_roots:
            brute_roots = self.roots[: self.s.brute_roots]

        if self.s.brute and brute_roots:
            self.log.info(f"wildcard detection on {len(brute_roots)} roots")
            wildcards = await wildcard_map(self.dns, brute_roots, self.log)
            words = load_words(self.s.wordlist)
            if len(words) > self.s.max_words:
                self.log.debug(f"wordlist capped at {self.s.max_words} words (from {len(words)})")
                words = words[: self.s.max_words]
            self.log.info(f"brute forcing {len(words)} words × {len(brute_roots)} roots")
            results = await bruteforce(
                self.dns, brute_roots, words,
                concurrency=self.s.dns_concurrency,
                wildcards=wildcards,
                log=self.log,
                extra_skip={h.split(".")[0] for h in known},
            )
            with Sink(self.ws.subs_brute) as sink:
                sink.add_many(sorted(r.name for r in results))
            known |= {r.name for r in results}
            self.log.ok(f"brute: {len(results)} live hosts")
        else:
            Sink(self.ws.subs_brute).close()

        if self.s.permute and known:
            self.log.info("generating permutations of discovered names")
            perms = permutations(known, self.roots, limit=self.s.permute_limit)
            perms = [p for p in perms if p not in known and self.scope.in_scope(p)]
            self.log.info(f"resolving {len(perms)} permutations")
            perm_results = await async_pool(
                perms, self.dns.resolve, self.s.dns_concurrency,
                label="dns-permute", total=len(perms), log=self.log,
            )
            with Sink(self.ws.subs_permuted) as sink:
                sink.add_many(sorted(r.name for r in perm_results if r.alive))
            known |= {r.name for r in perm_results if r.alive}
            self.log.ok(f"permute: {len([r for r in perm_results if r.alive])} live hosts")
        else:
            Sink(self.ws.subs_permuted).close()

        self.subs = known
        self._write_all_subs()

        # resolve everything once; probe stage consumes this
        await self._resolve_all(sorted(self.subs))
        self._stage_end("active")

    def _write_all_subs(self) -> None:
        inside, outside = self.scope.filter(sorted(self.subs))
        with Sink(self.ws.subs_all) as sink:
            sink.add_many(inside)
        with Sink(self.ws.subs_oos) as sink:
            sink.add_many(outside)
        self.subs = set(inside)
        if outside:
            self.log.debug(f"{len(outside)} discovered hosts fall outside scope")

    async def _resolve_all(self, names: list[str]) -> None:
        if self.dns is None:
            self.dns = ResolverPool(self.s.resolvers, timeout=self.s.dns_timeout,
                                    concurrency=self.s.dns_concurrency, log=self.log)
            await self.dns.prepare(self.log)
        todo = [n for n in names if n not in self.resolved]
        if not todo:
            return

        async def one(name: str) -> DNSResult:
            if n := name:
                if is_ip(n):
                    return DNSResult(n, ips=[n], status="ok")
            return await self.dns.resolve(name)

        self.log.info(f"resolving {len(todo)} hostnames")
        results = await async_pool(
            todo, one, self.s.dns_concurrency, label="dns-resolve", total=len(todo), log=self.log
        )
        for r in results:
            self.resolved[r.name] = r
        with Sink(self.ws.subs_resolved) as sink:
            for name in sorted(self.resolved):
                r = self.resolved[name]
                if r.alive:
                    sink.add(f"{name}|{','.join(r.ips)}|{r.cname or ''}|{r.status}")
        self.log.ok(f"resolved: {sum(1 for r in self.resolved.values() if r.alive)} live")

    # ------------------------------------------------------------------ #
    # probe
    # ------------------------------------------------------------------ #
    async def _stage_probe(self) -> None:
        if self._resume and self.ws.live_json.exists():
            self.log.stage("http probe (resume)")
            self._load_live()
            self.log.info(f"loaded {len(self.probed)} live hosts from {self.ws.live_json}")
            return

        self._stage_start("http probe")
        if self.dns is None:
            self.dns = ResolverPool(self.s.resolvers, timeout=self.s.dns_timeout,
                                    concurrency=self.s.dns_concurrency, log=self.log)
            await self.dns.prepare(self.log)
        unresolved = [n for n in sorted(self.subs) if n not in self.resolved]
        if unresolved:
            await self._resolve_all(unresolved)
        live_names = [
            n for n in sorted(self.subs)
            if n in self.resolved and self.resolved[n].alive
        ]
        if len(live_names) > self.s.max_hosts:
            self.log.warn(f"capping probe to {self.s.max_hosts} hosts (of {len(live_names)})")
            live_names = live_names[: self.s.max_hosts]

        self.log.info(f"probing {len(live_names)} hosts with {self.s.http_concurrency} workers")
        await self._probe_many(live_names)
        self._save_live()
        self.log.ok(f"live: {len(self.probed)} hosts")
        self._stage_end("probe")

    async def _probe_many(self, names: list[str]) -> None:
        sem = asyncio.Semaphore(max(1, self.s.http_concurrency))
        async with make_client(self.s) as client:

            async def one(name: str) -> None:
                async with sem:
                    dns = self.resolved.get(name)
                    res = await probe_host(
                        name, client,
                        settings=self.s,
                        limiter=self.rate,
                        host_limiter=self.host_limit,
                        log=self.log,
                        ips=dns.ips if dns else None,
                        cname=dns.cname if dns else None,
                    )
                if res is None:
                    return
                # extract everything body-dependent now, then free memory
                body_findings = audit_mod.audit_body(res)
                scripts = collect_script_urls([res], [])
                links = links_from_body(res.body, res.final_url or res.url)
                if body_findings:
                    self.body_findings[res.host] = [f.as_dict() for f in body_findings]
                self.scripts.update(scripts)
                self.links.update(links)
                # harvest hosts from redirect targets
                for hop in res.redirects:
                    host = normalize_host(hop.get("url", ""))
                    if host and self.scope.in_scope(host):
                        self.related_hosts.add(host)
                host = normalize_host(res.final_url or "")
                if host and self.scope.in_scope(host):
                    self.related_hosts.add(host)
                if res.cname and self.scope.in_scope(res.cname):
                    self.related_hosts.add(normalize_host(res.cname))
                res.body = ""
                self.probed[res.host] = res

            await async_pool(names, one, self.s.http_concurrency, label="probe",
                             total=len(names), log=self.log, progress_every=25)

    def _save_live(self) -> None:
        hosts = [self.probed[h].to_dict() for h in sorted(self.probed)]
        atomic_write_json(self.ws.live_json, hosts)
        urls: list[str] = []
        for h in sorted(self.probed):
            res = self.probed[h]
            if res.url:
                urls.append(res.url)
            for hop in res.redirects:
                if hop.get("url"):
                    urls.append(hop["url"])
        with Sink(self.ws.live_txt) as sink:
            sink.add_many(urls)
        with Sink(self.ws.js / "scripts.txt") as sink:
            sink.add_many(sorted(self.scripts))
        with Sink(self.ws.urls / "links.txt") as sink:
            sink.add_many(sorted(self.links))
        atomic_write_json(self.ws.audit / "body_findings.json", self.body_findings)

    def _load_live(self) -> None:
        data = load_json(self.ws.live_json, []) or []
        for item in data:
            res = HostResult.from_dict(item)
            if res.host:
                self.probed[res.host] = res
        self.body_findings = load_json(self.ws.audit / "body_findings.json", {}) or {}
        from .util import read_lines

        self.scripts = set(read_lines(self.ws.js / "scripts.txt"))
        self.links = set(read_lines(self.ws.urls / "links.txt"))
        for res in self.probed.values():
            if res.cname and self.scope and self.scope.in_scope(res.cname):
                self.related_hosts.add(res.cname)
            for hop in res.redirects:
                h = normalize_host(hop.get("url", ""))
                if h and self.scope and self.scope.in_scope(h):
                    self.related_hosts.add(h)
        # ensure subs set exists for later stages
        self.subs |= set(self.probed)

    # ------------------------------------------------------------------ #
    # certificate transparency feedback
    # ------------------------------------------------------------------ #
    async def _stage_cert_feedback(self) -> None:
        if not self.probed:
            return
        self._stage_start("certificate SAN feedback")
        candidates: set[str] = set()
        for res in self.probed.values():
            if res.tls and res.tls.sans:
                candidates.update(cert_names_to_hosts(res.tls.sans))
        candidates |= self.related_hosts
        candidates = {
            c for c in candidates
            if is_valid_host(c) and self.scope.in_scope(c) and c not in self.probed
        }
        if not candidates:
            self.log.info("no new in-scope names from certificates")
            self._stage_end("cert")
            return
        cap = 300
        if len(candidates) > cap:
            self.log.debug(f"cert feedback capped at {cap} of {len(candidates)}")
            candidates = set(sorted(candidates)[:cap])
        self.log.info(f"new names from TLS/redirects: {len(candidates)}")
        await self._resolve_all(sorted(candidates))
        new_live = [c for c in candidates if c in self.resolved and self.resolved[c].alive]
        if new_live:
            await self._probe_many(sorted(new_live))
            self._save_live()
            self.subs |= set(new_live)
            self._write_all_subs()
        self.log.ok(f"cert round added {len(new_live)} live hosts")
        self._stage_end("cert")

    # ------------------------------------------------------------------ #
    # urls
    # ------------------------------------------------------------------ #
    async def _stage_urls(self) -> None:
        if self._resume and self.ws.urls_all.exists():
            self.log.stage("url discovery (resume)")
            from .util import read_lines

            urls = read_lines(self.ws.urls_all)
            self.url_data = load_json(self.ws.urls_classified, {}) or classify(urls)
            self.log.info(f"loaded {len(urls)} urls from {self.ws.urls_all}")
            return
        self._stage_start("url discovery")
        pages = list(self.probed.values())
        urls, sources = await collect_urls(
            pages, self.roots, self.scope, self.s, self.log, extra_urls=self.links
        )
        if self.s.crawl or self.s.historical:
            self.log.info(f"urls: {len(urls)} in-scope (sources: "
                          f"{', '.join(f'{k}={len(v)}' for k, v in sources.items() if v)})")
        with Sink(self.ws.urls_all) as sink:
            sink.add_many(urls)
        self.url_data = classify(urls)
        self.url_data["sources"] = {k: len(v) for k, v in sources.items()}
        atomic_write_json(self.ws.urls_classified, self.url_data)
        self.log.ok(f"urls: {self.url_data['total']} unique, "
                    f"{len(self.url_data['buckets'].get('api', []))} api")
        self._stage_end("urls")

    # ------------------------------------------------------------------ #
    # js
    # ------------------------------------------------------------------ #
    async def _stage_js(self) -> None:
        if not self.s.js:
            return
        if self._resume and self.ws.js_manifest.exists():
            self.log.stage("javascript (resume)")
            manifest = load_json(self.ws.js_manifest, {}) or {}
            self.js_summary = manifest.get("summary", {}) or {}
            self.log.info(f"loaded JS summary: {self.js_summary.get('files', 0)} files")
            return

        self._stage_start("javascript analysis")
        live_hosts = set(self.probed)
        # priority: scripts referenced by live pages, then JS found on live hosts,
        # then historical URLs on the smallest/first hosts.
        first: list[str] = []
        seen: set[str] = set()
        for u in sorted(self.scripts):
            if self.scope.in_scope_url(u) and u not in seen:
                seen.add(u)
                first.append(u)
        historical = [u for u in self.url_data.get("buckets", {}).get("js", [])
                      if self.scope.in_scope_url(u) and u not in seen]

        def rank(url: str) -> tuple[int, int, int, int, str]:
            parts = urlsplit(url)
            host = normalize_host(url) or ""
            return (
                0 if host in live_hosts else 1,
                0 if parts.scheme == "https" else 1,
                parts.path.count("/"),
                len(url),
                url,
            )

        ordered = first + sorted(historical, key=rank)
        # collapse http/https twins and duplicate paths on the same host
        deduped: list[str] = []
        seen_paths: set[tuple[str, str]] = set()
        for u in ordered:
            parts = urlsplit(u)
            key = (parts.netloc.lower(), parts.path.rstrip("/"))
            if key in seen_paths:
                continue
            seen_paths.add(key)
            deduped.append(u)
        filtered = deduped
        if len(filtered) > self.s.js_limit:
            self.log.debug(f"js capped at {self.s.js_limit} of {len(filtered)}")
            filtered = filtered[: self.s.js_limit]
        self.log.info(f"analysing {len(filtered)} JS bundles")

        files = []
        async with make_client(self.s) as client:
            results = await async_pool(
                filtered,
                lambda u: download_js(client, u, self.ws.js / "files", self.rate,
                                      max_bytes=self.s.max_js_bytes),
                min(24, self.s.http_concurrency),
                label="js", total=len(filtered), log=self.log,
            )
            files = results

        self.js_summary = scan_summary(files, self.s.target or (self.roots[0] if self.roots else None))
        # JS-referenced hosts feed the next passive/active round in later runs
        for h in self.js_summary.get("related_hosts", []):
            if self.scope.in_scope(h):
                self.related_hosts.add(h)
        write_artifacts(self.ws, self.js_summary, files)
        self.log.ok(
            f"js: {self.js_summary['files']} bundles, "
            f"{len(self.js_summary['endpoints'])} endpoints, "
            f"{len(self.js_summary['secrets'])} secret candidates"
        )
        self._stage_end("js")

    # ------------------------------------------------------------------ #
    # audit
    # ------------------------------------------------------------------ #
    async def _stage_audit(self) -> None:
        self._stage_start("security audit")
        hosts = [self.probed[h] for h in sorted(self.probed)]
        exposure_budget = self.s.exposure_limit
        sem = asyncio.Semaphore(self.s.http_concurrency)
        lock = asyncio.Lock()

        async with make_client(self.s) as client:

            async def one(res: HostResult) -> dict[str, Any] | None:
                nonlocal exposure_budget
                async with sem:
                    extra = []
                    body = self.body_findings.get(res.host, [])
                    extra.extend(audit_mod.Finding(**f) for f in body)
                    if self.s.cors_probe and res.url:
                        cf = await audit_mod.cors_probe(client, res.final_url or res.url, self.rate)
                        if cf:
                            extra.append(cf)
                    if self.s.exposures and res.status and 200 <= res.status < 400 and res.url:
                        async with lock:
                            allowed = exposure_budget > 0
                            if allowed:
                                exposure_budget -= 1
                        if allowed:
                            extra.extend(await audit_mod.check_exposures(
                                client, res.final_url or res.url, self.rate))
                    return audit_mod.audit_host(res, extra)

            audits = await async_pool(hosts, one, self.s.http_concurrency,
                                      label="audit", total=len(hosts), log=self.log,
                                      progress_every=20)

        self.audits = [a for a in audits if a]
        atomic_write_json(self.ws.audit_json, self.audits)
        totals = audit_mod.summarize(self.audits)
        self.log.ok(
            "audit: " + ", ".join(f"{k} {v}" for k, v in sorted(totals.items()))
            if totals else "audit: no findings"
        )
        self._stage_end("audit")

    # ------------------------------------------------------------------ #
    # assembly
    # ------------------------------------------------------------------ #
    def _assemble(self) -> dict[str, Any]:
        interesting = sorted(
            h for h in self.subs if INTERESTING_SUB.search(h)
        )
        source_counts: dict[str, int] = {}
        for _host, srcs in self.passive_found.items():
            for s in srcs:
                source_counts[s] = source_counts.get(s, 0) + 1
        if self.ws.subs_brute.exists():
            from .util import read_lines

            n = len(read_lines(self.ws.subs_brute))
            if n:
                source_counts["bruteforce"] = n
            n = len(read_lines(self.ws.subs_permuted))
            if n:
                source_counts["permutations"] = n

        data: dict[str, Any] = {
            "target": self.s.target,
            "name": self.ws.root.name,
            "mode": self.s.mode,
            "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started)),
            "duration": time.monotonic() - self.started_mono,
            "scope": {
                **(self.scope.summary() if self.scope else {}),
                "skipped": len(self.scope.skipped) if self.scope else 0,
            },
            "roots": self.roots,
            "subs": {
                "total": len(self.subs),
                "passive": len(self.passive_found),
                "brute": source_counts.get("bruteforce", 0),
                "permuted": source_counts.get("permutations", 0),
                "sources": source_counts,
                "interesting": interesting[:200],
            },
            "hosts": [self.probed[h].to_dict() for h in sorted(self.probed)],
            "audits": self.audits,
            "urls": self.url_data,
            "js": self.js_summary,
            "stats": {
                "stages": {k: round(v, 2) for k, v in self.stage_times.items()},
                "dns": self.dns.stats() if self.dns else {},
                "resolved": len(self.resolved),
            },
            "report_path": "" if self.s.json_only else str(self.ws.report_md),
            "findings_path": str(self.ws.findings_json),
            "json_only": self.s.json_only,
        }
        return data

    def _save_state(self, data: dict[str, Any]) -> None:
        self.state = {
            "version": 1,
            "target": self.s.target,
            "signature": self._signature(),
            "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "duration": round(data["duration"], 1),
            "counts": {
                "subdomains": data["subs"]["total"],
                "hosts": len(data["hosts"]),
                "findings": sum(len(a.get("findings", [])) for a in data["audits"]),
            },
            "stages": {k: round(v, 2) for k, v in self.stage_times.items()},
        }
        atomic_write_json(self.ws.state_file, self.state)

    def _signature(self) -> str:
        blob = json.dumps({
            "target": self.s.target,
            "scope": [r.label() for r in (self.scope.includes + self.scope.excludes)] if self.scope else [],
            "roots": self.roots,
            "mode": self.s.mode,
        }, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# watch mode
# --------------------------------------------------------------------------- #


async def watch(settings: Settings, log: Log | None = None) -> list[str]:
    """Passive-only diff against subs/all.txt — ideal for a daily cron."""
    log = log or Log()
    ws = settings.paths()
    ws.create()
    target = normalize_host(settings.target or "")
    scope = Scope.from_files([Path(p) for p in settings.scope_files], target)
    roots = scope.apexes[: settings.max_roots]
    found = await passive_collect(roots, log=log, sources=settings.passive_sources,
                                  concurrency=settings.passive_concurrency,
                                  proxy=settings.proxy, user_agent=settings.user_agent)
    current = {h for h in found if scope.in_scope(h)}
    known: set[str] = set()
    if ws.subs_all.exists():
        from .util import read_lines

        known = set(read_lines(ws.subs_all))
    new = sorted(current - known)
    if new:
        with Sink(ws.subs_all, resume=True) as sink:
            sink.add_many(new)
        with Sink(ws.subs / "new.txt", resume=True) as sink:
            sink.add_many(new)
    log.ok(f"watch: {len(current)} current, {len(new)} new")
    for h in new:
        print(h)
    return new

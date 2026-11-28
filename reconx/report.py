"""Report generation: Markdown, JSON findings, CSV host inventory."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .util import atomic_write, atomic_write_json, human_duration, mask

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_ICON = {"critical": "CRIT", "high": "HIGH", "medium": "MED ", "low": "LOW ", "info": "INFO"}


def _cell(value: Any, limit: int = 80) -> str:
    text = str(value or "").replace("|", "\\|").replace("\n", " ").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(_cell(c) for c in row) + " |")
    return "\n".join(out)


def _sev_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def render_markdown(data: dict[str, Any]) -> str:
    hosts: list[dict[str, Any]] = data.get("hosts", [])
    audits: list[dict[str, Any]] = data.get("audits", [])
    subs = data.get("subs", {})
    js = data.get("js", {}) or {}
    urls = data.get("urls", {}) or {}
    scope = data.get("scope", {})

    all_findings: list[dict[str, Any]] = []
    for a in audits:
        for f in a.get("findings", []):
            all_findings.append({**f, "host": a.get("host"), "url": a.get("url")})
    counts = _sev_counts(all_findings)
    grades: dict[str, int] = {}
    for a in audits:
        g = a.get("grade", "?")
        grades[g] = grades.get(g, 0) + 1

    lines: list[str] = []
    lines.append(f"# Recon report — {data.get('target') or data.get('name', 'target')}")
    lines.append("")
    lines.append(
        f"Generated **{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}** · "
        f"duration **{human_duration(data.get('duration', 0))}** · mode **{data.get('mode', 'normal')}**"
    )
    lines.append("")

    # ---------------- executive summary ----------------
    lines.append("## Executive summary")
    lines.append("")
    live = [h for h in hosts if h.get("status")]
    lines.append(
        f"- **{subs.get('total', 0)}** unique subdomains discovered "
        f"({subs.get('passive', 0)} passive, {subs.get('brute', 0)} brute, {subs.get('permuted', 0)} permuted)"
    )
    lines.append(f"- **{len(live)}** live HTTP(S) hosts probed")
    lines.append(
        f"- Security findings: **{counts.get('critical', 0)} critical**, "
        f"**{counts.get('high', 0)} high**, **{counts.get('medium', 0)} medium**, "
        f"**{counts.get('low', 0)} low**, {counts.get('info', 0)} info"
    )
    if grades:
        lines.append("- Header grade distribution: " + ", ".join(f"{g}:{n}" for g, n in sorted(grades.items())))
    lines.append(
        f"- **{js.get('files', 0)}** JS bundles analysed → "
        f"**{len(js.get('endpoints', []))}** endpoints, "
        f"**{len(js.get('secrets', []))}** potential secrets"
    )
    lines.append(
        f"- **{urls.get('total', 0)}** URLs classified "
        f"({len(urls.get('buckets', {}).get('api', []))} API, "
        f"{len(urls.get('buckets', {}).get('interesting', []))} with interesting params)"
    )
    lines.append("")

    # ---------------- scope ----------------
    lines.append("## Scope")
    lines.append("")
    lines.append(f"- Include rules: **{scope.get('includes', 0)}** · exclusions: **{scope.get('excludes', 0)}**")
    roots = data.get("roots", [])
    if roots:
        lines.append(f"- Enumeration roots ({len(roots)}): " + ", ".join(f"`{r}`" for r in roots[:30]))
    skipped = scope.get("skipped", 0)
    if skipped:
        lines.append(f"- Skipped (ineligible / unparsable) scope entries: {skipped}")
    lines.append("")

    # ---------------- subdomains ----------------
    lines.append("## Subdomain discovery")
    lines.append("")
    sources = subs.get("sources", {})
    if sources:
        lines.append(_table(["Source", "Hosts"], [[k, v] for k, v in sorted(sources.items(), key=lambda kv: -kv[1])]))
        lines.append("")
    interesting_subs = subs.get("interesting", [])
    if interesting_subs:
        lines.append("### Interesting hostnames")
        lines.append("")
        lines.append(", ".join(f"`{s}`" for s in interesting_subs[:80]))
        lines.append("")

    # ---------------- live hosts ----------------
    lines.append("## Live hosts")
    lines.append("")
    if not live:
        lines.append("_No live hosts._")
    else:
        rows = []
        for h in sorted(live, key=lambda x: x.get("host", "")):
            grade = next((a.get("grade") for a in audits if a.get("host") == h.get("host")), "")
            rows.append([
                h.get("host"), h.get("status"), h.get("title", "")[:60],
                h.get("server", "")[:30], ",".join(h.get("tech", [])[:4]),
                grade, ", ".join(h.get("ips", [])[:2]),
            ])
        lines.append(_table(["Host", "Status", "Title", "Server", "Tech", "Grade", "IPs"], rows[:300]))
        if len(rows) > 300:
            lines.append(f"\n_+{len(rows) - 300} more hosts in `findings/hosts.csv`._")
    lines.append("")

    # ---------------- findings ----------------
    lines.append("## Security findings")
    lines.append("")
    if not all_findings:
        lines.append("_No findings._")
    else:
        lines.append(_table(
            ["Severity", "Check", "Host", "Detail"],
            [[SEV_ICON.get(f["severity"], f["severity"]), f["check"], f.get("host", ""), f.get("detail", "")]
             for f in sorted(all_findings, key=lambda x: SEV_ORDER.get(x["severity"], 9))[:120]],
        ))
        lines.append("")

    # ---------------- JS ----------------
    lines.append("## JavaScript analysis")
    lines.append("")
    lines.append(f"- Bundles downloaded: **{js.get('files', 0)}** ({js.get('bytes', 0) / 1024:.0f} KiB), failed: {js.get('failed', 0)}")
    secrets = js.get("secrets", [])
    if secrets:
        lines.append("")
        lines.append("### Potential secrets")
        lines.append("")
        lines.append(_table(
            ["Severity", "Type", "Value (masked)", "Source"],
            [[SEV_ICON.get(s["severity"], s["severity"]), s["kind"], s["value_masked"], s.get("source_url", "")]
             for s in secrets[:40]],
        ))
        lines.append("\n_Full values are in `findings/findings.json`; treat as sensitive._")
    api = js.get("api_endpoints", [])
    if api:
        lines.append("")
        lines.append(f"### API endpoints from JS ({len(api)})")
        lines.append("")
        lines.append(", ".join(f"`{e}`" for e in api[:80]))
    if js.get("sourcemaps"):
        lines.append("")
        lines.append("### Source maps")
        lines.append("")
        lines.append(", ".join(f"`{m}`" for m in js["sourcemaps"][:20]))
    if js.get("sibling_domains"):
        lines.append("")
        lines.append("### Related domains referenced by JS")
        lines.append("")
        lines.append(", ".join(f"`{d}`" for d in js["sibling_domains"][:30]))
    lines.append("")

    # ---------------- URLs ----------------
    lines.append("## URL surface")
    lines.append("")
    buckets = urls.get("buckets", {})
    if buckets:
        lines.append(_table(["Category", "Count"], [[k, len(v)] for k, v in sorted(buckets.items(), key=lambda kv: -len(kv[1]))]))
        lines.append("")
    iparams = urls.get("interesting_params", [])
    if iparams:
        lines.append("Top parameters: " + ", ".join(f"`{k}`({v})" for k, v in iparams[:20]))
        lines.append("")
    for cat in ("api", "auth", "upload", "admin", "redirect"):
        sample = buckets.get(cat, [])[:10]
        if sample:
            lines.append(f"**{cat}** sample:")
            lines.append("")
            lines.append("\n".join(f"- `{u}`" for u in sample))
            lines.append("")

    # ---------------- next steps ----------------
    lines.append("## Suggested next steps")
    lines.append("")
    steps = []
    if counts.get("high") or counts.get("critical"):
        steps.append("Review high/critical findings first — `findings/findings.json` has full evidence.")
    if buckets.get("idor"):
        steps.append("IDOR candidates: sequential/UUID paths were found — test object ownership with two accounts.")
    if buckets.get("api"):
        steps.append("Pull OpenAPI/Swagger specs and diff documented vs enforced auth.")
    if secrets:
        steps.append("Validate leaked keys against their provider (read-only, lowest-privilege check).")
    if buckets.get("upload"):
        steps.append("Test upload endpoints for content-type bypass, SVG/HTML stored XSS, path traversal.")
    if js.get("sourcemaps"):
        steps.append("Reconstruct source from exposed source maps — grep for internal routes and feature flags.")
    if not steps:
        steps.append("Expand the wordlist / add API keys to subfinder, then re-run in `aggressive` mode.")
    lines.extend(f"- {s}" for s in steps)
    lines.append("")
    lines.append("---")
    lines.append("_Generated by reconx. Authorised testing only._")
    return "\n".join(lines)


def render_csv(hosts: list[dict[str, Any]], audits: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    grade_by_host = {a.get("host"): a for a in audits}
    writer = csv.writer(buf)
    writer.writerow([
        "host", "url", "status", "title", "server", "powered_by", "tech", "grade",
        "score", "ips", "cname", "tls_issuer", "tls_days_left",
    ])
    for h in sorted(hosts, key=lambda x: x.get("host", "")):
        a = grade_by_host.get(h.get("host"), {})
        tls = h.get("tls") or {}
        writer.writerow([
            h.get("host"), h.get("url"), h.get("status"), h.get("title"),
            h.get("server"), h.get("powered_by"), ";".join(h.get("tech", [])),
            a.get("grade", ""), a.get("score", ""), ";".join(h.get("ips", [])),
            h.get("cname") or "", tls.get("issuer", ""), tls.get("days_left", ""),
        ])
    return buf.getvalue()


def write_all(ws, data: dict[str, Any]) -> None:
    if not data.get("json_only"):
        atomic_write(ws.report_md, render_markdown(data))
    atomic_write_json(ws.findings_json, data)
    atomic_write(ws.hosts_csv, render_csv(data.get("hosts", []), data.get("audits", [])))
    # audit markdown (findings only, no recon noise)
    audit_lines = ["# Security audit", ""]
    for a in sorted(data.get("audits", []), key=lambda x: x.get("score", 100)):
        if not a.get("findings"):
            continue
        audit_lines.append(f"## {a.get('host')} — grade {a.get('grade')} (score {a.get('score')})")
        audit_lines.append("")
        for f in a.get("findings", []):
            audit_lines.append(f"- **[{f['severity']}]** {f['check']} — {f['detail']}")
            if f.get("evidence"):
                audit_lines.append(f"  - evidence: `{f['evidence'][:160]}`")
        audit_lines.append("")
    atomic_write(ws.audit_md, "\n".join(audit_lines))


def print_summary(log, data: dict[str, Any]) -> None:
    hosts = data.get("hosts", [])
    audits = data.get("audits", [])
    findings = [f for a in audits for f in a.get("findings", [])]
    counts = _sev_counts(findings)
    subs = data.get("subs", {})
    log.info(f"subdomains   {subs.get('total', 0)}  "
             f"(passive {subs.get('passive', 0)}, brute {subs.get('brute', 0)}, permute {subs.get('permuted', 0)})")
    log.info(f"live hosts   {len([h for h in hosts if h.get('status')])}")
    log.info(f"findings     {counts.get('critical', 0)} critical, {counts.get('high', 0)} high, "
             f"{counts.get('medium', 0)} medium, {counts.get('low', 0)} low")
    js = data.get("js", {}) or {}
    log.info(f"js           {js.get('files', 0)} bundles, {len(js.get('endpoints', []))} endpoints, "
             f"{len(js.get('secrets', []))} secrets")
    log.info(f"urls         {data.get('urls', {}).get('total', 0)}")
    if data.get("report_path"):
        log.ok(f"report       {data['report_path']}")
    else:
        log.ok(f"findings     {data.get('findings_path', '')}")

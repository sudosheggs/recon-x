"""Security posture audit: headers, cookies, TLS, CORS, known exposure paths."""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

import httpx

from .probe import HostResult
from .util import RateLimiter

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 4, "info": 0}


@dataclass
class Finding:
    check: str
    severity: str
    detail: str
    evidence: str = ""
    category: str = "headers"

    def as_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": self.evidence,
            "category": self.category,
        }


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

_CSP_SPLIT = re.compile(r";\s*")
_JSONP = re.compile(r"^[\w$.]+\(.*\)\s*;?$", re.S)


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for directive in _CSP_SPLIT.split(value or ""):
        parts = directive.strip().split()
        if not parts:
            continue
        out[parts[0].lower()] = [p.lower() for p in parts[1:]]
    return out


def parse_set_cookie(raw: str) -> dict[str, Any]:
    parts = [p.strip() for p in raw.split(";")]
    name, _, value = parts[0].partition("=")
    attrs: dict[str, Any] = {"name": name.strip(), "value": value, "raw": raw}
    for part in parts[1:]:
        k, sep, v = part.partition("=")
        key = k.strip().lower()
        if not key:
            continue
        attrs[key] = v.strip() if sep else True
    return attrs


def _num(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return 0


# --------------------------------------------------------------------------- #
# header checks
# --------------------------------------------------------------------------- #


def audit_headers(res: HostResult) -> list[Finding]:
    findings: list[Finding] = []
    h = res.headers
    https = res.scheme == "https"

    # --- HSTS -----------------------------------------------------------
    if https:
        hsts = h.get("strict-transport-security")
        if not hsts:
            findings.append(Finding(
                "HSTS missing", "medium",
                "No Strict-Transport-Security header; first-visit SSL-strip downgrade is possible.",
            ))
        else:
            max_age = 0
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if m:
                max_age = int(m.group(1))
            if max_age < 15_552_000:
                findings.append(Finding(
                    "HSTS max-age too short", "low",
                    f"max-age={max_age}s (< 180 days).", hsts,
                ))
            if "includesubdomains" not in hsts.lower():
                findings.append(Finding(
                    "HSTS missing includeSubDomains", "info",
                    "Subdomains can still be downgraded.", hsts,
                ))

    # --- CSP ------------------------------------------------------------
    csp_raw = h.get("content-security-policy")
    if not csp_raw:
        findings.append(Finding(
            "CSP missing", "medium",
            "No Content-Security-Policy; XSS impact is unmitigated.",
        ))
        csp: dict[str, list[str]] = {}
    else:
        csp = parse_csp(csp_raw)
        script = csp.get("script-src") or csp.get("default-src") or []
        joined = " ".join(script)
        if "'unsafe-inline'" in joined:
            findings.append(Finding(
                "CSP allows unsafe-inline", "medium",
                "script-src permits inline script, weakening XSS defence.", csp_raw[:200],
            ))
        if "'unsafe-eval'" in joined:
            findings.append(Finding(
                "CSP allows unsafe-eval", "low",
                "script-src permits eval().", csp_raw[:200],
            ))
        if any(x in ("*", "http:", "https:", "data:") for x in script):
            findings.append(Finding(
                "CSP script-src too permissive", "medium",
                f"script-src contains wildcard scheme/source: {joined[:120]}", csp_raw[:200],
            ))
        if "object-src" not in csp and "'none'" not in (csp.get("default-src") or []):
            findings.append(Finding(
                "CSP object-src not locked down", "low",
                "Legacy plugin content (Flash/PDF) not restricted.", csp_raw[:200],
            ))

    # --- clickjacking ---------------------------------------------------
    xfo = h.get("x-frame-options", "")
    has_frame_ancestors = "frame-ancestors" in csp
    if not xfo and not has_frame_ancestors:
        findings.append(Finding(
            "Clickjacking protection missing", "medium",
            "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            category="headers",
        ))
    elif xfo and xfo.strip().lower() not in ("deny", "sameorigin"):
        findings.append(Finding(
            "X-Frame-Options invalid", "low",
            f"Value {xfo!r} is not DENY/SAMEORIGIN (ALLOW-FROM is unsupported).", xfo,
        ))

    # --- MIME sniffing --------------------------------------------------
    if not h.get("x-content-type-options"):
        findings.append(Finding(
            "X-Content-Type-Options missing", "low",
            "MIME sniffing enabled; user-uploaded content may execute.", 
        ))

    # --- referrer / permissions ----------------------------------------
    ref = h.get("referrer-policy", "")
    if not ref:
        findings.append(Finding(
            "Referrer-Policy missing", "low",
            "Full URLs (often with tokens) leak cross-origin via Referer.",
        ))
    elif ref.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        findings.append(Finding(
            "Weak Referrer-Policy", "low",
            f"Policy {ref!r} leaks full URL on cross-origin requests.", ref,
        ))

    if not h.get("permissions-policy"):
        findings.append(Finding(
            "Permissions-Policy missing", "info",
            "Camera/microphone/geolocation not explicitly restricted.",
        ))

    # --- version disclosure ---------------------------------------------
    for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                "x-runtime", "x-generator", "x-drupal-cache", "x-varnish"):
        val = h.get(hdr, "")
        if val and re.search(r"\d+\.\d+", str(val)):
            findings.append(Finding(
                "Version disclosure", "low",
                f"{hdr}: {val} reveals component version.", str(val),
            ))

    # --- deprecated / debug headers -------------------------------------
    for hdr in ("x-debug-token", "x-debug-token-link", "x-php-debug"):
        if hdr in h:
            findings.append(Finding(
                "Debug header exposed", "medium",
                f"{hdr} present in production response.", str(h.get(hdr)),
            ))

    return findings


# --------------------------------------------------------------------------- #
# cookie checks
# --------------------------------------------------------------------------- #


def audit_cookies(res: HostResult) -> list[Finding]:
    findings: list[Finding] = []
    https = res.scheme == "https"
    for raw in res.set_cookie:
        c = parse_set_cookie(raw)
        name = c["name"]
        if not name:
            continue
        label = f"cookie '{name}'"

        if https and "secure" not in c:
            findings.append(Finding(
                "Cookie without Secure", "medium",
                f"{label} can be sent over plaintext HTTP.", f"{name}=…",
                "cookies",
            ))
        if "httponly" not in c:
            findings.append(Finding(
                "Cookie without HttpOnly", "low",
                f"{label} readable from JavaScript (XSS session theft).", f"{name}=…",
                "cookies",
            ))
        samesite = str(c.get("samesite", "")).lower()
        if not samesite:
            findings.append(Finding(
                "Cookie without SameSite", "low",
                f"{label} has no SameSite attribute.", f"{name}=…", "cookies",
            ))
        elif samesite == "none" and "secure" not in c:
            findings.append(Finding(
                "SameSite=None without Secure", "medium",
                f"{label} is rejected by modern browsers or sent insecurely.",
                f"{name}=…", "cookies",
            ))

        if name.startswith("__Host-"):
            if "secure" not in c or "domain" in c or str(c.get("path", "")) != "/":
                findings.append(Finding(
                    "__Host- prefix violated", "medium",
                    f"{label} must be Secure, Path=/ and have no Domain.", f"{name}=…",
                    "cookies",
                ))
        elif name.startswith("__Secure-") and "secure" not in c:
            findings.append(Finding(
                "__Secure- prefix violated", "medium",
                f"{label} must be Secure.", f"{name}=…", "cookies",
            ))

        expires = c.get("expires")
        if expires:
            import email.utils
            from datetime import datetime, timezone

            try:
                dt = email.utils.parsedate_to_datetime(str(expires))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                days = (dt - datetime.now(timezone.utc)).days
                if days > 400:
                    findings.append(Finding(
                        "Cookie lifetime > 400 days", "info",
                        f"{label} expires in {days} days; browsers cap at 400.",
                        f"{name}=…", "cookies",
                    ))
            except (TypeError, ValueError):
                pass
    return findings


# --------------------------------------------------------------------------- #
# TLS checks
# --------------------------------------------------------------------------- #


def audit_tls(res: HostResult) -> list[Finding]:
    findings: list[Finding] = []
    tls = res.tls
    if not tls or tls.error:
        return findings
    if tls.expired:
        findings.append(Finding(
            "TLS certificate expired", "medium",
            f"Certificate expired {tls.not_after} (issuer {tls.issuer}).",
            tls.not_after, "tls",
        ))
    elif tls.days_left is not None and tls.days_left < 14:
        findings.append(Finding(
            "TLS certificate expiring", "low",
            f"Certificate expires in {tls.days_left} days ({tls.not_after}).",
            tls.not_after, "tls",
        ))
    if tls.version in ("TLSv1", "TLSv1.1"):
        findings.append(Finding(
            "Deprecated TLS version", "medium",
            f"Negotiated {tls.version}.", tls.version, "tls",
        ))
    return findings


# --------------------------------------------------------------------------- #
# body / information disclosure
# --------------------------------------------------------------------------- #

_BODY_SIGNATURES: list[tuple[str, str, str, str]] = [
    (r"Traceback \(most recent call last\)", "Python stack trace", "high", r"File \"[^\"]+\", line \d+"),
    (r"(?:System|Microsoft)\.[\w.]+Exception", ".NET exception trace", "high", r"[A-Za-z]+Exception: [^<\n]{0,120}"),
    (r"java\.lang\.[A-Za-z]+Exception|org\.springframework\.[\w.]+", "Java stack trace", "high", r"(?:java|org)[\w.]*Exception[^<\n]{0,120}"),
    (r"Warning: mysql_|SQLSTATE\[|ORA-\d{5}|PostgreSQL.*ERROR", "SQL error disclosure", "high", r"(?:SQLSTATE|ORA-\d{5})[^<\n]{0,120}"),
    (r"Whitelabel Error Page", "Spring Boot error page", "low", r"Whitelabel Error Page"),
    (r"<title>Index of /", "Directory listing enabled", "medium", r"Index of /[^<]{0,80}"),
    (r"phpinfo\(\)|PHP Version \d+\.\d+", "phpinfo exposed", "high", r"PHP Version [\d.]+"),
    (r"<address>Apache/[\d.]+ Server at", "Apache default page", "info", r"Apache/[\d.]+"),
    (r"Welcome to nginx!", "nginx default page", "info", r"Welcome to nginx"),
    (r"iisstart\.htm", "IIS default page", "info", r"iisstart"),
]

_COMPILED_SIGS = [(re.compile(p, re.I), name, sev, re.compile(ev, re.I)) for p, name, sev, ev in _BODY_SIGNATURES]


def audit_body(res: HostResult) -> list[Finding]:
    findings: list[Finding] = []
    body = res.body[:300_000]
    if not body:
        return findings
    for pattern, name, sev, evidence_re in _COMPILED_SIGS:
        m = pattern.search(body)
        if not m:
            continue
        ev = ""
        em = evidence_re.search(body)
        if em:
            ev = re.sub(r"\s+", " ", em.group(0))[:160]
        findings.append(Finding(
            name, sev,
            f"Response body of {res.url} exposes {name.lower()}.",
            ev, "disclosure",
        ))
    # JSONP-style CORS bait or reflected origin is handled in cors_probe.
    return findings


# --------------------------------------------------------------------------- #
# CORS probe
# --------------------------------------------------------------------------- #

CORS_ORIGIN = "https://reconx-probe.invalid"


async def cors_probe(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
) -> Finding | None:
    await limiter.acquire()
    try:
        r = await client.get(url, headers={"Origin": CORS_ORIGIN})
    except Exception:  # noqa: BLE001
        return None
    acao = r.headers.get("access-control-allow-origin", "")
    acac = r.headers.get("access-control-allow-credentials", "").lower()
    if not acao:
        return None
    if acao == CORS_ORIGIN and acac == "true":
        return Finding(
            "CORS reflects arbitrary origin with credentials", "high",
            "Any website can read authenticated responses from this endpoint.",
            f"ACAO={acao} ACAC={acac}", "cors",
        )
    if acao == CORS_ORIGIN:
        return Finding(
            "CORS reflects arbitrary origin", "medium",
            "Attacker origin is allowed; impact depends on response sensitivity.",
            f"ACAO={acao}", "cors",
        )
    if acao == "null":
        return Finding(
            "CORS trusts null origin", "medium",
            "Sandboxed iframes / data: URLs can read this resource.",
            f"ACAO={acao}", "cors",
        )
    if acao == "*" and acac == "true":
        return Finding(
            "CORS wildcard with credentials", "medium",
            "Invalid but frequently misconfigured; verify browser behaviour.",
            f"ACAO=* ACAC={acac}", "cors",
        )
    return None


# --------------------------------------------------------------------------- #
# exposure paths
# --------------------------------------------------------------------------- #

_EXPOSURES: list[tuple[str, str, str, Any]] = [
    ("/.git/HEAD", ".git repository exposed", "high", lambda t, c, b: b.startswith("ref:")),
    ("/.env", ".env file exposed", "high",
     lambda t, c, b: bool(re.search(r"^[A-Z0-9_]{3,}=.+$", b, re.M)) and "<html" not in b[:400].lower()),
    ("/.well-known/security.txt", "security.txt present", "info", lambda t, c, b: "contact:" in b.lower()),
    ("/server-status", "Apache server-status exposed", "medium", lambda t, c, b: "apache server status" in b.lower()),
    ("/server-info", "Apache server-info exposed", "medium", lambda t, c, b: "apache server information" in b.lower()),
    ("/actuator/health", "Spring Actuator health exposed", "low",
     lambda t, c, b: b.strip().startswith("{") and '"status"' in b),
    ("/actuator/env", "Spring Actuator env exposed", "high",
     lambda t, c, b: b.strip().startswith("{") and "propertySources" in b),
    ("/swagger-ui.html", "Swagger UI exposed", "info",
     lambda t, c, b: bool(re.search(r"swaggeruibundle|swagger-ui\.(?:css|js)|swagger-resources", b, re.I))),
    ("/v3/api-docs", "OpenAPI spec exposed", "info",
     lambda t, c, b: ('"openapi"' in b or '"swagger"' in b) and b.strip().startswith("{")),
    ("/.DS_Store", ".DS_Store exposed", "low", lambda t, c, b: b.startswith("\x00\x00\x00\x01Bud1")),
    ("/phpinfo.php", "phpinfo exposed", "high", lambda t, c, b: "php version" in b.lower()),
]


async def check_exposures(
    client: httpx.AsyncClient,
    base_url: str,
    limiter: RateLimiter,
    *,
    max_bytes: int = 32_768,
    budget: float = 20.0,
) -> list[Finding]:
    findings: list[Finding] = []
    base = base_url.rstrip("/")
    loop_started = time.monotonic()

    # soft-404 baseline: many apps answer 200 with a generic page for any path,
    # which would otherwise make every exposure look present.
    token = "reconx-" + hashlib.sha1(base.encode()).hexdigest()[:12]
    soft_status = 0
    soft_len = -1
    soft_ctype = ""
    await limiter.acquire()
    try:
        probe = await client.get(f"{base}/{token}", follow_redirects=False)
        soft_status = probe.status_code
        soft_len = len(probe.content)
        soft_ctype = probe.headers.get("content-type", "")
    except Exception:  # noqa: BLE001
        pass

    for path, name, severity, validator in _EXPOSURES:
        if time.monotonic() - loop_started > budget:
            break
        await limiter.acquire()
        try:
            r = await client.get(base + path, follow_redirects=False)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code not in (200, 401, 403):
            continue
        if (
            r.status_code == soft_status
            and soft_len >= 0
            and abs(len(r.content) - soft_len) <= 32
            and r.headers.get("content-type", "") == soft_ctype
        ):
            continue
        ctype = r.headers.get("content-type", "")
        # read raw bytes (latin-1 keeps one char per byte) so binary markers
        # such as .DS_Store still match; only sizes are capped.
        try:
            body = r.content[:max_bytes].decode("latin-1", "ignore")
        except Exception:  # noqa: BLE001
            body = ""
        try:
            ok = validator(r.status_code, ctype, body)
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            findings.append(Finding(
                name, severity, f"{base}{path} is reachable.",
                f"HTTP {r.status_code} {ctype or 'unknown'} {len(r.content)}B", "exposure",
            ))
    return findings


# --------------------------------------------------------------------------- #
# aggregate
# --------------------------------------------------------------------------- #


def grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def audit_host(res: HostResult, extra: Iterable[Finding] | None = None) -> dict[str, Any]:
    findings: list[Finding] = []
    findings += audit_headers(res)
    findings += audit_cookies(res)
    findings += audit_tls(res)
    findings += audit_body(res)
    if extra:
        findings += list(extra)

    # de-duplicate by (check, evidence)
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.check, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    score = 100
    for f in unique:
        score -= SEVERITY_WEIGHT.get(f.severity, 0)
    score = max(0, min(100, score))
    counts: dict[str, int] = {}
    for f in unique:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "host": res.host,
        "url": res.url,
        "score": score,
        "grade": grade(score),
        "counts": counts,
        "findings": [f.as_dict() for f in sorted(unique, key=lambda x: SEVERITY_ORDER.get(x.severity, 9))],
    }


def summarize(audits: list[dict[str, Any]]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for a in audits:
        for sev, n in a.get("counts", {}).items():
            totals[sev] = totals.get(sev, 0) + n
    return totals


def top_findings(audits: list[dict[str, Any]], severity: str = "high", limit: int = 50) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for a in audits:
        for f in a.get("findings", []):
            if f.get("severity") == severity:
                out.append({**f, "host": a.get("host"), "url": a.get("url")})
                if len(out) >= limit:
                    return out
    return out

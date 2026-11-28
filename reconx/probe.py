"""Async HTTP probing: status, title, headers, TLS certificate, tech stack."""

from __future__ import annotations

import asyncio
import hashlib
import html
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

from .util import HostLimiter, Log, RateLimiter, is_ip, normalize_host

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_META_GEN = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_WS = re.compile(r"\s+")

_TEXTUAL = (
    "text/", "application/json", "application/xml", "application/javascript",
    "application/x-javascript", "application/ld+json", "application/graphql",
)


# --------------------------------------------------------------------------- #
# fingerprints: (name, where, pattern)
# --------------------------------------------------------------------------- #

FINGERPRINTS: list[tuple[str, str, str]] = [
    # headers
    ("Cloudflare", "header", r"cloudflare"),
    ("Akamai", "header", r"akamai|ak-bmsc"),
    ("Fastly", "header", r"fastly"),
    ("CloudFront", "header", r"cloudfront"),
    ("Imperva", "header", r"incap_ses|visid_incap"),
    ("Sucuri", "header", r"sucuri"),
    ("F5 BIG-IP", "header", r"big-?ip(?:$|[;/ ])"),
    ("Citrix NetScaler", "header", r"netscaler|citrix"),
    ("Azure Front Door", "header", r"azurefd|afd"),
    ("Nginx", "header", r"^nginx"),
    ("Apache", "header", r"^apache"),
    ("IIS", "header", r"^microsoft-iis"),
    ("LiteSpeed", "header", r"litespeed"),
    ("OpenResty", "header", r"openresty"),
    ("Caddy", "header", r"caddy"),
    ("Envoy", "header", r"envoy"),
    ("Varnish", "header", r"varnish"),
    ("Kestrel", "header", r"kestrel"),
    ("Tomcat", "header", r"tomcat"),
    ("Jetty", "header", r"jetty"),
    ("Gunicorn", "header", r"gunicorn"),
    ("Express", "header", r"express"),
    ("PHP", "header", r"php/"),
    ("ASP.NET", "header", r"asp\.net"),
    ("Next.js", "header", r"next\.js|x-nextjs"),
    ("Vercel", "header", r"vercel"),
    ("Netlify", "header", r"netlify"),
    ("GitHub", "header", r"^github\.com$"),
    ("Shopify", "header", r"shopify|myshopify"),
    ("WordPress", "header", r"wordpress|wp-"),
    ("Drupal", "header", r"drupal"),
    ("Magento", "header", r"magento"),
    ("Keycloak", "header", r"keycloak"),
    ("Okta", "header", r"okta"),
    ("Auth0", "header", r"auth0"),
    ("Sentry", "header", r"sentry"),
    ("Grafana", "header", r"grafana"),
    ("Kibana", "header", r"kibana"),
    ("Elasticsearch", "header", r"elasticsearch"),
    ("MinIO", "header", r"minio"),
    ("Jenkins", "header", r"jenkins"),
    ("GitLab", "header", r"gitlab"),
    ("Jira", "header", r"jira|atlassian"),
    ("Confluence", "header", r"confluence"),
    ("cPanel", "header", r"cpanel"),
    ("Plesk", "header", r"plesk"),
    ("Webmin", "header", r"webmin"),
    ("Spring Boot", "header", r"spring"),
    ("Django", "header", r"django|csrftoken"),
    ("Rails", "header", r"rails|_session_id"),
    ("Laravel", "header", r"laravel"),
    # cookies
    ("PHP", "cookie", r"phpsessid"),
    ("Java", "cookie", r"jsessionid"),
    ("ASP.NET", "cookie", r"asp\.net_sessionid|\.aspxauth"),
    ("Express", "cookie", r"connect\.sid"),
    ("Laravel", "cookie", r"laravel_session|xsrf-token"),
    ("Django", "cookie", r"csrftoken|sessionid"),
    ("Rails", "cookie", r"_rails_session|_session_id"),
    ("WordPress", "cookie", r"wordpress_|wp-settings"),
    ("Cloudflare", "cookie", r"__cfduid|cf_clearance"),
    ("AWS ALB", "cookie", r"awsalb|aws-elb"),
    # body
    ("WordPress", "body", r"wp-content/|wp-includes/"),
    ("Drupal", "body", r"drupal\.js|sites/default/files"),
    ("Joomla", "body", r"/media/jui/|joomla"),
    ("Magento", "body", r"mage/cookies|/static/version\d+/frontend/|magento(?:\.js|/)"),
    ("Shopify", "body", r"cdn\.shopify\.com|shopify\.theme"),
    ("Next.js", "body", r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt", "body", r"__NUXT__|/_nuxt/"),
    ("React", "body", r"react(?:-dom)?[.\-][\w.]*\.js|data-reactroot"),
    ("Vue", "body", r"vue(?:\.runtime)?[.\-][\w.]*\.js|data-v-[0-9a-f]{8}"),
    ("Angular", "body", r"ng-version=|angular[.\-][\w.]*\.js"),
    ("Svelte", "body", r"svelte-[0-9a-z]{6}\.js|__sveltekit"),
    ("Bootstrap", "body", r"bootstrap(?:\.min)?\.css"),
    ("jQuery", "body", r"jquery(?:-\d|\.min)?\.js"),
    ("Google Analytics", "body", r"googletagmanager\.com|google-analytics\.com"),
    ("reCAPTCHA", "body", r"recaptcha/api\.js|g-recaptcha"),
    ("Stripe", "body", r"js\.stripe\.com"),
    ("PayPal", "body", r"paypal\.com/sdk|paypalobjects"),
    ("GraphQL", "body", r"graphql|__schema"),
    ("Swagger UI", "body", r"swagger-ui|swagger-resources"),
    ("Firebase", "body", r"firebase(?:app)?\.js|firebaseio\.com"),
    ("Sentry", "body", r"browser\.sentry-cdn\.com|sentry\.io/api"),
    ("Intercom", "body", r"widget\.intercom\.io"),
    ("Zendesk", "body", r"zdassets\.com|zendesk\.com"),
    ("Akamai", "body", r"akamaihd\.net|akamai\.net"),
    ("Spring Boot", "body", r"Whitelabel Error Page"),
    ("ASP.NET", "body", r"__VIEWSTATE|__EVENTVALIDATION"),
    ("PHP", "body", r"\.php[\"'?]"),
    ("Directory listing", "body", r"<title>Index of /|Directory listing for"),
    ("IIS default", "body", r"iisstart\.htm|Internet Information Services"),
]

_COMPILED_FP = [(n, w, re.compile(p, re.I)) for n, w, p in FINGERPRINTS]


@dataclass
class TLSInfo:
    subject: str = ""
    issuer: str = ""
    sans: list[str] = field(default_factory=list)
    not_before: str = ""
    not_after: str = ""
    days_left: int | None = None
    version: str = ""
    serial: str = ""
    expired: bool = False
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject, "issuer": self.issuer, "sans": self.sans,
            "not_before": self.not_before, "not_after": self.not_after,
            "days_left": self.days_left, "version": self.version,
            "serial": self.serial, "expired": self.expired, "error": self.error,
        }


@dataclass
class HostResult:
    host: str
    url: str = ""
    final_url: str = ""
    scheme: str = ""
    port: int = 443
    status: int = 0
    title: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    set_cookie: list[str] = field(default_factory=list)
    body: str = ""  # kept in memory only, never serialised
    body_hash: str = ""
    content_type: str = ""
    content_length: int = 0
    server: str = ""
    powered_by: str = ""
    tech: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    cname: str | None = None
    tls: TLSInfo | None = None
    redirects: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    elapsed: float = 0.0
    cluster: str = ""

    @property
    def live(self) -> bool:
        return self.status > 0 and not self.error

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host, "url": self.url, "final_url": self.final_url,
            "scheme": self.scheme, "port": self.port, "status": self.status,
            "title": self.title, "headers": self.headers, "set_cookie": self.set_cookie,
            "body_hash": self.body_hash, "content_type": self.content_type,
            "content_length": self.content_length, "server": self.server,
            "powered_by": self.powered_by, "tech": self.tech, "ips": self.ips,
            "cname": self.cname, "tls": self.tls.as_dict() if self.tls else None,
            "redirects": self.redirects, "error": self.error,
            "elapsed": round(self.elapsed, 3), "cluster": self.cluster,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HostResult":
        tls = d.get("tls")
        obj = cls(
            host=d.get("host", ""), url=d.get("url", ""),
            final_url=d.get("final_url", ""), scheme=d.get("scheme", ""),
            port=d.get("port", 443), status=d.get("status", 0),
            title=d.get("title", ""), headers=d.get("headers", {}),
            set_cookie=d.get("set_cookie", []), body_hash=d.get("body_hash", ""),
            content_type=d.get("content_type", ""),
            content_length=d.get("content_length", 0),
            server=d.get("server", ""), powered_by=d.get("powered_by", ""),
            tech=d.get("tech", []), ips=d.get("ips", []),
            cname=d.get("cname"), redirects=d.get("redirects", []),
            error=d.get("error"), elapsed=d.get("elapsed", 0.0),
            cluster=d.get("cluster", ""),
        )
        if tls:
            obj.tls = TLSInfo(
                subject=tls.get("subject", ""), issuer=tls.get("issuer", ""),
                sans=tls.get("sans", []), not_before=tls.get("not_before", ""),
                not_after=tls.get("not_after", ""), days_left=tls.get("days_left"),
                version=tls.get("version", ""), serial=tls.get("serial", ""),
                expired=tls.get("expired", False), error=tls.get("error"),
            )
        return obj


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #


def _tls_sync(host: str, port: int, timeout: float) -> TLSInfo:
    info = TLSInfo()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                info.version = ssock.version() or ""
    except Exception as exc:  # noqa: BLE001
        info.error = f"{type(exc).__name__}: {exc}"[:120]
        return info
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        cert = x509.load_der_x509_certificate(der)
        info.serial = format(cert.serial_number, "x")
        subj = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        info.subject = subj[0].value if subj else ""
        issuer = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        info.issuer = issuer[0].value if issuer else ""
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            info.sans = san.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            info.sans = []
        try:
            nb = cert.not_valid_before_utc
            na = cert.not_valid_after_utc
        except AttributeError:  # cryptography < 42
            nb = cert.not_valid_before.replace(tzinfo=timezone.utc)
            na = cert.not_valid_after.replace(tzinfo=timezone.utc)
        info.not_before = nb.strftime("%Y-%m-%d")
        info.not_after = na.strftime("%Y-%m-%d")
        info.days_left = (na - datetime.now(timezone.utc)).days
        info.expired = info.days_left < 0
    except Exception as exc:  # noqa: BLE001
        info.error = f"cert parse: {type(exc).__name__}: {exc}"[:120]
    return info


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def extract_title(body: str) -> str:
    m = _TITLE_RE.search(body)
    if not m:
        return ""
    title = _TAG_RE.sub(" ", html.unescape(m.group(1)))
    return _WS.sub(" ", title).strip()[:200]


def detect_tech(res: HostResult) -> list[str]:
    found: set[str] = set()
    hdr_blob = "\n".join(f"{k}: {v}" for k, v in res.headers.items()).lower()
    cookie_blob = " ".join(res.set_cookie).lower()
    body = res.body[:400_000]
    meta = _META_GEN.search(body)
    if meta:
        found.add(meta.group(1).strip()[:40])
    for name, where, pattern in _COMPILED_FP:
        try:
            if where == "header":
                target = hdr_blob
            elif where == "cookie":
                target = cookie_blob
            else:
                target = body
            if pattern.search(target):
                found.add(name)
        except re.error:
            continue
    return sorted(found)


def body_cluster_hash(body: str) -> str:
    norm = _WS.sub(" ", body[:200_000].lower()).strip()
    return hashlib.sha1(norm.encode("utf-8", "ignore")).hexdigest()[:16]


def make_client(settings) -> httpx.AsyncClient:  # noqa: ANN001 - avoid circular import
    headers = {
        "User-Agent": settings.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    }
    headers.update(settings.headers or {})
    cookies = settings.cookies or {}
    return httpx.AsyncClient(
        verify=False,
        follow_redirects=True,
        max_redirects=6,
        http2=getattr(settings, "http2", False),
        proxy=getattr(settings, "proxy", None),
        timeout=httpx.Timeout(settings.timeout, connect=min(8.0, settings.timeout)),
        limits=httpx.Limits(
            max_connections=max(10, settings.http_concurrency),
            max_keepalive_connections=max(5, settings.http_concurrency // 2),
            keepalive_expiry=30.0,
        ),
        headers=headers,
        cookies=cookies,
    )


def _decode(chunks: list[bytes], content_type: str, limit: int) -> str:
    raw = b"".join(chunks)[:limit]
    charset = "utf-8"
    m = re.search(r"charset=([\w\-]+)", content_type or "", re.I)
    if m:
        charset = m.group(1)
    try:
        return raw.decode(charset, "ignore")
    except LookupError:
        return raw.decode("utf-8", "ignore")


# --------------------------------------------------------------------------- #
# probe
# --------------------------------------------------------------------------- #


async def probe_host(
    host: str,
    client: httpx.AsyncClient,
    *,
    settings,
    limiter: RateLimiter,
    host_limiter: HostLimiter,
    log: Log | None = None,
    port_hint: int | None = None,
    ips: list[str] | None = None,
    cname: str | None = None,
) -> HostResult | None:
    host = normalize_host(host)
    if not host:
        return None
    res = HostResult(host=host, ips=ips or [], cname=cname)

    candidates: list[tuple[str, int]] = []
    if port_hint:
        schemes = ["https", "http"] if port_hint in (443, 8443, 9443) else ["http", "https"]
        for scheme in schemes:
            candidates.append((scheme, port_hint))
    else:
        candidates = [("https", 443), ("http", 80)]

    t0 = time.monotonic()
    for scheme, port in candidates:
        suffix = "" if port in (80, 443) else f":{port}"
        url = f"{scheme}://{host}{suffix}/"
        sem = host_limiter.get(host)
        async with sem:
            await limiter.acquire()
            try:
                result = await _fetch(client, url, settings)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                    httpx.RemoteProtocolError, httpx.ProxyError, ssl.SSLError,
                    httpx.UnsupportedProtocol, OSError):
                continue
            except httpx.HTTPError as exc:
                if log:
                    log.debug(f"{host}: {type(exc).__name__}: {exc}")
                continue
        if result is None:
            continue
        res.url = url
        res.scheme = scheme
        res.port = port
        res.status = result["status"]
        res.final_url = result["final_url"]
        res.headers = result["headers"]
        res.set_cookie = result["set_cookie"]
        res.body = result["body"]
        res.content_type = result["content_type"]
        res.content_length = result["content_length"]
        res.redirects = result["redirects"]
        res.title = extract_title(res.body)
        res.server = res.headers.get("server", "")
        res.powered_by = res.headers.get("x-powered-by", "")
        res.body_hash = body_cluster_hash(res.body)
        res.tech = detect_tech(res)
        res.elapsed = time.monotonic() - t0
        if scheme == "https":
            loop = asyncio.get_running_loop()
            try:
                res.tls = await asyncio.wait_for(
                    loop.run_in_executor(None, _tls_sync, host, port, min(6.0, settings.timeout)),
                    timeout=min(8.0, settings.timeout + 1),
                )
            except Exception:  # noqa: BLE001
                res.tls = TLSInfo(error="tls probe failed")
        return res
    res.elapsed = time.monotonic() - t0
    res.error = "unreachable"
    return None


async def _fetch(client: httpx.AsyncClient, url: str, settings) -> dict[str, Any] | None:
    max_body = settings.max_body
    async with client.stream("GET", url) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        set_cookie = resp.headers.get_list("set-cookie")
        ctype = headers.get("content-type", "")
        length = 0
        try:
            length = int(headers.get("content-length") or 0)
        except ValueError:
            length = 0
        body = ""
        if any(t in ctype.lower() for t in _TEXTUAL) or not ctype:
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= max_body:
                    break
            body = _decode(chunks, ctype, max_body)
            if not length:
                length = size
        redirects = [
            {
                "url": str(h.url),
                "status": h.status_code,
                "location": h.headers.get("location", ""),
            }
            for h in resp.history
        ]
        return {
            "status": resp.status_code,
            "final_url": str(resp.url),
            "headers": headers,
            "set_cookie": set_cookie,
            "body": body,
            "content_type": ctype,
            "content_length": length,
            "redirects": redirects,
        }

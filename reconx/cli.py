"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import traceback
from pathlib import Path

from . import __version__
from .config import DEFAULT_RESOLVERS, DEFAULT_WORDLIST, PACKAGE_ROOT, Settings
from .util import Log, ensure_tool, read_lines, version_of


def _csv_list(value: str | None) -> list[str] | None:
    if not value:
        return None
    out = [v.strip() for v in value.replace(" ", ",").split(",") if v.strip()]
    if out and out[0].lower() == "all":
        return None
    return out


def _parse_kv(pairs: list[str] | None, sep: str = ":") -> dict[str, str]:
    out: dict[str, str] = {}
    for item in pairs or []:
        if sep in item:
            k, v = item.split(sep, 1)
            out[k.strip()] = v.strip()
    return out


def _parse_cookies(value: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (value or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reconx",
        description="Fast bug-bounty web recon: passive+active subs, probing, "
                    "security audit, JS endpoint/secret extraction.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  reconx run -t example.com\n"
            "  reconx run --scope scope.txt -o hunts/acme --mode aggressive\n"
            "  reconx run --scope h1_scope.csv --no-crawl --js-limit 100\n"
            "  reconx watch -t example.com --mode stealth\n"
            "  reconx doctor\n"
        ),
    )
    p.add_argument("--version", action="version", version=f"reconx {__version__}")
    sub = p.add_subparsers(dest="cmd")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-t", "--target", help="target domain (apex or host)")
    common.add_argument("-s", "--scope", action="append", default=[],
                        help="scope file (.txt or HackerOne/Bugcrowd .csv); repeatable")
    common.add_argument("--host", action="append", default=[], help="extra host to include")
    common.add_argument("--exclude", action="append", default=[], help="host/domain to exclude")
    common.add_argument("-o", "--outdir", help="output directory (default ./hunts/<target>)")
    common.add_argument("--mode", choices=["stealth", "normal", "aggressive"], default="normal")
    common.add_argument("--resolvers", help="comma-separated DNS resolvers")
    common.add_argument("--resolvers-file", help="file with one resolver per line")
    common.add_argument("--wordlist", help="subdomain wordlist path")
    common.add_argument("--json-only", action="store_true", help="suppress markdown report")
    common.add_argument("--resume", action="store_true", help="reuse existing artifacts")
    common.add_argument("--force", action="store_true", help="ignore locks and rerun everything")
    common.add_argument("-q", "--quiet", action="store_true")
    common.add_argument("-v", "--verbose", action="store_true")
    common.add_argument("--no-color", action="store_true")

    tune = argparse.ArgumentParser(add_help=False, description="tuning")
    tune.add_argument("--concurrency", type=int, help="HTTP concurrency")
    tune.add_argument("--dns-concurrency", type=int)
    tune.add_argument("--rate", type=float, help="global requests/second")
    tune.add_argument("--per-host", type=int, help="concurrent requests per host")
    tune.add_argument("--timeout", type=float, help="HTTP timeout seconds")
    tune.add_argument("--max-body", type=int, help="max response bytes to read")
    tune.add_argument("--max-hosts", type=int)
    tune.add_argument("--max-roots", type=int)
    tune.add_argument("--brute-roots", type=int)
    tune.add_argument("--max-words", type=int)
    tune.add_argument("--js-limit", type=int)
    tune.add_argument("--url-limit", type=int)
    tune.add_argument("--exposure-limit", type=int)

    switches = argparse.ArgumentParser(add_help=False)
    switches.add_argument("--no-passive", action="store_true")
    switches.add_argument("--no-active", action="store_true")
    switches.add_argument("--no-brute", action="store_true")
    switches.add_argument("--no-permute", action="store_true")
    switches.add_argument("--no-crawl", action="store_true")
    switches.add_argument("--no-historical", action="store_true")
    switches.add_argument("--no-js", action="store_true")
    switches.add_argument("--no-exposures", action="store_true")
    switches.add_argument("--no-cors", action="store_true")
    switches.add_argument("--no-cert-round", action="store_true")
    switches.add_argument("--ports", action="store_true", help="naabu top-100 port scan")
    switches.add_argument("--http2", action="store_true")
    switches.add_argument("--proxy", help="http(s) proxy URL")
    switches.add_argument("--header", action="append", default=[], help="extra header 'K: V'")
    switches.add_argument("--cookie", help="extra cookies 'k=v; k2=v2'")
    switches.add_argument("--user-agent")
    switches.add_argument("--passive-sources", help="comma list or 'all'")

    run = sub.add_parser("run", parents=[common, tune, switches], help="full recon pipeline")
    run.set_defaults(func="run")

    watch = sub.add_parser("watch", parents=[common, tune, switches],
                           help="passive-only diff (cron friendly)")
    watch.set_defaults(func="watch")

    doc = sub.add_parser("doctor", parents=[common], help="check dependencies and DNS")
    doc.set_defaults(func="doctor")

    rep = sub.add_parser("report", parents=[common], help="re-render report from findings.json")
    rep.set_defaults(func="report")

    return p


def _settings_from(args: argparse.Namespace) -> Settings:
    s = Settings()
    s.target = args.target
    s.scope_files = [Path(p) for p in (args.scope or [])]
    s.extra_hosts = args.host or []
    s.exclude = args.exclude or []
    s.mode = args.mode
    s.resume = bool(getattr(args, "resume", False))
    s.force = bool(getattr(args, "force", False))
    s.quiet = bool(args.quiet)
    s.verbose = bool(args.verbose)
    s.color = False if args.no_color else None
    s.json_only = bool(getattr(args, "json_only", False))
    s.apply_mode()

    if args.target:
        slug = args.target
    elif args.scope:
        slug = Path(args.scope[0]).stem
    else:
        slug = "recon"
    slug = slug.replace("*", "wild").replace("/", "_").replace(":", "_")
    s.outdir = Path(args.outdir) if args.outdir else Path("hunts") / slug

    if getattr(args, "concurrency", None):
        s.http_concurrency = args.concurrency
    if getattr(args, "dns_concurrency", None):
        s.dns_concurrency = args.dns_concurrency
    if getattr(args, "rate", None):
        s.rate = args.rate
    if getattr(args, "per_host", None):
        s.per_host = args.per_host
    for attr, field in (
        ("timeout", "timeout"), ("max_body", "max_body"), ("max_hosts", "max_hosts"),
        ("max_roots", "max_roots"), ("brute_roots", "brute_roots"),
        ("max_words", "max_words"), ("js_limit", "js_limit"),
        ("url_limit", "url_limit"), ("exposure_limit", "exposure_limit"),
    ):
        val = getattr(args, attr, None)
        if val:
            setattr(s, field, val)

    if getattr(args, "no_passive", False):
        s.passive = False
    if getattr(args, "no_active", False):
        s.active = False
    if getattr(args, "no_brute", False):
        s.brute = False
    if getattr(args, "no_permute", False):
        s.permute = False
    if getattr(args, "no_crawl", False):
        s.crawl = False
    if getattr(args, "no_historical", False):
        s.historical = False
    if getattr(args, "no_js", False):
        s.js = False
    if getattr(args, "no_exposures", False):
        s.exposures = False
    if getattr(args, "no_cors", False):
        s.cors_probe = False
    if getattr(args, "no_cert_round", False):
        s.cert_round = False
    if getattr(args, "ports", False):
        s.ports = True
    if getattr(args, "http2", False):
        s.http2 = True
    if getattr(args, "proxy", None):
        s.proxy = args.proxy
    if getattr(args, "user_agent", None):
        s.user_agent = args.user_agent
    headers = _parse_kv(getattr(args, "header", None))
    if headers:
        s.headers = headers
    cookies = _parse_cookies(getattr(args, "cookie", None))
    if cookies:
        s.cookies = cookies
    if getattr(args, "passive_sources", None):
        s.passive_sources = _csv_list(args.passive_sources)

    # resolvers
    resolvers: list[str] = []
    if getattr(args, "resolvers", None):
        resolvers = _csv_list(args.resolvers) or []
    if getattr(args, "resolvers_file", None):
        resolvers += read_lines(args.resolvers_file)
    if resolvers:
        s.resolvers = resolvers

    if getattr(args, "wordlist", None):
        s.wordlist = Path(args.wordlist)
    elif s.wordlist and not Path(s.wordlist).exists():
        s.wordlist = DEFAULT_WORDLIST
    return s


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #


def cmd_doctor(args: argparse.Namespace) -> int:
    log = Log("debug", color=False)
    print(f"reconx {__version__} — environment check\n")
    print(f"python      {sys.version.split()[0]}  ({sys.executable})")
    print(f"wordlist    {DEFAULT_WORDLIST} ({'ok' if DEFAULT_WORDLIST.exists() else 'MISSING'})")

    print("\ndependencies (pip):")
    for mod, required in (("httpx", True), ("cryptography", True), ("dns", False)):
        try:
            m = __import__(mod)
            print(f"  {mod:<14} {getattr(m, '__version__', 'ok')}")
        except Exception:  # noqa: BLE001
            state = "MISSING" if required else "not installed (optional)"
            print(f"  {mod:<14} {state}")

    print("\nexternal tools:")
    for tool in ("subfinder", "httpx", "katana", "gau", "waybackurls", "nuclei",
                 "naabu", "ffuf", "amass", "assetfinder"):
        path = ensure_tool(tool)
        if not path:
            print(f"  {tool:<14} not found (optional)")
            continue
        ver = version_of(path)
        flag = ""
        if tool == "httpx" and "/go/bin/httpx" not in path:
            flag = "  <-- WARNING: this is the Python httpx, not ProjectDiscovery"
        print(f"  {tool:<14} {path}\n                 {ver}{flag}")

    print("\nDNS resolvers:")
    from .resolver import ResolverPool

    resolvers = _csv_list(args.resolvers) if getattr(args, "resolvers", None) else DEFAULT_RESOLVERS
    pool = ResolverPool(resolvers or DEFAULT_RESOLVERS, concurrency=40)

    async def check() -> None:
        await pool.prepare(Log("debug"))
        probes = ["example.com", "github.com", "cloudflare.com"]
        for name in probes:
            r = await pool.resolve(name)
            print(f"  {name:<18} {r.status:<9} {', '.join(r.ips[:2])}")
        print(f"  healthy resolvers: {len(pool._ns)}/{len(resolvers or DEFAULT_RESOLVERS)}")
        pool.close()

    try:
        asyncio.run(check())
    except Exception as exc:  # noqa: BLE001
        print(f"  DNS check failed: {type(exc).__name__}: {exc}")
    print("\nok — run: reconx run -t <domain>")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from . import report
    from .util import load_json

    s = _settings_from(args)
    ws = s.paths()
    data = load_json(ws.findings_json)
    if not data:
        print(f"no findings.json in {ws.findings_json}", file=sys.stderr)
        return 1
    report.write_all(ws, data)
    print(f"wrote {ws.report_md}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .pipeline import Pipeline

    s = _settings_from(args)
    if not s.scope_files and not s.target:
        print("error: pass --target and/or --scope", file=sys.stderr)
        return 2
    try:
        asyncio.run(Pipeline(s).run())
        return 0
    except KeyboardInterrupt:
        print("\ninterrupted — partial artifacts kept; rerun with --resume", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001
        if s.verbose:
            traceback.print_exc()
        else:
            print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


def cmd_watch(args: argparse.Namespace) -> int:
    from .pipeline import watch

    s = _settings_from(args)
    if not s.scope_files and not s.target:
        print("error: pass --target and/or --scope", file=sys.stderr)
        return 2
    log = Log("debug" if s.verbose else "info", color=s.color)
    asyncio.run(watch(s, log))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = getattr(args, "func", None)
    if not cmd:
        parser.print_help()
        return 0
    if cmd == "doctor":
        return cmd_doctor(args)
    if cmd == "report":
        return cmd_report(args)
    if cmd == "watch":
        return cmd_watch(args)
    return cmd_run(args)

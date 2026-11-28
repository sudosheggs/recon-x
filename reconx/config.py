"""Runtime configuration, presets and workspace layout."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
DEFAULT_WORDLIST = PACKAGE_ROOT / "wordlists" / "subs.txt"

# Public resolvers used for active resolution. Anything reachable over UDP/53.
DEFAULT_RESOLVERS = [
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "64.6.64.6", "64.6.65.6",
    "84.200.69.80", "84.200.70.40",
    "94.140.14.14", "94.140.15.15",
    "45.90.28.0", "45.90.30.0",
    "185.228.168.9", "185.228.169.9",
    "76.76.2.0", "76.76.19.61",
]

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
)

# name -> (http_concurrency, dns_concurrency, requests/sec, per-host concurrency)
PRESETS: dict[str, tuple[int, int, float, int]] = {
    "stealth": (6, 25, 8.0, 1),
    "normal": (40, 150, 150.0, 2),
    "aggressive": (120, 400, 600.0, 4),
}


def autotune(mode: str) -> tuple[int, int, float, int]:
    """Scale a preset to the machine so 4-core/4GB boxes don't OOM."""
    http, dns, rate, per_host = PRESETS.get(mode, PRESETS["normal"])
    try:
        cpus = os.cpu_count() or 4
    except Exception:  # noqa: BLE001
        cpus = 4
    if mode == "normal":
        http = min(60, max(20, cpus * 12))
        dns = min(250, max(80, cpus * 40))
        rate = min(250.0, max(80.0, cpus * 40.0))
    elif mode == "aggressive":
        http = min(200, max(80, cpus * 40))
        dns = min(600, max(200, cpus * 100))
        rate = min(1000.0, max(300.0, cpus * 150.0))
    return http, dns, rate, per_host


@dataclass
class Settings:
    # identity / scope
    target: str | None = None
    scope_files: list[Path] = field(default_factory=list)
    extra_hosts: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)

    # workspace
    outdir: Path = Path("recon")
    mode: str = "normal"

    # concurrency
    http_concurrency: int = 40
    dns_concurrency: int = 150
    rate: float = 150.0
    per_host: int = 2
    timeout: float = 10.0
    dns_timeout: float = 4.0
    retries: int = 1
    max_body: int = 256 * 1024
    max_js_bytes: int = 6 * 1024 * 1024
    js_limit: int = 400
    url_limit: int = 200_000
    permute_limit: int = 6000
    max_roots: int = 30
    brute_roots: int = 6
    max_words: int = 3000
    max_hosts: int = 5000
    exposure_limit: int = 150
    cert_round: bool = True

    # toggles
    passive: bool = True
    passive_sources: list[str] | None = None
    passive_concurrency: int = 12
    active: bool = True
    brute: bool = True
    permute: bool = True
    probe: bool = True
    crawl: bool = True
    historical: bool = True
    js: bool = True
    exposures: bool = True
    cors_probe: bool = True
    screenshots: bool = False
    ports: bool = False
    watch: bool = False
    json_only: bool = False

    # network
    resolvers: list[str] = field(default_factory=lambda: list(DEFAULT_RESOLVERS))
    wordlist: Path | None = DEFAULT_WORDLIST
    user_agent: str = DEFAULT_UA
    proxy: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    insecure: bool = True
    http2: bool = False

    # behaviour
    resume: bool = False
    force: bool = False
    quiet: bool = False
    verbose: bool = False
    color: bool | None = None
    apa: bool = False  # "ask permission" not implemented; reserved

    def apply_mode(self) -> None:
        self.http_concurrency, self.dns_concurrency, self.rate, self.per_host = autotune(self.mode)

    # ------------------------------------------------------------------ #
    @property
    def slug(self) -> str:
        if self.target:
            return self.target.replace("*", "wild").replace("/", "_")
        return self.outdir.name or "recon"

    def paths(self) -> "Workspace":
        return Workspace(self.outdir)


class Workspace:
    """On-disk layout, aligned with ~/hunts/<target>/ conventions."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.subs = self.root / "subs"
        self.live = self.root / "live"
        self.urls = self.root / "urls"
        self.js = self.root / "js"
        self.audit = self.root / "audit"
        self.findings = self.root / "findings"
        self.notes = self.root / "notes"
        self.loot = self.root / "loot"
        self.state_file = self.root / "state.json"
        self.scope_copy = self.root / "scope.txt"
        self.report_md = self.root / "report.md"
        self.findings_json = self.findings / "findings.json"
        self.hosts_csv = self.findings / "hosts.csv"

    def create(self) -> None:
        for d in (
            self.root, self.subs, self.live, self.urls, self.js / "files",
            self.audit, self.findings, self.notes, self.loot,
        ):
            d.mkdir(parents=True, exist_ok=True)

    # artifact paths
    @property
    def subs_passive(self) -> Path:
        return self.subs / "passive.txt"

    @property
    def subs_brute(self) -> Path:
        return self.subs / "brute.txt"

    @property
    def subs_permuted(self) -> Path:
        return self.subs / "permuted.txt"

    @property
    def subs_resolved(self) -> Path:
        return self.subs / "resolved.txt"

    @property
    def subs_all(self) -> Path:
        return self.subs / "all.txt"

    @property
    def subs_oos(self) -> Path:
        return self.subs / "out_of_scope.txt"

    @property
    def live_json(self) -> Path:
        return self.live / "live.json"

    @property
    def live_txt(self) -> Path:
        return self.live / "live.txt"

    @property
    def urls_all(self) -> Path:
        return self.urls / "all.txt"

    @property
    def urls_classified(self) -> Path:
        return self.urls / "classified.json"

    @property
    def js_endpoints(self) -> Path:
        return self.js / "endpoints.txt"

    @property
    def js_secrets(self) -> Path:
        return self.js / "secrets.txt"

    @property
    def js_manifest(self) -> Path:
        return self.js / "manifest.json"

    @property
    def audit_json(self) -> Path:
        return self.audit / "audit.json"

    @property
    def audit_md(self) -> Path:
        return self.audit / "audit.md"

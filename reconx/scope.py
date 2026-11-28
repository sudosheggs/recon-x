"""Scope parsing and enforcement.

Accepts plain text, HackerOne/Bugcrowd CSV exports, and mixed lists:

    example.com
    *.example.com
    https://api.example.com:8443/v1
    10.0.0.0/24
    !exclude.example.com      # '!' or '-' prefix = exclusion
    # comments

Rule semantics (deliberate, bug-bounty oriented):
  * apex/host rule covers the host **and all subdomains**
  * wildcard rule covers subdomains only
  * exclusions always win
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .util import is_ip, is_valid_host, normalize_host, registrable_domain

_WILDCARD = re.compile(r"^\*+\.(.+)$")


@dataclass(frozen=True)
class Rule:
    kind: str  # apex | wildcard | host | ip | net
    value: str
    exclude: bool = False
    source: str = ""

    def label(self) -> str:
        prefix = "!" if self.exclude else ""
        if self.kind == "wildcard":
            return f"{prefix}*.{self.value}"
        if self.kind == "net":
            return f"{prefix}{self.value}"
        return prefix + self.value


@dataclass
class Scope:
    rules: list[Rule] = field(default_factory=list)
    target: str | None = None
    skipped: list[str] = field(default_factory=list)
    include_ineligible: bool = False

    # ------------------------------------------------------------------ #
    def add(self, raw: str, *, source: str = "", exclude: bool = False) -> bool:
        entry = raw.strip().strip('"').strip("'")
        if not entry or entry.startswith("#"):
            return False
        if entry.startswith(("!", "-")) and not entry.startswith("//"):
            exclude = True
            entry = entry[1:].strip()
        # CSV exports sometimes have "host:443"
        if entry.lower().startswith(("http://", "https://", "ws://", "wss://")):
            host = urlsplit(entry).hostname or ""
            self.rules.append(Rule("host", normalize_host(host), exclude, source))
            return bool(host)

        # CIDR
        if "/" in entry and not entry.startswith("*"):
            try:
                net = ipaddress.ip_network(entry, strict=False)
                self.rules.append(Rule("net", str(net), exclude, source))
                return True
            except ValueError:
                pass

        host = normalize_host(entry)
        if not host:
            return False

        m = _WILDCARD.match(host)
        if m:
            base = m.group(1).lstrip(".")
            if is_valid_host(base):
                self.rules.append(Rule("wildcard", base, exclude, source))
                return True
            return False

        if is_ip(host):
            self.rules.append(Rule("ip", host, exclude, source))
            return True

        if is_valid_host(host):
            kind = "apex" if host == registrable_domain(host) else "host"
            self.rules.append(Rule(kind, host, exclude, source))
            return True

        self.skipped.append(entry)
        return False

    # ------------------------------------------------------------------ #
    @classmethod
    def from_files(cls, paths: list[Path], target: str | None = None, *, include_ineligible: bool = False) -> "Scope":
        scope = cls(target=target, include_ineligible=include_ineligible)
        for path in paths:
            scope.load_file(Path(path))
        if target:
            scope.add(target, source="--target")
        if not scope.includes:
            raise ValueError("scope is empty: pass --target or --scope")
        return scope

    def load_file(self, path: Path) -> None:
        if not path.exists():
            raise FileNotFoundError(f"scope file not found: {path}")
        raw = path.read_text(encoding="utf-8", errors="ignore")
        if path.suffix.lower() == ".csv" or _looks_like_csv(raw):
            self._load_csv(raw, str(path))
        else:
            for line in raw.splitlines():
                self.add(line, source=str(path))

    def _load_csv(self, raw: str, source: str) -> None:
        reader = csv.DictReader(io.StringIO(raw))
        fields = {f.strip().lower() for f in (reader.fieldnames or [])}
        if not ({"identifier", "asset_type"} & fields):
            # unknown CSV shape - treat first column as the asset
            for row in csv.reader(io.StringIO(raw)):
                if row:
                    self.add(row[0], source=source)
            return

        for row in reader:
            low = { (k or "").strip().lower(): (v or "").strip() for k, v in row.items() }
            ident = low.get("identifier") or low.get("asset") or low.get("host") or ""
            if not ident:
                continue
            atype = (low.get("asset_type") or low.get("type") or "").upper()
            eligible = (low.get("eligible_for_submission") or "true").lower()
            if eligible in {"false", "0", "no"} and not self.include_ineligible:
                self.skipped.append(f"{ident} (not eligible for submission)")
                continue
            if atype == "IP_ADDRESS" and not any(c in ident for c in ":/"):
                self.add(ident, source=source)
            elif atype in {"CIDR", "NETWORK"}:
                self.add(ident, source=source)
            elif atype in {"URL", "WILDCARD", "DOMAIN", "HOST", "OTHER"}:
                self.add(ident, source=source)
            else:
                self.add(ident, source=source)

    # ------------------------------------------------------------------ #
    @property
    def includes(self) -> list[Rule]:
        return [r for r in self.rules if not r.exclude]

    @property
    def excludes(self) -> list[Rule]:
        return [r for r in self.rules if r.exclude]

    @property
    def apexes(self) -> list[str]:
        """Enumeration roots.

        Deliberately NOT ``registrable_domain()`` of every rule: a scope entry
        like ``mtn.atlassian.net`` must not cause enumeration of all of
        ``atlassian.net``. We keep the minimal set of rule values that are not
        already covered by a shorter rule, and only add the target's own apex.
        """
        vals: set[str] = set()
        for r in self.includes:
            if r.kind in {"apex", "host", "wildcard"} and not is_ip(r.value):
                vals.add(r.value)
        if self.target and not is_ip(self.target):
            vals.add(normalize_host(self.target))
        roots = [
            v for v in vals
            if not any(v != o and v.endswith("." + o) for o in vals)
        ]
        return sorted(roots, key=lambda d: (d.count("."), d))

    @property
    def seed_hosts(self) -> list[str]:
        """Explicit hosts/URLs that should be probed even without passive hits."""
        out: set[str] = set()
        for r in self.includes:
            if r.kind in {"apex", "host", "ip"}:
                out.add(r.value)
        return sorted(out)

    @property
    def wildcard_zones(self) -> list[str]:
        return sorted({r.value for r in self.includes if r.kind == "wildcard"})

    # ------------------------------------------------------------------ #
    def _match_rule(self, rule: Rule, host: str) -> bool:
        if rule.kind == "ip":
            return host == rule.value
        if rule.kind == "net":
            if not is_ip(host):
                return False
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(rule.value, strict=False)
            except ValueError:
                return False
        if rule.kind == "wildcard":
            return host.endswith("." + rule.value)
        # apex / host: self + descendants
        return host == rule.value or host.endswith("." + rule.value)

    def in_scope(self, host: str) -> bool:
        host = normalize_host(host)
        if not host:
            return False
        for r in self.excludes:
            if self._match_rule(r, host):
                return False
        return any(self._match_rule(r, host) for r in self.includes)

    def in_scope_url(self, url: str) -> bool:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            return False
        return self.in_scope(host)

    def filter(self, hosts: list[str]) -> tuple[list[str], list[str]]:
        inside, outside = [], []
        for h in hosts:
            (inside if self.in_scope(h) else outside).append(h)
        return inside, outside

    def summary(self) -> dict[str, int]:
        return {
            "includes": len(self.includes),
            "excludes": len(self.excludes),
            "apexes": len(self.apexes),
            "skipped": len(self.skipped),
        }


def base_label_count(host: str) -> int:
    """Number of labels in the registrable domain (2 for most, 3 for co.uk)."""
    return registrable_domain(host).count(".") + 1


def _looks_like_csv(raw: str) -> bool:
    first = raw.splitlines()[0] if raw.splitlines() else ""
    return "," in first and any(k in first.lower() for k in ("identifier", "asset_type", "host", "domain"))

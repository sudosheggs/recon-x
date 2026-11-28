"""Shared primitives: logging, bounded async pools, rate limiting, IO helpers."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import re
import shutil
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Iterable, Iterator, Sequence, TypeVar
from urllib.parse import urlsplit

T = TypeVar("T")
R = TypeVar("R")

# --------------------------------------------------------------------------- #
# logging
# --------------------------------------------------------------------------- #

_LEVELS = {"debug": 10, "info": 20, "warn": 30, "error": 40}
_COLORS = {
    "debug": "\033[90m",
    "info": "\033[36m",
    "ok": "\033[32m",
    "warn": "\033[33m",
    "error": "\033[31m",
    "stage": "\033[1;35m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


class Log:
    """Minimal, colour-aware logger with elapsed-time prefixes."""

    def __init__(self, level: str = "info", color: bool | None = None) -> None:
        self.level = _LEVELS.get(level, 20)
        self.color = sys.stderr.isatty() if color is None else color
        self.t0 = time.monotonic()   # run start; never reset by stage banners
        self.stage_t0 = self.t0
        self._last_partial = False

    # -- internal ---------------------------------------------------------
    def _c(self, key: str) -> str:
        return _COLORS.get(key, "") if self.color else ""

    def _emit(self, level: str, msg: str, tag: str = "") -> None:
        if _LEVELS.get(level, 20) < self.level:
            return
        el = time.monotonic() - self.t0
        prefix = f"{self._c('dim')}[{el:7.1f}s]{self._c('reset')} "
        color = self._c(level)
        label = f"{color}{tag or level.upper():<7}{self._c('reset')}"
        self._end_partial()
        print(f"{prefix}{label} {msg}", file=sys.stderr, flush=True)

    def _end_partial(self) -> None:
        if self._last_partial:
            print("", file=sys.stderr, flush=True)
            self._last_partial = False

    # -- public -----------------------------------------------------------
    def debug(self, msg: str) -> None:
        self._emit("debug", msg)

    def info(self, msg: str) -> None:
        self._emit("info", msg)

    def ok(self, msg: str) -> None:
        self._emit("ok", msg, "OK")

    def warn(self, msg: str) -> None:
        self._emit("warn", msg, "WARN")

    def error(self, msg: str) -> None:
        self._emit("error", msg, "ERROR")

    def stage(self, name: str, note: str = "") -> None:
        self._end_partial()
        bar = "─" * max(4, 60 - len(name))
        print(
            f"\n{self._c('stage')}▶ {name}{self._c('reset')} {self._c('dim')}{bar} {note}{self._c('reset')}",
            file=sys.stderr,
            flush=True,
        )
        # Track the stage start separately so the elapsed prefix stays a
        # whole-run clock; resetting t0 here made the final summary report
        # only the last stage's duration.
        self.stage_t0 = time.monotonic()

    def progress(self, label: str, done: int, total: int) -> None:
        if total <= 0:
            return
        pct = 100.0 * done / total
        if self.color:
            sys.stderr.write(f"\r\033[2K  {label:<24} {done:>7}/{total:<7} {pct:5.1f}%")
            sys.stderr.flush()
            self._last_partial = True
        elif done == total or done % 100 == 0:
            print(f"  {label}: {done}/{total} ({pct:.1f}%)", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- #
# async pool
# --------------------------------------------------------------------------- #


async def pool(
    items: Iterable[T],
    fn: Callable[[T], Awaitable[R | None]],
    concurrency: int,
    *,
    label: str = "",
    total: int | None = None,
    log: Log | None = None,
    progress_every: int = 50,
) -> list[R]:
    """Run *fn* over *items* with at most *concurrency* in flight.

    Results that are ``None`` are dropped. Exceptions are swallowed and
    counted (one bad host must never kill a recon run).
    """
    concurrency = max(1, concurrency)
    it = iter(items)
    results: list[R] = []
    errors = 0
    done = 0
    lock = asyncio.Lock()
    stop = False

    async def worker() -> None:
        nonlocal errors, done, stop
        while not stop:
            async with lock:
                try:
                    item = next(it)
                except StopIteration:
                    return
            try:
                res = await fn(item)
            except Exception as exc:  # noqa: BLE001 - per-item isolation
                errors += 1
                if log and errors <= 5:
                    log.debug(f"{label or 'task'} failed for {item!r}: {exc.__class__.__name__}: {exc}")
            else:
                if res is not None:
                    results.append(res)
            finally:
                async with lock:
                    done += 1
                    if log and label and total and done % progress_every == 0:
                        log.progress(label, done, total)

    tasks = [asyncio.create_task(worker()) for _ in range(concurrency)]
    await asyncio.gather(*tasks)
    if log and label and total:
        log.progress(label, total, total)
    if errors and log:
        log.debug(f"{label}: {errors} item(s) failed")
    return results


async def gather_soft(*aws: Awaitable[Any]) -> list[Any]:
    """Gather that never raises; failed slots become None."""
    res = await asyncio.gather(*aws, return_exceptions=True)
    out = []
    for r in res:
        if isinstance(r, BaseException):
            out.append(None)
        else:
            out.append(r)
    return out


# --------------------------------------------------------------------------- #
# rate limiting
# --------------------------------------------------------------------------- #


class RateLimiter:
    """Token bucket shared by all HTTP workers."""

    def __init__(self, rate: float, burst: float | None = None) -> None:
        self.rate = max(0.0, float(rate))
        self.capacity = float(burst if burst is not None else max(1.0, self.rate))
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, n: int = 1) -> None:
        if self.rate <= 0:
            return
        while True:
            async with self._lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= n:
                    self.tokens -= n
                    return
                need = (n - self.tokens) / self.rate
            await asyncio.sleep(min(need, 0.5))


class HostLimiter:
    """Per-host politeness so one target cannot monopolise the pool."""

    def __init__(self, per_host: int = 2) -> None:
        self.per_host = max(1, per_host)
        self._sems: dict[str, asyncio.Semaphore] = {}

    def get(self, host: str) -> asyncio.Semaphore:
        sem = self._sems.get(host)
        if sem is None:
            sem = asyncio.Semaphore(self.per_host)
            self._sems[host] = sem
        return sem


# --------------------------------------------------------------------------- #
# IO
# --------------------------------------------------------------------------- #


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "ignore")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_lines(path: str | Path) -> list[str]:
    p = Path(path)
    if not p.exists():
        return []
    out: list[str] = []
    with p.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return out


def atomic_write(path: str | Path, text: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, p)


def atomic_write_json(path: str | Path, obj: Any) -> None:
    atomic_write(path, json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def load_json(path: str | Path, default: Any = None) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return default


class Sink:
    """Deduplicating append-only line writer backed by an in-memory set.

    Used for every artifact (subdomains, urls, endpoints...) so stages stay
    idempotent and a second source cannot duplicate work downstream.
    """

    def __init__(self, path: str | Path, *, resume: bool = False) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.seen: set[str] = set()
        self._added = 0
        if resume and self.path.exists():
            with self.path.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        self.seen.add(line)
            self._fh = self.path.open("a", encoding="utf-8", buffering=1)
        else:
            self._fh = self.path.open("w", encoding="utf-8", buffering=1)

    def add(self, item: str) -> bool:
        item = item.strip()
        if not item or item in self.seen:
            return False
        self.seen.add(item)
        self._fh.write(item + "\n")
        self._added += 1
        return True

    def add_many(self, items: Iterable[str]) -> int:
        n = 0
        for it in items:
            if self.add(it):
                n += 1
        return n

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "Sink":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def __len__(self) -> int:
        return len(self.seen)


# --------------------------------------------------------------------------- #
# domain / url helpers
# --------------------------------------------------------------------------- #

# Common multi-label public suffixes. Deliberately small: this is only used to
# derive apex candidates for passive enum, not for security decisions.
_TWO_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "net.za", "gov.za", "ac.za", "web.za",
    "com.ng", "org.ng", "net.ng", "gov.ng", "edu.ng", "i.ng",
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "firm.in", "gen.in", "ind.in",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "com.pk", "net.pk", "org.pk", "gov.pk", "edu.pk",
    "com.bd", "net.bd", "org.bd", "gov.bd", "edu.bd",
    "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg",
    "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
    "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
    "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
    "com.ru", "net.ru", "org.ru", "gov.ru", "edu.ru",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
    "co.id", "or.id", "ne.id", "go.id", "ac.id", "web.id",
    "co.th", "or.th", "ne.th", "go.th", "ac.th",
    "co.il", "org.il", "net.il", "gov.il", "ac.il",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
    "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
    "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
    "co.zw", "org.zw", "gov.zw", "ac.zw",
    "com.gh", "org.gh", "gov.gh", "edu.gh",
    "co.tz", "or.tz", "go.tz", "ac.tz",
    "co.ug", "or.ug", "go.ug", "ac.ug",
    "com.et", "gov.et", "org.et", "edu.et",
    "com.co", "net.co", "org.co", "gov.co", "edu.co",
    "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
    "com.ve", "net.ve", "org.ve", "gob.ve", "edu.ve",
    "com.ec", "net.ec", "org.ec", "gob.ec", "edu.ec",
    "com.uy", "net.uy", "org.uy", "gub.uy", "edu.uy",
    "com.py", "net.py", "org.py", "gov.py", "edu.py",
    "com.bo", "net.bo", "org.bo", "gob.bo", "edu.bo",
    "com.do", "net.do", "org.do", "gob.do", "edu.do",
    "com.gt", "net.gt", "org.gt", "gob.gt", "edu.gt",
    "com.sv", "org.sv", "gob.sv", "edu.sv",
    "com.hn", "net.hn", "org.hn", "gob.hn", "edu.hn",
    "com.ni", "net.ni", "org.ni", "gob.ni", "edu.ni",
    "com.pa", "net.pa", "org.pa", "gob.pa", "edu.pa",
    "com.cr", "net.cr", "org.cr", "go.cr", "ac.cr",
    "com.az", "net.az", "org.az", "gov.az", "edu.az",
    "com.kz", "net.kz", "org.kz", "gov.kz", "edu.kz",
    "com.uz", "net.uz", "org.uz", "gov.uz", "edu.uz",
    "com.ge", "net.ge", "org.ge", "gov.ge", "edu.ge",
    "com.am", "net.am", "org.am", "gov.am", "edu.am",
}

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?:\.(?!-)[a-z0-9_-]{1,63})*\.?$", re.I)


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1. Falls back to the last two labels."""
    host = normalize_host(host)
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    if last2 in _TWO_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2


def normalize_host(value: str) -> str:
    """Lowercase, strip scheme/path/credentials/port/trailing dot."""
    v = value.strip().lower()
    if "://" in v:
        v = urlsplit(v).hostname or v
    elif "/" in v:
        v = v.split("/", 1)[0]
    if "@" in v:
        v = v.rsplit("@", 1)[-1]
    if v.startswith("["):  # IPv6 literal
        return v.strip("[]")
    if v.count(":") == 1:
        v = v.split(":", 1)[0]
    return v.rstrip(".")


def is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def is_valid_host(value: str) -> bool:
    if not value:
        return False
    if is_ip(value):
        return True
    return bool(_HOST_RE.match(value)) and "." in value


def same_site(a: str, b: str) -> bool:
    return registrable_domain(a) == registrable_domain(b)


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def compact_url(url: str) -> str:
    """Strip fragment, keep query. Used to dedupe url sets."""
    try:
        s = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    if not s.scheme:
        return url.strip()
    out = f"{s.scheme}://{s.netloc}{s.path}"
    if s.query:
        out += "?" + s.query
    return out


# --------------------------------------------------------------------------- #
# misc
# --------------------------------------------------------------------------- #


def human_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    m, s = divmod(int(seconds), 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def mask(secret: str, keep: int = 4) -> str:
    if len(secret) <= keep * 2:
        return secret[:2] + "…" + secret[-2:] if len(secret) > 4 else "…"
    return f"{secret[:keep]}…{secret[-keep:]}"


def ensure_tool(name: str) -> str | None:
    """Return absolute path of a usable binary, preferring ~/go/bin over PATH.

    On Kali /usr/bin/httpx is the *Python* httpx CLI and shadows the
    ProjectDiscovery binary. Anything in ~/go/bin wins.
    """
    go_bin = Path.home() / "go" / "bin" / name
    if go_bin.exists() and os.access(go_bin, os.X_OK):
        return str(go_bin)
    found = shutil.which(name)
    return found


def version_of(binary: str) -> str:
    import subprocess

    for flag in ("-version", "--version", "version"):
        try:
            out = subprocess.run(
                [binary, flag], capture_output=True, text=True, timeout=8
            )
            text = (out.stdout or "") + (out.stderr or "")
            for line in text.splitlines():
                line = line.strip()
                if line:
                    return line[:160]
        except Exception:  # noqa: BLE001
            continue
    return "unknown"


def chunked(seq: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    for i in range(0, len(seq), size):
        yield seq[i : i + size]

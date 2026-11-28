"""Minimal high-throughput async DNS client over UDP.

dnspython's asyncio resolver is correct but socket-per-query, which caps
throughput around ~80 qps on a 4-core box. This client keeps ONE datagram
socket, pipelines thousands of queries, rotates nameservers on packet loss and
decodes only what recon needs (A + CNAME).

Wire format implemented per RFC 1035 §4. No external dependencies.
"""

from __future__ import annotations

import asyncio
import random
import struct
from collections import Counter
from dataclasses import dataclass

QTYPE_A = 1
QTYPE_CNAME = 5


# --------------------------------------------------------------------------- #
# wire format
# --------------------------------------------------------------------------- #


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode()
        if not raw:
            continue
        if len(raw) > 63:
            raise ValueError(f"label too long in {name!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def build_query(name: str, qid: int, qtype: int = QTYPE_A) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1
    return header + encode_name(name) + struct.pack("!HH", qtype, 1)


def decode_name(data: bytes, offset: int, *, _depth: int = 0) -> tuple[str, int]:
    """Decode a (possibly compressed) domain name. Returns (name, next_offset)."""
    if _depth > 12:
        raise ValueError("compression loop")
    labels: list[str] = []
    pos = offset
    jumped = False
    next_offset = offset
    while True:
        if pos >= len(data):
            raise ValueError("truncated name")
        length = data[pos]
        if length == 0:
            pos += 1
            if not jumped:
                next_offset = pos
            break
        if length & 0xC0 == 0xC0:  # pointer
            if pos + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                next_offset = pos + 2
                jumped = True
            sub, _ = decode_name(data, ptr, _depth=_depth + 1)
            if sub:
                labels.append(sub)
            break
        pos += 1
        if pos + length > len(data):
            raise ValueError("truncated label")
        labels.append(data[pos : pos + length].decode("utf-8", "ignore"))
        pos += length
    return ".".join([l for l in labels if l]), next_offset


@dataclass
class RawAnswer:
    ips: list[str]
    cname: str | None
    rcode: int
    truncated: bool = False
    failed: bool = False

    @property
    def nxdomain(self) -> bool:
        return self.rcode == 3


def question_name(data: bytes) -> str | None:
    if len(data) < 12:
        return None
    qd = struct.unpack("!H", data[4:6])[0]
    if qd < 1:
        return None
    try:
        name, _ = decode_name(data, 12)
        return name.rstrip(".").lower()
    except (ValueError, IndexError):
        return None


def parse_response(data: bytes, qid: int) -> RawAnswer | None:
    if len(data) < 12:
        return None
    rid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    if rid != qid:
        return None
    rcode = flags & 0x000F
    truncated = bool(flags & 0x0200)
    pos = 12
    try:
        for _ in range(qd):
            _, pos = decode_name(data, pos)
            pos += 4
        ips: list[str] = []
        cname: str | None = None
        for _ in range(an):
            _, pos = decode_name(data, pos)
            if pos + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[pos : pos + 10])
            pos += 10
            rdata_start = pos
            if rtype == QTYPE_A and rclass == 1 and rdlen == 4:
                ips.append(".".join(str(b) for b in data[pos : pos + 4]))
            elif rtype == QTYPE_CNAME and rclass == 1:
                try:
                    target, _ = decode_name(data, rdata_start)
                    if target:
                        cname = target.rstrip(".").lower()
                except ValueError:
                    pass
            pos = rdata_start + rdlen
        return RawAnswer(ips=ips, cname=cname, rcode=rcode, truncated=truncated)
    except (ValueError, struct.error, IndexError):
        return None


# --------------------------------------------------------------------------- #
# client
# --------------------------------------------------------------------------- #


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, client: "DNSClient") -> None:
        self.client = client

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001
        self.client._on_packet(data)

    def error_received(self, exc: Exception) -> None:  # noqa: ANN001
        self.client._on_error(exc)


class DNSClient:
    def __init__(
        self,
        nameservers: list[str],
        *,
        timeout: float = 1.6,
        attempts: int = 3,
    ) -> None:
        self.nameservers = [ns for ns in nameservers if ns]
        if not self.nameservers:
            self.nameservers = ["1.1.1.1", "8.8.8.8"]
        self.timeout = timeout
        self.attempts = max(1, attempts)
        self._transport: asyncio.DatagramTransport | None = None
        self._protocol: _Protocol | None = None
        self._pending: dict[int, tuple[asyncio.Future[RawAnswer], str]] = {}
        self._ensure_lock = asyncio.Lock()
        self._bad: Counter[str] = Counter()
        self._good: Counter[str] = Counter()
        self._stats = {"queries": 0, "ok": 0, "nxdomain": 0, "timeout": 0, "error": 0}

    # -- transport ------------------------------------------------------
    async def _async_ensure(self) -> None:
        if self._transport is not None:
            return
        async with self._ensure_lock:
            if self._transport is not None:
                return
            loop = asyncio.get_running_loop()
            self._protocol = _Protocol(self)
            self._transport, _ = await loop.create_datagram_endpoint(
                lambda: self._protocol, family=2
            )
            try:
                sock = self._transport.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
            except Exception:  # noqa: BLE001 - best effort tuning
                pass

    def _on_packet(self, data: bytes) -> None:
        if len(data) < 2:
            return
        qid = struct.unpack("!H", data[:2])[0]
        entry = self._pending.get(qid)
        if entry is None:
            return
        fut, expected = entry
        if fut.done():
            return
        # Mismatched question name = stale/colliding answer; drop it.
        name = question_name(data)
        if name is not None and name != expected:
            return
        self._pending.pop(qid, None)
        parsed = parse_response(data, qid)
        if parsed is None:
            fut.set_exception(ValueError("unparseable DNS response"))
            return
        fut.set_result(parsed)

    def _on_error(self, exc: Exception) -> None:
        for fut, _name in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending.clear()

    # -- nameserver selection -------------------------------------------
    def _pick(self) -> str:
        # prefer healthy, least-used servers
        healthy = [ns for ns in self.nameservers if self._bad[ns] < 3]
        pool = healthy or self.nameservers
        return min(pool, key=lambda ns: (self._good[ns], self._bad[ns], random.random()))

    # -- public API -----------------------------------------------------
    async def resolve(self, name: str) -> RawAnswer:
        name = name.rstrip(".").lower()
        await self._async_ensure()
        assert self._transport is not None
        last: Exception | None = None
        for attempt in range(self.attempts):
            ns = self._pick()
            qid = self._new_id()
            fut: asyncio.Future[RawAnswer] = asyncio.get_running_loop().create_future()
            self._pending[qid] = (fut, name)
            try:
                self._transport.sendto(build_query(name, qid), (ns, 53))
            except Exception as exc:  # noqa: BLE001
                self._pending.pop(qid, None)
                last = exc
                self._bad[ns] += 1
                continue
            try:
                ans = await asyncio.wait_for(fut, timeout=self.timeout * (1 + attempt * 0.5))
                self._good[ns] += 1
                self._stats["queries"] += 1
                if ans.nxdomain:
                    self._stats["nxdomain"] += 1
                elif ans.ips or ans.cname:
                    self._stats["ok"] += 1
                else:
                    self._stats["nxdomain"] += 1
                return ans
            except asyncio.TimeoutError:
                self._pending.pop(qid, None)
                last = asyncio.TimeoutError()
                self._bad[ns] += 1
                continue
            except Exception as exc:  # noqa: BLE001
                self._pending.pop(qid, None)
                last = exc
                self._bad[ns] += 1
                continue
        self._stats["queries"] += 1
        if isinstance(last, asyncio.TimeoutError):
            self._stats["timeout"] += 1
        else:
            self._stats["error"] += 1
        return RawAnswer(ips=[], cname=None, rcode=2, failed=True)

    def _new_id(self) -> int:
        for _ in range(64):
            qid = random.randint(0, 0xFFFF)
            if qid not in self._pending:
                return qid
        return random.randint(0, 0xFFFF)

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    def close(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None

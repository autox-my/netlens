"""Read-only async AdGuard Home telemetry poller + live UDP :53 DNS probe."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx

from netlens.domain.models import AdGuardSnapshot

logger = logging.getLogger(__name__)

# Minimal RFC 1035 DNS A-record query for cloudflare.com (ID 0x1234, RD=1)
_DNS_QUERY_PACKET = (
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x0acloudflare\x03com\x00\x00\x01\x00\x01"
)


class _DnsProbeProtocol(asyncio.DatagramProtocol):
    def __init__(self, fut: asyncio.Future[bytes]) -> None:
        self.fut = fut

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.fut.done():
            self.fut.set_exception(exc)


async def probe_dns_udp(host: str, port: int = 53, timeout_sec: float = 1.5) -> tuple[bool, Optional[float]]:
    """Send a single async UDP DNS query and return (reachable, rtt_ms)."""
    if not host:
        return False, None
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    transport = None
    try:
        start = time.perf_counter()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _DnsProbeProtocol(fut),
            remote_addr=(host, port),
        )
        transport.sendto(_DNS_QUERY_PACKET)
        resp = await asyncio.wait_for(fut, timeout=timeout_sec)
        rtt_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return len(resp) >= 12, rtt_ms
    except (asyncio.TimeoutError, OSError):
        return False, None
    finally:
        if transport is not None:
            transport.close()


class AdGuardPoller:
    """Polls AdGuard Home /control/stats (when authed) and live UDP :53 DNS latency."""

    def __init__(
        self,
        base_url: str,
        username: str = "",
        password: str = "",
        interval_sec: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.dns_host = urlparse(self.base_url).hostname or "" if self.base_url else ""
        self.auth = (username, password) if username and password else None
        self.interval_sec = interval_sec
        self.latest = AdGuardSnapshot(available=False)
        self.upstream_mode: str = ""
        self._stop = asyncio.Event()

    def stop(self) -> None:
        self._stop.set()

    async def poll_once(self) -> AdGuardSnapshot:
        if not self.base_url:
            return self.latest

        dns_ok, dns_ms = await probe_dns_udp(self.dns_host)
        now = datetime.now(timezone.utc)
        snap = AdGuardSnapshot(
            available=False,
            dns_reachable=dns_ok,
            dns_probe_ms=dns_ms,
            updated_at=now,
        )

        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.get(f"{self.base_url}/control/stats", auth=self.auth)
                if resp.status_code == 200:
                    data = resp.json()
                    queries = int(data.get("num_dns_queries", 0))
                    blocked = int(data.get("num_blocked_filtering", 0))
                    pct = round((blocked / queries) * 100.0, 1) if queries > 0 else 0.0
                    avg_ms = round(float(data.get("avg_processing_time", 0.0)) * 1000.0, 2)
                    snap.available = True
                    snap.queries_24h = queries
                    snap.blocked_24h = blocked
                    snap.blocked_pct = pct
                    snap.avg_processing_ms = avg_ms
                info_resp = await client.get(f"{self.base_url}/control/dns_info", auth=self.auth)
                if info_resp.status_code == 200:
                    self.upstream_mode = str(info_resp.json().get("upstream_mode") or "").strip().lower()
                snap.upstream_mode = self.upstream_mode
        except Exception:
            pass

        self.latest = snap
        return self.latest

    async def run_forever(self) -> None:
        if not self.base_url:
            return
        while not self._stop.is_set():
            await self.poll_once()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_sec)
            except asyncio.TimeoutError:
                pass

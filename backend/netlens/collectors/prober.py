"""Async 1-second ICMP/TCP hop prober."""

from __future__ import annotations

import asyncio
import logging
import platform
import re
import time
from datetime import datetime, UTC
from collections.abc import Callable

from netlens.collectors.url_safety import is_valid_ping_host
from netlens.domain.classifier import OutageClassifier
from netlens.domain.models import HopTarget, ProbeSample
from netlens.storage.repository import NetLensRepository

logger = logging.getLogger(__name__)
RTT_RE = re.compile(r"time[=<]\s*([0-9.]+)\s*ms", re.IGNORECASE)


async def probe_icmp(host: str, timeout_sec: float = 1.5) -> tuple[bool, float | None]:
    """Run a single non-blocking ICMP ping and parse RTT in ms."""
    if not is_valid_ping_host(host):
        return False, None
    is_mac = platform.system() == "Darwin"
    timeout_flag = ["-W", str(int(timeout_sec * 1000))] if is_mac else ["-W", str(max(1, int(timeout_sec)))]
    cmd = ["ping", "-n", "-c", "1", *timeout_flag, host]
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec + 1.0)
        if proc.returncode != 0:
            return False, None
        match = RTT_RE.search(stdout.decode("utf-8", errors="ignore"))
        if match:
            return True, float(match.group(1))
        return True, 0.5
    except TimeoutError:
        if proc is not None:
            proc.kill()
            await proc.wait()
        return False, None
    except OSError:
        return False, None


async def probe_tcp(host: str, port: int = 443, timeout_sec: float = 1.5) -> tuple[bool, float | None]:
    """Fallback async TCP connect probe."""
    start = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout_sec)
        rtt_ms = (time.perf_counter() - start) * 1000.0
        writer.close()
        await writer.wait_closed()
        return True, round(rtt_ms, 2)
    except (TimeoutError, OSError):
        return False, None


class HopProberWorker:
    """Periodic async worker that probes all enabled hops and feeds the classifier."""

    def __init__(
        self,
        repo: NetLensRepository,
        classifier: OutageClassifier,
        interval_sec: float = 1.0,
        timeout_sec: float = 1.5,
        on_tick: Callable[[], None] | None = None,
    ) -> None:
        self.repo = repo
        self.classifier = classifier
        self.interval_sec = interval_sec
        self.timeout_sec = timeout_sec
        self.on_tick = on_tick
        self._stop = asyncio.Event()
        self._tick_count = 0

    async def run_once(self) -> list[ProbeSample]:
        targets = await self.repo.list_hops()
        if not targets:
            return []
        ts = datetime.now(UTC)
        results = await asyncio.gather(*(self._probe_target(t, ts) for t in targets))
        await self.repo.insert_samples(results)

        tick_map = {s.hop_id: s.success for s in results}
        active_inc, resolved_inc = self.classifier.evaluate_tick(ts, targets, tick_map)
        if active_inc is not None:
            await self.repo.save_incident(active_inc)
        if resolved_inc is not None:
            await self.repo.save_incident(resolved_inc)

        self._tick_count += 1
        if self._tick_count % 3600 == 0:
            await self.repo.prune_old_records()
        if self.on_tick:
            self.on_tick()
        return results

    async def _probe_target(self, target: HopTarget, ts: datetime) -> ProbeSample:
        ok, rtt = await probe_icmp(target.host, self.timeout_sec)
        probe_type = "icmp"
        if not ok and target.role.value == "wan":
            ok, rtt = await probe_tcp(target.host, 443, self.timeout_sec)
            probe_type = "tcp"
        return ProbeSample(ts=ts, hop_id=target.id, rtt_ms=rtt, success=ok, probe_type=probe_type)

    async def run_forever(self) -> None:
        logger.info("HopProberWorker started (interval=%.1fs)", self.interval_sec)
        while not self._stop.is_set():
            started = time.perf_counter()
            try:
                await self.run_once()
            except Exception:
                logger.exception("Error during hop probe tick")
            elapsed = time.perf_counter() - started
            wait = max(0.05, self.interval_sec - elapsed)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=wait)
            except TimeoutError:
                pass

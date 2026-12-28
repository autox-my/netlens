"""Bounded async write-batching queue for bursty UDP syslog ingestion into SQLite WAL."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, UTC

from netlens.domain.models import AlertCategory, IngestionStats, SecurityAlert, SyslogEntry
from netlens.domain.security import evaluate_syslog_security
from netlens.storage.repository import NetLensRepository

logger = logging.getLogger(__name__)


class SyslogWriteQueue:
    """Bounded async queue that batches syslog rows into SQLite WAL transactions.

    Never blocks UDP datagram reception; tracks dropped events honestly under backpressure.
    """

    def __init__(
        self,
        repo: NetLensRepository,
        maxsize: int = 2048,
        batch_size: int = 100,
        flush_interval_ms: int = 250,
        drop_log_interval_sec: float = 30.0,
    ) -> None:
        self.repo = repo
        self.maxsize = max(1, maxsize)
        self.batch_size = max(1, batch_size)
        self.flush_interval_sec = max(0.01, flush_interval_ms / 1000.0)
        self.drop_log_interval_sec = drop_log_interval_sec

        self._queue: asyncio.Queue[SyslogEntry] = asyncio.Queue(maxsize=self.maxsize)
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

        self._enqueued_total = 0
        self._flushed_total = 0
        self._batches_flushed = 0
        self._dropped_total = 0
        self._flush_errors = 0
        self._last_drop_at: datetime | None = None
        self._last_drop_log_mono = 0.0

    def enqueue(self, entry: SyslogEntry) -> bool:
        """Non-blocking enqueue for UDP datagram handlers; returns False when dropped."""
        try:
            self._queue.put_nowait(entry)
            self._enqueued_total += 1
            return True
        except asyncio.QueueFull:
            self._dropped_total += 1
            self._last_drop_at = datetime.now(UTC)
            now_mono = time.monotonic()
            if (now_mono - self._last_drop_log_mono) >= self.drop_log_interval_sec:
                self._last_drop_log_mono = now_mono
                logger.warning(
                    "Syslog write queue full (capacity=%d); dropped_total=%d",
                    self.maxsize,
                    self._dropped_total,
                )
            return False

    def start(self) -> None:
        """Start the background batch flusher task."""
        if self._task is not None and not self._task.done():
            return
        self._stop.clear()
        self._task = asyncio.create_task(self._flush_loop(), name="syslog-write-queue")

    async def stop(self, timeout_sec: float = 5.0) -> None:
        """Signal shutdown and drain remaining queued syslog entries into SQLite."""
        self._stop.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=timeout_sec)
            except TimeoutError:
                self._task.cancel()
                await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        await self._drain_remaining()

    async def _flush_loop(self) -> None:
        while not self._stop.is_set():
            batch = await self._collect_batch()
            if batch:
                await self._flush_batch(batch)

    async def _collect_batch(self) -> list[SyslogEntry]:
        try:
            first = await asyncio.wait_for(self._queue.get(), timeout=self.flush_interval_sec)
        except TimeoutError:
            return []

        batch = [first]
        deadline = time.monotonic() + self.flush_interval_sec
        while len(batch) < self.batch_size:
            try:
                batch.append(self._queue.get_nowait())
                continue
            except asyncio.QueueEmpty:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    break
                try:
                    batch.append(await asyncio.wait_for(self._queue.get(), timeout=remaining))
                except TimeoutError:
                    break
        return batch

    async def _drain_remaining(self) -> None:
        while not self._queue.empty():
            batch: list[SyslogEntry] = []
            while len(batch) < self.batch_size:
                try:
                    batch.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            if batch:
                await self._flush_batch(batch)

    async def _flush_batch(self, batch: list[SyslogEntry]) -> None:
        try:
            await self.repo.insert_syslog_batch(batch)
            self._flushed_total += len(batch)
            self._batches_flushed += 1
        except Exception:
            self._flush_errors += 1
            self._dropped_total += len(batch)
            self._last_drop_at = datetime.now(UTC)
            logger.exception("Failed to flush syslog batch of %d entries", len(batch))
            return

        await self._evaluate_batch_alerts(batch)

    async def _evaluate_batch_alerts(self, batch: list[SyslogEntry]) -> None:
        deduped: dict[str, SecurityAlert] = {}
        for entry in batch:
            sec_match = evaluate_syslog_security(entry)
            if sec_match is None:
                continue
            sev, title = sec_match
            dedupe_key = f"syslog:{entry.source_ip}:{entry.module}:{title}"
            if dedupe_key not in deduped:
                deduped[dedupe_key] = SecurityAlert(
                    ts=entry.ts,
                    severity=sev,
                    category=AlertCategory.ROUTER_SYSLOG,
                    dedupe_key=dedupe_key,
                    entity=entry.source_ip,
                    title=title,
                    detail=entry.message,
                )
        for alert in deduped.values():
            try:
                await self.repo.upsert_open_alert(alert)
            except Exception:
                logger.exception("Failed to upsert syslog security alert %s", alert.dedupe_key)

    def snapshot(self) -> IngestionStats:
        """Return honest point-in-time queue & backpressure telemetry."""
        return IngestionStats(
            queue_depth=self._queue.qsize(),
            queue_capacity=self.maxsize,
            enqueued_total=self._enqueued_total,
            flushed_total=self._flushed_total,
            batches_flushed=self._batches_flushed,
            dropped_total=self._dropped_total,
            flush_errors=self._flush_errors,
            last_drop_at=self._last_drop_at,
        )

"""Phase 1 Counterexample Hunter — Invariant 2: UDP :514 Syslog Storm & SQLite WAL Bounded Queue (REQ-0013).

STRICTLY READ-ONLY AUDIT TESTS. Do not modify production code during Phase 1.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest

from netlens.collectors.syslog import SyslogDatagramProtocol, parse_syslog_packet
from netlens.domain.models import SyslogEntry
from netlens.storage.repository import NetLensRepository
from netlens.storage.write_queue import SyslogWriteQueue


# ---------------------------------------------------------------------------
# Verified Invariants (VER)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ver_syslog_storm_burst_and_concurrent_wal_reads(tmp_path: Path) -> None:
    """Burst > queue capacity + simultaneous WAL reads yields 0 SQLITE_BUSY and exact accounting."""
    db_file = tmp_path / "storm_ver.db"
    repo = NetLensRepository(str(db_file), busy_timeout_ms=5000, wal_autocheckpoint=200)
    await repo.connect()
    queue = SyslogWriteQueue(repo=repo, maxsize=64, batch_size=32, flush_interval_ms=15)
    proto = SyslogDatagramProtocol(repo=repo, allowlist={"192.168.1.1"}, max_bytes=2048, write_queue=queue)
    queue.start()

    total_attempted = 2000
    max_observed_depth = 0
    read_errors: list[Exception] = []

    async def burst() -> None:
        nonlocal max_observed_depth
        for i in range(total_attempted):
            proto.datagram_received(f"<134>OMCI storm msg {i}".encode(), ("192.168.1.1", 5140))
            depth = queue.snapshot().queue_depth
            if depth > max_observed_depth:
                max_observed_depth = depth
            if i % 400 == 0:
                await asyncio.sleep(0.002)

    async def reader() -> None:
        for _ in range(40):
            try:
                await repo.list_syslog(limit=25)
                await repo.count_syslog_24h()
            except Exception as exc:  # pragma: no cover
                read_errors.append(exc)
            await asyncio.sleep(0.002)

    try:
        await asyncio.gather(burst(), reader())
        await queue.stop()
        stats = queue.snapshot()
        assert read_errors == []
        assert max_observed_depth <= 64
        assert stats.queue_depth == 0
        assert stats.flush_errors == 0
        assert stats.dropped_total > 0
        assert stats.flushed_total + stats.dropped_total == total_attempted
        assert await repo.count_syslog_24h() == stats.flushed_total
    finally:
        await queue.stop()
        await repo.close()


def test_ver_syslog_giant_datagram_rejected() -> None:
    """Datagrams exceeding max_bytes (e.g. 64 KB) are dropped before queuing."""
    giant = b"<134>" + (b"X" * 65536)
    assert parse_syslog_packet(giant, "192.168.1.1", {"192.168.1.1"}, max_bytes=2048) is None


# ---------------------------------------------------------------------------
# Counterexamples (CE) — expected to FAIL in Phase 1
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ce_wal_01_flush_error_preserves_exact_accounting(tmp_path: Path) -> None:
    """CE-WAL-01: When insert_syslog_batch fails, entries removed from the queue must be accounted
    in dropped_total (or retried) so flushed_total + dropped_total == total_attempted."""
    db_file = tmp_path / "flush_err.db"
    repo = NetLensRepository(str(db_file))
    await repo.connect()
    queue = SyslogWriteQueue(repo=repo, maxsize=64, batch_size=10, flush_interval_ms=10)

    # Inject a transient write failure
    async def failing_batch(entries: list[SyslogEntry]) -> int:
        raise RuntimeError("simulated disk/SQLite transient error")

    repo.insert_syslog_batch = failing_batch  # type: ignore[method-assign]
    queue.start()
    try:
        now = datetime.now(UTC)
        total = 15
        for i in range(total):
            queue.enqueue(SyslogEntry(ts=now, source_ip="192.168.1.1", severity="info", module="SYSTEM", message=f"m{i}"))
        await queue.stop()
        stats = queue.snapshot()
        assert stats.flushed_total + stats.dropped_total == total, (
            f"Silent syslog loss on flush error: flushed={stats.flushed_total}, "
            f"dropped={stats.dropped_total}, flush_errors={stats.flush_errors}, total={total}"
        )
    finally:
        await repo.close()


def test_ce_wal_02_syslog_empty_allowlist_fails_closed() -> None:
    """CE-WAL-02: An empty syslog allowlist must fail CLOSED (reject packets), not open to any IP."""
    entry = parse_syslog_packet(b"<134>OMCI unauthorized packet", "203.0.113.99", allowlist=set())
    assert entry is None, "Empty syslog allowlist failed OPEN and accepted packet from 203.0.113.99"


def test_ce_wal_03_syslog_rejects_nul_bytes_invalid_pri_and_empty_body() -> None:
    """CE-WAL-03: parse_syslog_packet must sanitize/reject NUL bytes, out-of-range PRI (>191), and empty bodies."""
    # 1. Pure NUL bytes
    nul_entry = parse_syslog_packet(b"\x00\x00\x00\x00", "192.168.1.1", {"192.168.1.1"})
    assert nul_entry is None, f"Pure NUL datagram accepted: {nul_entry!r}"

    # 2. Embedded NUL bytes
    emb_entry = parse_syslog_packet(b"<134>OMCI\x00injected", "192.168.1.1", {"192.168.1.1"})
    assert emb_entry is None or "\x00" not in emb_entry.message, "Raw NUL byte persisted in syslog message"

    # 3. Out-of-range RFC 3164/5424 PRI (>191)
    bad_pri = parse_syslog_packet(b"<999>OMCI invalid pri", "192.168.1.1", {"192.168.1.1"})
    assert bad_pri is None, f"Invalid PRI <999> (>191) accepted: {bad_pri!r}"

    # 4. Header-only empty body
    empty_body = parse_syslog_packet(b"<14>", "192.168.1.1", {"192.168.1.1"})
    assert empty_body is None, f"Header-only empty syslog body accepted: {empty_body!r}"


@pytest.mark.asyncio
async def test_ver_wal_multi_handle_concurrent_upserts(tmp_path: Path) -> None:
    """Multi-handle concurrent upserts on SQLite WAL complete with 0 errors under busy_timeout=500ms."""
    db_file = tmp_path / "multi_handle.db"
    repo_a = NetLensRepository(str(db_file), busy_timeout_ms=500)
    repo_b = NetLensRepository(str(db_file), busy_timeout_ms=500)
    await repo_a.connect()
    await repo_b.connect()

    errors: list[Exception] = []
    now = datetime.now(UTC)

    async def writer_loop(repo: NetLensRepository, tag: str) -> None:
        for i in range(40):
            try:
                # upsert_device does SELECT then INSERT/UPDATE inside one implicit transaction (read->write upgrade!)
                await repo.upsert_device(
                    mac=f"aa:bb:cc:dd:{tag}:{i % 10:02x}",
                    ip=f"192.168.1.{10 + (i % 10)}",
                    hostname=f"host-{tag}-{i}",
                    vendor="TestVendor",
                    seen_at=now,
                )
            except Exception as exc:
                errors.append(exc)

    try:
        await asyncio.gather(writer_loop(repo_a, "01"), writer_loop(repo_b, "02"))
        assert errors == [], f"Multi-handle WAL BEGIN DEFERRED lock-upgrade failures: {errors[:3]}"
    finally:
        await repo_a.close()
        await repo_b.close()

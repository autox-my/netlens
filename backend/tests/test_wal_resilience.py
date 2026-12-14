"""TDD stress and resilience tests for SQLite WAL write batching & backpressure (REQ-0013)."""

from __future__ import annotations

import asyncio
from datetime import datetime, UTC
from pathlib import Path

import httpx
import pytest

from netlens.collectors.syslog import SyslogDatagramProtocol
from netlens.config import Settings
from netlens.domain.models import ProbeSample, SyslogEntry
from netlens.main import create_app
from netlens.storage.repository import NetLensRepository
from netlens.storage.write_queue import SyslogWriteQueue


async def test_sqlite_wal_pragmas_and_checkpoint_hygiene(tmp_path: Path) -> None:
    db_file = tmp_path / "wal_hygiene.db"
    repo = NetLensRepository(str(db_file), busy_timeout_ms=7500, wal_autocheckpoint=500)
    await repo.connect()
    try:
        cur_mode = await repo.conn.execute("PRAGMA journal_mode")
        assert (await cur_mode.fetchone())[0].lower() == "wal"

        cur_busy = await repo.conn.execute("PRAGMA busy_timeout")
        assert int((await cur_busy.fetchone())[0]) == 7500

        cur_auto = await repo.conn.execute("PRAGMA wal_autocheckpoint")
        assert int((await cur_auto.fetchone())[0]) == 500

        # Dedicated read-only WAL connection for file-backed databases
        assert repo.read_conn is not repo.conn
        cur_ro = await repo.read_conn.execute("PRAGMA query_only")
        assert int((await cur_ro.fetchone())[0]) == 1
        cur_ro_busy = await repo.read_conn.execute("PRAGMA busy_timeout")
        assert int((await cur_ro_busy.fetchone())[0]) == 7500

        now = datetime.now(UTC)
        inserted = await repo.insert_syslog_batch(
            [
                SyslogEntry(ts=now, source_ip="192.168.0.1", severity="info", module="SYSTEM", message=f"msg {i}")
                for i in range(10)
            ]
        )
        assert inserted == 10
        assert await repo.count_syslog_24h() == 10

        busy, log_frames, checkpointed = await repo.wal_checkpoint("PASSIVE")
        assert isinstance(busy, int) and isinstance(log_frames, int) and isinstance(checkpointed, int)

        with pytest.raises(ValueError):
            await repo.wal_checkpoint("DROP_TABLE")
    finally:
        await repo.close()


async def test_syslog_storm_backpressure_and_concurrent_reads(tmp_path: Path) -> None:
    db_file = tmp_path / "storm.db"
    repo = NetLensRepository(str(db_file), busy_timeout_ms=5000, wal_autocheckpoint=200)
    await repo.connect()
    hops = await repo.seed_hops([("router", "Router", "192.168.0.1", 1)])
    hop_id = hops[0].id

    queue = SyslogWriteQueue(
        repo=repo,
        maxsize=128,
        batch_size=32,
        flush_interval_ms=20,
    )
    protocol = SyslogDatagramProtocol(
        repo=repo,
        allowlist={"192.168.0.1"},
        max_bytes=2048,
        write_queue=queue,
    )
    queue.start()

    total_packets = 1500
    errors: list[Exception] = []

    async def storm_producer() -> None:
        for i in range(total_packets):
            if i % 100 == 0:
                payload = f"<131>TR069 authentication fail attempt {i} from 192.168.0.50".encode()
            else:
                payload = f"<134>OMCI burst packet #{i}".encode()
            protocol.datagram_received(payload, ("192.168.0.1", 51400))
            if i % 300 == 0:
                await asyncio.sleep(0.005)

    async def probe_writer() -> None:
        for i in range(25):
            try:
                await repo.insert_samples(
                    [ProbeSample(ts=datetime.now(UTC), hop_id=hop_id, rtt_ms=1.0 + (i * 0.05), success=True)]
                )
            except Exception as exc:  # pragma: no cover - must remain empty
                errors.append(exc)
            await asyncio.sleep(0.004)

    async def concurrent_reader() -> None:
        for _ in range(30):
            try:
                await repo.list_syslog(limit=20)
                await repo.count_syslog_24h()
                await repo.compute_uptime_24h()
            except Exception as exc:  # pragma: no cover - must remain empty
                errors.append(exc)
            await asyncio.sleep(0.003)

    try:
        await asyncio.gather(storm_producer(), probe_writer(), concurrent_reader())
        await queue.stop()

        assert errors == [], f"Unexpected SQLite/concurrency errors: {errors}"

        stats = queue.snapshot()
        assert stats.enqueued_total + stats.dropped_total == total_packets
        assert stats.dropped_total > 0, "Expected bounded queue to drop excess packets during storm"
        assert stats.last_drop_at is not None
        assert stats.flushed_total == stats.enqueued_total
        assert stats.batches_flushed > 0
        assert stats.flush_errors == 0
        assert stats.queue_depth == 0

        stored_count = await repo.count_syslog_24h()
        assert stored_count == stats.flushed_total

        probe_samples = await repo.get_recent_samples(hop_id, minutes=5)
        assert len(probe_samples) == 25

        # Alert deduplication within/across storm batches
        alerts = await repo.list_security_alerts(limit=50, status="open")
        syslog_alerts = [a for a in alerts if a.category.value == "router_syslog"]
        assert len(syslog_alerts) == 1
    finally:
        await queue.stop()
        await repo.close()


async def test_ingestion_stats_exposed_in_health_mcp_info_and_mcp(tmp_path: Path) -> None:
    cfg = Settings(
        db_path=str(tmp_path / "api_wal.db"),
        enable_collectors=False,
        mcp_token="wal-test-token",
        syslog_queue_maxsize=512,
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            health = await client.get("/api/health")
            assert health.status_code == 200
            h_body = health.json()
            assert h_body["status"] == "ok"
            assert h_body["ingestion"]["queue_capacity"] == 512
            assert h_body["ingestion"]["dropped_total"] == 0

            mcp_info = await client.get("/api/mcp/info")
            assert mcp_info.status_code == 200
            assert mcp_info.json()["syslog_ingestion"]["queue_capacity"] == 512

            ov = await client.get("/api/overview")
            assert ov.status_code == 200
            assert ov.json()["ingestion"]["dropped_total"] == 0

            mcp_resp = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer wal-test-token"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_network_health", "arguments": {}}},
            )
            assert mcp_resp.status_code == 200
            structured = mcp_resp.json()["result"]["structuredContent"]
            assert structured["ingestion"]["queue_capacity"] == 512

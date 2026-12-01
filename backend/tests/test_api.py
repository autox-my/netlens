"""Integration tests for FastAPI REST endpoints (REQ-0001)."""

from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx
import pytest

from netlens.config import Settings
from netlens.domain.models import ProbeSample, SyslogEntry
from netlens.main import create_app


@pytest.mark.asyncio
async def test_health_endpoint_fast() -> None:
    cfg = Settings(db_path=":memory:", enable_collectors=False, mcp_token="test-token")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            start = time.perf_counter()
            resp = await client.get("/api/health")
            elapsed = time.perf_counter() - start
            assert resp.status_code == 200
            assert resp.json()["status"] == "ok"
            assert elapsed < 0.2


@pytest.mark.asyncio
async def test_overview_dossier_devices_and_syslog() -> None:
    cfg = Settings(db_path=":memory:", enable_collectors=False, mcp_token="test-token")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        repo = app.state.repo
        now = datetime.now(timezone.utc)
        hops = await repo.list_hops()
        await repo.insert_samples([ProbeSample(ts=now, hop_id=hops[0].id, rtt_ms=1.2, success=True)])
        await repo.upsert_device("bc:24:11:b0:9a:ea", "192.168.0.109", "adguard.lan", "Proxmox VE", now)
        await repo.insert_syslog(SyslogEntry(ts=now, source_ip="192.168.0.1", severity="warning", module="TR069", message="CWMP reconnect"))

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            ov = await client.get("/api/overview")
            assert ov.status_code == 200
            body = ov.json()
            assert body["online_devices"] == 1
            assert body["syslog_count_24h"] == 1
            assert len(body["hops"]) >= 3

            dos = await client.get("/api/dossier")
            assert dos.status_code == 200
            assert "NetLens ISP & Network Diagnostic Dossier" in dos.text

            patch = await client.patch("/api/devices/bc:24:11:b0:9a:ea", json={"custom_name": "AdGuard CT 109", "trusted": True})
            assert patch.status_code == 200
            assert patch.json()["trusted"] is True

            logs = await client.get("/api/syslog?q=CWMP")
            assert logs.status_code == 200
            assert len(logs.json()) == 1

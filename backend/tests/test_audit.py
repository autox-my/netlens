"""Tests for Network Security Audit scorecard and read-only MCP tool (REQ-0010)."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from netlens.config import Settings
from netlens.domain.audit import render_audit_markdown, run_security_audit
from netlens.domain.models import AdGuardSnapshot, DeviceRecord
from netlens.main import create_app


@pytest.mark.asyncio
async def test_security_audit_scoring_and_mcp() -> None:
    now = datetime.now(timezone.utc)
    clean_devices = [
        DeviceRecord(
            mac="08:4f:66:91:4d:85",
            ip="192.168.0.1",
            vendor="Skyworth",
            device_type="Router / Gateway",
            open_ports=[80, 443],
            approved_ports=[80, 443],
            trusted=True,
            is_online=True,
            first_seen=now,
            last_seen=now,
        ),
    ]
    adguard = AdGuardSnapshot(available=True, dns_reachable=True, queries_24h=1000, blocked_24h=200, blocked_pct=20.0)
    clean_report = run_security_audit(clean_devices, [], adguard, syslog_count_24h=500, webhook_configured=True)
    assert clean_report.grade == "A"
    assert clean_report.score == 100
    assert clean_report.failed == 0
    assert "Grade A (100/100)" in render_audit_markdown(clean_report)

    # Expose critical port -> drops score & fails critical-ports check
    risky_devices = [
        DeviceRecord(
            mac="bc:24:11:aa:bb:cc",
            ip="192.168.0.112",
            custom_name="buzz",
            vendor="Proxmox VE",
            device_type="Proxmox LXC",
            open_ports=[22, 5432],
            approved_ports=[22],
            trusted=True,
            is_online=True,
            first_seen=now,
            last_seen=now,
        ),
    ]
    risky_report = run_security_audit(risky_devices, [], AdGuardSnapshot(available=False, dns_reachable=False), 0, False)
    assert risky_report.score < 70
    assert risky_report.failed >= 2

    # Verify REST + MCP endpoints
    cfg = Settings(db_path=":memory:", enable_collectors=False, mcp_token="audit-token")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_api = await client.get("/api/security/audit")
            assert r_api.status_code == 200
            assert "grade" in r_api.json()

            r_md = await client.get("/api/security/audit/markdown")
            assert r_md.status_code == 200
            assert "NetLens Network Security Audit" in r_md.text

            r_mcp = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer audit-token"},
                json={"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "get_security_audit", "arguments": {}}},
            )
            assert r_mcp.status_code == 200
            assert "checks" in r_mcp.json()["result"]["structuredContent"]

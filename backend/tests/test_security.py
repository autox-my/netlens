"""Tests for Phase 2 Security & Threat detection, webhook dedupe, and read-only MCP (REQ-0007..0009)."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from netlens.config import Settings
from netlens.collectors.security_scanner import SecurityScannerWorker
from netlens.domain.models import AlertCategory, AlertSeverity, DnsThreatEvent, SecurityAlert, SyslogEntry
from netlens.domain.security import diff_port_baseline, evaluate_dns_burst, evaluate_syslog_security
from netlens.main import create_app
from netlens.services.notifier import WebhookNotifier
from netlens.storage.repository import NetLensRepository


def test_port_drift_classification_and_baseline() -> None:
    # Matching baseline -> no drift
    assert diff_port_baseline([22, 80], [22, 80]) == ([], None)
    # Critical port exposed (Docker 2375 / Postgres 5432) -> CRITICAL
    ports, sev = diff_port_baseline([22, 2375, 5432], [22])
    assert ports == [2375, 5432]
    assert sev == AlertSeverity.CRITICAL
    # High-risk port (SMB 445) -> HIGH
    ports, sev = diff_port_baseline([22, 445], [22])
    assert ports == [445]
    assert sev == AlertSeverity.HIGH
    # Standard port (8080) -> MEDIUM
    ports, sev = diff_port_baseline([22, 8080], [22])
    assert ports == [8080]
    assert sev == AlertSeverity.MEDIUM

    # DNS burst evaluation (60 medium / 150 high)
    assert evaluate_dns_burst("192.168.0.153", 55) is None
    med_burst = evaluate_dns_burst("192.168.0.153", 86)
    assert med_burst is not None and med_burst[0] == AlertSeverity.MEDIUM
    high_burst = evaluate_dns_burst("192.168.0.153", 160)
    assert high_burst is not None and high_burst[0] == AlertSeverity.HIGH


@pytest.mark.asyncio
async def test_webhook_notifier_dedupe_and_graceful_noop() -> None:
    now = datetime.now(timezone.utc)
    high_alert = SecurityAlert(
        ts=now,
        severity=AlertSeverity.HIGH,
        category=AlertCategory.ROGUE_DEVICE,
        dedupe_key="rogue:aa:bb:cc:dd:ee:ff",
        entity="aa:bb:cc:dd:ee:ff",
        title="Untrusted device",
        detail="Test",
    )
    med_alert = SecurityAlert(
        ts=now,
        severity=AlertSeverity.MEDIUM,
        category=AlertCategory.PORT_DRIFT,
        dedupe_key="port:aa:bb:cc:dd:ee:ff",
        entity="aa:bb:cc:dd:ee:ff",
        title="Port 8080",
        detail="Test",
    )

    # Unconfigured notifier never raises and returns False
    noop = WebhookNotifier(webhook_url="", cooldown_sec=900)
    assert await noop.notify(high_alert) is False

    # Configured notifier enforces 900s cooldown and ignores MEDIUM
    notifier = WebhookNotifier(webhook_url="http://127.0.0.1:9/hook", cooldown_sec=900)
    assert notifier.should_send(med_alert, now_mono=1000.0) is False
    assert notifier.should_send(high_alert, now_mono=1000.0) is True
    # Attempting notify against unreachable local port never raises
    assert await notifier.notify(high_alert, now_mono=1000.0) is False
    # Within 900s cooldown -> suppressed
    assert notifier.should_send(high_alert, now_mono=1500.0) is False
    # After 900s -> allowed again
    assert notifier.should_send(high_alert, now_mono=1901.0) is True


@pytest.mark.asyncio
async def test_mcp_security_tools_read_only() -> None:
    cfg = Settings(db_path=":memory:", enable_collectors=False, mcp_token="sec-token")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        repo = app.state.repo
        now = datetime.now(timezone.utc)
        await repo.upsert_device("bc:24:11:b0:9a:ea", "192.168.0.109", "adguard", "Proxmox VE", now, "Proxmox LXC", [22, 53, 2375])
        await repo.upsert_open_alert(
            SecurityAlert(
                ts=now,
                severity=AlertSeverity.CRITICAL,
                category=AlertCategory.PORT_DRIFT,
                dedupe_key="port_drift:bc:24:11:b0:9a:ea:2375",
                entity="bc:24:11:b0:9a:ea",
                title="Unexpected Docker port",
                detail="Port 2375 exposed",
            )
        )
        await repo.insert_dns_threats(
            [DnsThreatEvent(ts=now, client_ip="192.168.0.153", domain="bad.tracker.test", reason="FilteredBlackList", rule="||bad.tracker.test^")]
        )

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"Authorization": "Bearer sec-token"}
            r_alerts = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "list_security_alerts", "arguments": {}}},
            )
            assert r_alerts.status_code == 200
            alerts_data = r_alerts.json()["result"]["structuredContent"]
            assert len(alerts_data) == 1
            assert alerts_data[0]["severity"] == "critical"

            r_dns = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "get_dns_threats", "arguments": {"client_ip": "192.168.0.153"}}},
            )
            assert r_dns.status_code == 200
            dns_data = r_dns.json()["result"]["structuredContent"]
            assert len(dns_data) == 1
            assert dns_data[0]["domain"] == "bad.tracker.test"

            # Verify REST overview, ack, and approve-ports
            ov = await client.get("/api/security/overview")
            assert ov.status_code == 200
            assert ov.json()["open_high_crit"] == 1
            alert_id = ov.json()["alerts"][0]["id"]

            ack = await client.post(f"/api/security/alerts/{alert_id}/ack")
            assert ack.status_code == 200
            assert ack.json()["status"] == "acked"

            approve = await client.post("/api/devices/bc:24:11:b0:9a:ea/approve-ports")
            assert approve.status_code == 200
            assert approve.json()["approved_ports"] == [22, 53, 2375]


@pytest.mark.asyncio
async def test_security_scanner_and_syslog_indicator(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(timezone.utc)
    entry = SyslogEntry(ts=now, source_ip="192.168.0.1", severity="warning", module="TR069", message="authentication failed from WAN")
    res = evaluate_syslog_security(entry)
    assert res is not None and res[0] == AlertSeverity.HIGH

    repo = NetLensRepository(":memory:")
    await repo.connect()
    try:
        await repo.upsert_device("aa:bb:cc:dd:ee:01", "192.168.0.200", None, "Unknown", now, "LAN Client", [])
        await repo.upsert_device("bc:24:11:00:00:01", "192.168.0.109", "adguard", "Proxmox VE", now, "Proxmox LXC", [22, 53])
        await repo.update_device_meta("bc:24:11:00:00:01", trusted=True)
        await repo.approve_device_ports("bc:24:11:00:00:01", [22, 53])

        async def fake_scan(ip: str) -> list[int]:
            return [22, 53, 5432] if ip == "192.168.0.109" else []

        monkeypatch.setattr("netlens.collectors.security_scanner.scan_curated_ports", fake_scan)
        worker = SecurityScannerWorker(repo=repo, notifier=WebhookNotifier(), interval_sec=900)
        raised = await worker.scan_once()
        assert raised == 2  # 1 rogue_device + 1 critical port_drift
    finally:
        await repo.close()

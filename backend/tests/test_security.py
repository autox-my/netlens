"""Tests for Phase 2 Security & Threat detection, webhook dedupe, and read-only MCP (REQ-0007..0009)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from netlens.config import Settings
from netlens.collectors.security_scanner import SecurityScannerWorker
from netlens.domain.models import AlertCategory, AlertSeverity, DeviceRecord, DnsThreatEvent, SecurityAlert, SyslogEntry
from netlens.domain.security import diff_port_baseline, enrich_security_alert, evaluate_dns_burst, evaluate_syslog_security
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


async def test_webhook_notifier_dedupe_and_graceful_noop() -> None:
    now = datetime.now(UTC)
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


async def test_mcp_security_tools_read_only() -> None:
    cfg = Settings(db_path=":memory:", enable_collectors=False, mcp_token="sec-token")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        repo = app.state.repo
        now = datetime.now(UTC)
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


async def test_security_scanner_and_syslog_indicator(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    entry = SyslogEntry(ts=now, source_ip="192.168.0.1", severity="warning", module="TR069", message="authentication failed from WAN")
    res = evaluate_syslog_security(entry)
    assert res is not None and res[0] == AlertSeverity.HIGH

    # Benign 802.11w roaming retry (Status = 30) should not raise a HIGH false positive
    roam_entry = SyslogEntry(
        ts=now,
        source_ip="192.168.0.1",
        severity="info",
        module="SYSTEM",
        message="TCSysLog: ap_peer_auth_simple_rsp_gen_and_send() 471: AUTH_RSP - Peer AUTH fail (Status = 30)",
    )
    assert evaluate_syslog_security(roam_entry) is None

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


def test_enrich_security_alert_insights_and_actions() -> None:
    now = datetime.now(UTC)

    # 1. Online rogue_device with Tailscale + Apple Private Relay DNS clues
    ios_dev = DeviceRecord(
        mac="6a:0b:4e:e2:26:bf",
        ip="192.168.1.162",
        vendor="Private / Randomized MAC",
        device_type="iPhone / iOS",
        open_ports=[62078],
        recent_domains=["log.tailscale.com", "mask.icloud.com"],
        trusted=False,
        is_online=True,
        first_seen=now - timedelta(days=5),
        last_seen=now,
    )
    a_ios = SecurityAlert(
        ts=now - timedelta(days=5),
        severity=AlertSeverity.HIGH,
        category=AlertCategory.ROGUE_DEVICE,
        dedupe_key="rogue:6a:0b:4e:e2:26:bf",
        entity="6a:0b:4e:e2:26:bf",
        title="Untrusted device on LAN: 192.168.1.162",
        detail="MAC 6a:0b:4e:e2:26:bf is online and not marked Trusted.",
    )
    e_ios = enrich_security_alert(a_ios, {ios_dev.mac: ios_dev}, now=now)
    assert "Tailscale" in e_ios.insight
    assert "Trust" in e_ios.suggested_action

    # 2. Offline visitor Honor phone
    visitor = DeviceRecord(
        mac="aa:60:a0:9b:b0:6c",
        ip="192.168.1.172",
        vendor="Private / Randomized MAC",
        device_type="LAN Client",
        recent_domains=["connectivitycheck.platform.hihonorcloud.com", "mtalk.google.com"],
        trusted=False,
        is_online=False,
        first_seen=now - timedelta(days=3, minutes=45),
        last_seen=now - timedelta(days=3),
    )
    a_vis = SecurityAlert(
        ts=now - timedelta(days=3),
        severity=AlertSeverity.HIGH,
        category=AlertCategory.ROGUE_DEVICE,
        dedupe_key="rogue:aa:60:a0:9b:b0:6c",
        entity="aa:60:a0:9b:b0:6c",
        title="Untrusted device on LAN: 192.168.1.172",
        detail="MAC aa:60:a0:9b:b0:6c is online and not marked Trusted.",
    )
    e_vis = enrich_security_alert(a_vis, {visitor.mac: visitor}, now=now)
    assert "Offline" in e_vis.insight and "Honor" in e_vis.insight
    assert "Safe to Ack" in e_vis.suggested_action

    # 3. Port drift already closed
    macbook = DeviceRecord(
        mac="aa:4a:82:5a:33:83",
        ip="192.168.1.249",
        custom_name="macbook-2",
        open_ports=[445, 5000],
        approved_ports=[445, 5000],
        trusted=True,
        is_online=True,
        first_seen=now - timedelta(days=7),
        last_seen=now,
    )
    a_closed = SecurityAlert(
        ts=now - timedelta(days=2),
        severity=AlertSeverity.MEDIUM,
        category=AlertCategory.PORT_DRIFT,
        dedupe_key="port_drift:aa:4a:82:5a:33:83:3000",
        entity="aa:4a:82:5a:33:83",
        title="Unexpected open port(s) on macbook-2",
        detail="New TCP port(s) [3000] exposed on 192.168.1.249 (baseline: [445, 5000]).",
    )
    e_closed = enrich_security_alert(a_closed, {macbook.mac: macbook}, now=now)
    assert "already closed" in e_closed.insight
    assert "Safe to Ack" in e_closed.suggested_action

    # 4. Router syslog benign Status = 30
    a_roam = SecurityAlert(
        ts=now,
        severity=AlertSeverity.HIGH,
        category=AlertCategory.ROUTER_SYSLOG,
        dedupe_key="syslog:192.168.1.1:SYSTEM:roam",
        entity="192.168.1.1",
        title="Router security event (SYSTEM)",
        detail="ap_peer_auth_simple_rsp_gen_and_send() 471: AUTH_RSP - Peer AUTH fail (Status = 30)",
    )
    e_roam = enrich_security_alert(a_roam, {}, now=now)
    assert "802.11" in e_roam.insight
    assert "Safe to Ack" in e_roam.suggested_action

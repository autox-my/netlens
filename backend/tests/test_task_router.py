"""Tests for passive firmware/TR-069 detection and pluggable Mill/Webhook task router."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from netlens.config import Settings
from netlens.domain.audit import run_security_audit
from netlens.domain.models import AdGuardSnapshot, DeviceRecord
from netlens.domain.privacy import (
    DnsLeakResult,
    NetworkPrivacySnapshot,
    UpnpAuditResult,
    parse_router_firmware_syslogs,
)
from netlens.main import create_app


def test_firmware_syslog_parsing_and_audit_check() -> None:
    ref = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
    stale_fw = parse_router_firmware_syslogs(
        [
            "Jan  1 00:00:30 TCSysLog: klogd started: BusyBox v1.00 (2024.01.31-10:54+0000)",
            "Nov 27 11:16:43 TCSysLog TR69: tr069 tcapi mode is 1",
        ],
        now=ref,
    )
    assert stale_fw.build_date == "2024-01-31"
    assert stale_fw.age_days is not None and stale_fw.age_days > 365
    assert stale_fw.tr069_active is True

    fresh_fw = parse_router_firmware_syslogs(
        ["Jan  1 00:00:30 router: BusyBox v1.36.1 (2026.10.01-12:00+0000)"],
        now=ref,
    )
    assert fresh_fw.build_date == "2026-10-01"
    assert fresh_fw.tr069_active is False

    now = datetime.now(timezone.utc)
    devs = [
        DeviceRecord(
            mac="00:11:22:33:44:55",
            ip="192.168.0.10",
            vendor="Proxmox",
            device_type="Server",
            trusted=True,
            is_online=True,
            first_seen=now,
            last_seen=now,
        )
    ]
    adg = AdGuardSnapshot(available=True, dns_reachable=True, queries_24h=10, blocked_pct=5.0)
    priv_warn = NetworkPrivacySnapshot(
        dns_leak=DnsLeakResult(resolver_ip="172.68.10.1", org="Cloudflare", encrypted_provider=True, detail="OK"),
        upnp=UpnpAuditResult(igd_found=False, mappings=[], detail="None"),
        firmware=stale_fw,
        cgnat_detected=False,
        isp_hop_ip="93.184.216.34",
    )
    rep_warn = run_security_audit(devs, [], adg, syslog_count_24h=10, webhook_configured=True, privacy=priv_warn)
    assert {c.id: c.status for c in rep_warn.checks}["router-firmware-tr069"] == "warn"

    priv_pass = priv_warn.model_copy(update={"firmware": fresh_fw})
    rep_pass = run_security_audit(devs, [], adg, syslog_count_24h=10, webhook_configured=True, privacy=priv_pass)
    assert {c.id: c.status for c in rep_pass.checks}["router-firmware-tr069"] == "pass"


@pytest.mark.asyncio
async def test_task_router_mill_and_webhook(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeResp:
        def __init__(self, status_code: int = 201, text: str = '{"ok":true}') -> None:
            self.status_code = status_code
            self.text = text

    orig_post = httpx.AsyncClient.post

    async def fake_post(self, url: str, headers=None, json=None, **kwargs):  # noqa: ANN001
        if str(self.base_url).startswith("http://test"):
            return await orig_post(self, url, headers=headers, json=json, **kwargs)
        calls.append((url, json))
        return _FakeResp(201)

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    # 1. Mill sink adapter + deduplication + PII masking
    cfg_mill = Settings(
        db_path=":memory:",
        enable_collectors=False,
        task_sink_type="mill",
        task_sink_url="https://mill.example.ts.net",
        task_sink_token="secret-mill-token",
        task_sink_repo="autox-my/netlens",
    )
    app_mill = create_app(cfg_mill)
    async with app_mill.router.lifespan_context(app_mill):
        transport = httpx.ASGITransport(app=app_mill)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            st = await client.get("/api/tasks/status")
            assert st.status_code == 200
            assert st.json()["configured"] is True
            assert st.json()["sink_type"] == "mill"

            req_body = {
                "finding_id": "router-firmware-tr069",
                "source": "security_audit",
                "category": "Firmware",
                "severity": "warn",
                "title": "Replace router 93.184.216.34",
                "detail": "TR-069 active",
                "action": "Upgrade router",
                "mask_pii": True,
            }
            r1 = await client.post("/api/tasks/dispatch", json=req_body)
            assert r1.status_code == 200
            d1 = r1.json()
            assert d1["dispatched"] is True and d1["duplicate"] is False
            assert d1["external_id"].startswith("NL-ACT-")
            assert len(calls) == 1
            assert calls[0][0] == "https://mill.example.ts.net/slices"
            assert "93.184.x.x" in calls[0][1]["title"]

            # Second identical dispatch should dedupe cleanly without hitting Mill again
            r2 = await client.post("/api/tasks/dispatch", json=req_body)
            assert r2.status_code == 200
            assert r2.json()["duplicate"] is True
            assert len(calls) == 1

    # 2. Generic webhook adapter
    calls.clear()
    cfg_wh = Settings(
        db_path=":memory:",
        enable_collectors=False,
        task_sink_type="webhook",
        task_sink_url="https://hooks.example.com/netlens",
    )
    app_wh = create_app(cfg_wh)
    async with app_wh.router.lifespan_context(app_wh):
        transport = httpx.ASGITransport(app=app_wh)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_wh = await client.post(
                "/api/tasks/dispatch",
                json={
                    "finding_id": "wifi-auth-storm",
                    "source": "optimize",
                    "category": "Wi-Fi",
                    "severity": "medium",
                    "title": "High 2.4 GHz auth retries",
                    "detail": "MAC bc:2b:02:bb:a5:f5",
                    "action": "Set 20 MHz",
                    "mask_pii": True,
                },
            )
            assert r_wh.status_code == 200
            assert r_wh.json()["external_id"].startswith("WH-")
            assert calls[0][0] == "https://hooks.example.com/netlens"
            assert calls[0][1]["verify_mcp_tool"] == "get_network_optimization"
            assert "bc:2b:02:**:**:**" in calls[0][1]["detail"]


def test_wifi_60m_recovery_and_auto_dispatch_policy() -> None:
    from netlens.domain.optimizer import BufferbloatResult, MtuResult, build_recommendations
    from netlens.services.task_router import TaskRouterService

    bb = BufferbloatResult(grade="A+", idle_rtt_ms=10.0, loaded_rtt_ms=10.5, delta_ms=0.5)
    mtu = MtuResult(target="1.1.1.1", optimal_mtu=1492, pppoe_detected=True)
    recs = build_recommendations(bb, [], mtu, wifi_steer_events_24h=137822, wifi_steer_events_60m=0)
    ids = {r.id: r.priority for r in recs}
    assert ids["wifi-steering-resolved"] == "info"
    assert "wifi-steering-noise" not in ids

    r_off = TaskRouterService(sink_type="mill", sink_url="https://m", auto_dispatch="off")
    assert r_off.should_auto_dispatch("high") is False
    r_high = TaskRouterService(sink_type="mill", sink_url="https://m", auto_dispatch="high")
    assert r_high.should_auto_dispatch("high") is True
    assert r_high.should_auto_dispatch("medium") is False
    r_med = TaskRouterService(sink_type="mill", sink_url="https://m", auto_dispatch="medium")
    assert r_med.should_auto_dispatch("medium") is True
    assert r_med.should_auto_dispatch("info") is False


@pytest.mark.asyncio
async def test_issue_adapters_and_mill_sync_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeResp:
        def __init__(self, status_code: int = 201, data: dict | None = None) -> None:
            self.status_code = status_code
            self._data = data or {}
            self.text = "{}"

        def json(self) -> dict:
            return self._data

    orig_post = httpx.AsyncClient.post
    orig_get = httpx.AsyncClient.get

    async def fake_post(self, url: str, headers=None, json=None, **kwargs):  # noqa: ANN001
        if str(self.base_url).startswith("http://test"):
            return await orig_post(self, url, headers=headers, json=json, **kwargs)
        calls.append((url, json))
        if "/issues" in url:
            return _FakeResp(201, {"number": 42})
        return _FakeResp(201, {"id": "NL-ACT-1111"})

    async def fake_get(self, url: str, headers=None, **kwargs):  # noqa: ANN001
        if str(self.base_url).startswith("http://test"):
            return await orig_get(self, url, headers=headers, **kwargs)
        return _FakeResp(200, {"id": "NL-ACT-2C9D", "state": "merged", "last_verdict": "GREEN"})

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    # Forgejo issue adapter
    cfg_fg = Settings(
        db_path=":memory:",
        enable_collectors=False,
        task_sink_type="forgejo_issue",
        task_sink_url="https://git.example.ts.net",
        task_sink_token="tok",
        task_sink_repo="fdx/netlens",
    )
    app_fg = create_app(cfg_fg)
    async with app_fg.router.lifespan_context(app_fg):
        transport = httpx.ASGITransport(app=app_fg)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r = await client.post(
                "/api/tasks/dispatch",
                json={
                    "finding_id": "dns-upstream-order",
                    "source": "optimize",
                    "category": "DNS",
                    "severity": "medium",
                    "title": "Reorder DNS",
                    "detail": "AdGuard faster",
                },
            )
            assert r.status_code == 200
            assert r.json()["external_id"] == "FG-#42"
            assert calls[0][0] == "https://git.example.ts.net/api/v1/repos/fdx/netlens/issues"

    # Mill sync auto-resolve when slice is merged and finding is no longer active
    cfg_mill = Settings(
        db_path=":memory:",
        enable_collectors=False,
        task_sink_type="mill",
        task_sink_url="https://mill.example.ts.net",
        task_sink_token="tok",
    )
    app_m = create_app(cfg_mill)
    async with app_m.router.lifespan_context(app_m):
        await app_m.state.repo.save_dispatched_task(
            "2026-11-27T05:30:00Z",
            "optimize:wifi-steering-noise",
            "mill",
            "NL-ACT-2C9D",
            "Band steering",
        )
        transport = httpx.ASGITransport(app=app_m)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            st = await client.get("/api/tasks/status")
            assert st.status_code == 200
            item = st.json()["dispatched"][0]
            assert item["remote_state"] == "merged"
            assert item["status"] == "resolved"
            # Since resolved, get_dispatched_task allows re-dispatch on future regression
            assert await app_m.state.repo.get_dispatched_task("optimize:wifi-steering-noise") is None

"""Tests for Network Optimization Suite grading, recommendations, and read-only MCP (REQ-0011)."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from netlens.config import Settings
from netlens.domain.optimizer import (
    BufferbloatResult,
    DnsBenchmarkResult,
    MtuResult,
    OptimizationReport,
    analyze_wifi_rf_scan,
    analyze_wifi_syslogs,
    build_recommendations,
    freq_to_channel,
    grade_bufferbloat,
)
from netlens.main import create_app


def test_wifi_rf_scan_and_syslog_fallback() -> None:
    assert freq_to_channel(2412) == (1, "2.4GHz")
    assert freq_to_channel(2437) == (6, "2.4GHz")
    assert freq_to_channel(5180) == (36, "5GHz")
    assert freq_to_channel(5745) == (149, "5GHz")

    sample_iw = """
BSS aa:bb:cc:dd:ee:01(on wlp4s0)
\tfreq: 2412
\tsignal: -42.00 dBm
BSS aa:bb:cc:dd:ee:02(on wlp4s0)
\tfreq: 2412
\tsignal: -55.00 dBm
BSS aa:bb:cc:dd:ee:03(on wlp4s0)
\tfreq: 2437
\tsignal: -50.00 dBm
BSS aa:bb:cc:dd:ee:04(on wlp4s0)
\tfreq: 5180
\tsignal: -48.00 dBm
"""
    rf = analyze_wifi_rf_scan("wlp4s0", sample_iw, steer_events_24h=0)
    assert rf.source == "rf_scan"
    assert rf.scanned_aps == 4
    # Ch 1 and Ch 6 are busy -> Ch 11 should be recommended for 2.4 GHz
    assert rf.recommended_24g_channel == 11
    assert rf.recommended_24g_width_mhz == 20
    # Ch 36 is busy -> a clear non-DFS 5 GHz channel (e.g. 40) should be chosen
    assert rf.recommended_5g_channel != 36
    assert rf.recommended_5g_width_mhz == 80

    # Syslog fallback when no local Wi-Fi radio exists
    msgs = [
        "wcid5 exist in Band0 but Recv Band1, CH40 => SKIP",
        "NSS_HE80: 2 NSS_HE160: 0",
    ] + ["ap_peer_auth_req_at_idle_action() 548: Auth req"] * 55
    fb = analyze_wifi_syslogs(msgs, steer_events_24h=100)
    assert fb.source == "syslog_fallback"
    assert "5GHz CH40" in fb.observed_channels
    assert "HE80" in fb.observed_channels
    assert fb.auth_retry_events_24h == 55


@pytest.mark.asyncio
async def test_bufferbloat_grading_recommendations_and_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    assert grade_bufferbloat(10.0, 12.5) == ("A+", 2.5)
    assert grade_bufferbloat(10.0, 22.0) == ("A", 12.0)
    assert grade_bufferbloat(10.0, 55.0) == ("C", 45.0)
    assert grade_bufferbloat(10.0, 160.0) == ("F", 150.0)

    bb = BufferbloatResult(grade="D", idle_rtt_ms=10.0, loaded_rtt_ms=105.0, delta_ms=95.0, download_mbps=290.0, upload_mbps=95.0)
    dns = [
        DnsBenchmarkResult(label="AdGuard (Local)", host="192.168.0.109", median_ms=0.5, success_pct=100.0),
        DnsBenchmarkResult(label="Google DNS", host="8.8.8.8", median_ms=4.5, success_pct=100.0),
        DnsBenchmarkResult(label="Quad9", host="9.9.9.9", median_ms=89.0, success_pct=100.0),
    ]
    mtu = MtuResult(target="1.1.1.1", optimal_mtu=1492, pppoe_detected=True, detail="PPPoE 1492")
    wifi = analyze_wifi_syslogs(["ap_peer_auth_req_at_idle_action"] * 60, steer_events_24h=900)
    recs = build_recommendations(bb, dns, mtu, wifi_steer_events_24h=900, wifi=wifi)
    rec_ids = {r.id for r in recs}
    assert {"bufferbloat-sqm", "dns-upstream-order", "mtu-pppoe", "wifi-steering-noise", "wifi-auth-storm", "wifi-channel-baseline"} <= rec_ids
    dns_rec = next(r for r in recs if r.id == "dns-upstream-order")
    assert "AdGuard" not in dns_rec.title
    assert "Google DNS" in dns_rec.title

    recs_par = build_recommendations(bb, dns, mtu, adguard_upstream_mode="parallel")
    par_rec = next((r for r in recs_par if r.id == "dns-upstream-optimized"), None)
    assert par_rec is not None and par_rec.priority == "info"
    assert "saving ~84 ms" in par_rec.title
    assert "Google DNS" in par_rec.detail and "Quad9" in par_rec.detail
    assert not any(r.id == "dns-upstream-order" for r in recs_par)

    # Verify REST + persistence + read-only MCP
    fake_report = OptimizationReport(
        ts=datetime.now(timezone.utc),
        bufferbloat=bb,
        dns_benchmarks=dns,
        mtu=mtu,
        wifi=wifi,
        recommendations=recs,
    )

    async def fake_exec(
        adguard_host: str = "192.168.0.109",
        wifi_steer_events_24h: int = 0,
        wifi_interface: str = "",
        wifi_syslog_messages: list[str] | None = None,
        wifi_scan_url: str = "",
        wifi_scan_token: str = "",
        wifi_steer_events_60m: int | None = None,
        adguard_upstream_mode: str = "",
    ) -> OptimizationReport:
        return fake_report

    monkeypatch.setattr("netlens.services.telemetry.execute_optimization_suite", fake_exec)

    cfg = Settings(db_path=":memory:", enable_collectors=False, mcp_token="opt-token")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_run = await client.post("/api/optimize/run")
            assert r_run.status_code == 200
            assert r_run.json()["bufferbloat"]["grade"] == "D"

            r_lat = await client.get("/api/optimize/latest")
            assert r_lat.status_code == 200
            assert r_lat.json()["mtu"]["optimal_mtu"] == 1492

            r_hist = await client.get("/api/optimize/history")
            assert r_hist.status_code == 200
            assert len(r_hist.json()) == 1

            r_mcp = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer opt-token"},
                json={"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "get_network_optimization", "arguments": {}}},
            )
            assert r_mcp.status_code == 200
            assert r_mcp.json()["result"]["structuredContent"]["bufferbloat"]["grade"] == "D"

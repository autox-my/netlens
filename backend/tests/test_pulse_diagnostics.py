"""Tests for Network Health Pulse composite metric and read-only diagnostic explain API."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx

from netlens.main import create_app
from netlens.config import Settings
from netlens.domain.audit import SecurityAuditReport
from netlens.domain.models import (
    AdGuardSnapshot,
    HopRole,
    HopSnapshot,
    Incident,
    IncidentStatus,
    RootCause,
)
from netlens.domain.optimizer import BufferbloatResult, MtuResult, OptimizationReport
from netlens.domain.pulse import compute_network_health_pulse


def _hop(role: HopRole, label: str, host: str, median: float, loss: float = 0.0, status: str = "healthy") -> HopSnapshot:
    return HopSnapshot(
        hop_id=1,
        role=role,
        label=label,
        host=host,
        order_idx=0,
        last_rtt_ms=median,
        median_rtt_ms=median,
        p95_rtt_ms=median + 1.0,
        jitter_ms=0.4,
        loss_pct=loss,
        delta_ms=median if role != HopRole.ROUTER else None,
        status=status,
        sample_count=60,
    )


def _opt(grade: str = "A+") -> OptimizationReport:
    return OptimizationReport(
        ts=datetime.now(UTC),
        bufferbloat=BufferbloatResult(
            grade=grade,
            idle_rtt_ms=4.0,
            loaded_rtt_ms=8.0,
            delta_ms=4.0,
            download_mbps=500.0,
            upload_mbps=100.0,
        ),
        dns_benchmarks=[],
        mtu=MtuResult(target="1.1.1.1", optimal_mtu=1500, pppoe_detected=False, detail="OK"),
        recommendations=[],
    )


def _audit(grade: str = "A", score: int = 96) -> SecurityAuditReport:
    return SecurityAuditReport(
        grade=grade,
        score=score,
        passed=8,
        warnings=0,
        failed=0,
        checks=[],
        generated_at=datetime.now(UTC),
    )


def test_pulse_all_clear_nominal():
    now = datetime.now(UTC)
    hops = [
        _hop(HopRole.ROUTER, "Router", "192.168.1.1", 0.4),
        _hop(HopRole.ISP, "ISP Gateway", "10.0.0.1", 2.5),
        _hop(HopRole.WAN, "Cloudflare", "1.1.1.1", 8.2),
        _hop(HopRole.WAN, "Google DNS", "8.8.8.8", 4.3),
    ]
    pulse = compute_network_health_pulse(
        overall_status="healthy",
        uptime_pct_24h=100.0,
        hops=hops,
        active_incident=None,
        last_resolved_incident=None,
        adguard=AdGuardSnapshot(available=True, dns_reachable=True, avg_processing_ms=1.1, upstream_mode="parallel"),
        latest_opt=_opt("A+"),
        audit=_audit("A", 96),
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
        now=now,
    )
    assert pulse.score >= 95
    assert pulse.grade == "A"
    assert pulse.status == "nominal"
    assert pulse.all_clear is True
    assert pulse.next_action_target == "topology"


def test_pulse_active_outage_is_at_risk():
    now = datetime.now(UTC)
    inc = Incident(
        id=1,
        started_at=now - timedelta(minutes=3),
        status=IncidentStatus.OPEN,
        root_cause=RootCause.ISP,
        summary="ISP hop unreachable",
        affected_hops=["ISP Gateway"],
        flap_count=2,
        peak_loss_pct=100.0,
        duration_sec=180.0,
    )
    hops = [
        _hop(HopRole.ROUTER, "Router", "192.168.1.1", 0.5),
        _hop(HopRole.ISP, "ISP Gateway", "10.0.0.1", 0.0, loss=100.0, status="down"),
    ]
    pulse = compute_network_health_pulse(
        overall_status="outage",
        uptime_pct_24h=94.0,
        hops=hops,
        active_incident=inc,
        last_resolved_incident=None,
        adguard=AdGuardSnapshot(available=True, dns_reachable=True),
        latest_opt=_opt("B"),
        audit=_audit("B", 82),
        open_high_crit=1,
        port_drift_hosts=0,
        untrusted_devices=0,
        now=now,
    )
    assert pulse.score < 70
    assert pulse.all_clear is False
    assert pulse.next_action_target == "incidents"


def test_pulse_unmeasured_bufferbloat_prompts_test():
    now = datetime.now(UTC)
    hops = [_hop(HopRole.ROUTER, "Router", "192.168.1.1", 0.4)]
    pulse = compute_network_health_pulse(
        overall_status="healthy",
        uptime_pct_24h=100.0,
        hops=hops,
        active_incident=None,
        last_resolved_incident=None,
        adguard=AdGuardSnapshot(available=True, dns_reachable=True),
        latest_opt=None,
        audit=_audit("A", 95),
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
        now=now,
    )
    assert pulse.bufferbloat_grade is None
    assert pulse.next_action_target == "optimize"


async def test_network_health_pulse_and_readonly_explain(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "netlens_pulse.db"),
        enable_collectors=False,
        mcp_token="test-mcp-token",
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            ov = await client.get("/api/overview")
            assert ov.status_code == 200
            body = ov.json()
            assert "pulse" in body and body["pulse"] is not None
            assert 0 <= body["pulse"]["score"] <= 100
            assert body["pulse"]["grade"] in {"A", "B", "C", "D", "F"}
            assert "next_action_label" in body["pulse"]

            exp = await client.get("/api/diagnostics/explain?hours=24&mask=true")
            assert exp.status_code == 200
            ebody = exp.json()
            assert ebody["masked"] is True
            assert isinstance(ebody["headline"], str) and len(ebody["headline"]) > 0
            assert isinstance(ebody["findings"], list) and len(ebody["findings"]) >= 1
            assert "mcp_prompt" in ebody and len(ebody["mcp_prompt"]) > 0

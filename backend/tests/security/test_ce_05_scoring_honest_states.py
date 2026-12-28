"""Phase 1 Counterexample Hunter — Invariant 5: Pure Domain Scoring & Honest States.

STRICTLY READ-ONLY AUDIT TESTS. Do not modify production code during Phase 1.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from netlens.domain.audit import run_security_audit
from netlens.domain.classifier import OutageClassifier, compute_hop_snapshot
from netlens.domain.models import (
    AdGuardSnapshot,
    HopRole,
    HopSnapshot,
    HopTarget,
    ProbeSample,
)
from netlens.domain.optimizer import grade_bufferbloat
from netlens.domain.pulse import compute_network_health_pulse
from netlens.storage.repository import NetLensRepository


def _hop(
    role: HopRole = HopRole.WAN,
    label: str = "Cloudflare",
    host: str = "1.1.1.1",
    median: float | None = 5.0,
    loss: float = 0.0,
    status: str = "healthy",
    samples: int = 10,
) -> HopSnapshot:
    return HopSnapshot(
        hop_id=1,
        role=role,
        label=label,
        host=host,
        order_idx=1,
        last_rtt_ms=median,
        median_rtt_ms=median,
        p95_rtt_ms=median,
        jitter_ms=0.2,
        loss_pct=loss,
        status=status,
        sample_count=samples,
    )


# ---------------------------------------------------------------------------
# Verified Invariants (VER)
# ---------------------------------------------------------------------------


def test_ver_pulse_and_audit_clamped_under_valid_extremes() -> None:
    """Valid extreme inputs (0% uptime, 100% loss, all audit failures) stay clamped 0..100."""
    pulse = compute_network_health_pulse(
        overall_status="outage",
        uptime_pct_24h=0.0,
        hops=[_hop(median=None, loss=100.0, status="down") for _ in range(5)],
        active_incident=None,
        last_resolved_incident=None,
        adguard=AdGuardSnapshot(available=False, dns_reachable=False),
        latest_opt=None,
        audit=None,
        open_high_crit=10,
        port_drift_hosts=10,
        untrusted_devices=10,
    )
    assert 0 <= pulse.score <= 100
    assert pulse.grade in {"A", "B", "C", "D", "F"}


# ---------------------------------------------------------------------------
# Counterexamples (CE) — expected to FAIL in Phase 1
# ---------------------------------------------------------------------------


def test_ce_score_01_pulse_handles_nan_inf_and_out_of_range_uptime_loss() -> None:
    """CE-SCORE-01: Network Health Pulse must never crash on NaN/Inf and must clamp uptime/loss
    before applying penalties so an outage cannot score 100."""
    adg = AdGuardSnapshot(available=True, dns_reachable=True)

    # 1. NaN uptime_pct_24h must not crash
    p_nan = compute_network_health_pulse(
        overall_status="degraded",
        uptime_pct_24h=float("nan"),
        hops=[_hop()],
        active_incident=None,
        last_resolved_incident=None,
        adguard=adg,
        latest_opt=None,
        audit=None,
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
    )
    assert 0 <= p_nan.score <= 100

    # 2. +Inf uptime_pct_24h must not crash
    p_inf = compute_network_health_pulse(
        overall_status="degraded",
        uptime_pct_24h=float("inf"),
        hops=[_hop()],
        active_incident=None,
        last_resolved_incident=None,
        adguard=adg,
        latest_opt=None,
        audit=None,
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
    )
    assert 0 <= p_inf.score <= 100

    # 3. Out-of-range uptime (200%) during an outage must NOT mask the -40 outage penalty
    p_over = compute_network_health_pulse(
        overall_status="outage",
        uptime_pct_24h=200.0,
        hops=[_hop(median=None, loss=100.0, status="down")],
        active_incident=None,
        last_resolved_incident=None,
        adguard=adg,
        latest_opt=None,
        audit=None,
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
    )
    assert p_over.path_score <= 60, f"Out-of-range uptime masked outage penalty: path_score={p_over.path_score}"

    # 4. NaN hop loss_pct must not crash
    p_nan_loss = compute_network_health_pulse(
        overall_status="healthy",
        uptime_pct_24h=99.0,
        hops=[_hop(loss=float("nan"))],
        active_incident=None,
        last_resolved_incident=None,
        adguard=adg,
        latest_opt=None,
        audit=None,
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
    )
    assert 0 <= p_nan_loss.score <= 100


def test_ce_score_02_pulse_never_all_clear_when_hops_empty_unknown_or_down() -> None:
    """CE-SCORE-02: Pulse must NEVER report all_clear=True or 'All hops nominal' when probes are
    empty, stale/unknown, or a hop is down (even without an open active_incident)."""
    adg = AdGuardSnapshot(available=True, dns_reachable=True)

    # 1. Empty hops list (collector never ran)
    p_empty = compute_network_health_pulse(
        overall_status="healthy",
        uptime_pct_24h=100.0,
        hops=[],
        active_incident=None,
        last_resolved_incident=None,
        adguard=adg,
        latest_opt=None,
        audit=None,
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
    )
    assert p_empty.all_clear is False, "Empty hops falsely reported all_clear=True"
    assert "all hops nominal" not in p_empty.summary.lower()

    # 2. All hops unknown (stale / filtered probes)
    p_unknown = compute_network_health_pulse(
        overall_status="healthy",
        uptime_pct_24h=100.0,
        hops=[_hop(median=None, loss=0.0, status="unknown", samples=0)],
        active_incident=None,
        last_resolved_incident=None,
        adguard=adg,
        latest_opt=None,
        audit=None,
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
    )
    assert p_unknown.all_clear is False, "Unknown/stale hops falsely reported all_clear=True"

    # 3. Down hop without active_incident
    p_down = compute_network_health_pulse(
        overall_status="outage",
        uptime_pct_24h=90.0,
        hops=[_hop(median=None, loss=100.0, status="down")],
        active_incident=None,
        last_resolved_incident=None,
        adguard=adg,
        latest_opt=None,
        audit=None,
        open_high_crit=0,
        port_drift_hosts=0,
        untrusted_devices=0,
    )
    assert p_down.all_clear is False, "Down hop with overall_status=outage falsely reported all_clear=True"


@pytest.mark.asyncio
async def test_ce_score_03_empty_probe_db_does_not_fabricate_100pct_uptime(tmp_path: Path) -> None:
    """CE-SCORE-03: With zero probe samples in SQLite, compute_uptime_24h should not fabricate 100.0%
    when no probes have ever succeeded (honest empty state)."""
    repo = NetLensRepository(str(tmp_path / "empty_probes.db"))
    await repo.connect()
    try:
        uptime = await repo.compute_uptime_24h()
        assert uptime == 0.0, f"Empty probe_samples fabricated {uptime}% uptime instead of honest 0.0%/None"
    finally:
        await repo.close()


def test_ce_score_04_hop_snapshot_rejects_nan_and_negative_rtt() -> None:
    """CE-SCORE-04: compute_hop_snapshot must ignore/reject NaN, Inf, and negative RTT values
    rather than reporting status='healthy' with NaN or negative median_rtt_ms."""
    target = HopTarget(id=1, role=HopRole.WAN, label="Cloudflare", host="1.1.1.1", order_idx=1)
    now = datetime.now(UTC)

    snap_nan = compute_hop_snapshot(
        target,
        [ProbeSample(ts=now, hop_id=1, rtt_ms=float("nan"), success=True)],
    )
    assert snap_nan.status != "healthy", "NaN RTT sample was classified as 'healthy'"
    assert snap_nan.median_rtt_ms is None or not math.isnan(snap_nan.median_rtt_ms)

    snap_neg = compute_hop_snapshot(
        target,
        [ProbeSample(ts=now, hop_id=1, rtt_ms=-25.0, success=True)],
    )
    assert snap_neg.median_rtt_ms is None or snap_neg.median_rtt_ms >= 0.0, (
        f"Negative RTT leaked into HopSnapshot: {snap_neg.median_rtt_ms}"
    )


def test_ce_score_05_outage_classifier_clock_skew_no_negative_duration_or_false_reopen() -> None:
    """CE-SCORE-05: Backward clock skew must not produce negative incident duration_sec
    or falsely re-open a resolved incident."""
    clf = OutageClassifier(failure_threshold=2, recovery_threshold=2, flap_merge_window_sec=90)
    targets = [HopTarget(id=1, role=HopRole.ROUTER, label="Router", host="192.168.1.1", order_idx=1)]
    t0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)

    clf.evaluate_tick(t0, targets, {1: False})
    inc, _ = clf.evaluate_tick(t0 + timedelta(seconds=1), targets, {1: False})
    assert inc is not None

    # Backward clock jump during active incident
    inc_skew, _ = clf.evaluate_tick(t0 - timedelta(seconds=60), targets, {1: False})
    assert inc_skew is not None
    assert inc_skew.duration_sec >= 0.0, f"Backward clock skew produced negative duration_sec={inc_skew.duration_sec}"

    # Recover incident
    clf.evaluate_tick(t0 + timedelta(seconds=10), targets, {1: True})
    _, resolved = clf.evaluate_tick(t0 + timedelta(seconds=11), targets, {1: True})
    assert resolved is not None

    # Failure with timestamp 1 hour BEFORE resolved.ended_at must NOT merge as a flap!
    t_past = t0 - timedelta(hours=1)
    clf.evaluate_tick(t_past, targets, {1: False})
    new_inc, _ = clf.evaluate_tick(t_past + timedelta(seconds=1), targets, {1: False})
    assert new_inc is not None
    assert new_inc.flap_count == 1, (
        f"Backward clock skew falsely re-opened resolved incident (flap_count={new_inc.flap_count})"
    )


def test_ce_score_06_missing_bufferbloat_and_empty_inventory_honest_grades() -> None:
    """CE-SCORE-06: Missing bufferbloat probes must not receive generous Grade B, and empty device
    inventory must not mark inventory-drift as 'pass'."""
    grade, delta = grade_bufferbloat(None, None)
    assert grade != "B", f"Missing bufferbloat data was awarded generous Grade {grade!r}"

    report = run_security_audit(
        devices=[],
        alerts=[],
        adguard=AdGuardSnapshot(available=True, dns_reachable=True, queries_24h=100, blocked_pct=10.0),
        syslog_count_24h=10,
        webhook_configured=True,
    )
    inv_check = next(c for c in report.checks if c.id == "inventory-drift")
    assert inv_check.status != "pass", (
        f"Empty device inventory (0 devices scanned) falsely passed inventory-drift: {inv_check.detail}"
    )

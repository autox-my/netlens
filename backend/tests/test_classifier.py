"""Unit tests for hop statistics and outage classification (REQ-0002)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from netlens.domain.classifier import OutageClassifier, compute_hop_snapshot
from netlens.domain.models import HopRole, HopTarget, IncidentStatus, ProbeSample, RootCause


def _targets() -> list[HopTarget]:
    return [
        HopTarget(id=1, role=HopRole.ROUTER, label="Router", host="192.168.0.1", order_idx=1),
        HopTarget(id=2, role=HopRole.ISP, label="ISP Gateway", host="93.184.216.34", order_idx=2),
        HopTarget(id=3, role=HopRole.WAN, label="Cloudflare", host="1.1.1.1", order_idx=3),
    ]


def test_compute_hop_snapshot_metrics() -> None:
    target = _targets()[1]
    base = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    samples = [
        ProbeSample(ts=base, hop_id=2, rtt_ms=4.0, success=True),
        ProbeSample(ts=base + timedelta(seconds=1), hop_id=2, rtt_ms=6.0, success=True),
        ProbeSample(ts=base + timedelta(seconds=2), hop_id=2, rtt_ms=5.0, success=True),
        ProbeSample(ts=base + timedelta(seconds=3), hop_id=2, rtt_ms=None, success=False),
    ]
    snap = compute_hop_snapshot(target, samples, prev_median_ms=1.0)
    assert snap.median_rtt_ms == 5.0
    assert snap.loss_pct == 25.0
    assert snap.delta_ms == 4.0
    assert snap.jitter_ms == 1.5
    assert snap.status == "degraded"


def test_classifies_router_outage_and_groups_flaps() -> None:
    targets = _targets()
    clf = OutageClassifier(failure_threshold=3, recovery_threshold=3, flap_merge_window_sec=60)
    t0 = datetime(2026, 11, 26, 15, 44, 0, tzinfo=timezone.utc)

    # 3 consecutive router failures open a ROUTER incident within 3s (<= 5s)
    active = None
    for sec in range(3):
        active, resolved = clf.evaluate_tick(t0 + timedelta(seconds=sec), targets, {1: False, 2: False, 3: False})
        assert resolved is None
    assert active is not None
    assert active.root_cause == RootCause.ROUTER
    assert active.status == IncidentStatus.OPEN
    assert active.flap_count == 1

    # 3 recovery ticks resolve it
    resolved = None
    for sec in range(3, 6):
        active, resolved = clf.evaluate_tick(t0 + timedelta(seconds=sec), targets, {1: True, 2: True, 3: True})
    assert active is None
    assert resolved is not None
    assert resolved.status == IncidentStatus.RESOLVED

    # Second flap 15s later groups into the same incident with flap_count == 2
    for sec in range(20, 23):
        active, _ = clf.evaluate_tick(t0 + timedelta(seconds=sec), targets, {1: False, 2: False, 3: False})
    assert active is not None
    assert active.flap_count == 2
    assert "2 flaps grouped" in active.summary


def test_classifies_isp_vs_wan_outage() -> None:
    targets = _targets()
    clf = OutageClassifier(failure_threshold=2, recovery_threshold=2)
    t0 = datetime(2026, 11, 26, 16, 0, 0, tzinfo=timezone.utc)

    # Router OK, ISP down -> ISP cause
    for sec in range(2):
        active, _ = clf.evaluate_tick(t0 + timedelta(seconds=sec), targets, {1: True, 2: False, 3: False})
    assert active is not None
    assert active.root_cause == RootCause.ISP

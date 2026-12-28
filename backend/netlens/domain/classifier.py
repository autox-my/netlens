"""Pure domain logic for hop statistics and outage classification."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
import math
from statistics import median

from netlens.domain.models import (
    HopRole,
    HopSnapshot,
    HopTarget,
    Incident,
    IncidentStatus,
    ProbeSample,
    RootCause,
)


def compute_hop_snapshot(
    target: HopTarget,
    samples: list[ProbeSample],
    prev_median_ms: float | None = None,
) -> HopSnapshot:
    """Compute latency, jitter, loss, and link delta for a single hop."""
    if not samples:
        return HopSnapshot(
            hop_id=target.id,
            role=target.role,
            label=target.label,
            host=target.host,
            order_idx=target.order_idx,
            status="unknown",
        )

    total = len(samples)
    rtts = [
        s.rtt_ms
        for s in samples
        if s.success and s.rtt_ms is not None and math.isfinite(s.rtt_ms) and s.rtt_ms >= 0.0
    ]
    loss_pct = round(((total - len(rtts)) / total) * 100.0, 2)
    raw_last = samples[-1].rtt_ms if samples[-1].success else None
    last_rtt = raw_last if (raw_last is not None and math.isfinite(raw_last) and raw_last >= 0.0) else None

    med_rtt: float | None = None
    p95_rtt: float | None = None
    jitter: float | None = None
    delta: float | None = None

    if rtts:
        sorted_rtts = sorted(rtts)
        med_rtt = round(median(sorted_rtts), 2)
        p95_idx = min(len(sorted_rtts) - 1, int(len(sorted_rtts) * 0.95))
        p95_rtt = round(sorted_rtts[p95_idx], 2)
        if len(rtts) > 1:
            diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
            jitter = round(sum(diffs) / len(diffs), 2)
        else:
            jitter = 0.0
        if prev_median_ms is not None:
            delta = round(max(0.0, med_rtt - prev_median_ms), 2)

    status = _hop_status(loss_pct, med_rtt, target.role)
    return HopSnapshot(
        hop_id=target.id,
        role=target.role,
        label=target.label,
        host=target.host,
        order_idx=target.order_idx,
        last_rtt_ms=round(last_rtt, 2) if last_rtt is not None else None,
        median_rtt_ms=med_rtt,
        p95_rtt_ms=p95_rtt,
        jitter_ms=jitter,
        loss_pct=loss_pct,
        delta_ms=delta,
        status=status,
        sample_count=total,
    )


def _hop_status(loss_pct: float, med_rtt: float | None, role: HopRole) -> str:
    if loss_pct >= 50.0 or med_rtt is None:
        return "down"
    if loss_pct >= 5.0:
        return "degraded"
    threshold = 25.0 if role == HopRole.ROUTER else 80.0
    if med_rtt > threshold:
        return "degraded"
    return "healthy"


@dataclass
class OutageClassifier:
    """Stateful outage classifier that attributes root cause and groups flaps."""

    failure_threshold: int = 3
    recovery_threshold: int = 3
    flap_merge_window_sec: int = 90
    _consecutive_fail_ticks: int = 0
    _consecutive_ok_ticks: int = 0
    _active: Incident | None = None
    _last_resolved: Incident | None = None
    _last_failed_roles: set[HopRole] = field(default_factory=set)

    def evaluate_tick(
        self,
        ts: datetime,
        targets: list[HopTarget],
        tick_results: dict[int, bool],
    ) -> tuple[Incident | None, Incident | None]:
        """Evaluate one probe tick across all hops.

        Returns (opened_or_updated_incident, newly_resolved_incident).
        """
        failed_targets = [t for t in targets if not tick_results.get(t.id, False)]
        cause = _attribute_cause(targets, failed_targets)

        if cause is not None:
            return self._handle_failure(ts, cause, failed_targets)
        return self._handle_recovery(ts)

    def _handle_failure(
        self,
        ts: datetime,
        cause: RootCause,
        failed_targets: list[HopTarget],
    ) -> tuple[Incident | None, Incident | None]:
        self._consecutive_fail_ticks += 1
        self._consecutive_ok_ticks = 0
        affected = [t.label for t in failed_targets]

        if self._active is not None:
            self._active.affected_hops = sorted(set(self._active.affected_hops + affected))
            self._active.duration_sec = round(max(0.0, (ts - self._active.started_at).total_seconds()), 1)
            return self._active, None

        if self._consecutive_fail_ticks < self.failure_threshold:
            return None, None

        # Re-open recently resolved incident if within flap merge window (guard against backward clock skew)
        if (
            self._last_resolved is not None
            and self._last_resolved.ended_at is not None
            and timedelta(0) <= (ts - self._last_resolved.ended_at) <= timedelta(seconds=self.flap_merge_window_sec)
            and self._last_resolved.root_cause == cause
        ):
            inc = self._last_resolved
            inc.status = IncidentStatus.OPEN
            inc.ended_at = None
            inc.flap_count += 1
            inc.affected_hops = sorted(set(inc.affected_hops + affected))
            inc.summary = _build_summary(cause, inc.flap_count, inc.affected_hops)
            self._active = inc
            self._last_resolved = None
            return self._active, None

        self._active = Incident(
            started_at=ts,
            status=IncidentStatus.OPEN,
            root_cause=cause,
            summary=_build_summary(cause, 1, affected),
            affected_hops=affected,
            flap_count=1,
            peak_loss_pct=100.0,
            duration_sec=0.0,
        )
        return self._active, None

    def _handle_recovery(
        self,
        ts: datetime,
    ) -> tuple[Incident | None, Incident | None]:
        self._consecutive_fail_ticks = 0
        if self._active is None:
            return None, None

        self._consecutive_ok_ticks += 1
        if self._consecutive_ok_ticks < self.recovery_threshold:
            return self._active, None

        resolved = self._active
        resolved.status = IncidentStatus.RESOLVED
        resolved.ended_at = ts
        resolved.duration_sec = round(max(1.0, (ts - resolved.started_at).total_seconds()), 1)
        self._last_resolved = resolved
        self._active = None
        self._consecutive_ok_ticks = 0
        return None, resolved


def _attribute_cause(
    targets: list[HopTarget],
    failed_targets: list[HopTarget],
) -> RootCause | None:
    if not failed_targets:
        return None
    failed_roles = {t.role for t in failed_targets}
    if HopRole.ROUTER in failed_roles:
        return RootCause.ROUTER
    if HopRole.ISP in failed_roles:
        return RootCause.ISP
    wan_targets = [t for t in targets if t.role == HopRole.WAN]
    failed_wan = [t for t in failed_targets if t.role == HopRole.WAN]
    if wan_targets and len(failed_wan) == len(wan_targets):
        return RootCause.WAN
    return None


def _build_summary(cause: RootCause, flaps: int, affected: list[str]) -> str:
    label_map = {
        RootCause.ROUTER: "Router unreachable / rebooting",
        RootCause.ISP: "ISP gateway unreachable",
        RootCause.WAN: "All WAN targets unreachable",
        RootCause.DNS: "DNS resolution failure",
        RootCause.DEGRADED: "High latency / packet loss",
    }
    base = label_map[cause]
    if flaps > 1:
        return f"{base} ({flaps} flaps grouped)"
    return f"{base} ({', '.join(affected)})"

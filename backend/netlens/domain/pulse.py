"""Pure domain logic for Network Health Pulse and read-only diagnostic explanations."""

from __future__ import annotations

from datetime import datetime, UTC
import math

from netlens.domain.audit import SecurityAuditReport
from netlens.domain.models import (
    AdGuardSnapshot,
    DiagnosticExplanation,
    HopRole,
    HopSnapshot,
    Incident,
    NetworkHealthPulse,
    SyslogEntry,
)
from netlens.domain.optimizer import OptimizationReport
from netlens.domain.privacy import mask_sensitive_text

_BUFFERBLOAT_SCORES: dict[str, int] = {
    "A+": 100,
    "A": 95,
    "B": 82,
    "C": 68,
    "D": 50,
    "F": 25,
}


def _safe_pct(value: float, default: float = 0.0) -> float:
    if not isinstance(value, (int, float)) or not math.isfinite(value):
        return default
    return max(0.0, min(100.0, float(value)))


def _clamp(value: float) -> int:
    if not isinstance(value, (int, float)) or not math.isfinite(value):
        return 0
    return max(0, min(100, round(value)))


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def _score_path_stability(
    overall_status: str,
    uptime_pct_24h: float,
    hops: list[HopSnapshot],
    active_incident: Incident | None,
) -> int:
    score = _safe_pct(uptime_pct_24h, default=0.0)
    if active_incident is not None or overall_status == "outage":
        score -= 40.0
    elif overall_status == "degraded":
        score -= 12.0

    degraded_hops = sum(1 for h in hops if h.status == "degraded")
    down_hops = sum(1 for h in hops if h.status == "down")
    valid_losses = [_safe_pct(h.loss_pct, default=0.0) for h in hops]
    max_loss = max(valid_losses, default=0.0)
    score -= min(18.0, degraded_hops * 5.0)
    score -= min(30.0, down_hops * 15.0)
    if max_loss > 0:
        score -= min(20.0, max_loss * 0.4)
    return _clamp(score)


def _score_performance(
    latest_opt: OptimizationReport | None,
    adguard: AdGuardSnapshot,
) -> tuple[int, str | None]:
    if latest_opt is not None:
        grade = latest_opt.bufferbloat.grade
        base = float(_BUFFERBLOAT_SCORES.get(grade, 75))
    else:
        grade = None
        base = 85.0

    if not adguard.available and not adguard.dns_reachable:
        base -= 10.0
    elif adguard.upstream_mode in {"parallel", "fastest_addr"}:
        base = min(100.0, base + 2.0)
    return _clamp(base), grade


def _score_security(
    audit: SecurityAuditReport | None,
    open_high_crit: int,
    port_drift_hosts: int,
) -> tuple[int, str | None]:
    if audit is not None:
        base = float(audit.score)
        grade: str | None = audit.grade
    else:
        base = 85.0
        grade = None

    base -= min(25.0, open_high_crit * 10.0)
    base -= min(15.0, port_drift_hosts * 5.0)
    return _clamp(base), grade


def _choose_next_action(
    *,
    active_incident: Incident | None,
    open_high_crit: int,
    port_drift_hosts: int,
    untrusted_devices: int,
    bufferbloat_grade: str | None,
    degraded_hops: list[HopSnapshot],
) -> tuple[str, str]:
    if active_incident is not None:
        return "Inspect Incident", "incidents"
    if open_high_crit > 0:
        return f"Review {open_high_crit} Security Alert{'s' if open_high_crit != 1 else ''}", "security"
    if port_drift_hosts > 0:
        return f"Approve {port_drift_hosts} Port Drift Host{'s' if port_drift_hosts != 1 else ''}", "security"
    if degraded_hops:
        return f"Check {degraded_hops[0].label} Latency", "optimize"
    if untrusted_devices > 0:
        return f"Review {untrusted_devices} Untrusted Device{'s' if untrusted_devices != 1 else ''}", "devices"
    if bufferbloat_grade is None:
        return "Run Bufferbloat Test", "optimize"
    if bufferbloat_grade in {"C", "D", "F"}:
        return f"Fix Bufferbloat ({bufferbloat_grade})", "optimize"
    return "Open Live Topology", "topology"


def _build_pulse_summary(
    *,
    active_incident: Incident | None,
    open_high_crit: int,
    port_drift_hosts: int,
    degraded_hops: list[HopSnapshot],
    untrusted_devices: int,
    uptime_pct_24h: float,
    has_measured_hops: bool = True,
) -> str:
    safe_uptime = _safe_pct(uptime_pct_24h, default=0.0)
    if active_incident is not None:
        return f"Active {active_incident.root_cause.value.upper()} incident: {active_incident.summary}"
    if open_high_crit > 0:
        return f"{open_high_crit} high/critical security alert(s) open; path uptime {safe_uptime:.2f}%."
    if port_drift_hosts > 0:
        return f"{port_drift_hosts} trusted host(s) exposed new open ports; path uptime {safe_uptime:.2f}%."
    if degraded_hops:
        hop = degraded_hops[0]
        rtt = f"{hop.median_rtt_ms:.1f} ms" if hop.median_rtt_ms is not None else "elevated"
        return f"{hop.label} latency degraded ({rtt}); local gateway and LAN remain steady."
    if not has_measured_hops:
        return "Awaiting live hop probe telemetry; path status unverified."
    if untrusted_devices > 0:
        return f"Paths healthy ({safe_uptime:.2f}% uptime); {untrusted_devices} untrusted LAN device(s) awaiting review."
    return f"All hops nominal ({safe_uptime:.2f}% 24h uptime) with background security guard clear."


def compute_network_health_pulse(
    *,
    overall_status: str,
    uptime_pct_24h: float,
    hops: list[HopSnapshot],
    active_incident: Incident | None,
    last_resolved_incident: Incident | None,
    adguard: AdGuardSnapshot,
    latest_opt: OptimizationReport | None,
    audit: SecurityAuditReport | None,
    open_high_crit: int,
    port_drift_hosts: int,
    untrusted_devices: int,
    now: datetime | None = None,
) -> NetworkHealthPulse:
    """Compute NetLens's 0-100 composite Network Health Pulse."""
    ts = now or datetime.now(UTC)
    path_score = _score_path_stability(overall_status, uptime_pct_24h, hops, active_incident)
    perf_score, bloat_grade = _score_performance(latest_opt, adguard)
    sec_score, sec_grade = _score_security(audit, open_high_crit, port_drift_hosts)

    weighted = _clamp(path_score * 0.40 + perf_score * 0.25 + sec_score * 0.35)
    if active_incident is not None and weighted > 65:
        weighted = 65

    status = "nominal" if weighted >= 85 else "degraded" if weighted >= 60 else "at_risk"
    degraded_hops = [h for h in hops if h.status in {"degraded", "down"}]
    has_measured_hops = bool(hops) and any(h.status != "unknown" for h in hops)
    action_label, action_target = _choose_next_action(
        active_incident=active_incident,
        open_high_crit=open_high_crit,
        port_drift_hosts=port_drift_hosts,
        untrusted_devices=untrusted_devices,
        bufferbloat_grade=bloat_grade,
        degraded_hops=degraded_hops,
    )
    summary = _build_pulse_summary(
        active_incident=active_incident,
        open_high_crit=open_high_crit,
        port_drift_hosts=port_drift_hosts,
        degraded_hops=degraded_hops,
        untrusted_devices=untrusted_devices,
        uptime_pct_24h=uptime_pct_24h,
        has_measured_hops=has_measured_hops,
    )
    all_clear = (
        has_measured_hops
        and overall_status != "outage"
        and not any(h.status == "down" for h in hops)
        and active_incident is None
        and open_high_crit == 0
        and port_drift_hosts == 0
    )
    clean_since: datetime | None = None
    if all_clear:
        if last_resolved_incident and last_resolved_incident.ended_at:
            clean_since = last_resolved_incident.ended_at
        else:
            clean_since = ts

    return NetworkHealthPulse(
        score=weighted,
        grade=_score_to_grade(weighted),
        status=status,
        path_score=path_score,
        performance_score=perf_score,
        security_score=sec_score,
        bufferbloat_grade=bloat_grade,
        security_grade=sec_grade,
        summary=summary,
        next_action_label=action_label,
        next_action_target=action_target,
        clean_since=clean_since,
        all_clear=all_clear,
    )


def build_diagnostic_explanation(
    *,
    pulse: NetworkHealthPulse,
    hops: list[HopSnapshot],
    active_incident: Incident | None,
    adguard: AdGuardSnapshot,
    recent_syslogs: list[SyslogEntry],
    hours: int = 24,
    mask: bool = True,
    now: datetime | None = None,
) -> DiagnosticExplanation:
    """Build a deterministic read-only forensic summary for the inline AI/MCP trigger."""
    ts = now or datetime.now(UTC)
    findings: list[str] = []

    wan_hops = [h for h in hops if h.role not in {HopRole.ROUTER, HopRole.ISP} and h.median_rtt_ms is not None]
    wan_sorted = sorted(wan_hops, key=lambda h: h.median_rtt_ms or 0.0)
    router_hop = next((h for h in hops if h.role == HopRole.ROUTER), None)
    isp_hop = next((h for h in hops if h.role == HopRole.ISP), None)

    if active_incident is not None:
        headline = f"Active {active_incident.root_cause.value.upper()} incident driving Pulse to {pulse.score}/100."
        findings.append(
            f"Incident open for {int(active_incident.duration_sec)}s ({active_incident.flap_count} flap(s)): "
            f"{active_incident.summary}."
        )
    elif len(wan_sorted) >= 2 and (wan_sorted[-1].median_rtt_ms or 0.0) >= max(25.0, (wan_sorted[0].median_rtt_ms or 1.0) * 2.5):
        slow = wan_sorted[-1]
        fast = wan_sorted[0]
        delta = (slow.median_rtt_ms or 0.0) - (fast.median_rtt_ms or 0.0)
        headline = f"Upstream divergence on {slow.label} (+{delta:.1f} ms vs {fast.label}); local path steady."
        findings.append(
            f"{slow.label} ({slow.host}) is at {slow.median_rtt_ms:.1f} ms median vs {fast.label} ({fast.host}) "
            f"at {fast.median_rtt_ms:.1f} ms — consistent with upstream anycast rerouting rather than local congestion."
        )
        if adguard.upstream_mode in {"parallel", "fastest_addr"}:
            findings.append(
                f"AdGuard Home ({adguard.upstream_mode} mode) shielded LAN DNS by resolving via {fast.label}, "
                f"saving ~{delta:.1f} ms per lookup."
            )
    else:
        headline = f"Network Health Pulse is {pulse.score}/100 ({pulse.grade}) across the {hours}h window."

    if router_hop and router_hop.median_rtt_ms is not None:
        isp_part = f", ISP hop {isp_hop.median_rtt_ms:.1f} ms" if isp_hop and isp_hop.median_rtt_ms is not None else ""
        findings.append(
            f"Local path baseline: Router {router_hop.median_rtt_ms:.1f} ms (loss {router_hop.loss_pct:.1f}%){isp_part}."
        )

    warn_logs = [s for s in recent_syslogs if s.severity.lower() in {"warning", "warn", "err", "error", "crit", "alert"}]
    if warn_logs:
        sample = warn_logs[0]
        findings.append(
            f"{len(warn_logs)} recent router warning/error syslog event(s); latest [{sample.module}]: {sample.message[:110]}"
        )
    else:
        findings.append("No recent router warning or error syslog events correlated in the current window.")

    findings.append(
        f"Pillar breakdown — Path {pulse.path_score}/100 · Performance {pulse.performance_score}/100"
        f"{f' (Bufferbloat {pulse.bufferbloat_grade})' if pulse.bufferbloat_grade else ''} · "
        f"Security {pulse.security_score}/100{f' (Audit {pulse.security_grade})' if pulse.security_grade else ''}."
    )

    mcp_prompt = (
        f"Investigate NetLens telemetry (Pulse {pulse.score}/100, window {hours}h). "
        f"Summary: {headline} Call get_network_health, get_hop_metrics, and query_router_logs via read-only /mcp "
        f"to confirm root cause and suggest next steps."
    )

    if mask:
        headline = mask_sensitive_text(headline)
        findings = [mask_sensitive_text(f) for f in findings]
        mcp_prompt = mask_sensitive_text(mcp_prompt)

    return DiagnosticExplanation(
        headline=headline,
        findings=findings,
        recommended_action=pulse.next_action_label,
        recommended_target=pulse.next_action_target,
        mcp_prompt=mcp_prompt,
        masked=mask,
        generated_at=ts,
    )

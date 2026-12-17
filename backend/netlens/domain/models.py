"""Pure domain models for NetLens."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from netlens.domain.privacy import is_randomized_mac


class HopRole(StrEnum):
    ROUTER = "router"
    ISP = "isp"
    WAN = "wan"
    DNS = "dns"


class RootCause(StrEnum):
    ROUTER = "router"
    ISP = "isp"
    WAN = "wan"
    DNS = "dns"
    DEGRADED = "degraded"


class IncidentStatus(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"


class HopTarget(BaseModel):
    id: int
    role: HopRole
    label: str
    host: str
    order_idx: int
    enabled: bool = True


class ProbeSample(BaseModel):
    ts: datetime
    hop_id: int
    rtt_ms: float | None = None
    success: bool
    probe_type: str = "icmp"


class HopSnapshot(BaseModel):
    hop_id: int
    role: HopRole
    label: str
    host: str
    order_idx: int
    last_rtt_ms: float | None = None
    median_rtt_ms: float | None = None
    p95_rtt_ms: float | None = None
    jitter_ms: float | None = None
    loss_pct: float = 0.0
    delta_ms: float | None = None
    status: str = "healthy"
    sample_count: int = 0


class Incident(BaseModel):
    id: int | None = None
    started_at: datetime
    ended_at: datetime | None = None
    status: IncidentStatus = IncidentStatus.OPEN
    root_cause: RootCause
    summary: str
    affected_hops: list[str] = Field(default_factory=list)
    flap_count: int = 1
    peak_loss_pct: float = 100.0
    duration_sec: float = 0.0


class DeviceRecord(BaseModel):
    mac: str
    ip: str
    hostname: str | None = None
    custom_name: str | None = None
    vendor: str = "Unknown"
    device_type: str = "Unknown"
    open_ports: list[int] = Field(default_factory=list)
    approved_ports: list[int] = Field(default_factory=list)
    recent_domains: list[str] = Field(default_factory=list)
    detected_services: list[str] = Field(default_factory=list)
    trusted: bool = False
    is_online: bool = True
    randomized_mac: bool = False
    first_seen: datetime
    last_seen: datetime

    def model_post_init(self, __context: Any) -> None:
        self.randomized_mac = is_randomized_mac(self.mac)


class AlertSeverity(StrEnum):
    INFO = "info"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertCategory(StrEnum):
    ROGUE_DEVICE = "rogue_device"
    PORT_DRIFT = "port_drift"
    DNS_THREAT = "dns_threat"
    ROUTER_SYSLOG = "router_syslog"


class AlertStatus(StrEnum):
    OPEN = "open"
    ACKED = "acked"
    RESOLVED = "resolved"


class SecurityAlert(BaseModel):
    id: int | None = None
    ts: datetime
    severity: AlertSeverity
    category: AlertCategory
    dedupe_key: str
    entity: str
    title: str
    detail: str
    status: AlertStatus = AlertStatus.OPEN
    acked_at: datetime | None = None
    insight: str = ""
    suggested_action: str = ""


class DnsThreatEvent(BaseModel):
    id: int | None = None
    ts: datetime
    client_ip: str
    domain: str
    reason: str
    rule: str = ""


class SecurityOverviewResponse(BaseModel):
    open_high_crit: int
    open_total: int
    port_drift_hosts: int
    dns_blocks_24h: int
    untrusted_devices: int
    webhook_configured: bool
    alerts: list[SecurityAlert]
    top_blocked_clients: list[dict]
    top_blocked_domains: list[dict]
    updated_at: datetime


class SyslogEntry(BaseModel):
    id: int | None = None
    ts: datetime
    source_ip: str
    severity: str
    module: str
    message: str


class AdGuardSnapshot(BaseModel):
    available: bool = False
    dns_reachable: bool = False
    dns_probe_ms: float | None = None
    queries_24h: int = 0
    blocked_24h: int = 0
    blocked_pct: float = 0.0
    avg_processing_ms: float = 0.0
    upstream_mode: str = ""
    updated_at: datetime | None = None


class NetworkHealthPulse(BaseModel):
    score: int
    grade: str
    status: str
    path_score: int
    performance_score: int
    security_score: int
    bufferbloat_grade: str | None = None
    security_grade: str | None = None
    summary: str
    next_action_label: str
    next_action_target: str
    clean_since: datetime | None = None
    all_clear: bool = False


class DiagnosticExplanation(BaseModel):
    headline: str
    findings: list[str] = Field(default_factory=list)
    recommended_action: str
    recommended_target: str
    mcp_prompt: str
    masked: bool = True
    generated_at: datetime


class IngestionStats(BaseModel):
    queue_depth: int = 0
    queue_capacity: int = 0
    enqueued_total: int = 0
    flushed_total: int = 0
    batches_flushed: int = 0
    dropped_total: int = 0
    flush_errors: int = 0
    last_drop_at: datetime | None = None


class RouterMetricSample(BaseModel):
    ts: datetime
    cpu_pct: float | None = None
    mem_pct: float | None = None
    uptime_sec: int | None = None
    rx_power_dbm: float | None = None
    tx_power_dbm: float | None = None
    temp_c: float | None = None
    model: str = ""
    firmware: str = ""


class RouterMetricsResponse(BaseModel):
    available: bool = False
    hours: int = 24
    latest: RouterMetricSample | None = None
    points: list[RouterMetricSample] = Field(default_factory=list)


class OverviewResponse(BaseModel):
    overall_status: str
    uptime_pct_24h: float
    active_incident: Incident | None = None
    hops: list[HopSnapshot]
    online_devices: int
    total_devices: int = 0
    unknown_devices: int
    syslog_count_24h: int
    adguard: AdGuardSnapshot
    pulse: NetworkHealthPulse | None = None
    ingestion: IngestionStats | None = None
    updated_at: datetime

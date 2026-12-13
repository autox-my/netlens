"""Pure domain models for NetLens."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from netlens.domain.privacy import is_randomized_mac


class HopRole(str, Enum):
    ROUTER = "router"
    ISP = "isp"
    WAN = "wan"
    DNS = "dns"


class RootCause(str, Enum):
    ROUTER = "router"
    ISP = "isp"
    WAN = "wan"
    DNS = "dns"
    DEGRADED = "degraded"


class IncidentStatus(str, Enum):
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
    rtt_ms: Optional[float] = None
    success: bool
    probe_type: str = "icmp"


class HopSnapshot(BaseModel):
    hop_id: int
    role: HopRole
    label: str
    host: str
    order_idx: int
    last_rtt_ms: Optional[float] = None
    median_rtt_ms: Optional[float] = None
    p95_rtt_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    loss_pct: float = 0.0
    delta_ms: Optional[float] = None
    status: str = "healthy"
    sample_count: int = 0


class Incident(BaseModel):
    id: Optional[int] = None
    started_at: datetime
    ended_at: Optional[datetime] = None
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
    hostname: Optional[str] = None
    custom_name: Optional[str] = None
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


class AlertSeverity(str, Enum):
    INFO = "info"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertCategory(str, Enum):
    ROGUE_DEVICE = "rogue_device"
    PORT_DRIFT = "port_drift"
    DNS_THREAT = "dns_threat"
    ROUTER_SYSLOG = "router_syslog"


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKED = "acked"
    RESOLVED = "resolved"


class SecurityAlert(BaseModel):
    id: Optional[int] = None
    ts: datetime
    severity: AlertSeverity
    category: AlertCategory
    dedupe_key: str
    entity: str
    title: str
    detail: str
    status: AlertStatus = AlertStatus.OPEN
    acked_at: Optional[datetime] = None


class DnsThreatEvent(BaseModel):
    id: Optional[int] = None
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
    id: Optional[int] = None
    ts: datetime
    source_ip: str
    severity: str
    module: str
    message: str


class AdGuardSnapshot(BaseModel):
    available: bool = False
    dns_reachable: bool = False
    dns_probe_ms: Optional[float] = None
    queries_24h: int = 0
    blocked_24h: int = 0
    blocked_pct: float = 0.0
    avg_processing_ms: float = 0.0
    upstream_mode: str = ""
    updated_at: Optional[datetime] = None


class NetworkHealthPulse(BaseModel):
    score: int
    grade: str
    status: str
    path_score: int
    performance_score: int
    security_score: int
    bufferbloat_grade: Optional[str] = None
    security_grade: Optional[str] = None
    summary: str
    next_action_label: str
    next_action_target: str
    clean_since: Optional[datetime] = None
    all_clear: bool = False


class DiagnosticExplanation(BaseModel):
    headline: str
    findings: list[str] = Field(default_factory=list)
    recommended_action: str
    recommended_target: str
    mcp_prompt: str
    masked: bool = True
    generated_at: datetime


class OverviewResponse(BaseModel):
    overall_status: str
    uptime_pct_24h: float
    active_incident: Optional[Incident] = None
    hops: list[HopSnapshot]
    online_devices: int
    total_devices: int = 0
    unknown_devices: int
    syslog_count_24h: int
    adguard: AdGuardSnapshot
    pulse: Optional[NetworkHealthPulse] = None
    updated_at: datetime

"""Pure domain logic for Phase 2 Security & Threat detection and alert enrichment."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from netlens.domain.models import AlertCategory, AlertSeverity, DeviceRecord, SecurityAlert, SyslogEntry

CURATED_SECURITY_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 111, 139, 443, 445,
    554, 1883, 2375, 3000, 3306, 3389, 5000, 5432, 5555, 5900,
    6379, 8000, 8006, 8008, 8009, 8080, 8443, 9000, 27017, 62078,
)

CRITICAL_PORTS: frozenset[int] = frozenset({23, 2375, 3306, 5432, 5555, 6379, 27017})
HIGH_RISK_PORTS: frozenset[int] = frozenset({21, 139, 445, 3389, 5900})

PORT_LABELS: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP",
    139: "NetBIOS", 443: "HTTPS", 445: "SMB File Sharing", 554: "RTSP Camera",
    1883: "MQTT", 2375: "Docker TCP", 3000: "Dev / Web App", 3306: "MySQL",
    3389: "RDP", 5000: "AirPlay / Dev Server", 5432: "PostgreSQL", 5555: "ADB",
    5900: "VNC", 6379: "Redis", 8000: "HTTP API", 8006: "Proxmox VE",
    8008: "Chromecast", 8009: "Chromecast TLS", 8080: "HTTP Proxy",
    8443: "HTTPS Alt", 9000: "Web Service", 27017: "MongoDB", 62078: "Apple iOS Sync",
}

SYSLOG_SECURITY_RE = re.compile(
    r"(auth(?:entication)?\s+fail|brute|dos\s+attack|syn\s+flood|port\s+scan|deauth\s+flood|invalid\s+password)",
    re.IGNORECASE,
)

# IEEE 802.11w PMF temporary rejection (Status = 30) during normal Wi-Fi roaming retries
SYSLOG_BENIGN_WIFI_RE = re.compile(
    r"(ap_peer_auth_simple_rsp|status\s*=\s*30\b)",
    re.IGNORECASE,
)

_PORTS_IN_DETAIL_RE = re.compile(r"New TCP port\(s\)\s*\[([0-9,\s]+)\]")


def diff_port_baseline(
    current_ports: list[int],
    approved_ports: list[int],
) -> tuple[list[int], AlertSeverity | None]:
    """Return (unexpected_ports, severity) comparing current open ports to approved baseline."""
    unexpected = sorted(set(current_ports) - set(approved_ports))
    if not unexpected:
        return [], None
    unexpected_set = set(unexpected)
    if unexpected_set & CRITICAL_PORTS:
        return unexpected, AlertSeverity.CRITICAL
    if unexpected_set & HIGH_RISK_PORTS:
        return unexpected, AlertSeverity.HIGH
    return unexpected, AlertSeverity.MEDIUM


def evaluate_dns_burst(
    client_ip: str,
    blocked_count_15m: int,
    threshold: int = 60,
    high_threshold: int = 150,
) -> tuple[AlertSeverity, str, str] | None:
    """Return (severity, title, detail) if a client's recent blocked DNS count exceeds threshold."""
    if blocked_count_15m < threshold:
        return None
    sev = AlertSeverity.HIGH if blocked_count_15m >= high_threshold else AlertSeverity.MEDIUM
    title = f"DNS block burst from {client_ip}"
    detail = f"{blocked_count_15m} blocked DNS queries in the last 15 minutes (threshold {threshold})."
    return sev, title, detail


def evaluate_syslog_security(entry: SyslogEntry) -> tuple[AlertSeverity, str] | None:
    """Return (severity, title) if a router syslog message matches a security indicator."""
    if SYSLOG_BENIGN_WIFI_RE.search(entry.message):
        return None
    if SYSLOG_SECURITY_RE.search(entry.message):
        return AlertSeverity.HIGH, f"Router security event ({entry.module})"
    return None


def _fmt_age(delta_sec: float) -> str:
    sec = max(0, int(delta_sec))
    if sec < 3600:
        return f"{max(1, sec // 60)}m"
    if sec < 86400:
        return f"{sec // 3600}h"
    return f"{sec // 86400}d"


def _domain_clues(domains: list[str]) -> tuple[list[str], bool]:
    joined = " ".join(domains).lower()
    clues: list[str] = []
    household_hint = False
    if "tailscale" in joined:
        clues.append("Tailscale")
        household_hint = True
    if "mask.icloud.com" in joined or "mask.apple-dns.net" in joined or "aaplimg.com" in joined:
        clues.append("Apple Private Relay / iCloud")
    if "hihonorcloud.com" in joined:
        clues.append("Honor phone")
    elif "xiaomi" in joined or "miui" in joined:
        clues.append("Xiaomi device")
    elif "samsung" in joined:
        clues.append("Samsung device")
    elif "mtalk.google.com" in joined or "connectivitycheck.gstatic.com" in joined:
        clues.append("Android")
    if "cookidoo" in joined or "vorwerk" in joined:
        clues.append("Vorwerk Thermomix")
    return clues, household_hint


def _enrich_rogue_device(alert: SecurityAlert, dev: DeviceRecord | None, now: datetime) -> tuple[str, str]:
    if dev is None:
        return "Device no longer in active inventory.", "Safe to Ack if not recognized on LAN."
    if dev.trusted:
        return f"Device {dev.custom_name or dev.hostname or dev.ip} is already marked Trusted.", "Safe to Ack."

    clues, household_hint = _domain_clues(dev.recent_domains)
    clue_text = f" ({', '.join(clues)})" if clues else ""
    kind = dev.device_type if dev.device_type not in {"Unknown", "LAN Client"} else "device"

    if not dev.is_online:
        last_seen = dev.last_seen if dev.last_seen.tzinfo else dev.last_seen.replace(tzinfo=UTC)
        first_seen = dev.first_seen if dev.first_seen.tzinfo else dev.first_seen.replace(tzinfo=UTC)
        offline_for = _fmt_age((now - last_seen).total_seconds())
        stay = _fmt_age((last_seen - first_seen).total_seconds())
        return (
            f"Offline for {offline_for} (seen for {stay}) · likely visitor {kind}{clue_text}.",
            "Safe to Ack (offline visitor).",
        )

    if household_hint:
        return (
            f"Online now · likely your own {kind}{clue_text} using a Private/Randomized MAC.",
            "Trust & rename in Devices.",
        )

    return (
        f"Online now · {kind}{clue_text} not yet marked Trusted.",
        "Verify owner, then Trust or block on router.",
    )


def _enrich_port_drift(alert: SecurityAlert, dev: DeviceRecord | None) -> tuple[str, str]:
    m = _PORTS_IN_DETAIL_RE.search(alert.detail)
    flagged = [int(p.strip()) for p in m.group(1).split(",") if p.strip().isdigit()] if m else []
    if dev is not None and flagged:
        still_open = [p for p in flagged if p in (dev.open_ports or [])]
        if not still_open:
            labels = ", ".join(f"{p} ({PORT_LABELS[p]})" if p in PORT_LABELS else str(p) for p in flagged)
            return f"Port {labels} is already closed — current open ports match baseline.", "Safe to Ack."
        labels = ", ".join(f"{p} ({PORT_LABELS[p]})" if p in PORT_LABELS else str(p) for p in still_open)
        return f"Port {labels} is currently open on {dev.ip}.", "Approve Ports if intentional, or stop the service."
    return "Unexpected TCP port differed from the approved 30-port baseline.", "Approve Ports if intentional, or Ack."


def _enrich_router_syslog(alert: SecurityAlert) -> tuple[str, str]:
    if SYSLOG_BENIGN_WIFI_RE.search(alert.detail):
        return (
            "Benign IEEE 802.11w Wi-Fi roaming retry (Status = 30: temporarily rejected, try again later).",
            "Safe to Ack (normal Wi-Fi roaming).",
        )
    return (
        "Router syslog matched a security keyword (auth failure, flood, or scan).",
        "Inspect Router Syslog around this timestamp, then Ack.",
    )


def enrich_security_alert(
    alert: SecurityAlert,
    devices_by_mac: dict[str, DeviceRecord],
    now: datetime | None = None,
) -> SecurityAlert:
    """Attach deterministic plain-English insight and suggested_action to a SecurityAlert."""
    ts = now or datetime.now(UTC)
    dev = devices_by_mac.get(alert.entity.lower())

    if alert.category == AlertCategory.ROGUE_DEVICE:
        insight, action = _enrich_rogue_device(alert, dev, ts)
    elif alert.category == AlertCategory.PORT_DRIFT:
        insight, action = _enrich_port_drift(alert, dev)
    elif alert.category == AlertCategory.ROUTER_SYSLOG:
        insight, action = _enrich_router_syslog(alert)
    else:
        insight = "Client exceeded the 15-minute blocked DNS query threshold."
        action = "Inspect top blocked domains in Security, then Ack."

    return alert.model_copy(update={"insight": insight, "suggested_action": action})

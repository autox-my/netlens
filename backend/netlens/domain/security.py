"""Pure domain logic for Phase 2 Security & Threat detection."""

from __future__ import annotations

import re
from typing import Optional

from netlens.domain.models import AlertSeverity, SyslogEntry

CURATED_SECURITY_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 111, 139, 443, 445,
    554, 1883, 2375, 3000, 3306, 3389, 5000, 5432, 5555, 5900,
    6379, 8000, 8006, 8008, 8009, 8080, 8443, 9000, 27017, 62078,
)

CRITICAL_PORTS: frozenset[int] = frozenset({23, 2375, 3306, 5432, 5555, 6379, 27017})
HIGH_RISK_PORTS: frozenset[int] = frozenset({21, 139, 445, 3389, 5900})

SYSLOG_SECURITY_RE = re.compile(
    r"(auth(?:entication)?\s+fail|brute|dos\s+attack|syn\s+flood|port\s+scan|deauth\s+flood|invalid\s+password)",
    re.IGNORECASE,
)


def diff_port_baseline(
    current_ports: list[int],
    approved_ports: list[int],
) -> tuple[list[int], Optional[AlertSeverity]]:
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
) -> Optional[tuple[AlertSeverity, str, str]]:
    """Return (severity, title, detail) if a client's recent blocked DNS count exceeds threshold."""
    if blocked_count_15m < threshold:
        return None
    sev = AlertSeverity.HIGH if blocked_count_15m >= high_threshold else AlertSeverity.MEDIUM
    title = f"DNS block burst from {client_ip}"
    detail = f"{blocked_count_15m} blocked DNS queries in the last 15 minutes (threshold {threshold})."
    return sev, title, detail


def evaluate_syslog_security(entry: SyslogEntry) -> Optional[tuple[AlertSeverity, str]]:
    """Return (severity, title) if a router syslog message matches a security indicator."""
    if SYSLOG_SECURITY_RE.search(entry.message):
        return AlertSeverity.HIGH, f"Router security event ({entry.module})"
    return None

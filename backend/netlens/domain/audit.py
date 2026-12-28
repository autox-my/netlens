"""Deterministic Network Security Audit engine (pure domain logic)."""

from __future__ import annotations

from datetime import datetime, UTC
from typing import Literal

from pydantic import BaseModel

from netlens.domain.models import AdGuardSnapshot, AlertSeverity, DeviceRecord, SecurityAlert
from netlens.domain.privacy import NetworkPrivacySnapshot, escape_markdown_cell, mask_sensitive_text
from netlens.domain.security import CRITICAL_PORTS, HIGH_RISK_PORTS, diff_port_baseline

PORT_LABELS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB File Sharing",
    554: "RTSP Camera",
    1883: "MQTT",
    2375: "Docker TCP",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5555: "Android ADB",
    5900: "VNC",
    6379: "Redis",
    8006: "Proxmox UI",
    8008: "Google Cast",
    8009: "Google Cast",
    8080: "HTTP Alt",
    8443: "HTTPS Alt",
    27017: "MongoDB",
    62078: "Apple iOS Sync",
}


def _fmt_ports(ports: list[int]) -> str:
    return ", ".join(f"{p} ({PORT_LABELS[p]})" if p in PORT_LABELS else str(p) for p in ports)


class AuditCheck(BaseModel):
    id: str
    category: str
    title: str
    status: Literal["pass", "warn", "fail"]
    penalty: int = 0
    detail: str
    remediation: str = ""


class SecurityAuditReport(BaseModel):
    grade: Literal["A", "B", "C", "D", "F"]
    score: int
    passed: int
    warnings: int
    failed: int
    checks: list[AuditCheck]
    generated_at: datetime


def _score_to_grade(score: int) -> Literal["A", "B", "C", "D", "F"]:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _check_critical_ports(devices: list[DeviceRecord]) -> AuditCheck:
    hits = [
        f"{d.custom_name or d.ip}:{sorted(set(d.open_ports) & CRITICAL_PORTS)}"
        for d in devices
        if d.is_online and (set(d.open_ports) & CRITICAL_PORTS)
    ]
    if not hits:
        return AuditCheck(
            id="critical-ports",
            category="Services",
            title="No critical ports exposed on LAN",
            status="pass",
            detail="Zero online hosts expose Telnet (23), Docker TCP (2375), ADB (5555), or DB ports (3306/5432/6379/27017).",
        )
    return AuditCheck(
        id="critical-ports",
        category="Services",
        title="Critical service ports exposed on LAN",
        status="fail",
        penalty=25,
        detail=f"Detected on: {', '.join(hits[:5])}",
        remediation="Bind databases/Docker to 127.0.0.1 or firewall them to specific peers.",
    )


def _check_high_risk_ports(devices: list[DeviceRecord]) -> AuditCheck:
    hits = [
        f"{d.custom_name or d.ip}:{sorted(set(d.open_ports) & HIGH_RISK_PORTS)}"
        for d in devices
        if d.is_online and (set(d.open_ports) & HIGH_RISK_PORTS)
    ]
    if not hits:
        return AuditCheck(
            id="high-risk-ports",
            category="Services",
            title="No high-risk legacy ports exposed",
            status="pass",
            detail="No online hosts expose FTP (21), NetBIOS/SMB (139/445), RDP (3389), or VNC (5900).",
        )
    return AuditCheck(
        id="high-risk-ports",
        category="Services",
        title="High-risk file/remote ports open",
        status="warn",
        penalty=10,
        detail=f"Detected on: {', '.join(hits[:5])}",
        remediation="Verify these are intentional (e.g. local SMB file sharing) and approve their port baseline.",
    )


def _check_router_hygiene(devices: list[DeviceRecord], syslog_count_24h: int) -> AuditCheck:
    router = next((d for d in devices if d.ip.endswith(".1")), None)
    bad_router_ports = sorted(set(router.open_ports) & {21, 23, 2375}) if router else []
    if bad_router_ports:
        return AuditCheck(
            id="router-hygiene",
            category="Gateway",
            title="Insecure admin port open on router",
            status="fail",
            penalty=20,
            detail=f"Router gateway ({router.ip if router else 'LAN gateway'}) exposes {bad_router_ports}.",
            remediation="Disable Telnet/FTP management on the router admin panel.",
        )
    if syslog_count_24h <= 0:
        return AuditCheck(
            id="router-hygiene",
            category="Gateway",
            title="Router remote syslog inactive",
            status="warn",
            penalty=10,
            detail="No UDP :514 syslog packets received from your router in the last 24h.",
            remediation="Enable Remote Syslog on your router pointing to your NetLens host IP.",
        )
    return AuditCheck(
        id="router-hygiene",
        category="Gateway",
        title="Router hygiene & syslog streaming active",
        status="pass",
        detail=f"No Telnet/FTP open on gateway; {syslog_count_24h:,} syslog events captured in 24h.",
    )


def _check_dns_protection(adguard: AdGuardSnapshot) -> AuditCheck:
    if not adguard.dns_reachable:
        return AuditCheck(
            id="dns-protection",
            category="DNS",
            title="AdGuard DNS unreachable on :53",
            status="fail",
            penalty=20,
            detail="Configured AdGuard Home DNS (:53) did not answer the live DNS probe.",
            remediation="Check AdGuardHome service status and NETLENS_ADGUARD_URL.",
        )
    if not adguard.available:
        return AuditCheck(
            id="dns-protection",
            category="DNS",
            title="AdGuard DNS active (API stats disconnected)",
            status="warn",
            penalty=5,
            detail="Port 53 is responding, but AdGuard API stats require credentials.",
            remediation="Set NETLENS_ADGUARD_USER and NETLENS_ADGUARD_PASS in /etc/netlens/netlens.env.",
        )
    return AuditCheck(
        id="dns-protection",
        category="DNS",
        title="AdGuard Home DNS filtering active",
        status="pass",
        detail=f"{adguard.queries_24h:,} queries (24h) with {adguard.blocked_pct}% blocked.",
    )


def _check_inventory_and_drift(devices: list[DeviceRecord]) -> AuditCheck:
    if not devices:
        return AuditCheck(
            id="inventory-drift",
            category="Inventory",
            title="No LAN devices discovered yet",
            status="warn",
            penalty=5,
            detail="LAN scanner has not observed any devices yet.",
            remediation="Wait for the initial LAN scan or verify arp-scan / ip neigh access.",
        )
    untrusted = [d for d in devices if d.is_online and not d.trusted]
    drifted_details: list[str] = []
    for d in devices:
        if not d.is_online or not d.trusted:
            continue
        unexpected, _ = diff_port_baseline(d.open_ports, d.approved_ports)
        if unexpected:
            name = d.custom_name or d.hostname or d.ip
            drifted_details.append(f"{name} ({d.ip}): +{_fmt_ports(unexpected)}")
    if untrusted or drifted_details:
        parts = []
        if untrusted:
            parts.append(f"{len(untrusted)} untrusted online device(s)")
        if drifted_details:
            parts.append("Port drift on " + "; ".join(drifted_details[:4]))
        return AuditCheck(
            id="inventory-drift",
            category="Inventory",
            title="Pending device trust or port baseline review",
            status="warn",
            penalty=10,
            detail=" · ".join(parts),
            remediation="Review and click Approve Ports in Devices or Security if expected.",
        )
    return AuditCheck(
        id="inventory-drift",
        category="Inventory",
        title="All online devices trusted & baselines clean",
        status="pass",
        detail=f"All {sum(1 for d in devices if d.is_online)} online LAN devices are trusted with approved port baselines.",
    )


def _check_alerting(alerts: list[SecurityAlert], webhook_configured: bool) -> AuditCheck:
    open_hc = [
        a for a in alerts
        if a.status.value == "open" and a.severity in {AlertSeverity.HIGH, AlertSeverity.CRITICAL}
    ]
    if open_hc:
        return AuditCheck(
            id="alerting-posture",
            category="Alerting",
            title=f"{len(open_hc)} unacknowledged High/Critical alert(s)",
            status="fail",
            penalty=15,
            detail=f"Latest: {open_hc[0].title}",
            remediation="Triage and Acknowledge or resolve open alerts in the Security feed.",
        )
    if not webhook_configured:
        return AuditCheck(
            id="alerting-posture",
            category="Alerting",
            title="Zero open High/Crit alerts (push webhook optional)",
            status="warn",
            penalty=5,
            detail="No active High/Critical alerts; external push webhook (NETLENS_WEBHOOK_URL) is not set.",
            remediation="Optionally set NETLENS_WEBHOOK_URL (ntfy/Discord) for off-dashboard push alerts.",
        )
    return AuditCheck(
        id="alerting-posture",
        category="Alerting",
        title="Zero open High/Crit alerts & webhook active",
        status="pass",
        detail="Alert queue is clean and external webhook notifications are configured.",
    )


def _append_privacy_checks(checks: list[AuditCheck], privacy: NetworkPrivacySnapshot) -> None:
    if privacy.dns_leak.encrypted_provider:
        checks.append(
            AuditCheck(
                id="dns-egress-privacy",
                category="Privacy",
                title="DNS egress verified via encrypted upstream",
                status="pass",
                detail=privacy.dns_leak.detail,
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="dns-egress-privacy",
                category="Privacy",
                title="DNS egress resolver unverified or ISP-owned",
                status="warn",
                penalty=10,
                detail=privacy.dns_leak.detail or "Could not confirm privacy DNS provider.",
                remediation="Verify AdGuard Home upstreams use DoH/DoT rather than ISP DNS.",
            )
        )

    if not privacy.upnp.mappings:
        checks.append(
            AuditCheck(
                id="upnp-port-mappings",
                category="Firewall",
                title="Zero automatic UPnP WAN port mappings",
                status="pass",
                detail=privacy.upnp.detail,
            )
        )
    else:
        preview = ", ".join(
            f"{m.protocol}:{m.external_port}->{m.internal_client}:{m.internal_port}"
            for m in privacy.upnp.mappings[:4]
        )
        checks.append(
            AuditCheck(
                id="upnp-port-mappings",
                category="Firewall",
                title=f"{len(privacy.upnp.mappings)} automatic UPnP WAN port(s) exposed",
                status="warn",
                penalty=10,
                detail=preview,
                remediation="Review open UPnP mappings and disable UPnP IGD on your router if not needed.",
            )
        )

    if privacy.cgnat_detected:
        checks.append(
            AuditCheck(
                id="cgnat-status",
                category="WAN",
                title="ISP Carrier-Grade NAT (100.64.0.0/10) detected",
                status="warn",
                penalty=5,
                detail=f"First upstream hop {privacy.isp_hop_ip} is inside CGNAT space; inbound port-forwarding/VPN hosting will not be directly reachable.",
                remediation="Use Tailscale or request a public IPv4 address from your ISP if hosting inbound services.",
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="cgnat-status",
                category="WAN",
                title="Direct ISP routing (no CGNAT detected)",
                status="pass",
                detail=f"ISP hop {privacy.isp_hop_ip or 'N/A'} is outside 100.64.0.0/10.",
            )
        )

    if privacy.firmware is not None:
        fw = privacy.firmware
        is_stale = fw.age_days is not None and fw.age_days >= 365
        if fw.tr069_active or is_stale:
            checks.append(
                AuditCheck(
                    id="router-firmware-tr069",
                    category="Firmware",
                    title="Aging firmware or ISP TR-069 active" if fw.tr069_active and is_stale else (
                        "ISP TR-069 remote management active" if fw.tr069_active else "Aging router firmware (>1 year)"
                    ),
                    status="warn",
                    penalty=10,
                    detail=fw.detail,
                    remediation="Check router admin panel for firmware updates/config backup, or replace ISP-locked TR-069 gateway with your own router.",
                )
            )
        else:
            checks.append(
                AuditCheck(
                    id="router-firmware-tr069",
                    category="Firmware",
                    title="Router firmware current & TR-069 inactive",
                    status="pass",
                    detail=fw.detail,
                )
            )


def run_security_audit(
    devices: list[DeviceRecord],
    alerts: list[SecurityAlert],
    adguard: AdGuardSnapshot,
    syslog_count_24h: int,
    webhook_configured: bool,
    privacy: NetworkPrivacySnapshot | None = None,
) -> SecurityAuditReport:
    """Compute deterministic network security audit grade and checklist."""
    checks = [
        _check_critical_ports(devices),
        _check_high_risk_ports(devices),
        _check_router_hygiene(devices, syslog_count_24h),
        _check_dns_protection(adguard),
        _check_inventory_and_drift(devices),
        _check_alerting(alerts, webhook_configured),
    ]
    if privacy is not None:
        _append_privacy_checks(checks, privacy)
    score = max(0, 100 - sum(c.penalty for c in checks))
    return SecurityAuditReport(
        grade=_score_to_grade(score),
        score=score,
        passed=sum(1 for c in checks if c.status == "pass"),
        warnings=sum(1 for c in checks if c.status == "warn"),
        failed=sum(1 for c in checks if c.status == "fail"),
        checks=checks,
        generated_at=datetime.now(UTC),
    )


def render_audit_markdown(report: SecurityAuditReport, mask: bool = False) -> str:
    """Format SecurityAuditReport as a concise Markdown document."""
    lines = [
        f"# NetLens Network Security Audit — Grade {report.grade} ({report.score}/100)",
        f"- Generated (UTC): {report.generated_at.isoformat()}",
        f"- Summary: {report.passed} passed · {report.warnings} warnings · {report.failed} failed",
        "",
        "| Status | Category | Check | Detail |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for c in report.checks:
        lines.append(
            f"| {c.status.upper()} | {escape_markdown_cell(c.category)} | "
            f"{escape_markdown_cell(c.title)} | {escape_markdown_cell(c.detail)} |"
        )
    rendered = "\n".join(lines)
    return mask_sensitive_text(rendered) if mask else rendered

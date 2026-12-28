"""Application service layer separating business logic from FastAPI routes."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, UTC

from netlens.collectors.adguard import AdGuardPoller
from netlens.collectors.optimizer import execute_optimization_suite
from netlens.collectors.privacy import check_dns_leak, probe_upnp_mappings
from netlens.collectors.proxmox import PveInventorySnapshot, fetch_pve_inventory
from netlens.domain.classifier import compute_hop_snapshot
from netlens.domain.models import (
    AdGuardSnapshot,
    AlertSeverity,
    DeviceRecord,
    DiagnosticExplanation,
    DnsThreatEvent,
    HopSnapshot,
    Incident,
    IngestionStats,
    OverviewResponse,
    RouterMetricsResponse,
    SecurityAlert,
    SecurityOverviewResponse,
    SyslogEntry,
)
from netlens.domain.audit import SecurityAuditReport, render_audit_markdown, run_security_audit
from netlens.domain.optimizer import OptimizationReport
from netlens.domain.pulse import build_diagnostic_explanation, compute_network_health_pulse
from netlens.domain.privacy import (
    NetworkPrivacySnapshot,
    escape_markdown_cell,
    is_cgnat_ip,
    mask_sensitive_text,
    parse_router_firmware_syslogs,
)
from netlens.domain.security import diff_port_baseline, enrich_security_alert
from netlens.services.notifier import WebhookNotifier
from netlens.services.task_router import (
    TaskDispatchRequest,
    TaskDispatchResult,
    TaskRouterService,
    TaskStatusResponse,
)
from netlens.storage.repository import NetLensRepository
from netlens.storage.write_queue import SyslogWriteQueue


class TelemetryService:
    """High-level query and dossier service backed by SQLite."""

    def __init__(
        self,
        repo: NetLensRepository,
        adguard: AdGuardPoller | None = None,
        notifier: WebhookNotifier | None = None,
        wifi_interface: str = "",
        wifi_scan_url: str = "",
        wifi_scan_token: str = "",
        isp_hop_ip: str = "",
        enable_privacy_probes: bool = False,
        task_router: TaskRouterService | None = None,
        pve_url: str = "",
        pve_token_id: str = "",
        pve_token_secret: str = "",
        pve_verify_tls: bool = False,
        syslog_queue: SyslogWriteQueue | None = None,
    ) -> None:
        self.repo = repo
        self.adguard = adguard
        self.notifier = notifier
        self.wifi_interface = wifi_interface
        self.wifi_scan_url = wifi_scan_url
        self.wifi_scan_token = wifi_scan_token
        self.isp_hop_ip = isp_hop_ip
        self.enable_privacy_probes = enable_privacy_probes
        self.task_router = task_router or TaskRouterService()
        self.pve_url = pve_url
        self.pve_token_id = pve_token_id
        self.pve_token_secret = pve_token_secret
        self.pve_verify_tls = pve_verify_tls
        self.syslog_queue = syslog_queue
        self._privacy_cache: tuple[datetime, NetworkPrivacySnapshot] | None = None
        self._pve_cache: tuple[datetime, PveInventorySnapshot] | None = None

    def get_ingestion_stats(self) -> IngestionStats:
        if self.syslog_queue is None:
            return IngestionStats()
        return self.syslog_queue.snapshot()

    async def get_hop_snapshots(self, minutes: int = 5) -> list[HopSnapshot]:
        targets = await self.repo.list_hops()
        snapshots: list[HopSnapshot] = []
        prev_median: float | None = None
        for target in targets:
            samples = await self.repo.get_recent_samples(target.id, minutes=minutes)
            snap = compute_hop_snapshot(target, samples, prev_median_ms=prev_median)
            if snap.median_rtt_ms is not None and target.role.value in {"router", "isp"}:
                prev_median = snap.median_rtt_ms
            snapshots.append(snap)
        return snapshots

    async def get_overview(self) -> OverviewResponse:
        hops = await self.get_hop_snapshots(minutes=5)
        uptime_24h = await self.repo.compute_uptime_24h()
        active_inc = await self.repo.get_open_incident()
        devices = await self.repo.list_devices()
        syslog_24h = await self.repo.count_syslog_24h()
        adguard_snap = self.adguard.latest if self.adguard else AdGuardSnapshot(available=False)

        online_devices = sum(1 for d in devices if d.is_online)
        unknown_devices = sum(1 for d in devices if not d.trusted)
        overall = _compute_overall_status(active_inc, hops)

        alerts = await self.repo.list_security_alerts(limit=200)
        open_alerts = [a for a in alerts if a.status.value == "open"]
        open_high_crit = sum(
            1 for a in open_alerts if a.severity in {AlertSeverity.HIGH, AlertSeverity.CRITICAL}
        )
        drift_hosts = sum(
            1 for d in devices if d.trusted and diff_port_baseline(d.open_ports, d.approved_ports)[0]
        )
        cached_privacy = self._privacy_cache[1] if self._privacy_cache else None
        audit_report = run_security_audit(
            devices=devices,
            alerts=alerts,
            adguard=adguard_snap,
            syslog_count_24h=syslog_24h,
            webhook_configured=bool(self.notifier and self.notifier.configured),
            privacy=cached_privacy,
        )
        latest_opt = await self.get_latest_optimization()
        recent_incidents = await self.repo.list_incidents(limit=5)
        last_resolved = next((inc for inc in recent_incidents if inc.ended_at is not None), None)
        now = datetime.now(UTC)
        pulse = compute_network_health_pulse(
            overall_status=overall,
            uptime_pct_24h=uptime_24h,
            hops=hops,
            active_incident=active_inc,
            last_resolved_incident=last_resolved,
            adguard=adguard_snap,
            latest_opt=latest_opt,
            audit=audit_report,
            open_high_crit=open_high_crit,
            port_drift_hosts=drift_hosts,
            untrusted_devices=unknown_devices,
            now=now,
        )

        return OverviewResponse(
            overall_status=overall,
            uptime_pct_24h=uptime_24h,
            active_incident=active_inc,
            hops=hops,
            online_devices=online_devices,
            total_devices=len(devices),
            unknown_devices=unknown_devices,
            syslog_count_24h=syslog_24h,
            adguard=adguard_snap,
            pulse=pulse,
            ingestion=self.get_ingestion_stats(),
            updated_at=now,
        )

    async def explain_diagnostics(self, hours: int = 24, mask: bool = True) -> DiagnosticExplanation:
        overview = await self.get_overview()
        recent_logs = await self.repo.list_syslog(limit=40)
        assert overview.pulse is not None
        return build_diagnostic_explanation(
            pulse=overview.pulse,
            hops=overview.hops,
            active_incident=overview.active_incident,
            adguard=overview.adguard,
            recent_syslogs=recent_logs,
            hours=hours,
            mask=mask,
        )

    async def get_timeseries(self, hours: int = 24) -> dict:
        hops = await self.repo.list_hops()
        series = await self.repo.get_timeseries(hours=hours)
        return {
            "hours": hours,
            "hops": [h.model_dump() for h in hops],
            "points": series,
        }

    async def get_router_metrics(self, hours: int = 24) -> RouterMetricsResponse:
        points = await self.repo.list_router_metrics(hours=hours)
        return RouterMetricsResponse(
            available=len(points) > 0,
            hours=hours,
            latest=points[-1] if points else None,
            points=points,
        )

    async def list_incidents(self, limit: int = 50) -> list[Incident]:
        return await self.repo.list_incidents(limit=limit)

    async def get_incident_syslog(self, incident_id: int, window_sec: int = 60) -> list[SyslogEntry] | None:
        inc = await self.repo.get_incident_by_id(incident_id)
        if inc is None:
            return None
        start = inc.started_at - timedelta(seconds=window_sec)
        end = (inc.ended_at or inc.started_at) + timedelta(seconds=window_sec)
        return await self.repo.list_syslog_window(start.isoformat(), end.isoformat(), limit=30)

    async def build_isp_dossier(self, limit: int = 20, mask: bool = False) -> str:
        """Build a concise Markdown incident report ready for ISP support."""
        overview = await self.get_overview()
        incidents = await self.repo.list_incidents(limit=limit)
        lines = [
            "# NetLens ISP & Network Diagnostic Dossier",
            f"- Generated (UTC): {overview.updated_at.isoformat()}",
            f"- 24h Uptime: {overview.uptime_pct_24h:.2f}%",
            f"- Current Status: {overview.overall_status.upper()}",
            "",
            "## Hop Summary (Last 5 Minutes)",
            "| Role | Label | Host | Median (ms) | P95 (ms) | Loss (%) | Status |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | :--- |",
        ]
        for h in overview.hops:
            med = f"{h.median_rtt_ms:.2f}" if h.median_rtt_ms is not None else "—"
            p95 = f"{h.p95_rtt_ms:.2f}" if h.p95_rtt_ms is not None else "—"
            lines.append(f"| {h.role.value} | {h.label} | `{h.host}` | {med} | {p95} | {h.loss_pct:.1f}% | {h.status} |")

        lines.extend(["", "## Recent Incidents"])
        if not incidents:
            lines.append("No outages recorded.")
        else:
            for inc in incidents:
                lines.append(
                    f"- **{inc.started_at.isoformat()}** [{inc.root_cause.value.upper()}] "
                    f"{inc.summary} — duration: {inc.duration_sec}s, flaps: {inc.flap_count}, status: {inc.status.value}"
                )
        rendered = "\n".join(lines)
        return mask_sensitive_text(rendered) if mask else rendered

    async def list_devices(self) -> list[DeviceRecord]:
        return await self.repo.list_devices()

    async def update_device(
        self,
        mac: str,
        custom_name: str | None = None,
        trusted: bool | None = None,
    ) -> DeviceRecord | None:
        return await self.repo.update_device_meta(mac=mac, custom_name=custom_name, trusted=trusted)

    async def list_syslog(
        self,
        limit: int = 100,
        severity: str | None = None,
        query: str | None = None,
    ) -> list[SyslogEntry]:
        return await self.repo.list_syslog(limit=limit, severity=severity, query=query)

    async def get_security_overview(self) -> SecurityOverviewResponse:
        alerts = await self.repo.list_security_alerts(limit=100)
        devices = await self.repo.list_devices()
        dns_total, top_clients, top_domains = await self.repo.get_dns_threat_stats_24h()

        ip_to_name: dict[str, str] = {}
        # Prefer named, online, and most recently seen devices when multiple MACs share a historical IP.
        ordered_devices = sorted(
            devices,
            key=lambda d: (bool(d.custom_name), d.is_online, bool(d.hostname), d.last_seen),
        )
        for d in ordered_devices:
            label = (
                d.custom_name
                or d.hostname
                or (d.device_type if d.device_type not in {"Unknown", "LAN Client"} else None)
                or (d.vendor if d.vendor not in {"Unknown", "Private / Randomized MAC"} else None)
                or d.ip
            )
            ip_to_name[d.ip] = label
        enriched_clients = [
            {**c, "device_name": ip_to_name.get(c["client_ip"], c["client_ip"])}
            for c in top_clients
        ]

        open_alerts = [a for a in alerts if a.status.value == "open"]
        open_high_crit = sum(
            1 for a in open_alerts if a.severity in {AlertSeverity.HIGH, AlertSeverity.CRITICAL}
        )
        drift_hosts = sum(
            1 for d in devices if d.trusted and diff_port_baseline(d.open_ports, d.approved_ports)[0]
        )
        untrusted = sum(1 for d in devices if not d.trusted)

        devices_by_mac = {d.mac.lower(): d for d in devices}
        enriched_alerts = [enrich_security_alert(a, devices_by_mac) for a in alerts]

        return SecurityOverviewResponse(
            open_high_crit=open_high_crit,
            open_total=len(open_alerts),
            port_drift_hosts=drift_hosts,
            dns_blocks_24h=dns_total,
            untrusted_devices=untrusted,
            webhook_configured=bool(self.notifier and self.notifier.configured),
            alerts=enriched_alerts,
            top_blocked_clients=enriched_clients,
            top_blocked_domains=top_domains,
            updated_at=datetime.now(UTC),
        )

    async def list_security_alerts(
        self,
        limit: int = 100,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[SecurityAlert]:
        alerts = await self.repo.list_security_alerts(limit=limit, status=status, severity=severity)
        devices = await self.repo.list_devices()
        devices_by_mac = {d.mac.lower(): d for d in devices}
        return [enrich_security_alert(a, devices_by_mac) for a in alerts]

    async def ack_security_alert(self, alert_id: int) -> SecurityAlert | None:
        return await self.repo.ack_security_alert(alert_id)

    async def approve_device_ports(self, mac: str) -> DeviceRecord | None:
        return await self.repo.approve_device_ports(mac)

    async def list_dns_threats(
        self,
        limit: int = 100,
        client_ip: str | None = None,
    ) -> list[DnsThreatEvent]:
        return await self.repo.list_dns_threats(limit=limit, client_ip=client_ip)

    async def get_privacy_snapshot(self, devices: list[DeviceRecord]) -> NetworkPrivacySnapshot | None:
        if not self.enable_privacy_probes:
            return None
        now = datetime.now(UTC)
        if self._privacy_cache and now - self._privacy_cache[0] < timedelta(minutes=5):
            cached = self._privacy_cache[1]
            cached.randomized_mac_count = sum(1 for d in devices if d.randomized_mac)
            return cached
        adguard_host = self.adguard.dns_host if self.adguard and self.adguard.dns_host else ""
        dns_leak, upnp, fw_logs = await asyncio.gather(
            check_dns_leak(adguard_host=adguard_host),
            probe_upnp_mappings(),
            self.repo.get_router_firmware_syslogs(),
        )
        snap = NetworkPrivacySnapshot(
            dns_leak=dns_leak,
            upnp=upnp,
            firmware=parse_router_firmware_syslogs(fw_logs),
            cgnat_detected=is_cgnat_ip(self.isp_hop_ip),
            isp_hop_ip=self.isp_hop_ip,
            randomized_mac_count=sum(1 for d in devices if d.randomized_mac),
        )
        self._privacy_cache = (now, snap)
        return snap

    async def get_security_audit(self) -> SecurityAuditReport:
        devices = await self.repo.list_devices()
        alerts = await self.repo.list_security_alerts(limit=200)
        syslog_24h = await self.repo.count_syslog_24h()
        adguard_snap = self.adguard.latest if self.adguard else AdGuardSnapshot(available=False)
        privacy_snap = await self.get_privacy_snapshot(devices)
        return run_security_audit(
            devices=devices,
            alerts=alerts,
            adguard=adguard_snap,
            syslog_count_24h=syslog_24h,
            webhook_configured=bool(self.notifier and self.notifier.configured),
            privacy=privacy_snap,
        )

    async def build_audit_markdown(self, mask: bool = False) -> str:
        return render_audit_markdown(await self.get_security_audit(), mask=mask)

    async def run_optimization(self) -> OptimizationReport:
        adguard_host = self.adguard.dns_host if self.adguard and self.adguard.dns_host else ""
        steer_count = await self.repo.count_wifi_steering_24h()
        steer_60m = await self.repo.count_wifi_steering_recent(minutes=60)
        wifi_logs = await self.repo.get_recent_wifi_syslogs_24h(limit=500)
        report = await execute_optimization_suite(
            adguard_host=adguard_host,
            wifi_steer_events_24h=steer_count,
            wifi_interface=self.wifi_interface,
            wifi_syslog_messages=wifi_logs,
            wifi_scan_url=self.wifi_scan_url,
            wifi_scan_token=self.wifi_scan_token,
            wifi_steer_events_60m=steer_60m,
            adguard_upstream_mode=self.adguard.upstream_mode if self.adguard else "",
        )
        run_id = await self.repo.save_optimization_run(
            report.ts.isoformat(),
            report.model_dump_json(),
        )
        report.id = run_id
        if self.task_router.configured and self.task_router.auto_dispatch != "off":
            for rec in report.recommendations:
                if self.task_router.should_auto_dispatch(rec.priority):
                    try:
                        await self.task_router.dispatch(
                            TaskDispatchRequest(
                                finding_id=rec.id,
                                source="optimize",
                                category=rec.category,
                                severity=rec.priority,
                                title=rec.title,
                                detail=rec.detail,
                                action=rec.action,
                                mask_pii=True,
                            ),
                            self.repo,
                        )
                    except Exception:
                        pass
        return report

    async def get_latest_optimization(self) -> OptimizationReport | None:
        rows = await self.repo.list_optimization_runs(limit=1)
        if not rows:
            return None
        run_id, raw = rows[0]
        report = OptimizationReport.model_validate_json(raw)
        report.id = run_id
        return report

    async def list_optimization_history(self, limit: int = 20) -> list[OptimizationReport]:
        rows = await self.repo.list_optimization_runs(limit=limit)
        out: list[OptimizationReport] = []
        for run_id, raw in rows:
            rep = OptimizationReport.model_validate_json(raw)
            rep.id = run_id
            out.append(rep)
        return out

    async def get_task_status(self) -> TaskStatusResponse:
        dispatched = await self.repo.list_dispatched_tasks(limit=50)
        active_keys: set[str] = set()
        latest_opt = await self.get_latest_optimization()
        if latest_opt:
            for rec in latest_opt.recommendations:
                if rec.priority != "info":
                    active_keys.add(f"optimize:{rec.id}")
        if dispatched and self.task_router.configured and self.task_router.sink_type == "mill":
            audit = await self.get_security_audit()
            for chk in audit.checks:
                if chk.status != "pass":
                    active_keys.add(f"security_audit:{chk.id}")
        dispatched = await self.task_router.sync_statuses(dispatched, active_keys, self.repo)
        return TaskStatusResponse(
            configured=self.task_router.configured,
            sink_type=self.task_router.sink_type,
            repo=self.task_router.sink_repo,
            auto_dispatch=self.task_router.auto_dispatch,
            dispatched=dispatched,
        )

    async def dispatch_task(self, req: TaskDispatchRequest) -> TaskDispatchResult:
        return await self.task_router.dispatch(req, self.repo)

    async def get_pve_inventory(self) -> PveInventorySnapshot:
        now = datetime.now(UTC)
        if self._pve_cache and now - self._pve_cache[0] < timedelta(seconds=60):
            return self._pve_cache[1]
        snap = await fetch_pve_inventory(
            base_url=self.pve_url,
            token_id=self.pve_token_id,
            token_secret=self.pve_token_secret,
            verify_tls=self.pve_verify_tls,
        )
        self._pve_cache = (now, snap)
        return snap

    async def build_inventory_markdown(self, mask: bool = False) -> str:
        devices = await self.repo.list_devices()
        lines = [
            f"# NetLens LAN Device Inventory ({len(devices)} devices)",
            f"- Generated (UTC): {datetime.now(UTC).isoformat()}",
            "",
            "| Status | Name | IP | MAC | Vendor | Type | Detected Apps | Ports |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for d in devices:
            status = "Online" if d.is_online else "Offline"
            name = escape_markdown_cell(d.custom_name or d.hostname or "Unnamed")
            apps = escape_markdown_cell(", ".join(d.detected_services) if d.detected_services else "—")
            ports = ", ".join(str(p) for p in d.open_ports) if d.open_ports else "—"
            lines.append(
                f"| {status} | {name} | `{escape_markdown_cell(d.ip)}` | `{escape_markdown_cell(d.mac)}` | "
                f"{escape_markdown_cell(d.vendor)} | {escape_markdown_cell(d.device_type)} | {apps} | {ports} |"
            )
        rendered = "\n".join(lines)
        return mask_sensitive_text(rendered) if mask else rendered


def _compute_overall_status(active: Incident | None, hops: list[HopSnapshot]) -> str:
    if active is not None:
        return "outage"
    if any(h.status == "down" for h in hops):
        return "outage"
    if any(h.status == "degraded" for h in hops):
        return "degraded"
    return "healthy"

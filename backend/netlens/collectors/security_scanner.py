"""Async Phase 2 Security collectors: curated 30-port drift scanner & AdGuard querylog threat poller."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

import httpx

from netlens.collectors.http_probe import probe_http_services
from netlens.collectors.scanner import classify_from_domains
from netlens.domain.models import AlertCategory, AlertSeverity, DnsThreatEvent, SecurityAlert
from netlens.domain.security import CURATED_SECURITY_PORTS, diff_port_baseline, evaluate_dns_burst
from netlens.services.notifier import WebhookNotifier
from netlens.storage.repository import NetLensRepository

logger = logging.getLogger(__name__)


async def _probe_port(ip: str, port: int, timeout_sec: float = 0.25) -> Optional[int]:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout_sec)
        writer.close()
        await writer.wait_closed()
        return port
    except (asyncio.TimeoutError, OSError):
        return None


async def scan_curated_ports(ip: str) -> list[int]:
    """Scan curated 30 high-risk TCP ports concurrently."""
    results = await asyncio.gather(*(_probe_port(ip, p) for p in CURATED_SECURITY_PORTS))
    return sorted(p for p in results if p is not None)


class SecurityScannerWorker:
    """Periodic 15-minute port-drift & rogue-device alert generator."""

    def __init__(
        self,
        repo: NetLensRepository,
        notifier: WebhookNotifier,
        interval_sec: float = 900.0,
    ) -> None:
        self.repo = repo
        self.notifier = notifier
        self.interval_sec = interval_sec
        self._stop = asyncio.Event()

    def stop(self) -> None:
        self._stop.set()

    async def scan_once(self) -> int:
        devices = await self.repo.list_devices()
        now = datetime.now(timezone.utc)
        alerts_raised = 0

        for dev in devices:
            if not dev.is_online:
                continue

            if not dev.trusted:
                alert = SecurityAlert(
                    ts=now,
                    severity=AlertSeverity.HIGH,
                    category=AlertCategory.ROGUE_DEVICE,
                    dedupe_key=f"rogue:{dev.mac}",
                    entity=dev.mac,
                    title=f"Untrusted device on LAN: {dev.ip}",
                    detail=f"MAC {dev.mac} ({dev.vendor}, {dev.device_type}) is online and not marked Trusted.",
                )
                saved, created = await self.repo.upsert_open_alert(alert)
                if created:
                    alerts_raised += 1
                    await self.notifier.notify(saved)

            ports = await scan_curated_ports(dev.ip)
            await self.repo.update_device_ports(dev.mac, ports)
            services = await probe_http_services(dev.ip, ports)
            if services:
                await self.repo.update_device_services(dev.mac, services)

            # Auto-seed baseline on very first security scan if empty & device is trusted
            if not dev.approved_ports and dev.trusted:
                await self.repo.approve_device_ports(dev.mac, ports)
                continue

            if dev.approved_ports or ports:
                unexpected, sev = diff_port_baseline(ports, dev.approved_ports)
                if unexpected and sev is not None and dev.trusted:
                    label = dev.custom_name or dev.hostname or dev.ip
                    alert = SecurityAlert(
                        ts=now,
                        severity=sev,
                        category=AlertCategory.PORT_DRIFT,
                        dedupe_key=f"port_drift:{dev.mac}:{','.join(map(str, unexpected))}",
                        entity=dev.mac,
                        title=f"Unexpected open port(s) on {label}",
                        detail=f"New TCP port(s) {unexpected} exposed on {dev.ip} (baseline: {dev.approved_ports}).",
                    )
                    saved, created = await self.repo.upsert_open_alert(alert)
                    if created:
                        alerts_raised += 1
                        await self.notifier.notify(saved)

        return alerts_raised

    async def run_forever(self) -> None:
        logger.info("SecurityScannerWorker started (interval=%.0fs)", self.interval_sec)
        await asyncio.sleep(15.0)  # Let initial LAN discovery populate first
        while not self._stop.is_set():
            try:
                count = await self.scan_once()
                logger.info("Security scan completed: %d new alert(s)", count)
            except Exception:
                logger.exception("Error during security scan")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_sec)
            except asyncio.TimeoutError:
                pass


class AdGuardThreatPoller:
    """Polls AdGuard Home /control/querylog for blocked DNS events & client bursts."""

    def __init__(
        self,
        repo: NetLensRepository,
        notifier: WebhookNotifier,
        base_url: str,
        username: str = "",
        password: str = "",
        interval_sec: float = 60.0,
    ) -> None:
        self.repo = repo
        self.notifier = notifier
        self.base_url = base_url.rstrip("/")
        self.auth = (username, password) if username and password else None
        self.interval_sec = interval_sec
        self._stop = asyncio.Event()
        self._seen_keys: set[str] = set()

    def stop(self) -> None:
        self._stop.set()

    async def poll_once(self) -> int:
        if not self.base_url or not self.auth:
            return 0
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(
                    f"{self.base_url}/control/querylog",
                    params={"limit": 100, "response_status": "filtered"},
                    auth=self.auth,
                )
                if resp.status_code != 200:
                    return 0
                items = resp.json().get("data") or []
        except Exception:
            return 0

        events: list[DnsThreatEvent] = []
        touched_clients: set[str] = set()
        for item in items:
            raw_time = str(item.get("time") or "")
            client_ip = str(item.get("client") or "")
            domain = str((item.get("question") or {}).get("name") or "")
            reason = str(item.get("reason") or "Filtered")
            rules = item.get("rules") or []
            rule_text = str(rules[0].get("text") or "") if rules else ""
            dedupe = f"{raw_time}|{client_ip}|{domain}"
            if not client_ip or not domain or dedupe in self._seen_keys:
                continue
            self._seen_keys.add(dedupe)
            try:
                ts = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
            except ValueError:
                ts = datetime.now(timezone.utc)
            events.append(DnsThreatEvent(ts=ts, client_ip=client_ip, domain=domain, reason=reason, rule=rule_text))
            touched_clients.add(client_ip)

        if len(self._seen_keys) > 5000:
            self._seen_keys = set(list(self._seen_keys)[-2000:])

        if events:
            await self.repo.insert_dns_threats(events)

        for cip in touched_clients:
            recent = await self.repo.count_dns_threats_recent(cip, minutes=15)
            burst = evaluate_dns_burst(cip, recent, threshold=60, high_threshold=150)
            if burst is not None:
                sev, title, detail = burst
                alert = SecurityAlert(
                    ts=datetime.now(timezone.utc),
                    severity=sev,
                    category=AlertCategory.DNS_THREAT,
                    dedupe_key=f"dns_burst:{cip}",
                    entity=cip,
                    title=title,
                    detail=detail,
                )
                saved, created = await self.repo.upsert_open_alert(alert)
                if created:
                    await self.notifier.notify(saved)

        await self._enrich_device_domains()
        return len(events)

    async def _enrich_device_domains(self) -> None:
        """Pull recent allowed+blocked AdGuard queries to attach DNS hints to LAN devices."""
        if not self.base_url or not self.auth:
            return
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(
                    f"{self.base_url}/control/querylog",
                    params={"limit": 250},
                    auth=self.auth,
                )
                if resp.status_code != 200:
                    return
                items = resp.json().get("data") or []
        except Exception:
            return

        by_ip: dict[str, list[str]] = {}
        for item in items:
            cip = str(item.get("client") or "")
            dom = str((item.get("question") or {}).get("name") or "").strip(".")
            if not cip or not dom or dom.endswith(".arpa"):
                continue
            bucket = by_ip.setdefault(cip, [])
            if dom not in bucket and len(bucket) < 5:
                bucket.append(dom)

        for cip, domains in by_ip.items():
            inferred = classify_from_domains(domains)
            await self.repo.update_device_domains_by_ip(cip, domains, inferred_type=inferred)

    async def run_forever(self) -> None:
        if not self.base_url:
            return
        while not self._stop.is_set():
            try:
                await self.poll_once()
            except Exception:
                logger.exception("Error polling AdGuard querylog")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_sec)
            except asyncio.TimeoutError:
                pass

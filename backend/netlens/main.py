"""FastAPI application entrypoint and collector lifespan management."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from netlens.api.routes import build_api_router
from netlens.auth import build_auth_router, install_auth_middleware
from netlens.collectors.adguard import AdGuardPoller
from netlens.collectors.prober import HopProberWorker
from netlens.collectors.router_telemetry import RouterTelemetryPoller
from netlens.collectors.scanner import LanScannerWorker
from netlens.collectors.security_scanner import AdGuardThreatPoller, SecurityScannerWorker
from netlens.collectors.syslog import start_syslog_server
from netlens.config import Settings
from netlens.domain.classifier import OutageClassifier
from netlens.logging_setup import configure_logging
from netlens.mcp.server import build_mcp_router
from netlens.services.notifier import WebhookNotifier
from netlens.services.task_router import TaskRouterService
from netlens.services.telemetry import TelemetryService
from netlens.storage.repository import NetLensRepository
from netlens.storage.write_queue import SyslogWriteQueue

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        repo = NetLensRepository(
            cfg.db_path,
            busy_timeout_ms=cfg.sqlite_busy_timeout_ms,
            wal_autocheckpoint=cfg.sqlite_wal_autocheckpoint,
        )
        await repo.connect()
        await repo.seed_hops(cfg.default_hops())
        syslog_queue = SyslogWriteQueue(
            repo=repo,
            maxsize=cfg.syslog_queue_maxsize,
            batch_size=cfg.syslog_batch_size,
            flush_interval_ms=cfg.syslog_flush_interval_ms,
        )

        adguard = AdGuardPoller(
            base_url=cfg.adguard_url,
            username=cfg.adguard_user,
            password=cfg.adguard_pass,
            interval_sec=cfg.adguard_interval_sec,
        )
        notifier = WebhookNotifier(
            webhook_url=cfg.webhook_url,
            cooldown_sec=cfg.webhook_cooldown_sec,
        )
        task_router = TaskRouterService(
            sink_type=cfg.task_sink_type,
            sink_url=cfg.task_sink_url,
            sink_token=cfg.task_sink_token,
            sink_repo=cfg.task_sink_repo,
            auto_dispatch=cfg.task_auto_dispatch,
        )
        service = TelemetryService(
            repo=repo,
            adguard=adguard,
            notifier=notifier,
            wifi_interface=cfg.wifi_interface,
            wifi_scan_url=cfg.wifi_scan_url,
            wifi_scan_token=cfg.wifi_scan_token,
            isp_hop_ip=cfg.isp_hop_ip,
            enable_privacy_probes=cfg.enable_collectors,
            task_router=task_router,
            pve_url=cfg.pve_url,
            pve_token_id=cfg.pve_token_id,
            pve_token_secret=cfg.pve_token_secret,
            pve_verify_tls=cfg.pve_verify_tls,
            syslog_queue=syslog_queue,
        )

        app.state.settings = cfg
        app.state.repo = repo
        app.state.syslog_queue = syslog_queue
        app.state.service = service

        tasks: list[asyncio.Task] = []
        syslog_transport = None

        if cfg.enable_collectors:
            classifier = OutageClassifier()
            prober = HopProberWorker(
                repo=repo,
                classifier=classifier,
                interval_sec=cfg.probe_interval_sec,
                timeout_sec=cfg.probe_timeout_sec,
            )
            scanner = LanScannerWorker(repo=repo, interval_sec=cfg.scan_interval_sec)
            sec_scanner = SecurityScannerWorker(
                repo=repo,
                notifier=notifier,
                interval_sec=cfg.security_scan_interval_sec,
            )
            dns_threats = AdGuardThreatPoller(
                repo=repo,
                notifier=notifier,
                base_url=cfg.adguard_url,
                username=cfg.adguard_user,
                password=cfg.adguard_pass,
                interval_sec=cfg.dns_threat_interval_sec,
            )
            router_poller = RouterTelemetryPoller(
                repo=repo,
                driver=cfg.router_telemetry_driver,
                router_ip=cfg.router_ip,
                username=cfg.router_user,
                password=cfg.router_pass,
                interval_sec=cfg.router_poll_interval_sec,
            )
            tasks.append(asyncio.create_task(prober.run_forever(), name="hop-prober"))
            tasks.append(asyncio.create_task(scanner.run_forever(), name="lan-scanner"))
            tasks.append(asyncio.create_task(adguard.run_forever(), name="adguard-poller"))
            tasks.append(asyncio.create_task(sec_scanner.run_forever(), name="security-scanner"))
            tasks.append(asyncio.create_task(dns_threats.run_forever(), name="adguard-threats"))
            if router_poller.enabled:
                tasks.append(asyncio.create_task(router_poller.run_forever(), name="router-telemetry"))
            if cfg.syslog_enabled:
                syslog_queue.start()
                syslog_transport = await start_syslog_server(
                    repo=repo,
                    host=cfg.syslog_host,
                    port=cfg.syslog_port,
                    allowlist=cfg.parsed_syslog_allowlist(),
                    max_bytes=cfg.syslog_max_bytes,
                    write_queue=syslog_queue,
                )

        try:
            yield
        finally:
            if syslog_transport is not None:
                syslog_transport.close()
            await syslog_queue.stop()
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            await repo.close()

    app = FastAPI(title="NetLens", version="0.1.0", lifespan=lifespan)
    install_auth_middleware(app, cfg)
    app.include_router(build_auth_router(cfg))
    app.include_router(build_api_router())
    app.include_router(build_mcp_router())

    if cfg.static_dir and Path(cfg.static_dir).is_dir():
        static_root = Path(cfg.static_dir)
        assets_dir = static_root / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            resolved_root = static_root.resolve()
            candidate = (static_root / full_path).resolve()
            if full_path and candidate.is_file() and candidate.is_relative_to(resolved_root):
                return FileResponse(str(candidate))
            return FileResponse(str(static_root / "index.html"))

    return app


app = create_app()

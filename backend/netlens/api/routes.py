"""Thin FastAPI REST and SSE routes (no business logic in handlers)."""

from __future__ import annotations

import asyncio
import json
import logging

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel

from netlens.collectors.proxmox import PveInventorySnapshot
from netlens.domain.audit import SecurityAuditReport
from netlens.domain.optimizer import OptimizationReport
from netlens.domain.models import (
    DeviceRecord,
    DiagnosticExplanation,
    DnsThreatEvent,
    Incident,
    OverviewResponse,
    RouterMetricsResponse,
    SecurityAlert,
    SecurityOverviewResponse,
    SyslogEntry,
)
from netlens.mcp.server import MCP_PROTOCOL_VERSION
from netlens.services.task_router import TaskDispatchRequest, TaskDispatchResult, TaskStatusResponse
from netlens.services.telemetry import TelemetryService

logger = logging.getLogger(__name__)


class DevicePatchRequest(BaseModel):
    custom_name: str | None = None
    trusted: bool | None = None


def _svc(request: Request) -> TelemetryService:
    return request.app.state.service


def build_api_router() -> APIRouter:
    router = APIRouter(prefix="/api", tags=["api"])

    @router.get("/health")
    async def health(request: Request) -> dict:
        return {
            "status": "ok",
            "service": "netlens",
            "ingestion": _svc(request).get_ingestion_stats().model_dump(mode="json"),
        }

    @router.get("/overview", response_model=OverviewResponse)
    async def overview(request: Request) -> OverviewResponse:
        return await _svc(request).get_overview()

    @router.get("/diagnostics/explain", response_model=DiagnosticExplanation)
    async def diagnostics_explain(
        request: Request,
        hours: int = Query(default=24, ge=1, le=168),
        mask: bool = Query(default=True),
    ) -> DiagnosticExplanation:
        return await _svc(request).explain_diagnostics(hours=hours, mask=mask)

    @router.get("/timeseries")
    async def timeseries(
        request: Request,
        hours: int = Query(default=24, ge=1, le=168),
    ) -> dict:
        return await _svc(request).get_timeseries(hours=hours)

    @router.get("/router/metrics", response_model=RouterMetricsResponse)
    async def router_metrics(
        request: Request,
        hours: int = Query(default=24, ge=1, le=168),
    ) -> RouterMetricsResponse:
        return await _svc(request).get_router_metrics(hours=hours)

    @router.get("/incidents", response_model=list[Incident])
    async def incidents(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> list[Incident]:
        return await _svc(request).list_incidents(limit=limit)

    @router.get("/incidents/{incident_id}/syslog", response_model=list[SyslogEntry])
    async def incident_syslog(
        incident_id: int,
        request: Request,
        window_sec: int = Query(default=60, ge=10, le=600),
    ) -> list[SyslogEntry]:
        logs = await _svc(request).get_incident_syslog(incident_id, window_sec=window_sec)
        if logs is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return logs

    @router.get("/dossier", response_class=PlainTextResponse)
    async def dossier(
        request: Request,
        mask: bool = Query(default=False),
    ) -> str:
        return await _svc(request).build_isp_dossier(mask=mask)

    @router.get("/devices", response_model=list[DeviceRecord])
    async def devices(request: Request) -> list[DeviceRecord]:
        return await _svc(request).list_devices()

    @router.get("/devices/markdown", response_class=PlainTextResponse)
    async def devices_markdown(
        request: Request,
        mask: bool = Query(default=False),
    ) -> str:
        return await _svc(request).build_inventory_markdown(mask=mask)

    @router.get("/proxmox/inventory", response_model=PveInventorySnapshot)
    async def proxmox_inventory(request: Request) -> PveInventorySnapshot:
        return await _svc(request).get_pve_inventory()

    @router.patch("/devices/{mac}", response_model=DeviceRecord)
    async def patch_device(
        mac: str,
        payload: DevicePatchRequest,
        request: Request,
    ) -> DeviceRecord:
        updated = await _svc(request).update_device(
            mac=mac,
            custom_name=payload.custom_name,
            trusted=payload.trusted,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return updated

    @router.post("/devices/{mac}/approve-ports", response_model=DeviceRecord)
    async def approve_device_ports(mac: str, request: Request) -> DeviceRecord:
        updated = await _svc(request).approve_device_ports(mac=mac)
        if updated is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return updated

    @router.get("/security/overview", response_model=SecurityOverviewResponse)
    async def security_overview(request: Request) -> SecurityOverviewResponse:
        return await _svc(request).get_security_overview()

    @router.get("/security/alerts", response_model=list[SecurityAlert])
    async def security_alerts(
        request: Request,
        limit: int = Query(default=100, ge=1, le=200),
        status: str | None = Query(default=None),
        severity: str | None = Query(default=None),
    ) -> list[SecurityAlert]:
        return await _svc(request).list_security_alerts(limit=limit, status=status, severity=severity)

    @router.post("/security/alerts/{alert_id}/ack", response_model=SecurityAlert)
    async def ack_security_alert(alert_id: int, request: Request) -> SecurityAlert:
        acked = await _svc(request).ack_security_alert(alert_id)
        if acked is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return acked

    @router.get("/security/dns-threats", response_model=list[DnsThreatEvent])
    async def dns_threats(
        request: Request,
        limit: int = Query(default=100, ge=1, le=200),
        client_ip: str | None = Query(default=None),
    ) -> list[DnsThreatEvent]:
        return await _svc(request).list_dns_threats(limit=limit, client_ip=client_ip)

    @router.get("/security/audit", response_model=SecurityAuditReport)
    async def security_audit(request: Request) -> SecurityAuditReport:
        return await _svc(request).get_security_audit()

    @router.get("/security/audit/markdown", response_class=PlainTextResponse)
    async def security_audit_markdown(
        request: Request,
        mask: bool = Query(default=False),
    ) -> str:
        return await _svc(request).build_audit_markdown(mask=mask)

    @router.get("/optimize/latest", response_model=OptimizationReport | None)
    async def optimize_latest(request: Request) -> OptimizationReport | None:
        return await _svc(request).get_latest_optimization()

    @router.get("/optimize/history", response_model=list[OptimizationReport])
    async def optimize_history(
        request: Request,
        limit: int = Query(default=20, ge=1, le=50),
    ) -> list[OptimizationReport]:
        return await _svc(request).list_optimization_history(limit=limit)

    @router.post("/optimize/run", response_model=OptimizationReport)
    async def optimize_run(request: Request) -> OptimizationReport:
        return await _svc(request).run_optimization()

    @router.get("/tasks/status", response_model=TaskStatusResponse)
    async def tasks_status(request: Request) -> TaskStatusResponse:
        return await _svc(request).get_task_status()

    @router.post("/tasks/dispatch", response_model=TaskDispatchResult)
    async def tasks_dispatch(payload: TaskDispatchRequest, request: Request) -> TaskDispatchResult:
        try:
            return await _svc(request).dispatch_task(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            logger.warning("Task dispatch failed: %s", exc)
            raise HTTPException(status_code=502, detail="Upstream task sink request failed") from exc

    @router.get("/syslog", response_model=list[SyslogEntry])
    async def syslog_entries(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        severity: str | None = Query(default=None),
        q: str | None = Query(default=None),
    ) -> list[SyslogEntry]:
        return await _svc(request).list_syslog(limit=limit, severity=severity, query=q)

    @router.get("/mcp/info")
    async def mcp_info(request: Request) -> dict:
        settings = request.app.state.settings
        return {
            "enabled": bool(settings.mcp_token),
            "endpoint": "/mcp",
            "protocol_version": MCP_PROTOCOL_VERSION,
            "read_only": True,
            "syslog_port": settings.syslog_port,
            "syslog_allowlist": sorted(settings.parsed_syslog_allowlist()),
            "syslog_ingestion": _svc(request).get_ingestion_stats().model_dump(mode="json"),
        }

    @router.get("/stream")
    async def stream_overview(request: Request) -> StreamingResponse:
        service = _svc(request)

        async def event_gen():
            while not await request.is_disconnected():
                snap = await service.get_overview()
                yield f"data: {json.dumps(snap.model_dump(mode='json'))}\n\n"
                await asyncio.sleep(2.0)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    return router

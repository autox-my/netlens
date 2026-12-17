"""Read-only deterministic MCP Streamable HTTP endpoint (inspired by MCP-Diag, arXiv:2601.22633).

Strictly read-only: queries SQLite through TelemetryService and never executes shell commands.
"""

from __future__ import annotations

import hmac
import json
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from netlens.services.telemetry import TelemetryService

MCP_PROTOCOL_VERSION = "2025-03-26"

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

_RAW_TOOLS_MANIFEST = [
    {
        "name": "get_network_health",
        "description": "Return current network path health, 24h uptime, active incident, and AdGuard DNS summary.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_incidents",
        "description": "List recent classified network outages with root cause, flap counts, and duration.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}},
            "additionalProperties": False,
        },
    },
    {
        "name": "get_hop_metrics",
        "description": "Return per-hop median RTT, P95, jitter, packet loss, and link delta.",
        "inputSchema": {
            "type": "object",
            "properties": {"minutes": {"type": "integer", "minimum": 1, "maximum": 1440, "default": 5}},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_devices",
        "description": "List discovered LAN devices with IP, MAC, OUI vendor, online state, and trust status.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "query_router_logs",
        "description": "Query allowlisted router syslog entries (e.g., OMCI, TR069, reboot events).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "severity": {"type": "string"},
                "query": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_security_alerts",
        "description": "List Phase 2 security alerts (rogue devices, port drift, DNS bursts, router security events).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "status": {"type": "string"},
                "severity": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_dns_threats",
        "description": "Return recent AdGuard Home blocked DNS threat events, optionally filtered by LAN client IP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "client_ip": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_security_audit",
        "description": "Compute and return the deterministic Network Security Audit scorecard (A-F grade, score, and pass/warn/fail checklist).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_network_optimization",
        "description": "Return the latest stored Network Optimization report (Bufferbloat grade, speedtest, DNS benchmark, Path MTU, and recommendations).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_router_metrics",
        "description": "Return stored router hardware telemetry (CPU %, memory %, uptime, GPON optical Rx/Tx power, and transceiver temperature).",
        "inputSchema": {
            "type": "object",
            "properties": {"hours": {"type": "integer", "minimum": 1, "maximum": 168, "default": 24}},
            "additionalProperties": False,
        },
    },
]

TOOLS_MANIFEST = [{**tool, "annotations": READ_ONLY_ANNOTATIONS} for tool in _RAW_TOOLS_MANIFEST]


class JsonRpcRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: Any | None = None
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


def _verify_bearer(authorization: str | None, expected_token: str) -> None:
    if not expected_token:
        raise HTTPException(status_code=503, detail="MCP endpoint disabled: NETLENS_MCP_TOKEN not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    provided = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(provided, expected_token):
        raise HTTPException(status_code=401, detail="Invalid MCP token")


async def _dispatch_tool(service: TelemetryService, name: str, args: dict[str, Any]) -> Any:
    if name == "get_network_health":
        return (await service.get_overview()).model_dump(mode="json")
    if name == "list_incidents":
        limit = min(max(int(args.get("limit", 20)), 1), 100)
        return [i.model_dump(mode="json") for i in await service.list_incidents(limit=limit)]
    if name == "get_hop_metrics":
        minutes = min(max(int(args.get("minutes", 5)), 1), 1440)
        return [h.model_dump(mode="json") for h in await service.get_hop_snapshots(minutes=minutes)]
    if name == "list_devices":
        return [d.model_dump(mode="json") for d in await service.list_devices()]
    if name == "query_router_logs":
        limit = min(max(int(args.get("limit", 50)), 1), 200)
        return [
            s.model_dump(mode="json")
            for s in await service.list_syslog(
                limit=limit,
                severity=args.get("severity"),
                query=args.get("query"),
            )
        ]
    if name == "list_security_alerts":
        limit = min(max(int(args.get("limit", 50)), 1), 200)
        return [
            a.model_dump(mode="json")
            for a in await service.list_security_alerts(
                limit=limit,
                status=args.get("status"),
                severity=args.get("severity"),
            )
        ]
    if name == "get_dns_threats":
        limit = min(max(int(args.get("limit", 50)), 1), 200)
        return [
            e.model_dump(mode="json")
            for e in await service.list_dns_threats(
                limit=limit,
                client_ip=args.get("client_ip"),
            )
        ]
    if name == "get_security_audit":
        return (await service.get_security_audit()).model_dump(mode="json")
    if name == "get_network_optimization":
        latest = await service.get_latest_optimization()
        return latest.model_dump(mode="json") if latest else {"status": "no_runs_yet"}
    if name == "get_router_metrics":
        hours = min(max(int(args.get("hours", 24)), 1), 168)
        return (await service.get_router_metrics(hours=hours)).model_dump(mode="json")
    raise HTTPException(status_code=404, detail=f"Unknown MCP tool: {name}")


def build_mcp_router() -> APIRouter:
    router = APIRouter(tags=["mcp"])

    @router.post("/mcp")
    async def mcp_endpoint(
        payload: JsonRpcRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Any:
        settings = request.app.state.settings
        _verify_bearer(authorization, settings.mcp_token)
        service: TelemetryService = request.app.state.service

        if payload.method.startswith("notifications/"):
            return Response(status_code=202)

        if payload.method == "initialize":
            client_ver = str(payload.params.get("protocolVersion") or MCP_PROTOCOL_VERSION)
            return {
                "jsonrpc": "2.0",
                "id": payload.id,
                "result": {
                    "protocolVersion": client_ver,
                    "serverInfo": {"name": "netlens", "version": "0.1.0"},
                    "capabilities": {"tools": {"listChanged": False}},
                },
            }

        if payload.method == "ping":
            return {"jsonrpc": "2.0", "id": payload.id, "result": {}}

        if payload.method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": payload.id,
                "result": {"tools": TOOLS_MANIFEST},
            }

        if payload.method == "tools/call":
            tool_name = str(payload.params.get("name", ""))
            tool_args = payload.params.get("arguments") or {}
            data = await _dispatch_tool(service, tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": payload.id,
                "result": {
                    "structuredContent": data,
                    "content": [{"type": "text", "text": json.dumps(data)}],
                    "isError": False,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": payload.id,
            "error": {"code": -32601, "message": f"Method not found: {payload.method}"},
        }

    return router

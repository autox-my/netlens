"""Read-only deterministic MCP Streamable HTTP endpoint (inspired by MCP-Diag, arXiv:2601.22633).

Strictly read-only: queries SQLite through TelemetryService and never executes shell commands.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field, ValidationError

from netlens.services.telemetry import TelemetryService

MCP_PROTOCOL_VERSION = "2025-03-26"
MAX_MCP_BODY_BYTES = 256 * 1024


class _InvalidToolParamsError(ValueError):
    """Raised when an MCP tools/call request carries invalid arguments."""


class _UnknownToolError(KeyError):
    """Raised when an MCP tools/call request names an unknown tool."""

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
    expected = expected_token.strip()
    if not expected:
        raise HTTPException(status_code=503, detail="MCP endpoint disabled: NETLENS_MCP_TOKEN not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    provided = authorization.removeprefix("Bearer ")
    if not provided or provided != provided.strip():
        raise HTTPException(status_code=401, detail="Invalid MCP token")
    a = hashlib.sha256(provided.encode("utf-8")).digest()
    b = hashlib.sha256(expected.encode("utf-8")).digest()
    if not hmac.compare_digest(a, b):
        raise HTTPException(status_code=401, detail="Invalid MCP token")


def _parse_bounded_int(args: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    raw = args.get(key, default)
    if isinstance(raw, bool) or raw is None:
        raise _InvalidToolParamsError(f"Invalid integer parameter '{key}'")
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise _InvalidToolParamsError(f"Invalid integer parameter '{key}'") from exc
    return min(max(val, lo), hi)


def _parse_opt_str(args: dict[str, Any], key: str) -> str | None:
    raw = args.get(key)
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise _InvalidToolParamsError(f"Invalid string parameter '{key}'")
    return raw


async def _dispatch_tool(service: TelemetryService, name: str, args: Any) -> Any:
    if not isinstance(args, dict):
        raise _InvalidToolParamsError("Tool arguments must be a JSON object")
    if name == "get_network_health":
        return (await service.get_overview()).model_dump(mode="json")
    if name == "list_incidents":
        limit = _parse_bounded_int(args, "limit", 20, 1, 100)
        return [i.model_dump(mode="json") for i in await service.list_incidents(limit=limit)]
    if name == "get_hop_metrics":
        minutes = _parse_bounded_int(args, "minutes", 5, 1, 1440)
        return [h.model_dump(mode="json") for h in await service.get_hop_snapshots(minutes=minutes)]
    if name == "list_devices":
        return [d.model_dump(mode="json") for d in await service.list_devices()]
    if name == "query_router_logs":
        limit = _parse_bounded_int(args, "limit", 50, 1, 200)
        return [
            s.model_dump(mode="json")
            for s in await service.list_syslog(
                limit=limit,
                severity=_parse_opt_str(args, "severity"),
                query=_parse_opt_str(args, "query"),
            )
        ]
    if name == "list_security_alerts":
        limit = _parse_bounded_int(args, "limit", 50, 1, 200)
        return [
            a.model_dump(mode="json")
            for a in await service.list_security_alerts(
                limit=limit,
                status=_parse_opt_str(args, "status"),
                severity=_parse_opt_str(args, "severity"),
            )
        ]
    if name == "get_dns_threats":
        limit = _parse_bounded_int(args, "limit", 50, 1, 200)
        return [
            e.model_dump(mode="json")
            for e in await service.list_dns_threats(
                limit=limit,
                client_ip=_parse_opt_str(args, "client_ip"),
            )
        ]
    if name == "get_security_audit":
        return (await service.get_security_audit()).model_dump(mode="json")
    if name == "get_network_optimization":
        latest = await service.get_latest_optimization()
        return latest.model_dump(mode="json") if latest else {"status": "no_runs_yet"}
    if name == "get_router_metrics":
        hours = _parse_bounded_int(args, "hours", 24, 1, 168)
        return (await service.get_router_metrics(hours=hours)).model_dump(mode="json")
    raise _UnknownToolError(name)


def build_mcp_router() -> APIRouter:
    router = APIRouter(tags=["mcp"])

    @router.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Any:
        settings = request.app.state.settings
        _verify_bearer(authorization, settings.mcp_token)

        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_MCP_BODY_BYTES:
            raise HTTPException(status_code=413, detail="MCP request payload too large")
        raw_body = await request.body()
        if len(raw_body) > MAX_MCP_BODY_BYTES:
            raise HTTPException(status_code=413, detail="MCP request payload too large")
        try:
            payload = JsonRpcRequest.model_validate_json(raw_body)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="Invalid JSON-RPC request") from exc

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
            tool_args = payload.params.get("arguments")
            if tool_args is None:
                tool_args = {}
            try:
                data = await _dispatch_tool(service, tool_name, tool_args)
            except _InvalidToolParamsError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": payload.id,
                    "error": {"code": -32602, "message": str(exc)},
                }
            except _UnknownToolError:
                return {
                    "jsonrpc": "2.0",
                    "id": payload.id,
                    "error": {"code": -32601, "message": f"Unknown MCP tool: {tool_name}"},
                }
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

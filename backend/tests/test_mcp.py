"""Integration tests for deterministic read-only MCP endpoint (REQ-0005)."""

from __future__ import annotations

import inspect

import httpx
import pytest

from netlens.config import Settings
from netlens.main import create_app
from netlens.mcp import server as mcp_server


@pytest.mark.asyncio
async def test_mcp_requires_token_and_returns_deterministic_json() -> None:
    # Verify MCP server module never imports subprocess/os.system
    src = inspect.getsource(mcp_server)
    assert "subprocess" not in src
    assert "os.system" not in src

    cfg = Settings(db_path=":memory:", enable_collectors=False, mcp_token="secret-ro-token")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Missing token -> 401
            r_unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert r_unauth.status_code == 401

            # Wrong token -> 401
            r_bad = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer wrong"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert r_bad.status_code == 401

            headers = {"Authorization": "Bearer secret-ro-token"}
            r_list = await client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            assert r_list.status_code == 200
            tools = [t["name"] for t in r_list.json()["result"]["tools"]]
            assert "get_network_health" in tools
            assert "query_router_logs" in tools

            r_notif = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert r_notif.status_code == 202

            r_call = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_network_health", "arguments": {}}},
            )
            assert r_call.status_code == 200
            result = r_call.json()["result"]
            assert result["isError"] is False
            assert result["content"][0]["type"] == "text"
            assert "overall_status" in result["structuredContent"]

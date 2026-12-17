"""Unit and integration tests for opt-in FiberHome router hardware telemetry."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx

from netlens.collectors.router_telemetry import (
    RouterTelemetryPoller,
    fiberhome_encrypt,
    parse_fiberhome_base_info,
)
from netlens.collectors.scanner import lookup_oui_vendor
from netlens.config import Settings
from netlens.domain.models import RouterMetricSample
from netlens.main import create_app
from netlens.storage.repository import NetLensRepository


def test_fiberhome_encrypt_matches_router_cryptojs_vector() -> None:
    # Exact 29-char acsRandom (16-byte AES-128-CBC key after [6:-7]) verified against OpenSSL & FiberHome RP3230
    acs_random = "XZIkVS6HTT4Dg5HD6LkLVLXZIkVSd"
    assert fiberhome_encrypt("hello", acs_random) == "8D89F4FC38EFA91E2CE5DA445DF982A1"


def test_parse_fiberhome_base_info_and_oui() -> None:
    sample = parse_fiberhome_base_info(
        {
            "cpu_usage": "30",
            "mem_total": "524288",
            "mem_free": "243640",
            "uptime": "2592",
            "rxpower": "-20.86",
            "txpower": "2.38",
            "transceivertemperature": "45.10",
            "ModelName": "HG6145F3",
            "SoftwareVersion": "RP3230",
        }
    )
    assert sample is not None
    assert sample.cpu_pct == 30.0
    assert sample.mem_pct == 53.53
    assert sample.uptime_sec == 2592
    assert sample.rx_power_dbm == -20.86
    assert sample.tx_power_dbm == 2.38
    assert sample.temp_c == 45.1
    assert sample.model == "HG6145F3"
    assert sample.firmware == "RP3230"
    assert lookup_oui_vendor("a8:ce:e7:11:d1:10") == "FiberHome (Router)"


async def test_fiberhome_poller_session_hygiene_and_yield(tmp_path: Path) -> None:
    repo = NetLensRepository(str(tmp_path / "router_tel.db"))
    await repo.connect()
    try:
        calls: list[str] = []

        def handler_ok(request: httpx.Request) -> httpx.Response:
            method = request.url.params.get("ajaxmethod")
            if method is None:
                body = request.content.decode()
                for part in body.split("&"):
                    if part.startswith("ajaxmethod="):
                        method = part.split("=", 1)[1]
            calls.append(str(method))
            if method == "get_acs_random":
                return httpx.Response(200, json={"sessionid": "SID1", "acsRandom": "XZIkVS6HTT4Dg5HD6LkLVLXZIkVSd"})
            if method == "do_login":
                return httpx.Response(200, json={"login_result": 0, "session_valid": 1})
            if method == "get_base_info":
                return httpx.Response(
                    200,
                    json={
                        "cpu_usage": "28",
                        "mem_total": "524288",
                        "mem_free": "262144",
                        "uptime": "3600",
                        "rxpower": "-20.5",
                        "txpower": "2.4",
                        "transceivertemperature": "44.0",
                        "ModelName": "HG6145F3",
                        "SoftwareVersion": "RP3230",
                    },
                )
            if method == "do_logout":
                return httpx.Response(200, json={"session_valid": 1})
            return httpx.Response(404)

        poller = RouterTelemetryPoller(repo, "fiberhome", "192.0.2.1", "tmadmin", "secret-pass")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler_ok)) as client:
            sample = await poller.poll_once(client=client)

        assert sample is not None
        assert sample.cpu_pct == 28.0
        assert sample.mem_pct == 50.0
        assert calls == ["get_acs_random", "do_login", "get_base_info", "do_logout"]

        stored = await repo.list_router_metrics(hours=24)
        assert len(stored) == 1

        # Polite yield when human browser session is active (login_result == 1)
        busy_calls: list[str] = []

        def handler_busy(request: httpx.Request) -> httpx.Response:
            method = request.url.params.get("ajaxmethod") or "do_login"
            busy_calls.append(method)
            if method == "get_acs_random":
                return httpx.Response(200, json={"sessionid": "SID2", "acsRandom": "XZIkVS6HTT4Dg5HD6LkLVLXZIkVSd"})
            return httpx.Response(200, json={"login_result": 1})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler_busy)) as client:
            skipped = await poller.poll_once(client=client)
        assert skipped is None
        assert "do_logout" not in busy_calls
    finally:
        await repo.close()


async def test_router_metrics_api_and_mcp(tmp_path: Path) -> None:
    cfg = Settings(
        db_path=str(tmp_path / "router_api.db"),
        enable_collectors=False,
        mcp_token="router-mcp-token",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        repo = app.state.repo
        await repo.insert_router_metric(
            RouterMetricSample(
                ts=datetime.now(UTC),
                cpu_pct=31.0,
                mem_pct=52.5,
                uptime_sec=4200,
                rx_power_dbm=-20.8,
                tx_power_dbm=2.3,
                temp_c=45.0,
                model="HG6145F3",
                firmware="RP3230",
            )
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get("/api/router/metrics?hours=24")
            assert resp.status_code == 200
            body = resp.json()
            assert body["available"] is True
            assert body["latest"]["cpu_pct"] == 31.0
            assert len(body["points"]) == 1

            mcp = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer router-mcp-token"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_router_metrics", "arguments": {"hours": 24}}},
            )
            assert mcp.status_code == 200
            sc = mcp.json()["result"]["structuredContent"]
            assert sc["available"] is True
            assert sc["latest"]["model"] == "HG6145F3"

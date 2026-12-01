"""Tests for Homelable-inspired upgrades: MCP annotations, HTTP fingerprinting, PVE sync, Markdown export."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from netlens.collectors.http_probe import extract_html_title, match_http_service
from netlens.collectors.proxmox import parse_pve_resources
from netlens.config import Settings
from netlens.main import create_app


def test_http_signatures_and_pve_parser() -> None:
    assert extract_html_title("<html><head><title>  AdGuard   Home </title></head></html>") == "AdGuard Home"
    assert match_http_service("AdGuard Home", "") == "AdGuard Home"
    assert match_http_service("pve - Proxmox Virtual Environment", "") == "Proxmox VE"
    assert match_http_service("Sign In - Forgejo: Beyond coding.", "") == "Forgejo"
    assert match_http_service("GN630V", "") == "Skyworth GN630V"
    assert match_http_service("Unknown Page", "nginx") is None

    guests = parse_pve_resources(
        [
            {"vmid": 123, "name": "netlens", "type": "lxc", "status": "running", "node": "pve", "maxcpu": 2, "maxmem": 536870912},
            {"vmid": 109, "name": "adguard", "type": "lxc", "status": "running", "node": "pve", "maxcpu": 1, "maxmem": 268435456},
            {"type": "storage", "id": "local"},
        ]
    )
    assert [g.vmid for g in guests] == [109, 123]
    assert guests[1].maxmem_mb == 512


@pytest.mark.asyncio
async def test_mcp_annotations_pve_endpoint_and_inventory_markdown(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_get = httpx.AsyncClient.get

    async def fake_get(self, url: str, headers=None, **kwargs):  # noqa: ANN001
        if str(self.base_url).startswith("http://test"):
            return await orig_get(self, url, headers=headers, **kwargs)

        class _Resp:
            status_code = 200

            def json(self) -> dict:
                return {
                    "data": [
                        {"vmid": 109, "name": "adguard", "type": "lxc", "status": "running", "node": "pve", "maxcpu": 1, "maxmem": 268435456},
                        {"vmid": 123, "name": "netlens", "type": "lxc", "status": "running", "node": "pve", "maxcpu": 2, "maxmem": 536870912},
                    ]
                }

        return _Resp()

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    cfg = Settings(
        db_path=":memory:",
        enable_collectors=False,
        mcp_token="hl-token",
        pve_url="https://192.168.0.42:8006",
        pve_token_id="netlens@pve!ro",
        pve_token_secret="dummy",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        now = datetime.now(timezone.utc)
        await app.state.repo.upsert_device(
            mac="bc:24:11:aa:bb:cc",
            ip="192.168.0.109",
            hostname="adguard",
            vendor="Proxmox",
            seen_at=now,
            device_type="DNS",
            open_ports=[53, 80],
        )
        await app.state.repo.update_device_services("bc:24:11:aa:bb:cc", ["AdGuard Home"])

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_mcp = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer hl-token"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert r_mcp.status_code == 200
            tools = r_mcp.json()["result"]["tools"]
            assert all(t["annotations"]["readOnlyHint"] is True and t["annotations"]["destructiveHint"] is False for t in tools)

            r_pve = await client.get("/api/proxmox/inventory")
            assert r_pve.status_code == 200
            assert r_pve.json()["available"] is True
            assert len(r_pve.json()["guests"]) == 2

            r_md = await client.get("/api/devices/markdown?mask=true")
            assert r_md.status_code == 200
            assert "AdGuard Home" in r_md.text
            assert "bc:24:11:**:**:**" in r_md.text

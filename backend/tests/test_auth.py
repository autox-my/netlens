"""Tests for optional API token + Tailscale identity authentication (--tailscale-auth)."""

from __future__ import annotations

import httpx
import pytest

from netlens.auth import is_loopback_host
from netlens.config import Settings
from netlens.main import create_app


def _client_with_peer(app, peer_host: str = "127.0.0.1") -> httpx.AsyncClient:  # noqa: ANN001
    transport = httpx.ASGITransport(app=app, client=(peer_host, 54321))
    return httpx.AsyncClient(transport=transport, base_url="http://test")


def test_is_loopback_host() -> None:
    assert is_loopback_host("127.0.0.1") is True
    assert is_loopback_host("::1") is True
    assert is_loopback_host("[::1]:54321") is True
    assert is_loopback_host("127.0.0.1:8080") is True
    assert is_loopback_host("192.168.1.50") is False
    assert is_loopback_host("100.76.165.32") is False
    assert is_loopback_host("") is False


@pytest.mark.asyncio
async def test_open_mode_when_no_api_token_configured() -> None:
    cfg = Settings(db_path=":memory:", enable_collectors=False, api_token="")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        async with _client_with_peer(app, "192.168.1.50") as client:
            r_sess = await client.get("/api/auth/session")
            assert r_sess.status_code == 200
            data = r_sess.json()
            assert data["auth_required"] is False
            assert data["authenticated"] is True
            assert data["method"] == "open"

            r_ov = await client.get("/api/overview")
            assert r_ov.status_code == 200


@pytest.mark.asyncio
async def test_tailscale_auth_loopback_guard_allowlist_and_bearer() -> None:
    cfg = Settings(
        db_path=":memory:",
        enable_collectors=False,
        api_token="super-secret-api-token",
        tailscale_auth=True,
        tailscale_users="alice@example.com",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        # 1. /api/health always stays open for systemd/Docker healthchecks
        async with _client_with_peer(app, "192.168.1.50") as lan_client:
            assert (await lan_client.get("/api/health")).status_code == 200

            # 2. Non-loopback spoofed Tailscale header MUST be rejected with 401
            r_spoof = await lan_client.get(
                "/api/overview",
                headers={"Tailscale-User-Login": "alice@example.com"},
            )
            assert r_spoof.status_code == 401

            # 3. Bearer token works from any IP (CLI / CI / automation)
            r_bearer = await lan_client.get(
                "/api/overview",
                headers={"Authorization": "Bearer super-secret-api-token"},
            )
            assert r_bearer.status_code == 200

            # 4. Cookie login flow works for non-Tailscale browsers
            r_bad_login = await lan_client.post("/api/auth/login", json={"token": "wrong"})
            assert r_bad_login.status_code == 401

            r_login = await lan_client.post("/api/auth/login", json={"token": "super-secret-api-token"})
            assert r_login.status_code == 200
            assert "netlens_session" in r_login.cookies
            assert (await lan_client.get("/api/overview")).status_code == 200

        async with _client_with_peer(app, "127.0.0.1") as local_client:
            # 5. Loopback proxy forwarding a non-loopback X-Forwarded-For MUST reject spoofed Tailscale header
            r_xff_spoof = await local_client.get(
                "/api/overview",
                headers={
                    "Tailscale-User-Login": "alice@example.com",
                    "X-Forwarded-For": "192.168.1.50",
                },
            )
            assert r_xff_spoof.status_code == 401

            # 6. Loopback user NOT in allowlist MUST be rejected
            r_bob = await local_client.get(
                "/api/overview",
                headers={"Tailscale-User-Login": "bob@example.com"},
            )
            assert r_bob.status_code == 401

            # 7. Loopback allowed user succeeds on /api/auth/session and /api/overview
            r_sess = await local_client.get(
                "/api/auth/session",
                headers={"Tailscale-User-Login": "Alice@Example.com", "X-Forwarded-For": "127.0.0.1"},
            )
            assert r_sess.status_code == 200
            assert r_sess.json()["authenticated"] is True
            assert r_sess.json()["method"] == "tailscale"
            assert r_sess.json()["user"] == "Alice@Example.com"

            r_ok = await local_client.get(
                "/api/overview",
                headers={"Tailscale-User-Login": "alice@example.com"},
            )
            assert r_ok.status_code == 200

        # 8. IPv6 loopback (::1) allowed user succeeds
        async with _client_with_peer(app, "::1") as local6_client:
            r_ok6 = await local6_client.get(
                "/api/overview",
                headers={"Tailscale-User-Login": "alice@example.com"},
            )
            assert r_ok6.status_code == 200


@pytest.mark.asyncio
async def test_tailscale_auth_any_tailnet_user_when_users_unset() -> None:
    cfg = Settings(
        db_path=":memory:",
        enable_collectors=False,
        api_token="another-secret",
        tailscale_auth=True,
        tailscale_users="",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        async with _client_with_peer(app, "127.0.0.1") as local_client:
            # Missing header still rejected
            assert (await local_client.get("/api/overview")).status_code == 401

            # Any non-empty Tailscale-User-Login on loopback is allowed when tailscale_users is unset
            r_any = await local_client.get(
                "/api/overview",
                headers={"Tailscale-User-Login": "anyone@example.ts.net"},
            )
            assert r_any.status_code == 200

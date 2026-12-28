"""Phase 1 Counterexample Hunter — Invariant 1: Read-Only /mcp & Auth Boundary (C3).

STRICTLY READ-ONLY AUDIT TESTS. Do not modify production code during Phase 1.
- test_ver_* : verified invariants (expected to PASS today)
- test_ce_*  : counterexamples asserting required security invariants (expected to FAIL today)
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from netlens.config import Settings
from netlens.main import create_app
from netlens.mcp import server as mcp_server
from netlens.storage.repository import NetLensRepository


def _client_with_peer(app, peer_host: str = "127.0.0.1") -> httpx.AsyncClient:  # noqa: ANN001
    transport = httpx.ASGITransport(app=app, client=(peer_host, 54321))
    return httpx.AsyncClient(transport=transport, base_url="http://test")


# ---------------------------------------------------------------------------
# Verified Invariants (VER)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ver_mcp_all_tools_readonly_and_zero_shell(tmp_path: Path) -> None:
    """All MCP tools declare read-only hints, use zero shell primitives, and mutate 0 DB rows."""
    tree = ast.parse(inspect.getsource(mcp_server))
    forbidden_names = {"subprocess", "system", "popen", "create_subprocess_exec", "create_subprocess_shell"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in forbidden_names
        elif isinstance(node, ast.Attribute):
            assert node.attr not in forbidden_names

    assert len(mcp_server.TOOLS_MANIFEST) >= 9
    for tool in mcp_server.TOOLS_MANIFEST:
        ann = tool.get("annotations", {})
        assert ann.get("readOnlyHint") is True, f"{tool['name']} missing readOnlyHint"
        assert ann.get("destructiveHint") is False, f"{tool['name']} missing destructiveHint=False"

    cfg = Settings(db_path=str(tmp_path / "mcp_ro.db"), enable_collectors=False, mcp_token="ro-secret-123")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        headers = {"Authorization": "Bearer ro-secret-123"}
        async with _client_with_peer(app) as client:
            for tool in mcp_server.TOOLS_MANIFEST:
                resp = await client.post(
                    "/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": tool["name"],
                        "method": "tools/call",
                        "params": {"name": tool["name"], "arguments": {}},
                    },
                )
                assert resp.status_code == 200, f"Tool {tool['name']} failed: {resp.text}"
                assert resp.json()["result"]["isError"] is False


@pytest.mark.asyncio
async def test_ver_mcp_sqli_stacked_attach_pragma_blocked(tmp_path: Path) -> None:
    """Parameterized queries + PRAGMA query_only=ON block SQLi, stacked statements, ATTACH, PRAGMA."""
    db_file = tmp_path / "sqli.db"
    cfg = Settings(db_path=str(db_file), enable_collectors=False, mcp_token="ro-secret-123")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        repo: NetLensRepository = app.state.repo
        cur = await repo.read_conn.execute("PRAGMA query_only")
        assert int((await cur.fetchone())[0]) == 1

        payloads = [
            "'; DROP TABLE syslog_entries; --",
            "x' UNION SELECT sql,1,2,3,4,5 FROM sqlite_master --",
            "'; ATTACH DATABASE '/tmp/pwn.db' AS pwn; --",
            "'; PRAGMA query_only=OFF; DELETE FROM hops; --",
        ]
        headers = {"Authorization": "Bearer ro-secret-123"}
        async with _client_with_peer(app) as client:
            for payload in payloads:
                for tool_name, args in [
                    ("query_router_logs", {"query": payload, "severity": payload}),
                    ("list_security_alerts", {"status": payload, "severity": payload}),
                    ("get_dns_threats", {"client_ip": payload}),
                ]:
                    resp = await client.post(
                        "/mcp",
                        headers=headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": tool_name, "arguments": args},
                        },
                    )
                    assert resp.status_code == 200
        # Verify schema and hops table remain intact
        hops = await repo.list_hops()
        assert len(hops) >= 1


@pytest.mark.asyncio
async def test_ver_mcp_auth_missing_wrong_disabled(tmp_path: Path) -> None:
    """Missing/wrong MCP token returns 401; unset NETLENS_MCP_TOKEN fails closed with 503."""
    cfg_disabled = Settings(db_path=str(tmp_path / "disabled.db"), enable_collectors=False, mcp_token="")
    app_disabled = create_app(cfg_disabled)
    async with app_disabled.router.lifespan_context(app_disabled):
        async with _client_with_peer(app_disabled) as client:
            r = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert r.status_code == 503

    cfg_enabled = Settings(db_path=str(tmp_path / "enabled.db"), enable_collectors=False, mcp_token="valid-tok")
    app_enabled = create_app(cfg_enabled)
    async with app_enabled.router.lifespan_context(app_enabled):
        async with _client_with_peer(app_enabled) as client:
            assert (await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})).status_code == 401
            assert (
                await client.post(
                    "/mcp",
                    headers={"Authorization": "Bearer wrong-tok"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                )
            ).status_code == 401


# ---------------------------------------------------------------------------
# Counterexamples (CE) — expected to FAIL in Phase 1
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ce_mcp_01_read_conn_autocommit_prevents_stale_wal_snapshot(tmp_path: Path) -> None:
    """CE-MCP-01: Dedicated read_conn must use isolation_level=None (autocommit) so rejected writes
    cannot pin an implicit BEGIN transaction to a stale WAL snapshot."""
    db_file = tmp_path / "wal_ro_snap.db"
    repo = NetLensRepository(str(db_file))
    await repo.connect()
    try:
        # Invariant: read_conn must be opened in autocommit mode (isolation_level is None)
        assert repo.read_conn.isolation_level is None, (
            f"read_conn opened with isolation_level={repo.read_conn.isolation_level!r}; "
            "must be None to prevent stale WAL snapshot pinning on rejected writes"
        )
    finally:
        await repo.close()


@pytest.mark.asyncio
async def test_ce_mcp_02_bearer_token_rejects_whitespace_padding(tmp_path: Path) -> None:
    """CE-MCP-02: Bearer auth on /mcp and /api/* must reject leading/trailing whitespace padding."""
    cfg = Settings(
        db_path=str(tmp_path / "ws_tok.db"),
        enable_collectors=False,
        mcp_token="exact-mcp-token",
        api_token="exact-api-token",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        async with _client_with_peer(app) as client:
            r_mcp = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer   exact-mcp-token\t "},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert r_mcp.status_code == 401, "MCP endpoint accepted whitespace-padded Bearer token"

            r_api = await client.get(
                "/api/overview",
                headers={"Authorization": "Bearer   exact-api-token\t "},
            )
            assert r_api.status_code == 401, "API auth middleware accepted whitespace-padded Bearer token"


@pytest.mark.asyncio
async def test_ce_mcp_03_mcp_malformed_args_no_500_and_body_cap(tmp_path: Path) -> None:
    """CE-MCP-03: /mcp must handle malformed tool arguments cleanly (no 500) and cap body size."""
    cfg = Settings(db_path=str(tmp_path / "mcp_args.db"), enable_collectors=False, mcp_token="tok-123")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        headers = {"Authorization": "Bearer tok-123"}
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Non-integer limit must not raise unhandled ValueError (HTTP 500)
            r_bad_int = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "list_incidents", "arguments": {"limit": "not-an-int"}},
                },
            )
            assert r_bad_int.status_code != 500, "Non-integer tool argument caused HTTP 500"

            # 2. Non-dict arguments must not raise unhandled AttributeError (HTTP 500)
            r_bad_type = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "list_incidents", "arguments": ["bad"]},
                },
            )
            assert r_bad_type.status_code != 500, "Non-dict tool arguments caused HTTP 500"

            # 3. Oversized payload (> 256 KB) must be rejected with 413
            huge_query = "A" * (512 * 1024)
            r_huge = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "query_router_logs", "arguments": {"query": huge_query}},
                },
            )
            assert r_huge.status_code == 413, f"Expected 413 for 512KB /mcp payload, got {r_huge.status_code}"


@pytest.mark.asyncio
async def test_ce_mcp_04_unknown_tool_returns_jsonrpc_error_and_protocol_parity(tmp_path: Path) -> None:
    """CE-MCP-04: Unknown MCP tool should return JSON-RPC error object and /api/mcp/info should match protocol version."""
    cfg = Settings(db_path=str(tmp_path / "mcp_ver.db"), enable_collectors=False, mcp_token="tok-123")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        headers = {"Authorization": "Bearer tok-123"}
        async with _client_with_peer(app) as client:
            r_info = await client.get("/api/mcp/info")
            assert r_info.json()["protocol_version"] == mcp_server.MCP_PROTOCOL_VERSION, (
                f"/api/mcp/info advertises stale protocol_version={r_info.json()['protocol_version']!r} "
                f"vs {mcp_server.MCP_PROTOCOL_VERSION!r}"
            )
            r_unk = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "nonexistent_tool", "arguments": {}},
                },
            )
            body = r_unk.json()
            assert "error" in body and body.get("jsonrpc") == "2.0"


@pytest.mark.asyncio
async def test_ce_auth_01_tailscale_rejects_forwarded_and_cf_headers(tmp_path: Path) -> None:
    """CE-AUTH-01: Loopback Tailscale auth MUST reject requests carrying external X-Real-IP,
    RFC 7239 Forwarded, or Cloudflare tunnel headers (CF-Connecting-IP / CF-Ray)."""
    cfg = Settings(
        db_path=str(tmp_path / "ts_spoof.db"),
        enable_collectors=False,
        api_token="api-secret-xyz",
        tailscale_auth=True,
        tailscale_users="alice@example.com",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        async with _client_with_peer(app, "127.0.0.1") as client:
            spoof_cases = [
                {"Tailscale-User-Login": "alice@example.com", "X-Real-IP": "203.0.113.5"},
                {"Tailscale-User-Login": "alice@example.com", "Forwarded": "for=203.0.113.5;proto=https"},
                {
                    "Tailscale-User-Login": "alice@example.com",
                    "CF-Connecting-IP": "203.0.113.5",
                    "CF-Ray": "8f1234567890abcd-SIN",
                },
            ]
            for hdrs in spoof_cases:
                r = await client.get("/api/overview", headers=hdrs)
                assert r.status_code == 401, f"Tailscale auth bypassed with headers {hdrs}: got {r.status_code}"


@pytest.mark.asyncio
async def test_ce_auth_02_cookie_samesite_strict_and_csrf_origin_guard(tmp_path: Path) -> None:
    """CE-AUTH-02: Session cookie must use SameSite=Strict and reject cross-origin cookie mutations."""
    cfg = Settings(
        db_path=str(tmp_path / "csrf.db"),
        enable_collectors=False,
        api_token="api-secret-xyz",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        async with _client_with_peer(app, "127.0.0.1") as client:
            r_login = await client.post("/api/auth/login", json={"token": "api-secret-xyz"})
            assert r_login.status_code == 200
            set_cookie = r_login.headers.get("set-cookie", "").lower()
            assert "samesite=strict" in set_cookie, f"Expected SameSite=Strict cookie, got: {set_cookie}"

            # Cross-origin state-changing PATCH with session cookie must be rejected
            r_csrf = await client.patch(
                "/api/devices/aa:bb:cc:dd:ee:ff",
                headers={"Origin": "https://evil.example"},
                json={"trusted": True},
            )
            assert r_csrf.status_code == 403, f"Cross-origin cookie PATCH not blocked (got {r_csrf.status_code})"


@pytest.mark.asyncio
async def test_ce_auth_03_spa_static_sibling_dir_traversal_blocked(tmp_path: Path) -> None:
    """CE-AUTH-03: Static SPA handler must use Path.is_relative_to(), not str.startswith(),
    to prevent sibling-directory prefix traversal."""
    static_dir = tmp_path / "static"
    sibling_dir = tmp_path / "static_secret"
    static_dir.mkdir()
    sibling_dir.mkdir()
    (static_dir / "index.html").write_text("<html>netlens</html>")
    (sibling_dir / "secret.txt").write_text("TOP_SECRET_CREDENTIAL_LEAK")

    cfg = Settings(
        db_path=str(tmp_path / "spa.db"),
        enable_collectors=False,
        static_dir=str(static_dir),
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        async with _client_with_peer(app) as client:
            # URL-encoded '..' bypasses client-side URL normalization and hits serve_spa(full_path)
            r = await client.get("/%2e%2e/static_secret/secret.txt")
            assert "TOP_SECRET_CREDENTIAL_LEAK" not in r.text, (
                "SPA static handler leaked file from sibling directory via startswith() prefix bug!"
            )


@pytest.mark.asyncio
async def test_ce_auth_04_task_dispatch_masks_internal_502_exception(tmp_path: Path) -> None:
    """CE-AUTH-04: /api/tasks/dispatch must not reflect raw internal exception strings in 502 detail."""
    cfg = Settings(db_path=str(tmp_path / "err_leak.db"), enable_collectors=False)
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        app.state.service.task_router.dispatch = AsyncMock(
            side_effect=RuntimeError("Upstream failed: https://admin:SuperSecret99@10.0.0.5/api")
        )
        async with _client_with_peer(app) as client:
            r = await client.post(
                "/api/tasks/dispatch",
                json={
                    "finding_id": "f1",
                    "source": "security_audit",
                    "category": "DNS",
                    "severity": "high",
                    "title": "Test",
                    "detail": "Detail",
                },
            )
            assert r.status_code == 502
            assert "SuperSecret99" not in r.text, f"Raw internal exception leaked in 502 response: {r.text}"

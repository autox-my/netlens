"""Tests for #incidents ±60s syslog correlation and #devices generic HTTP title filter."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx

from netlens.collectors.http_probe import is_informative_title
from netlens.config import Settings
from netlens.domain.models import Incident, IncidentStatus, RootCause, SyslogEntry
from netlens.main import create_app


def test_generic_http_titles_are_filtered() -> None:
    assert is_informative_title("Login") is False
    assert is_informative_title("Sign In") is False
    assert is_informative_title("Index") is False
    assert is_informative_title("404 Not Found") is False
    assert is_informative_title("Home") is False
    assert is_informative_title("AdGuard Home") is True
    assert is_informative_title("Forgejo") is True


async def test_incident_syslog_correlation_window(tmp_path) -> None:
    settings = Settings(
        db_path=str(tmp_path / "netlens_inc_syslog.db"),
        enable_collectors=False,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        repo = app.state.repo
        base = datetime(2026, 12, 14, 11, 51, 30, tzinfo=UTC)
        saved = await repo.save_incident(
            Incident(
                started_at=base,
                ended_at=base + timedelta(seconds=110),
                status=IncidentStatus.RESOLVED,
                root_cause=RootCause.ROUTER,
                summary="Router unreachable / rebooting",
                affected_hops=["Router", "ISP Gateway"],
                flap_count=1,
                peak_loss_pct=100.0,
                duration_sec=110.0,
            )
        )
        assert saved.id is not None

        # Inside ±60s window
        await repo.insert_syslog(
            SyslogEntry(ts=base - timedelta(seconds=20), source_ip="192.168.1.1", severity="warning", module="TR069", message="CWMP reboot requested")
        )
        await repo.insert_syslog(
            SyslogEntry(ts=base + timedelta(seconds=130), source_ip="192.168.1.1", severity="notice", module="OMCI", message="GPON link up")
        )
        # Outside ±60s window
        await repo.insert_syslog(
            SyslogEntry(ts=base - timedelta(minutes=15), source_ip="192.168.1.1", severity="info", module="SYSTEM", message="Unrelated earlier log")
        )

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(f"/api/incidents/{saved.id}/syslog?window_sec=60")
            assert resp.status_code == 200
            logs = resp.json()
            assert len(logs) == 2
            assert logs[0]["module"] == "TR069"
            assert logs[1]["module"] == "OMCI"

            missing = await client.get("/api/incidents/99999/syslog")
            assert missing.status_code == 404

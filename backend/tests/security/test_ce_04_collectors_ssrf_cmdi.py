"""Phase 1 Counterexample Hunter — Invariant 4: Collectors, SSRF & Command Injection Surfaces (C2).

STRICTLY READ-ONLY AUDIT TESTS. Do not modify production code during Phase 1.
"""

from __future__ import annotations

import ast
import asyncio
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

REPO_ROOT = Path(__file__).resolve().parents[3]

import httpx
import pytest

from netlens.collectors import http_probe, optimizer, privacy as privacy_collector, prober
from netlens.domain.models import AlertCategory, AlertSeverity, SecurityAlert
from netlens.services.notifier import WebhookNotifier
from netlens.services.task_router import TaskDispatchRequest, TaskRouterService
from netlens.storage.repository import NetLensRepository


# ---------------------------------------------------------------------------
# Verified Invariants (VER)
# ---------------------------------------------------------------------------


def test_ver_zero_shell_true_in_backend() -> None:
    """AST scan confirms zero shell=True, os.system, os.popen, or create_subprocess_shell across backend."""
    root = REPO_ROOT / "backend" / "netlens"
    for py_file in root.rglob("*.py"):
        tree = ast.parse(py_file.read_text(), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        pytest.fail(f"shell=True found in {py_file}:{node.lineno}")
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr == "create_subprocess_shell":
                        pytest.fail(f"Forbidden shell primitive create_subprocess_shell in {py_file}:{node.lineno}")
                    if (
                        node.func.attr in {"system", "popen"}
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "os"
                    ):
                        pytest.fail(f"Forbidden shell primitive os.{node.func.attr} in {py_file}:{node.lineno}")


# ---------------------------------------------------------------------------
# Counterexamples (CE) — expected to FAIL in Phase 1
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ce_ssrf_01_wifi_scan_url_blocks_metadata_and_bad_schemes(monkeypatch: pytest.MonkeyPatch) -> None:
    """CE-SSRF-01: _fetch_remote_wifi_scan must block cloud metadata IPs (169.254.169.254,
    IPv4-mapped IPv6 ::ffff:169.254.169.254) and non-http(s) schemes before issuing any HTTP call."""
    attempted_urls: list[str] = []

    async def spy_get(self, url, *args, **kwargs):  # noqa: ANN001
        attempted_urls.append(str(url))
        return httpx.Response(200, json={"raw": "BSS aa:bb:cc\nfreq: 2412\n", "interface": "wlan0"})

    monkeypatch.setattr(httpx.AsyncClient, "get", spy_get)

    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "file:///etc/passwd",
    ]:
        await optimizer._fetch_remote_wifi_scan(bad_url, "tok")

    assert attempted_urls == [], f"_fetch_remote_wifi_scan attempted SSRF/unsafe requests: {attempted_urls}"


@pytest.mark.asyncio
async def test_ce_ssrf_02_webhook_and_task_sink_block_metadata_ssrf_and_hostname_spoof(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """CE-SSRF-02: WebhookNotifier and TaskRouterService must block metadata SSRF and avoid
    substring hostname matching ('github.com' / 'ntfy' in URL path/query)."""
    posted_urls: list[str] = []

    async def spy_post(self, url, *args, **kwargs):  # noqa: ANN001
        posted_urls.append(str(url))
        return httpx.Response(200, json={"number": 1})

    monkeypatch.setattr(httpx.AsyncClient, "post", spy_post)

    alert = SecurityAlert(
        ts=datetime.now(UTC),
        severity=AlertSeverity.CRITICAL,
        category=AlertCategory.PORT_DRIFT,
        dedupe_key="k1",
        entity="aa:bb:cc:dd:ee:ff",
        title="Test",
        detail="Detail",
    )
    notifier = WebhookNotifier(webhook_url="http://169.254.169.254/latest/meta-data/")
    await notifier.notify(alert)
    assert posted_urls == [], f"WebhookNotifier attempted metadata SSRF: {posted_urls}"

    repo = NetLensRepository(str(tmp_path / "ssrf_task.db"))
    await repo.connect()
    try:
        router_ssrf = TaskRouterService(sink_type="webhook", sink_url="http://169.254.169.254/latest/meta-data/")
        req = TaskDispatchRequest(
            finding_id="f1",
            source="security_audit",
            category="DNS",
            severity="high",
            title="Test",
            detail="Detail",
        )
        with pytest.raises(ValueError):
            await router_ssrf.dispatch(req, repo)

        # Substring spoofing check: https://evil.example/github.com must NOT rewrite to https://api.github.com
        posted_urls.clear()
        router_spoof = TaskRouterService(
            sink_type="github_issue",
            sink_url="https://evil.example/github.com",
            sink_token="ghp_secret",
            sink_repo="org/repo",
        )
        await router_spoof.dispatch(req.model_copy(update={"finding_id": "f2"}), repo)
        assert not any(u.startswith("https://api.github.com") for u in posted_urls), (
            f"Substring match misrouted evil.example/github.com to api.github.com: {posted_urls}"
        )
    finally:
        await repo.close()


@pytest.mark.asyncio
async def test_ce_ssrf_03_upnp_ssdp_location_and_control_url_block_ssrf(monkeypatch: pytest.MonkeyPatch) -> None:
    """CE-SSRF-03: probe_upnp_mappings must validate untrusted SSDP LOCATION and SOAP controlURL
    so a rogue LAN responder cannot pivot NetLens to metadata (169.254.169.254) or loopback."""
    attempted: list[str] = []

    async def fake_ssdp(timeout_sec: float = 2.0) -> str:
        return "http://169.254.169.254/latest/meta-data/"

    async def spy_get(self, url, *args, **kwargs):  # noqa: ANN001
        attempted.append(f"GET {url}")
        return httpx.Response(200, text="<root/>")

    monkeypatch.setattr(privacy_collector, "_discover_igd_location", fake_ssdp)
    monkeypatch.setattr(httpx.AsyncClient, "get", spy_get)

    await privacy_collector.probe_upnp_mappings()
    assert attempted == [], f"UPnP SSDP probe fetched untrusted metadata LOCATION: {attempted}"


@pytest.mark.asyncio
async def test_ce_ssrf_04_http_probe_blocks_cross_host_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """CE-SSRF-04: probe_http_services must NOT blindly follow redirects from a LAN device
    to cloud metadata or loopback (follow_redirects=True SSRF pivot)."""
    visited: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        visited.append(str(request.url))
        if request.url.host == "192.168.1.99":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="<title>AWS Metadata</title>")

    real_init = httpx.AsyncClient.__init__

    def patched_init(self, *args, **kwargs):  # noqa: ANN001
        kwargs["transport"] = httpx.MockTransport(handler)
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)
    await http_probe.probe_http_services("192.168.1.99", [80])
    assert not any("169.254.169.254" in u for u in visited), (
        f"probe_http_services followed cross-host redirect to metadata: {visited}"
    )


@pytest.mark.asyncio
async def test_ce_cmd_01_icmp_and_mtu_reject_flag_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    """CE-CMD-01: probe_icmp and _ping_df must reject hosts starting with '-' (flag injection)."""
    invoked: list[tuple] = []

    async def spy_exec(*cmd, **kwargs):  # noqa: ANN001
        invoked.append(cmd)
        proc = MagicMock()
        proc.returncode = 1
        proc.communicate = AsyncMock(return_value=(b"", b""))
        return proc

    monkeypatch.setattr("asyncio.create_subprocess_exec", spy_exec)

    await prober.probe_icmp("-f")
    await optimizer._ping_df("-i0.001", 1472)
    assert invoked == [], f"Leading-dash flag injection passed to ping subprocess: {invoked}"


@pytest.mark.asyncio
async def test_ce_cmd_02_wifi_interface_rejects_flag_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    """CE-CMD-02: run_wifi_analysis must validate configured_iface against Linux interface name rules."""
    invoked: list[tuple] = []

    async def spy_exec(*cmd, **kwargs):  # noqa: ANN001
        invoked.append(cmd)
        proc = MagicMock()
        proc.returncode = 1
        proc.communicate = AsyncMock(return_value=(b"", b""))
        return proc

    monkeypatch.setattr("shutil.which", lambda name: "/usr/sbin/iw")
    monkeypatch.setattr("asyncio.create_subprocess_exec", spy_exec)

    await optimizer.run_wifi_analysis(configured_iface="--debug")
    assert invoked == [], f"Invalid Wi-Fi interface '--debug' passed to iw subprocess: {invoked}"


@pytest.mark.asyncio
async def test_ce_cmd_03_subprocess_timeout_kills_orphan_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """CE-CMD-03: On subprocess timeout, probe_icmp must kill() and reap the child process."""
    killed = False

    class HangingProc:
        returncode = None

        async def communicate(self):
            await asyncio.sleep(10)
            return b"", b""

        def kill(self) -> None:
            nonlocal killed
            killed = True

        async def wait(self) -> int:
            return -9

    async def fake_exec(*cmd, **kwargs):  # noqa: ANN001
        return HangingProc()

    monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

    ok, rtt = await prober.probe_icmp("1.1.1.1", timeout_sec=0.05)
    assert ok is False and rtt is None
    assert killed is True, "Timed-out ping subprocess was not killed (orphan process leak)"

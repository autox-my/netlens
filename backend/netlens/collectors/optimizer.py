"""Async Network Optimization runners: DNS benchmark, Path MTU, and Bufferbloat/Speedtest."""

from __future__ import annotations

import asyncio
import logging
import platform
import shutil
import time
from datetime import datetime, UTC
from pathlib import Path
from statistics import median

import httpx

from netlens.collectors.adguard import probe_dns_udp
from netlens.collectors.prober import probe_icmp
from netlens.collectors.url_safety import (
    is_safe_outbound_url,
    is_valid_ping_host,
    is_valid_wifi_interface,
)
from netlens.domain.optimizer import (
    BufferbloatResult,
    DnsBenchmarkResult,
    MtuResult,
    OptimizationReport,
    WifiAnalysisResult,
    analyze_wifi_rf_scan,
    analyze_wifi_syslogs,
    build_recommendations,
    grade_bufferbloat,
)

logger = logging.getLogger(__name__)

CLOUDFLARE_WARMUP_URL = "https://speed.cloudflare.com/__down?bytes=10000"
CLOUDFLARE_DOWN_URL = "https://speed.cloudflare.com/__down?bytes=10000000"
CLOUDFLARE_UP_URL = "https://speed.cloudflare.com/__up"
SPEEDTEST_STREAMS = 4
UPLOAD_CHUNK_BYTES = 4_000_000


async def run_dns_benchmark(adguard_host: str = "") -> list[DnsBenchmarkResult]:
    """Benchmark median UDP :53 latency across local AdGuard and major public resolvers."""
    targets = [
        ("AdGuard (Local)", adguard_host),
        ("Google DNS", "8.8.8.8"),
        ("Cloudflare", "1.1.1.1"),
        ("Quad9", "9.9.9.9"),
    ]
    results: list[DnsBenchmarkResult] = []
    for label, host in targets:
        if not host:
            continue
        rtts: list[float] = []
        attempts = 3
        for _ in range(attempts):
            ok, rtt = await probe_dns_udp(host, port=53, timeout_sec=1.5)
            if ok and rtt is not None:
                rtts.append(rtt)
        results.append(
            DnsBenchmarkResult(
                label=label,
                host=host,
                median_ms=round(median(rtts), 2) if rtts else None,
                success_pct=round((len(rtts) / attempts) * 100.0, 1),
            )
        )
    return results


async def _ping_df(host: str, payload_bytes: int) -> bool:
    """Send a single Do-Not-Fragment ICMP packet of given payload size."""
    if not is_valid_ping_host(host):
        return False
    is_mac = platform.system() == "Darwin"
    cmd = (
        ["ping", "-D", "-c", "1", "-W", "1000", "-s", str(payload_bytes), host]
        if is_mac
        else ["ping", "-M", "do", "-c", "1", "-W", "1", "-s", str(payload_bytes), host]
    )
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(proc.communicate(), timeout=2.0)
        return proc.returncode == 0
    except TimeoutError:
        if proc is not None:
            proc.kill()
            await proc.wait()
        return False
    except OSError:
        return False


async def probe_path_mtu(target: str = "1.1.1.1") -> MtuResult:
    """Determine maximum unfragmented Path MTU (payload + 28B IP/ICMP header)."""
    candidates = [1472, 1464, 1452, 1420, 1372]
    for payload in candidates:
        if await _ping_df(target, payload):
            mtu = payload + 28
            pppoe = mtu == 1492
            detail = (
                "1492 bytes (standard PPPoE fiber MTU: 1500 minus 8-byte PPPoE header)."
                if pppoe
                else f"{mtu} bytes unfragmented path MTU to {target}."
            )
            return MtuResult(target=target, optimal_mtu=mtu, pppoe_detected=pppoe, detail=detail)
    return MtuResult(target=target, optimal_mtu=None, pppoe_detected=False, detail="Could not determine Path MTU.")


async def run_bufferbloat_test(probe_target: str = "1.1.1.1") -> BufferbloatResult:
    """Measure idle RTT vs loaded RTT during a bounded Cloudflare download/upload burst."""
    idle_rtts: list[float] = []
    for _ in range(5):
        ok, rtt = await probe_icmp(probe_target, timeout_sec=1.0)
        if ok and rtt is not None:
            idle_rtts.append(rtt)
        await asyncio.sleep(0.15)
    idle_med = round(median(idle_rtts), 2) if idle_rtts else None

    loaded_rtts: list[float] = []
    stop_probing = asyncio.Event()

    async def probe_under_load() -> None:
        while not stop_probing.is_set():
            ok, rtt = await probe_icmp(probe_target, timeout_sec=1.0)
            if ok and rtt is not None:
                loaded_rtts.append(rtt)
            await asyncio.sleep(0.2)

    down_mbps: float | None = None
    up_mbps: float | None = None
    probe_task = asyncio.create_task(probe_under_load())
    try:
        limits = httpx.Limits(max_connections=8, max_keepalive_connections=8)
        async with httpx.AsyncClient(timeout=20.0, limits=limits) as client:
            # Warm up TLS/TCP keep-alive pool so handshake is excluded from throughput.
            await asyncio.gather(
                *(client.get(CLOUDFLARE_WARMUP_URL) for _ in range(SPEEDTEST_STREAMS)),
                return_exceptions=True,
            )

            async def _fetch_stream() -> int:
                total = 0
                async with client.stream("GET", CLOUDFLARE_DOWN_URL) as resp:
                    if resp.status_code != 200:
                        return 0
                    async for chunk in resp.aiter_bytes(65536):
                        total += len(chunk)
                return total

            t0 = time.perf_counter()
            down_bytes_list = await asyncio.gather(
                *(_fetch_stream() for _ in range(SPEEDTEST_STREAMS)),
                return_exceptions=True,
            )
            dt_down = max(0.05, time.perf_counter() - t0)
            down_total = sum(b for b in down_bytes_list if isinstance(b, int))
            if down_total > 0:
                down_mbps = round((down_total * 8) / (dt_down * 1_000_000), 1)

            payload = b"0" * UPLOAD_CHUNK_BYTES

            async def _push_stream() -> int:
                resp = await client.post(CLOUDFLARE_UP_URL, content=payload)
                return len(payload) if 200 <= resp.status_code < 300 else 0

            t1 = time.perf_counter()
            up_bytes_list = await asyncio.gather(
                *(_push_stream() for _ in range(SPEEDTEST_STREAMS)),
                return_exceptions=True,
            )
            dt_up = max(0.05, time.perf_counter() - t1)
            up_total = sum(b for b in up_bytes_list if isinstance(b, int))
            if up_total > 0:
                up_mbps = round((up_total * 8) / (dt_up * 1_000_000), 1)
    except Exception as exc:
        logger.warning("Bufferbloat throughput burst partial/failed: %s", exc)
    finally:
        stop_probing.set()
        await asyncio.gather(probe_task, return_exceptions=True)

    loaded_med = round(median(loaded_rtts), 2) if loaded_rtts else idle_med
    grade, delta = grade_bufferbloat(idle_med, loaded_med)
    return BufferbloatResult(
        grade=grade,
        idle_rtt_ms=idle_med,
        loaded_rtt_ms=loaded_med,
        delta_ms=delta,
        download_mbps=down_mbps,
        upload_mbps=up_mbps,
    )


def detect_wifi_interface(configured_iface: str = "") -> str | None:
    """Return configured or auto-detected Linux wireless interface name, or None."""
    if configured_iface.strip():
        return configured_iface.strip()
    sys_net = Path("/sys/class/net")
    if not sys_net.is_dir():
        return None
    for entry in sorted(sys_net.iterdir()):
        if (entry / "wireless").is_dir():
            return entry.name
    return None


async def _fetch_remote_wifi_scan(scan_url: str, scan_token: str) -> tuple[str, str] | None:
    """Call optional on-demand host Wi-Fi scan helper (e.g. Proxmox host wlp4s0)."""
    if not is_safe_outbound_url(scan_url):
        logger.warning("Blocked unsafe remote Wi-Fi scan URL: %s", scan_url)
        return None
    headers = {"Authorization": f"Bearer {scan_token}"} if scan_token else {}
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.get(scan_url, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                raw = str(data.get("raw", ""))[:512 * 1024]
                iface = str(data.get("interface", "remote-wifi"))
                if raw.strip():
                    return iface, raw
    except Exception as exc:
        logger.warning("Remote Wi-Fi scan helper at %s failed: %s", scan_url, exc)
    return None


async def run_wifi_analysis(
    configured_iface: str = "",
    syslog_messages: list[str] | None = None,
    steer_events_24h: int = 0,
    wifi_scan_url: str = "",
    wifi_scan_token: str = "",
) -> WifiAnalysisResult:
    """Use local Wi-Fi chip or remote host helper when available; otherwise fall back to router syslogs."""
    iface = detect_wifi_interface(configured_iface)
    iw_bin = shutil.which("iw")
    if iface and not is_valid_wifi_interface(iface):
        logger.warning("Rejected invalid Wi-Fi interface name: %r", iface)
        iface = None
    if iface and iw_bin:
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                iw_bin,
                "dev",
                iface,
                "scan",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _stderr = await asyncio.wait_for(proc.communicate(), timeout=8.0)
            if proc.returncode == 0 and stdout:
                return analyze_wifi_rf_scan(
                    interface=iface,
                    raw_iw_output=stdout.decode("utf-8", errors="ignore"),
                    steer_events_24h=steer_events_24h,
                )
        except TimeoutError:
            if proc is not None:
                proc.kill()
                await proc.wait()
            logger.warning("Wi-Fi RF scan on %s timed out, falling back", iface)
        except OSError as exc:
            logger.warning("Wi-Fi RF scan on %s failed, falling back: %s", iface, exc)

    if wifi_scan_url.strip():
        remote = await _fetch_remote_wifi_scan(wifi_scan_url.strip(), wifi_scan_token.strip())
        if remote is not None:
            r_iface, r_raw = remote
            return analyze_wifi_rf_scan(
                interface=r_iface,
                raw_iw_output=r_raw,
                steer_events_24h=steer_events_24h,
            )

    return analyze_wifi_syslogs(syslog_messages or [], steer_events_24h=steer_events_24h)


async def execute_optimization_suite(
    adguard_host: str = "",
    wifi_steer_events_24h: int = 0,
    wifi_interface: str = "",
    wifi_syslog_messages: list[str] | None = None,
    wifi_scan_url: str = "",
    wifi_scan_token: str = "",
    wifi_steer_events_60m: int | None = None,
    adguard_upstream_mode: str = "",
) -> OptimizationReport:
    """Run DNS benchmark, Path MTU probe, Wi-Fi channel analysis, and Bufferbloat/Speedtest."""
    dns_results = await run_dns_benchmark(adguard_host=adguard_host)
    mtu_result = await probe_path_mtu(target="1.1.1.1")
    wifi_result = await run_wifi_analysis(
        configured_iface=wifi_interface,
        syslog_messages=wifi_syslog_messages,
        steer_events_24h=wifi_steer_events_24h,
        wifi_scan_url=wifi_scan_url,
        wifi_scan_token=wifi_scan_token,
    )
    bb_result = await run_bufferbloat_test(probe_target="1.1.1.1")
    recs = build_recommendations(
        bb_result,
        dns_results,
        mtu_result,
        wifi_steer_events_24h=wifi_steer_events_24h,
        wifi=wifi_result,
        wifi_steer_events_60m=wifi_steer_events_60m,
        adguard_upstream_mode=adguard_upstream_mode,
    )
    return OptimizationReport(
        ts=datetime.now(UTC),
        bufferbloat=bb_result,
        dns_benchmarks=dns_results,
        mtu=mtu_result,
        wifi=wifi_result,
        recommendations=recs,
    )

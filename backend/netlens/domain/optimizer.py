"""Pure domain models and grading/recommendation logic for Network Optimization."""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

BufferbloatGrade = Literal["A+", "A", "B", "C", "D", "F", "N/A"]
WifiBand = Literal["2.4GHz", "5GHz"]
WifiSource = Literal["rf_scan", "syslog_fallback"]


class DnsBenchmarkResult(BaseModel):
    label: str
    host: str
    median_ms: float | None = None
    success_pct: float = 0.0


class BufferbloatResult(BaseModel):
    grade: BufferbloatGrade
    idle_rtt_ms: float | None = None
    loaded_rtt_ms: float | None = None
    delta_ms: float = 0.0
    download_mbps: float | None = None
    upload_mbps: float | None = None


class MtuResult(BaseModel):
    target: str
    optimal_mtu: int | None = None
    pppoe_detected: bool = False
    detail: str = ""


class WifiChannelUsage(BaseModel):
    channel: int
    band: WifiBand
    ap_count: int = 0
    strongest_dbm: int | None = None


class WifiAnalysisResult(BaseModel):
    source: WifiSource
    interface: str | None = None
    scanned_aps: int = 0
    channels_24g: list[WifiChannelUsage] = Field(default_factory=list)
    channels_5g: list[WifiChannelUsage] = Field(default_factory=list)
    recommended_24g_channel: int = 1
    recommended_24g_width_mhz: int = 20
    recommended_5g_channel: int = 36
    recommended_5g_width_mhz: int = 80
    observed_channels: list[str] = Field(default_factory=list)
    steer_events_24h: int = 0
    auth_retry_events_24h: int = 0
    detail: str = ""


class OptimizationRecommendation(BaseModel):
    id: str
    priority: Literal["high", "medium", "info"]
    category: str
    title: str
    detail: str
    action: str


class OptimizationReport(BaseModel):
    id: int | None = None
    ts: datetime
    bufferbloat: BufferbloatResult
    dns_benchmarks: list[DnsBenchmarkResult] = Field(default_factory=list)
    mtu: MtuResult
    wifi: WifiAnalysisResult | None = None
    recommendations: list[OptimizationRecommendation] = Field(default_factory=list)


def grade_bufferbloat(idle_ms: float | None, loaded_ms: float | None) -> tuple[BufferbloatGrade, float]:
    """Grade latency increase under load (Waveform-style scale)."""
    if (
        idle_ms is None
        or loaded_ms is None
        or not math.isfinite(idle_ms)
        or not math.isfinite(loaded_ms)
    ):
        return "N/A", 0.0
    delta = round(max(0.0, loaded_ms - idle_ms), 2)
    if delta < 5.0:
        return "A+", delta
    if delta < 15.0:
        return "A", delta
    if delta < 30.0:
        return "B", delta
    if delta < 60.0:
        return "C", delta
    if delta < 120.0:
        return "D", delta
    return "F", delta


NON_OVERLAPPING_24G = (1, 6, 11)
NON_DFS_5G = (36, 40, 44, 48, 149, 153, 157, 161)
_RE_FREQ = re.compile(r"freq:\s*(\d+(?:\.\d+)?)")
_RE_SIGNAL = re.compile(r"signal:\s*(-?\d+(?:\.\d+)?)\s*dBm")
_RE_SYSLOG_CH = re.compile(r"\bCH(\d{1,3})\b")
_RE_SYSLOG_HE = re.compile(r"\bNSS_(HE\d+):\s*([1-9]\d*)")


def freq_to_channel(freq_mhz: int) -> tuple[int | None, WifiBand | None]:
    """Map center frequency (MHz) to IEEE 802.11 channel number and band."""
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5, "2.4GHz"
    if freq_mhz == 2484:
        return 14, "2.4GHz"
    if 5180 <= freq_mhz <= 5825:
        return (freq_mhz - 5000) // 5, "5GHz"
    return None, None


def parse_iw_scan_output(output: str) -> list[tuple[int, WifiBand, int | None]]:
    """Parse `iw dev <iface> scan` output into (channel, band, signal_dbm) entries."""
    aps: list[tuple[int, WifiBand, int | None]] = []
    cur_ch: int | None = None
    cur_band: WifiBand | None = None
    cur_sig: int | None = None

    def flush() -> None:
        if cur_ch is not None and cur_band is not None:
            aps.append((cur_ch, cur_band, cur_sig))

    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("BSS "):
            flush()
            cur_ch, cur_band, cur_sig = None, None, None
            continue
        m_freq = _RE_FREQ.search(line)
        if m_freq:
            cur_ch, cur_band = freq_to_channel(int(float(m_freq.group(1))))
        m_sig = _RE_SIGNAL.search(line)
        if m_sig:
            cur_sig = int(float(m_sig.group(1)))
    flush()
    return aps


def _score_channel(candidate: int, aps: list[tuple[int, WifiBand, int | None]], overlap_radius: int) -> float:
    score = 0.0
    for ch, _band, sig in aps:
        dist = abs(ch - candidate)
        if dist <= overlap_radius:
            weight = 1.0 - (dist / (overlap_radius + 1))
            sig_factor = max(0.2, min(2.0, ((sig or -75) + 100) / 35.0))
            score += weight * sig_factor
    return score


def _summarize_band(aps: list[tuple[int, WifiBand, int | None]], band: WifiBand) -> list[WifiChannelUsage]:
    by_ch: dict[int, list[int | None]] = {}
    for ch, b, sig in aps:
        if b == band:
            by_ch.setdefault(ch, []).append(sig)
    out: list[WifiChannelUsage] = []
    for ch in sorted(by_ch):
        sigs = [s for s in by_ch[ch] if s is not None]
        out.append(WifiChannelUsage(channel=ch, band=band, ap_count=len(by_ch[ch]), strongest_dbm=max(sigs) if sigs else None))
    return out


def analyze_wifi_rf_scan(interface: str, raw_iw_output: str, steer_events_24h: int = 0) -> WifiAnalysisResult:
    """Compute least congested 2.4 GHz / 5 GHz channels from local Wi-Fi RF scan."""
    aps = parse_iw_scan_output(raw_iw_output)
    aps_24 = [a for a in aps if a[1] == "2.4GHz"]
    aps_5 = [a for a in aps if a[1] == "5GHz"]
    best_24 = min(NON_OVERLAPPING_24G, key=lambda c: _score_channel(c, aps_24, overlap_radius=2))
    best_5 = min(NON_DFS_5G, key=lambda c: _score_channel(c, aps_5, overlap_radius=0))
    return WifiAnalysisResult(
        source="rf_scan",
        interface=interface,
        scanned_aps=len(aps),
        channels_24g=_summarize_band(aps, "2.4GHz"),
        channels_5g=_summarize_band(aps, "5GHz"),
        recommended_24g_channel=best_24,
        recommended_24g_width_mhz=20,
        recommended_5g_channel=best_5,
        recommended_5g_width_mhz=80,
        steer_events_24h=steer_events_24h,
        detail=f"Scanned {len(aps)} nearby APs on {interface} ({len(aps_24)} on 2.4 GHz, {len(aps_5)} on 5 GHz).",
    )


def analyze_wifi_syslogs(messages: list[str], steer_events_24h: int = 0) -> WifiAnalysisResult:
    """Derive Wi-Fi channel/width & auth-storm insights from router syslogs when no Wi-Fi radio is present."""
    observed: set[str] = set()
    auth_retries = 0
    for msg in messages:
        for ch_str in _RE_SYSLOG_CH.findall(msg):
            ch = int(ch_str)
            band = "5GHz" if ch >= 36 else "2.4GHz"
            observed.add(f"{band} CH{ch}")
        for he_width, _nss in _RE_SYSLOG_HE.findall(msg):
            observed.add(he_width)
        if "ap_peer_auth_req_at_idle_action" in msg or "Rcv AUTH" in msg:
            auth_retries += 1
    obs_sorted = sorted(observed)
    detail = "No local Wi-Fi radio detected on this host; using router syslog telemetry."
    if obs_sorted:
        detail += f" Observed: {', '.join(obs_sorted)}."
    return WifiAnalysisResult(
        source="syslog_fallback",
        interface=None,
        scanned_aps=0,
        recommended_24g_channel=1,
        recommended_24g_width_mhz=20,
        recommended_5g_channel=36,
        recommended_5g_width_mhz=80,
        observed_channels=obs_sorted,
        steer_events_24h=steer_events_24h,
        auth_retry_events_24h=auth_retries,
        detail=detail,
    )


def _append_wifi_recommendations(
    recs: list[OptimizationRecommendation],
    wifi: WifiAnalysisResult | None,
    wifi_steer_events_24h: int,
    wifi_steer_events_60m: int | None = None,
) -> None:
    if wifi is not None and wifi.source == "rf_scan":
        recs.append(
            OptimizationRecommendation(
                id="wifi-rf-channels",
                priority="info",
                category="Wi-Fi",
                title=f"Optimal Wi-Fi channels via {wifi.interface}: 2.4 GHz Ch {wifi.recommended_24g_channel} (20 MHz) · 5 GHz Ch {wifi.recommended_5g_channel} (80 MHz)",
                detail=wifi.detail,
                action=f"Pin 2.4 GHz to Ch {wifi.recommended_24g_channel} @ 20 MHz and 5 GHz to non-DFS Ch {wifi.recommended_5g_channel} @ 80 MHz.",
            )
        )
    elif wifi is not None:
        if wifi.auth_retry_events_24h >= 50:
            recs.append(
                OptimizationRecommendation(
                    id="wifi-auth-storm",
                    priority="medium",
                    category="Wi-Fi",
                    title=f"High 2.4 GHz Wi-Fi auth retries ({wifi.auth_retry_events_24h} events / 24h)",
                    detail="Router syslogs show repeated client AUTH retries, typical of 20/40 MHz interference or 802.11r Fast Roaming incompatibility with IoT devices.",
                    action="Set 2.4 GHz bandwidth to 20 MHz, pin channel to 1/6/11, and disable Fast Roaming (802.11r) & WPS.",
                )
            )
        recs.append(
            OptimizationRecommendation(
                id="wifi-channel-baseline",
                priority="info",
                category="Wi-Fi",
                title="Wi-Fi baseline: 2.4 GHz @ 20 MHz (Ch 1/6/11) · 5 GHz @ 80 MHz (non-DFS)",
                detail=wifi.detail,
                action="Pin fixed channels instead of Auto-scan; run NetLens on a host with a Wi-Fi radio to unlock live RF congestion scanning.",
            )
        )

    if wifi_steer_events_60m is not None and wifi_steer_events_60m < 20 and wifi_steer_events_24h >= 500:
        recs.append(
            OptimizationRecommendation(
                id="wifi-steering-resolved",
                priority="info",
                category="Wi-Fi",
                title=f"Band-steering chatter resolved ({wifi_steer_events_60m} events / 60m)",
                detail=f"Historical 24h count ({wifi_steer_events_24h:,}) is decaying; last 60 minutes are clean.",
                action="No further band-steering changes needed.",
            )
        )
    elif wifi_steer_events_24h >= 500:
        recs.append(
            OptimizationRecommendation(
                id="wifi-steering-noise",
                priority="medium",
                category="Wi-Fi",
                title=f"High router band-steering chatter ({wifi_steer_events_24h:,} events / 24h)",
                detail="Router mapd is frequently triggering 2.4GHz/5GHz band-steering retries.",
                action="Disable EasyMesh / Band Steering or split 2.4 GHz (IoT) and 5 GHz (laptops/phones) into separate SSIDs.",
            )
        )


def build_recommendations(
    bufferbloat: BufferbloatResult,
    dns_benchmarks: list[DnsBenchmarkResult],
    mtu: MtuResult,
    wifi_steer_events_24h: int = 0,
    wifi: WifiAnalysisResult | None = None,
    wifi_steer_events_60m: int | None = None,
    adguard_upstream_mode: str = "",
) -> list[OptimizationRecommendation]:
    """Generate prioritized, actionable network optimization recommendations."""
    recs: list[OptimizationRecommendation] = []

    if bufferbloat.grade in {"C", "D", "F"}:
        recs.append(
            OptimizationRecommendation(
                id="bufferbloat-sqm",
                priority="high" if bufferbloat.grade in {"D", "F"} else "medium",
                category="QoS / SQM",
                title=f"Bufferbloat Grade {bufferbloat.grade} (+{bufferbloat.delta_ms:.1f} ms under load)",
                detail=f"Latency rose from {bufferbloat.idle_rtt_ms} ms idle to {bufferbloat.loaded_rtt_ms} ms under load.",
                action="Enable SQM / Smart Queue Management (CAKE or fq_codel) on your router when upgrading from the stock ISP box.",
            )
        )
    else:
        recs.append(
            OptimizationRecommendation(
                id="bufferbloat-ok",
                priority="info",
                category="QoS / SQM",
                title=f"Low bufferbloat (Grade {bufferbloat.grade}, +{bufferbloat.delta_ms:.1f} ms)",
                detail="Your fiber line stays responsive under throughput load.",
                action="No SQM tuning required right now.",
            )
        )

    valid_dns = [
        d
        for d in dns_benchmarks
        if d.median_ms is not None
        and d.success_pct > 0
        and "adguard" not in d.label.lower()
        and not d.host.startswith(("192.168.", "10.", "127."))
    ]
    if len(valid_dns) >= 2:
        ranked = sorted(valid_dns, key=lambda d: d.median_ms or 9999.0)
        fastest, slowest = ranked[0], ranked[-1]
        if slowest.median_ms and fastest.median_ms and slowest.median_ms > fastest.median_ms * 2.5 and slowest.median_ms > 25.0:
            if adguard_upstream_mode in {"parallel", "fastest_addr"}:
                saved_ms = max(0.0, slowest.median_ms - fastest.median_ms)
                recs.append(
                    OptimizationRecommendation(
                        id="dns-upstream-optimized",
                        priority="info",
                        category="DNS",
                        title=f"Parallel DNS shield saving ~{saved_ms:.0f} ms ({adguard_upstream_mode} mode)",
                        detail=f"AdGuard Home ({adguard_upstream_mode}) resolves via {fastest.label} ({fastest.median_ms:.1f} ms) instead of stalling on {slowest.label} ({slowest.median_ms:.1f} ms).",
                        action="No further DNS upstream tuning needed.",
                    )
                )
            else:
                recs.append(
                    OptimizationRecommendation(
                        id="dns-upstream-order",
                        priority="medium",
                        category="DNS",
                        title=f"{fastest.label} ({fastest.median_ms:.1f} ms) is much faster than {slowest.label} ({slowest.median_ms:.1f} ms)",
                        detail="Live DNS benchmark shows significant latency spread across external upstreams.",
                        action=f"Prioritize {fastest.label} ({fastest.host}) in AdGuard Home upstream_dns or enable parallel upstream mode.",
                    )
                )

    if mtu.optimal_mtu is not None and mtu.optimal_mtu < 1500:
        recs.append(
            OptimizationRecommendation(
                id="mtu-pppoe",
                priority="info",
                category="MTU",
                title=f"Path MTU is {mtu.optimal_mtu} bytes (PPPoE overhead detected)",
                detail=mtu.detail or f"Maximum unfragmented MTU to {mtu.target} is {mtu.optimal_mtu} bytes.",
                action=f"When configuring a custom router for PPPoE, set WAN MTU to {mtu.optimal_mtu} (and TCP MSS clamping) to prevent fragmentation.",
            )
        )

    _append_wifi_recommendations(recs, wifi, wifi_steer_events_24h, wifi_steer_events_60m=wifi_steer_events_60m)
    return recs

"""Async LAN device discovery via ARP / neighbor table, OUI lookup, and port fingerprinting."""

from __future__ import annotations

import asyncio
import logging
import re
import socket
from datetime import datetime, UTC

from netlens.storage.repository import NetLensRepository

logger = logging.getLogger(__name__)

OUI_PREFIXES: dict[str, str] = {
    "bc:24:11": "Proxmox VE",
    "c8:ff:bf": "Intel / MiniPC",
    "08:4f:66": "Skyworth (Router)",
    "a8:ce:e7": "FiberHome (Router)",
    "18:3e:ef": "Apple",
    "18:58:80": "TP-Link",
    "a8:42:a1": "TP-Link",
    "ac:5a:f0": "LG Electronics",
    "38:ba:f8": "Intel Corporate",
    "b0:e4:d5": "Google, Inc.",
    "e8:a0:cd": "Nintendo Co.,Ltd",
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "00:11:32": "Synology",
    "74:ac:b9": "Ubiquiti",
    "f0:9f:c2": "Ubiquiti",
    "3c:22:fb": "Apple",
    "ac:de:48": "Apple",
    "00:0c:29": "VMware",
    "52:54:00": "QEMU / KVM",
}

FINGERPRINT_PORTS = (22, 80, 443, 8006, 8008, 8009, 8080, 62078)

IP_NEIGH_RE = re.compile(
    r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)",
    re.MULTILINE,
)
ARP_SCAN_RE = re.compile(
    r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s*(.*)$",
    re.MULTILINE,
)


def lookup_oui_vendor(mac: str) -> str:
    """Resolve vendor name from MAC OUI prefix."""
    norm = mac.lower().strip()
    if len(norm) >= 8:
        prefix = norm[:8]
        if prefix in OUI_PREFIXES:
            return OUI_PREFIXES[prefix]
        try:
            first_octet = int(norm[:2], 16)
            if first_octet & 0x02:
                return "Private / Randomized MAC"
        except ValueError:
            pass
    return "Unknown"


def classify_device(ip: str, vendor: str, open_ports: list[int]) -> str:
    """Infer a concise human-readable device type from IP, vendor, and open ports."""
    ports = set(open_ports)
    v = vendor.lower()
    if 8006 in ports:
        return "Proxmox Host"
    if "proxmox" in v:
        return "Proxmox LXC"
    if ip.endswith(".1") or "skyworth" in v:
        return "Router / Gateway"
    if 62078 in ports:
        return "iPhone / iOS"
    if 8008 in ports or 8009 in ports:
        return "Chromecast / Cast TV"
    if "nintendo" in v:
        return "Nintendo Console"
    if "lg electronics" in v:
        return "LG Smart TV"
    if "tp-link" in v:
        return "TP-Link Smart / Net"
    if "apple" in v:
        return "Apple Device"
    if "intel" in v:
        return "PC / Laptop"
    if "google" in v:
        return "Google Device"
    if 22 in ports:
        return "Linux / SSH Host"
    if 443 in ports or 80 in ports:
        return "Web / IoT Device"
    return "LAN Client"


DOMAIN_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("lgthinq.com", "LG ThinQ Appliance"),
    ("lgtvsdp.com", "LG Smart TV"),
    ("roborock.com", "Roborock Vacuum"),
    ("tuya", "Tuya Smart IoT"),
    ("tplinkcloud.com", "TP-Link / Tapo IoT"),
    ("nintendo.net", "Nintendo Console"),
    ("samsungcloud.com", "Samsung Smart Device"),
    ("mi.com", "Xiaomi / Smart IoT"),
)


def classify_from_domains(domains: list[str]) -> str | None:
    """Infer IoT/device category from recent queried DNS domains."""
    joined = " ".join(d.lower() for d in domains)
    for needle, label in DOMAIN_SIGNATURES:
        if needle in joined:
            return label
    return None


def parse_arp_scan_output(output: str) -> list[tuple[str, str, str]]:
    """Parse arp-scan output into (ip, mac, vendor) tuples."""
    found: list[tuple[str, str, str]] = []
    for match in ARP_SCAN_RE.finditer(output):
        ip, mac, raw_vendor = match.group(1), match.group(2).lower(), match.group(3).strip()
        vendor = raw_vendor if raw_vendor and "(Unknown" not in raw_vendor else lookup_oui_vendor(mac)
        found.append((ip, mac, vendor))
    return found


def parse_ip_neigh_output(output: str) -> list[tuple[str, str, str]]:
    """Parse `ip neigh show` output into (ip, mac, vendor) tuples."""
    found: list[tuple[str, str, str]] = []
    for match in IP_NEIGH_RE.finditer(output):
        ip, mac, state = match.group(1), match.group(2).lower(), match.group(3).upper()
        if state in {"FAILED", "INCOMPLETE"}:
            continue
        found.append((ip, mac, lookup_oui_vendor(mac)))
    return found


async def _run_cmd(cmd: list[str], timeout_sec: float = 15.0) -> str | None:
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
        if proc.returncode != 0:
            return None
        return stdout.decode("utf-8", errors="ignore")
    except TimeoutError:
        if proc is not None:
            proc.kill()
            await proc.wait()
        return None
    except OSError:
        return None


async def _reverse_dns(ip: str) -> str | None:
    loop = asyncio.get_running_loop()
    try:
        name, _, _ = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout=0.5)
        return name
    except Exception:
        return None


async def _check_port(ip: str, port: int, timeout_sec: float = 0.2) -> int | None:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout_sec)
        writer.close()
        await writer.wait_closed()
        return port
    except (TimeoutError, OSError):
        return None


async def probe_common_ports(ip: str) -> list[int]:
    """Quickly probe a small allowlist of fingerprinting ports concurrently."""
    results = await asyncio.gather(*(_check_port(ip, p) for p in FINGERPRINT_PORTS))
    return [p for p in results if p is not None]


class LanScannerWorker:
    """Periodic async worker discovering and fingerprinting LAN devices."""

    def __init__(self, repo: NetLensRepository, interval_sec: float = 60.0) -> None:
        self.repo = repo
        self.interval_sec = interval_sec
        self._stop = asyncio.Event()

    async def scan_once(self) -> int:
        now = datetime.now(UTC)
        discovered: dict[str, tuple[str, str]] = {}

        arp_out = await _run_cmd(["arp-scan", "--localnet", "--retry=1", "--timeout=300"])
        if arp_out:
            for ip, mac, vendor in parse_arp_scan_output(arp_out):
                discovered[mac] = (ip, vendor)

        neigh_out = await _run_cmd(["ip", "-4", "neigh", "show"])
        if neigh_out:
            for ip, mac, vendor in parse_ip_neigh_output(neigh_out):
                discovered.setdefault(mac, (ip, vendor))

        if not discovered:
            return 0

        for mac, (ip, vendor) in discovered.items():
            hostname, ports = await asyncio.gather(_reverse_dns(ip), probe_common_ports(ip))
            dev_type = classify_device(ip, vendor, ports)
            await self.repo.upsert_device(
                mac=mac,
                ip=ip,
                hostname=hostname,
                vendor=vendor,
                seen_at=now,
                device_type=dev_type,
                open_ports=ports,
            )
        await self.repo.mark_offline_devices(set(discovered.keys()))
        return len(discovered)

    async def run_forever(self) -> None:
        logger.info("LanScannerWorker started (interval=%.0fs)", self.interval_sec)
        while not self._stop.is_set():
            try:
                count = await self.scan_once()
                logger.info("LAN scan completed: %d active devices", count)
            except Exception:
                logger.exception("Error during LAN scan")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_sec)
            except TimeoutError:
                pass

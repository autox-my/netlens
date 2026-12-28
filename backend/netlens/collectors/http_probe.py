"""HTTP service & app fingerprinting probe (identifies Proxmox, AdGuard, Forgejo, Mill, etc.)."""

from __future__ import annotations

import asyncio
import logging
import re

import httpx

logger = logging.getLogger(__name__)

HTTP_PROBE_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8006, 8080, 8123, 8443, 8888, 9000})
HTTPS_PORTS = frozenset({443, 8006, 8443})

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

GENERIC_TITLES: frozenset[str] = frozenset({
    "login",
    "log in",
    "sign in",
    "signin",
    "index",
    "home",
    "welcome",
    "dashboard",
    "admin",
    "error",
    "redirecting",
    "loading",
})


def is_informative_title(title: str) -> bool:
    """Return True if an HTML <title> carries meaningful service identity rather than generic chrome."""
    cleaned = title.strip()
    if not (2 <= len(cleaned) <= 36):
        return False
    low = cleaned.lower()
    if low in GENERIC_TITLES or low.startswith(("40", "50")):
        return False
    return True

SERVICE_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("proxmox virtual environment", "Proxmox VE"),
    ("pve-manager", "Proxmox VE"),
    ("adguard home", "AdGuard Home"),
    ("forgejo", "Forgejo"),
    ("gitea", "Gitea"),
    ("immich", "Immich"),
    ("nextcloud", "Nextcloud"),
    ("navidrome", "Navidrome"),
    ("netlens", "NetLens"),
    ("home assistant", "Home Assistant"),
    ("grafana", "Grafana"),
    ("portainer", "Portainer"),
    ("gn630v", "Skyworth GN630V"),
    ("skyworth", "Skyworth Router"),
    ("synology", "Synology DSM"),
    ("truenas", "TrueNAS"),
    ("openwrt", "OpenWrt"),
    ("unifi", "UniFi"),
    ("pi-hole", "Pi-hole"),
    ("jellyfin", "Jellyfin"),
    ("plex", "Plex"),
    ("mill", "Mill"),
    ("pulse", "Pulse"),
)


def extract_html_title(html: str) -> str:
    """Extract normalized HTML <title> text if present."""
    match = _TITLE_RE.search(html or "")
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()


def match_http_service(title: str, server_hdr: str, body_snippet: str = "") -> str | None:
    """Match an HTTP response's title, Server header, or body against known service signatures."""
    haystack = f"{title} {server_hdr} {body_snippet[:600]}".lower()
    for needle, label in SERVICE_SIGNATURES:
        if needle in haystack:
            return label
    return None


async def _probe_single_http(client: httpx.AsyncClient, ip: str, port: int) -> str | None:
    scheme = "https" if port in HTTPS_PORTS else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        resp = await client.get(url)
        title = extract_html_title(resp.text)
        server_hdr = resp.headers.get("server", "")
        matched = match_http_service(title, server_hdr, resp.text)
        if matched:
            return matched
        if is_informative_title(title):
            return title
    except Exception:
        return None
    return None


async def probe_http_services(ip: str, open_ports: list[int], timeout_sec: float = 1.5) -> list[str]:
    """Probe open HTTP/HTTPS ports concurrently and return identified application labels."""
    web_ports = sorted(set(open_ports) & HTTP_PROBE_PORTS)
    if not web_ports:
        return []
    services: set[str] = set()
    async with httpx.AsyncClient(verify=False, timeout=timeout_sec, follow_redirects=False) as client:
        results = await asyncio.gather(*(_probe_single_http(client, ip, p) for p in web_ports))
    for item in results:
        if item:
            services.add(item)
    return sorted(services)

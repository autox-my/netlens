"""URL SSRF safety and subprocess argument validation helpers for NetLens collectors."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_SIIT_6TO4_NET = ipaddress.ip_network("2002::/16")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
_IFACE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")


def _extract_embedded_ipv4(addr: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr in _NAT64_NET:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    if addr in _IPV4_COMPAT_NET and int(addr) > 1:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return None


def _is_forbidden_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if *addr* targets link-local/cloud metadata, unspecified, or multicast space."""
    if addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        embedded = _extract_embedded_ipv4(addr)
        if embedded is not None and _is_forbidden_ip(embedded):
            return True
    return False


def is_safe_outbound_url(raw_url: str, *, allow_loopback: bool = True) -> bool:
    """Validate configured outbound HTTP(S) URLs against metadata SSRF and unsafe schemes."""
    url = raw_url.strip()
    if not url:
        return False
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.strip().lower()
    if host in {"metadata.google.internal", "metadata"}:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return bool(_HOSTNAME_RE.match(host))
    if not allow_loopback and addr.is_loopback:
        return False
    return not _is_forbidden_ip(addr)


def is_safe_lan_device_url(raw_url: str) -> bool:
    """Strictly validate untrusted LAN discovery URLs (e.g. UPnP SSDP LOCATION / controlURL).

    Only permits http(s) URLs targeting RFC 1918 private LAN IPv4 addresses (blocks loopback,
    link-local/metadata 169.254.0.0/16, and public internet hosts).
    """
    url = raw_url.strip()
    if not url:
        return False
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    try:
        addr = ipaddress.ip_address(parsed.hostname.strip())
    except ValueError:
        return False
    if addr.version != 4:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    return addr.is_private


def is_valid_ping_host(host: str) -> bool:
    """Return True iff *host* is a safe IPv4/IPv6 address or RFC 1123 hostname (never flag-like)."""
    cleaned = host.strip()
    if not cleaned or cleaned.startswith("-") or len(cleaned) > 253:
        return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return bool(_HOSTNAME_RE.match(cleaned))


def is_valid_wifi_interface(iface: str) -> bool:
    """Return True iff *iface* is a safe Linux network interface name (IFNAMSIZ <= 15, no leading '-')."""
    return bool(_IFACE_RE.match(iface.strip()))

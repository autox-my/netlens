"""Pure domain helpers for DNS leak verification, UPnP audit, CGNAT, randomized MACs, and PII masking."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, UTC

from pydantic import BaseModel, Field

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
KEEP_PUBLIC_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "127.0.0.1"}

_IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_MAC_RE = re.compile(
    r"\b([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})\2"
    r"[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}\b"
)
_IPV6_RE = re.compile(r"(?<![0-9A-Za-z:*])[0-9A-Fa-f]*:[0-9A-Fa-f:]*:[0-9A-Fa-f.]*(?:%\w+)?(?![0-9A-Za-z:*])")
_CISCO_MAC_RE = re.compile(r"\b([0-9A-Fa-f]{4}\.[0-9A-Fa-f]{2})[0-9A-Fa-f]{2}\.[0-9A-Fa-f]{4}\b")
_BEARER_RE = re.compile(r"(\bBearer\s+)([A-Za-z0-9._~+/=-]+)", re.I)
_URL_CREDS_RE = re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)", re.I)
_SSID_SPACE_QUOTED_RE = re.compile(r"(\bE?SSID\s+)([\"'])(.*?)\2", re.I)
_SECRET_KEYS = r"(?:serial|e?ssid|bssid|passphrase|password|passwd|psk|wpa_?key|token|api_?key|client_?secret|secret|auth_?key|cookie)\w*"
_SECRET_QUOTED_RE = re.compile(rf"({_SECRET_KEYS}[\"']?\s*[:=]\s*)([\"'])(.*?)\2", re.I)
_SECRET_PLAIN_RE = re.compile(rf"({_SECRET_KEYS}[\"']?\s*[:=]\s*)(?![\"'*\s])([^,;}}\]<\s\r\n]+)", re.I)

ENCRYPTED_DNS_PROVIDERS = (
    "cloudflare",
    "quad9",
    "google",
    "nextdns",
    "adguard",
    "mullvad",
    "control d",
    "opendns",
    "cisco",
)


class DnsLeakResult(BaseModel):
    resolver_ip: str | None = None
    org: str = "Unknown"
    encrypted_provider: bool = False
    detail: str = ""


class UpnpMapping(BaseModel):
    protocol: str
    external_port: int
    internal_client: str
    internal_port: int
    description: str = ""


class UpnpAuditResult(BaseModel):
    igd_found: bool = False
    router_location: str | None = None
    mappings: list[UpnpMapping] = Field(default_factory=list)
    detail: str = ""


class FirmwareAuditInfo(BaseModel):
    build_date: str | None = None
    age_days: int | None = None
    tr069_active: bool = False
    detail: str = ""


class NetworkPrivacySnapshot(BaseModel):
    dns_leak: DnsLeakResult = Field(default_factory=DnsLeakResult)
    upnp: UpnpAuditResult = Field(default_factory=UpnpAuditResult)
    firmware: FirmwareAuditInfo | None = None
    cgnat_detected: bool = False
    isp_hop_ip: str = ""
    randomized_mac_count: int = 0


_FW_DATE_RE = re.compile(r"\((\d{4})\.(\d{2})\.(\d{2})[- ]")


def parse_router_firmware_syslogs(messages: list[str], now: datetime | None = None) -> FirmwareAuditInfo:
    """Extract passive router firmware build date & TR-069 activity from router syslogs."""
    ref = now or datetime.now(UTC)
    build_date_str: str | None = None
    age_days: int | None = None
    tr069 = False

    for msg in messages:
        if build_date_str is None:
            m = _FW_DATE_RE.search(msg)
            if m:
                try:
                    dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=UTC)
                    build_date_str = dt.strftime("%Y-%m-%d")
                    age_days = max(0, (ref - dt).days)
                except ValueError:
                    pass
        low = msg.lower()
        if "tr069" in low or "tr69" in low or "cwmpinit" in low:
            tr069 = True

    parts: list[str] = []
    if build_date_str:
        parts.append(f"Build {build_date_str} ({age_days}d old)")
    else:
        parts.append("Build date not seen in recent syslog")
    parts.append("TR-069/CWMP ISP remote management active" if tr069 else "no TR-069 activity logged")
    return FirmwareAuditInfo(
        build_date=build_date_str,
        age_days=age_days,
        tr069_active=tr069,
        detail="; ".join(parts) + ".",
    )


def is_randomized_mac(mac: str) -> bool:
    """Return True if the MAC address has the IEEE locally administered bit (0x02) set."""
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return False
    try:
        first_octet = int(parts[0], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02) and not bool(first_octet & 0x01)


def is_cgnat_ip(ip_str: str) -> bool:
    """Return True if ip_str falls inside RFC 6598 Carrier-Grade NAT (100.64.0.0/10)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return addr.version == 4 and addr in CGNAT_NET


def is_known_encrypted_dns_org(org: str) -> bool:
    """Return True if the resolver organization matches a known privacy/DoH DNS provider."""
    low = org.lower()
    return any(p in low for p in ENCRYPTED_DNS_PROVIDERS)


def _mask_ipv4_match(m: re.Match[str]) -> str:
    text = m.group(0)
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return text
    if text in KEEP_PUBLIC_IPS or ip.is_private or ip.is_loopback or ip.is_link_local:
        return text
    if ip in CGNAT_NET or ip.is_global:
        return f"{m.group(1)}.{m.group(2)}.x.x"
    return text


def _mask_ipv6_match(m: re.Match[str]) -> str:
    text = m.group(0)
    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return text
    if ip.version != 6 or ip.is_loopback:
        return text
    return "xxxx:xxxx::xxxx"


def escape_markdown_cell(value: str) -> str:
    """Sanitize untrusted text for safe interpolation into a Markdown table cell."""
    cleaned = re.sub(r"[\r\n]+", " ", value).strip()
    cleaned = cleaned.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    return cleaned


def mask_sensitive_text(text: str) -> str:
    """Redact public IPs, IPv6, MAC suffixes, Bearer/URL creds, and secret/SSID values."""
    out = _URL_CREDS_RE.sub(r"\1****\3", text)
    out = _BEARER_RE.sub(r"\1****", out)
    out = _SSID_SPACE_QUOTED_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}****{m.group(2)}", out)
    out = _SECRET_QUOTED_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}****{m.group(2)}", out)
    out = _SECRET_PLAIN_RE.sub(lambda m: f"{m.group(1)}****", out)
    out = _MAC_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(2)}{m.group(4)}{m.group(2)}**{m.group(2)}**{m.group(2)}**",
        out,
    )
    out = _CISCO_MAC_RE.sub(r"\1**.****", out)
    out = _IPV6_RE.sub(_mask_ipv6_match, out)
    out = _IPV4_RE.sub(_mask_ipv4_match, out)
    return out

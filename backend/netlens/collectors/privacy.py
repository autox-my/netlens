"""Async privacy & firewall probes: DNS egress leak check (whoami.akamai.net) and UPnP IGD audit."""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
import xml.etree.ElementTree as ET
from urllib.parse import urljoin

import httpx

from netlens.collectors.url_safety import is_safe_lan_device_url
from netlens.domain.privacy import (
    DnsLeakResult,
    UpnpAuditResult,
    UpnpMapping,
    is_known_encrypted_dns_org,
)

logger = logging.getLogger(__name__)

_SSDP_ADDR = ("239.255.255.250", 1900)
_SSDP_REQ = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
).encode("ascii")


def _build_dns_a_query(domain: str, txid: int = 0x4E4C) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".") if p) + b"\x00"
    question = labels + struct.pack(">HH", 1, 1)
    return header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet) and packet[offset] != 0:
        if (packet[offset] & 0xC0) == 0xC0:
            return offset + 2
        offset += packet[offset] + 1
    return offset + 1


def _parse_first_a_record(packet: bytes) -> str | None:
    if len(packet) < 12:
        return None
    qdcount, ancount = struct.unpack(">HH", packet[4:8])
    if ancount < 1:
        return None
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
    for _ in range(ancount):
        if offset >= len(packet):
            return None
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            return None
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", packet[offset : offset + 10])
        offset += 10
        if rtype == 1 and rdlen == 4 and offset + 4 <= len(packet):
            return socket.inet_ntoa(packet[offset : offset + 4])
        offset += rdlen
    return None


async def _query_dns_a(host: str, domain: str, timeout_sec: float = 2.0) -> str | None:
    """Send an async UDP :53 A-record query and return the first IPv4 answer."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
            if not fut.done():
                fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not fut.done():
                fut.set_exception(exc)

    transport, _ = await loop.create_datagram_endpoint(_Proto, remote_addr=(host, 53))
    try:
        transport.sendto(_build_dns_a_query(domain))
        data = await asyncio.wait_for(fut, timeout=timeout_sec)
        return _parse_first_a_record(data)
    except Exception:
        return None
    finally:
        transport.close()


def _extract_vcard_fn(data: dict) -> str:
    for ent in data.get("entities", []):
        vcard = ent.get("vcardArray", [])
        if len(vcard) != 2:
            continue
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                fn = str(item[3]).strip()
                if fn:
                    return fn
    return ""


async def _lookup_ip_org(ip: str) -> str:
    """Resolve IP network owner via RDAP (no whois CLI required)."""
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
            resp = await client.get(f"https://rdap.org/ip/{ip}")
            if resp.status_code == 200:
                data = resp.json()
                name = str(data.get("name") or "").strip()
                fn = _extract_vcard_fn(data)
                if fn and name and fn.lower() != name.lower():
                    return f"{fn} ({name})"
                if fn or name:
                    return fn or name
    except Exception as exc:
        logger.debug("RDAP lookup failed for %s: %s", ip, exc)
    return "Unknown"


async def check_dns_leak(adguard_host: str = "") -> DnsLeakResult:
    """Verify which upstream resolver exits to the internet via whoami.akamai.net."""
    target_dns = adguard_host or "1.1.1.1"
    ip = await _query_dns_a(target_dns, "whoami.akamai.net", timeout_sec=2.5)
    if not ip:
        return DnsLeakResult(
            resolver_ip=None,
            org="Unreachable",
            encrypted_provider=False,
            detail=f"Could not resolve whoami.akamai.net via {target_dns}:53.",
        )
    org = await _lookup_ip_org(ip)
    encrypted = is_known_encrypted_dns_org(org)
    detail = (
        f"DNS egresses via {org} ({ip}) — encrypted upstream confirmed."
        if encrypted
        else f"DNS egresses via {org} ({ip}) — verify AdGuard DoH upstreams are active."
    )
    return DnsLeakResult(resolver_ip=ip, org=org, encrypted_provider=encrypted, detail=detail)


async def _discover_igd_location(timeout_sec: float = 2.0) -> str | None:
    """Send SSDP M-SEARCH for UPnP InternetGatewayDevice and return LOCATION URL."""
    loop = asyncio.get_running_loop()
    found: asyncio.Future[str] = loop.create_future()

    class _SsdpProto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
            text = data.decode("utf-8", errors="ignore")
            for line in text.splitlines():
                if line.lower().startswith("location:"):
                    loc = line.split(":", 1)[1].strip()
                    if loc and not found.done():
                        found.set_result(loc)

    transport, _ = await loop.create_datagram_endpoint(_SsdpProto, local_addr=("0.0.0.0", 0))
    try:
        transport.sendto(_SSDP_REQ, _SSDP_ADDR)
        return await asyncio.wait_for(found, timeout=timeout_sec)
    except Exception:
        return None
    finally:
        transport.close()


def _extract_wan_control_url(xml_text: str, base_url: str) -> tuple[str | None, str | None]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None, None
    for elem in root.iter():
        if elem.tag.endswith("service"):
            stype = ""
            ctrl = ""
            for child in elem:
                if child.tag.endswith("serviceType") and child.text:
                    stype = child.text.strip()
                elif child.tag.endswith("controlURL") and child.text:
                    ctrl = child.text.strip()
            if ("WANIPConnection" in stype or "WANPPPConnection" in stype) and ctrl:
                return stype, urljoin(base_url, ctrl)
    return None, None


def _parse_upnp_entry(xml_text: str) -> UpnpMapping | None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    fields: dict[str, str] = {}
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if elem.text is not None:
            fields[tag] = elem.text.strip()
    if "NewExternalPort" not in fields or "NewInternalClient" not in fields:
        return None
    try:
        return UpnpMapping(
            protocol=fields.get("NewProtocol", "TCP"),
            external_port=int(fields["NewExternalPort"]),
            internal_client=fields["NewInternalClient"],
            internal_port=int(fields.get("NewInternalPort", fields["NewExternalPort"])),
            description=fields.get("NewPortMappingDescription", ""),
        )
    except ValueError:
        return None


async def probe_upnp_mappings(timeout_sec: float = 2.0, max_entries: int = 32) -> UpnpAuditResult:
    """Discover router UPnP IGD and enumerate any automatic WAN port mappings."""
    location = await _discover_igd_location(timeout_sec=timeout_sec)
    if not location:
        return UpnpAuditResult(
            igd_found=False,
            router_location=None,
            mappings=[],
            detail="No UPnP IGD service responded on LAN (UPnP disabled or blocked).",
        )
    if not is_safe_lan_device_url(location):
        logger.warning("Blocked unsafe UPnP SSDP LOCATION URL: %s", location)
        return UpnpAuditResult(
            igd_found=False,
            router_location=None,
            mappings=[],
            detail="Ignored untrusted UPnP SSDP LOCATION outside private LAN.",
        )
    mappings: list[UpnpMapping] = []
    try:
        async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
            desc = await client.get(location)
            if desc.status_code != 200:
                return UpnpAuditResult(igd_found=True, router_location=location, detail="IGD found; description XML unreadable.")
            stype, ctrl_url = _extract_wan_control_url(desc.text[:256 * 1024], location)
            if not stype or not ctrl_url or not is_safe_lan_device_url(ctrl_url):
                return UpnpAuditResult(igd_found=True, router_location=location, detail="IGD found; no valid LAN WANIPConnection control URL.")
            for idx in range(max_entries):
                soap = (
                    '<?xml version="1.0"?>'
                    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                    "<s:Body>"
                    f'<u:GetGenericPortMappingEntry xmlns:u="{stype}">'
                    f"<NewPortMappingIndex>{idx}</NewPortMappingIndex>"
                    "</u:GetGenericPortMappingEntry>"
                    "</s:Body></s:Envelope>"
                )
                resp = await client.post(
                    ctrl_url,
                    content=soap.encode("utf-8"),
                    headers={
                        "Content-Type": 'text/xml; charset="utf-8"',
                        "SOAPAction": f'"{stype}#GetGenericPortMappingEntry"',
                    },
                )
                if resp.status_code != 200:
                    break
                entry = _parse_upnp_entry(resp.text)
                if entry is None:
                    break
                mappings.append(entry)
    except Exception as exc:
        logger.debug("UPnP probe error at %s: %s", location, exc)

    detail = (
        f"UPnP active with {len(mappings)} open WAN port mapping(s)."
        if mappings
        else "UPnP IGD responded, with 0 active WAN port mappings."
    )
    return UpnpAuditResult(igd_found=True, router_location=location, mappings=mappings, detail=detail)

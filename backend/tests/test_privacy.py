"""Tests for DNS leak check, UPnP audit, CGNAT, randomized MACs, and PII masking."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from netlens.collectors.privacy import (
    _build_dns_a_query,
    _extract_vcard_fn,
    _extract_wan_control_url,
    _parse_first_a_record,
    _parse_upnp_entry,
    check_dns_leak,
    probe_upnp_mappings,
)
from netlens.config import Settings
from netlens.domain.audit import run_security_audit
from netlens.domain.models import AdGuardSnapshot, DeviceRecord
from netlens.domain.privacy import (
    DnsLeakResult,
    NetworkPrivacySnapshot,
    UpnpAuditResult,
    UpnpMapping,
    is_cgnat_ip,
    is_known_encrypted_dns_org,
    is_randomized_mac,
    mask_sensitive_text,
)
from netlens.main import create_app


def test_privacy_helpers_and_masking() -> None:
    assert is_randomized_mac("f2:9e:79:db:02:09") is True
    assert is_randomized_mac("4e:d2:76:14:4f:70") is True
    assert is_randomized_mac("bc:2b:02:bb:a5:f5") is False
    assert is_randomized_mac("bad-mac") is False
    assert is_randomized_mac("zz:11:22:33:44:55") is False

    assert is_cgnat_ip("100.64.1.1") is True
    assert is_cgnat_ip("93.184.216.34") is False
    assert is_cgnat_ip("not-an-ip") is False

    assert is_known_encrypted_dns_org("Cloudflare, Inc.") is True
    assert is_known_encrypted_dns_org("Telekom Malaysia Berhad") is False

    raw = (
        "Router 192.168.0.1 WAN 93.184.216.34 DNS 1.1.1.1 IPv6 2001:db8::1 "
        "MAC bc:2b:02:bb:a5:f5 ssid=mywifi password=\"secret123\""
    )
    masked = mask_sensitive_text(raw)
    assert "192.168.0.1" in masked
    assert "1.1.1.1" in masked
    assert "93.184.x.x" in masked
    assert "xxxx:xxxx::xxxx" in masked
    assert "bc:2b:02:**:**:**" in masked
    assert "ssid=****" in masked
    assert 'password="****"' in masked
    assert "mywifi" not in masked
    assert "secret123" not in masked


def test_privacy_protocol_parsers() -> None:
    query = _build_dns_a_query("whoami.akamai.net", txid=0x1234)
    assert query[:2] == b"\x12\x34"
    # Craft valid DNS response with 1 compressed answer pointing to 172.68.10.1
    resp = (
        query[:2]
        + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        + query[12:]
        + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
        + bytes([172, 68, 10, 1])
    )
    assert _parse_first_a_record(resp) == "172.68.10.1"
    assert _parse_first_a_record(b"short") is None

    rdap = {"entities": [{"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Cloudflare, Inc."]]]}]}
    assert _extract_vcard_fn(rdap) == "Cloudflare, Inc."

    igd_xml = """<root><device><serviceList><service>
      <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
      <controlURL>/ctl/IPConn</controlURL>
    </service></serviceList></device></root>"""
    stype, ctrl = _extract_wan_control_url(igd_xml, "http://192.168.0.1:49152/desc.xml")
    assert stype == "urn:schemas-upnp-org:service:WANIPConnection:1"
    assert ctrl == "http://192.168.0.1:49152/ctl/IPConn"

    soap_xml = """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
      <u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
        <NewExternalPort>32400</NewExternalPort>
        <NewProtocol>TCP</NewProtocol>
        <NewInternalPort>32400</NewInternalPort>
        <NewInternalClient>192.168.0.50</NewInternalClient>
        <NewPortMappingDescription>Plex</NewPortMappingDescription>
      </u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"""
    mapping = _parse_upnp_entry(soap_xml)
    assert mapping is not None and mapping.external_port == 32400 and mapping.description == "Plex"
    assert _parse_upnp_entry("<invalid") is None


@pytest.mark.asyncio
async def test_privacy_collectors_and_rest_integration(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_query_dns(host: str, domain: str, timeout_sec: float = 2.0) -> str:
        return "172.68.10.1"

    async def fake_rdap(ip: str) -> str:
        return "Cloudflare, Inc."

    monkeypatch.setattr("netlens.collectors.privacy._query_dns_a", fake_query_dns)
    monkeypatch.setattr("netlens.collectors.privacy._lookup_ip_org", fake_rdap)
    leak = await check_dns_leak("192.168.0.109")
    assert leak.encrypted_provider is True
    assert leak.resolver_ip == "172.68.10.1"

    async def fake_no_igd(timeout_sec: float = 2.0):
        return None

    monkeypatch.setattr("netlens.collectors.privacy._discover_igd_location", fake_no_igd)
    upnp = await probe_upnp_mappings()
    assert upnp.igd_found is False

    cfg = Settings(db_path=":memory:", enable_collectors=False, isp_hop_ip="93.184.216.34")
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        now = datetime.now(timezone.utc)
        await app.state.repo.upsert_device(
            mac="f2:9e:79:db:02:09",
            ip="192.168.0.180",
            hostname="phone",
            vendor="Unknown",
            seen_at=now,
        )
        # Enable mocked live privacy path through TelemetryService.get_security_audit()
        app.state.service.enable_privacy_probes = True
        monkeypatch.setattr("netlens.services.telemetry.check_dns_leak", check_dns_leak)
        monkeypatch.setattr("netlens.services.telemetry.probe_upnp_mappings", probe_upnp_mappings)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_dev = await client.get("/api/devices")
            assert r_dev.status_code == 200
            assert r_dev.json()[0]["randomized_mac"] is True

            r_md = await client.get("/api/security/audit/markdown?mask=true")
            assert r_md.status_code == 200
            assert "93.184.216.34" not in r_md.text
            assert "dns-egress-privacy" in r_md.text or "Cloudflare" in r_md.text


def test_audit_with_privacy_pass_and_warn() -> None:
    now = datetime.now(timezone.utc)
    devs = [
        DeviceRecord(
            mac="bc:2b:02:bb:a5:f5",
            ip="192.168.0.42",
            vendor="Realtek",
            device_type="Server",
            trusted=True,
            is_online=True,
            first_seen=now,
            last_seen=now,
        ),
        DeviceRecord(
            mac="f2:9e:79:db:02:09",
            ip="192.168.0.180",
            vendor="Unknown",
            device_type="Phone",
            trusted=True,
            is_online=True,
            first_seen=now,
            last_seen=now,
        ),
    ]
    assert devs[0].randomized_mac is False
    assert devs[1].randomized_mac is True

    adg = AdGuardSnapshot(available=True, dns_reachable=True, queries_24h=100, blocked_pct=10.0)
    clean_privacy = NetworkPrivacySnapshot(
        dns_leak=DnsLeakResult(resolver_ip="172.68.10.1", org="Cloudflare, Inc.", encrypted_provider=True, detail="DoH OK"),
        upnp=UpnpAuditResult(igd_found=False, mappings=[], detail="No UPnP"),
        cgnat_detected=False,
        isp_hop_ip="93.184.216.34",
        randomized_mac_count=1,
    )
    rep_clean = run_security_audit(devs, [], adg, syslog_count_24h=10, webhook_configured=True, privacy=clean_privacy)
    assert rep_clean.grade == "A"
    assert {c.id: c.status for c in rep_clean.checks}["dns-egress-privacy"] == "pass"

    dirty_privacy = NetworkPrivacySnapshot(
        dns_leak=DnsLeakResult(resolver_ip="202.188.1.5", org="Telekom Malaysia", encrypted_provider=False, detail="ISP DNS"),
        upnp=UpnpAuditResult(
            igd_found=True,
            mappings=[UpnpMapping(protocol="TCP", external_port=32400, internal_client="192.168.0.50", internal_port=32400)],
            detail="1 UPnP mapping",
        ),
        cgnat_detected=True,
        isp_hop_ip="100.64.5.1",
        randomized_mac_count=1,
    )
    rep_warn = run_security_audit(devs, [], adg, syslog_count_24h=10, webhook_configured=True, privacy=dirty_privacy)
    statuses = {c.id: c.status for c in rep_warn.checks}
    assert statuses["dns-egress-privacy"] == "warn"
    assert statuses["upnp-port-mappings"] == "warn"
    assert statuses["cgnat-status"] == "warn"

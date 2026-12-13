"""Unit tests for LAN device discovery and OUI resolution (REQ-0004)."""

from __future__ import annotations

from datetime import datetime, UTC


from netlens.collectors.scanner import classify_device, classify_from_domains, lookup_oui_vendor, parse_arp_scan_output, parse_ip_neigh_output
from netlens.storage.repository import NetLensRepository


def _is_safe_test_db(db_path: str) -> bool:
    lowered = db_path.lower()
    if lowered == ":memory:":
        return True
    return "_test" in lowered and "production" not in lowered and "/var/lib/netlens" not in lowered


def test_oui_and_parsers() -> None:
    assert lookup_oui_vendor("bc:24:11:b0:9a:ea") == "Proxmox VE"
    assert lookup_oui_vendor("08:4f:66:91:4d:85") == "Skyworth (Router)"
    assert lookup_oui_vendor("f2:9e:79:db:02:09") == "Private / Randomized MAC"
    assert classify_device("192.168.0.42", "Intel / MiniPC", [22, 8006]) == "Proxmox Host"
    assert classify_device("192.168.0.7", "Private / Randomized MAC", [62078]) == "iPhone / iOS"
    assert classify_device("192.168.0.184", "Google, Inc.", [8008, 8009]) == "Chromecast / Cast TV"
    assert classify_device("192.168.0.186", "Nintendo Co.,Ltd", []) == "Nintendo Console"
    assert classify_from_domains(["common.iot.kic.lgthinq.com"]) == "LG ThinQ Appliance"
    assert classify_from_domains(["api.roborock.com"]) == "Roborock Vacuum"

    arp_out = "192.168.0.1\t08:4f:66:91:4d:85\tSkyworth Digital\n192.168.0.109\tbc:24:11:b0:9a:ea\t(Unknown)\n"
    parsed = parse_arp_scan_output(arp_out)
    assert len(parsed) == 2
    assert parsed[0] == ("192.168.0.1", "08:4f:66:91:4d:85", "Skyworth Digital")
    assert parsed[1][2] == "Proxmox VE"

    neigh_out = "192.168.0.42 dev eth0 lladdr c8:ff:bf:01:62:34 REACHABLE\n192.168.0.50 dev eth0 lladdr aa:bb:cc:dd:ee:ff FAILED\n"
    neigh = parse_ip_neigh_output(neigh_out)
    assert len(neigh) == 1
    assert neigh[0] == ("192.168.0.42", "c8:ff:bf:01:62:34", "Intel / MiniPC")


async def test_discovers_new_device_and_preserves_trust_state() -> None:
    db_path = ":memory:"
    assert _is_safe_test_db(db_path)
    repo = NetLensRepository(db_path)
    await repo.connect()
    try:
        now = datetime.now(UTC)
        dev = await repo.upsert_device("08:4f:66:91:4d:85", "192.168.0.1", "router.lan", "Skyworth (Router)", now)
        assert dev.trusted is False
        assert dev.is_online is True
        assert dev.vendor == "Skyworth (Router)"

        updated = await repo.update_device_meta("08:4f:66:91:4d:85", custom_name="Unifi GN630V", trusted=True)
        assert updated is not None
        assert updated.trusted is True
        assert updated.custom_name == "Unifi GN630V"

        # Subsequent scan preserves custom_name & trusted
        dev2 = await repo.upsert_device("08:4f:66:91:4d:85", "192.168.0.1", None, "Unknown", now)
        assert dev2.trusted is True
        assert dev2.custom_name == "Unifi GN630V"
        assert dev2.vendor == "Skyworth (Router)"

        await repo.mark_offline_devices(set())
        devices = await repo.list_devices()
        assert devices[0].is_online is False
    finally:
        await repo.close()

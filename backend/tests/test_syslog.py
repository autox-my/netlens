"""Unit tests for UDP syslog parsing and allowlist enforcement (REQ-0003)."""

from __future__ import annotations

from netlens.collectors.syslog import parse_syslog_packet


def test_allowlist_and_max_payload_enforcement() -> None:
    allow = {"192.168.0.1"}

    # Non-allowlisted host rejected
    assert parse_syslog_packet(b"<131>OMCI link lost", "192.168.0.99", allow, max_bytes=2048) is None

    # Oversized packet (> 2048 B) rejected
    oversized = b"<131>" + (b"A" * 2045)
    assert len(oversized) > 2048
    assert parse_syslog_packet(oversized, "192.168.0.1", allow, max_bytes=2048) is None

    # Valid Skyworth GN630V OMCI warning accepted and parsed
    entry = parse_syslog_packet(b"<132>OMCI: ONU optical signal degraded", "192.168.0.1", allow, max_bytes=2048)
    assert entry is not None
    assert entry.source_ip == "192.168.0.1"
    assert entry.severity == "warning"
    assert entry.module == "OMCI"
    assert "optical signal degraded" in entry.message

"""Phase 1 Counterexample Hunter — Invariant 3: PII Masking & Report Export.

STRICTLY READ-ONLY AUDIT TESTS. Do not modify production code during Phase 1.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from netlens.config import Settings
from netlens.domain.models import SyslogEntry
from netlens.domain.privacy import mask_sensitive_text
from netlens.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# Verified Invariants (VER)
# ---------------------------------------------------------------------------


def test_ver_mask_public_ip_ipv6_mac_kv_secrets() -> None:
    """Existing masking contract: public IPv4, IPv6, colon MAC, ssid=, password= are redacted."""
    raw = "WAN 93.184.216.34 IPv6 2001:db8::cafe MAC aa:bb:cc:dd:ee:ff ssid=MyNet password=s3cr3t"
    masked = mask_sensitive_text(raw)
    assert "93.184.216.34" not in masked
    assert "2001:db8::cafe" not in masked
    assert "dd:ee:ff" not in masked
    assert "MyNet" not in masked
    assert "s3cr3t" not in masked


def test_ver_mask_cgnat_ip() -> None:
    """CGNAT ISP hop IPs (100.64.0.0/10) are masked to 100.64.x.x."""
    raw = "ISP hop 100.64.5.12 latency 4.2ms"
    masked = mask_sensitive_text(raw)
    assert "100.64.5.12" not in masked
    assert "100.64.x.x" in masked


def test_ver_topology_tsx_uses_react_text_escaping() -> None:
    """TopologyView.tsx uses React JSX text nodes without dangerouslySetInnerHTML."""
    tsx = (REPO_ROOT / "frontend/src/components/TopologyView.tsx").read_text()
    assert "dangerouslySetInnerHTML" not in tsx


# ---------------------------------------------------------------------------
# Counterexamples (CE) — expected to FAIL in Phase 1
# ---------------------------------------------------------------------------


def test_ce_pii_01_mask_sensitive_text_redacts_bearer_basic_auth_apikey_cisco_mac_and_space_ssid() -> None:
    """CE-PII-01: mask_sensitive_text must redact Bearer tokens, URL basic-auth creds,
    api_key/secret pairs, space-delimited SSIDs, and Cisco dot-format MACs."""
    cases = [
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload", "secretpayload"),
        ("Connected to https://admin:MyRouterPass99@192.168.1.1/cgi-bin/ajax", "MyRouterPass99"),
        ("config api_key=sk_live_9876543210abcdef", "sk_live_9876543210abcdef"),
        ("webhook client_secret=UltraSecretVal42", "UltraSecretVal42"),
        ('Wi-Fi beacon SSID "HomePrivateWiFi5G" ch=36', "HomePrivateWiFi5G"),
        ("Cisco switch port MAC aabb.ccdd.eeff", "eeff"),
    ]
    leaks = []
    for raw, secret in cases:
        masked = mask_sensitive_text(raw)
        if secret in masked:
            leaks.append((raw, masked))
    assert not leaks, f"Secrets leaked unmasked through mask_sensitive_text: {leaks}"


@pytest.mark.asyncio
async def test_ce_pii_02_diagnostics_explain_masks_syslog_bearer_and_creds(tmp_path: Path) -> None:
    """CE-PII-02: GET /api/diagnostics/explain?mask=true must not leak Bearer tokens or URL creds from syslog."""
    cfg = Settings(db_path=str(tmp_path / "diag_pii.db"), enable_collectors=False)
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        await app.state.repo.insert_syslog(
            SyslogEntry(
                ts=datetime.now(UTC),
                source_ip="192.168.1.1",
                severity="err",
                module="TR069",
                message="Auth fail Authorization: Bearer tok_secret_998877 url=http://admin:RouterPw77@192.168.1.1",
            )
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get("/api/diagnostics/explain?hours=24&mask=true")
            assert resp.status_code == 200
            body = resp.text
            assert "tok_secret_998877" not in body, f"Bearer token leaked in /api/diagnostics/explain: {body}"
            assert "RouterPw77" not in body, f"Router URL password leaked in /api/diagnostics/explain: {body}"


@pytest.mark.asyncio
async def test_ce_pii_03_markdown_exports_escape_table_and_html_injection(tmp_path: Path) -> None:
    """CE-PII-03: Markdown exports (/api/devices/markdown, /api/security/audit/markdown) must escape
    pipe characters, newlines, and HTML/script tags in untrusted device names/hostnames."""
    cfg = Settings(db_path=str(tmp_path / "md_inj.db"), enable_collectors=False)
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        malicious_name = "nas | <script>alert(1)</script> |\n| Fake | Row"
        await app.state.repo.upsert_device(
            mac="aa:bb:cc:11:22:33",
            ip="192.168.1.50",
            hostname=malicious_name,
            vendor="EvilVendor",
            seen_at=datetime.now(UTC),
            open_ports=[23],  # Critical port so it appears in Security Audit detail too
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_dev = await client.get("/api/devices/markdown?mask=true")
            assert r_dev.status_code == 200
            assert "<script>" not in r_dev.text, "Raw <script> tag injected into /api/devices/markdown"
            assert "| Fake | Row" not in r_dev.text, "Newline+pipe table breakout in /api/devices/markdown"

            r_audit = await client.get("/api/security/audit/markdown?mask=true")
            assert r_audit.status_code == 200
            assert "<script>" not in r_audit.text, "Raw <script> tag injected into /api/security/audit/markdown"


def test_ce_pii_04_topology_svg_export_has_mask_option_and_xmlns() -> None:
    """CE-PII-04: Topology SVG export must declare standalone xmlns and support PII masking before download."""
    tsx = (REPO_ROOT / "frontend/src/components/TopologyView.tsx").read_text()
    assert 'xmlns="http://www.w3.org/2000/svg"' in tsx or "setAttribute(\"xmlns\"" in tsx, (
        "TopologyView SVG export omits standalone xmlns attribute"
    )
    assert "mask" in tsx.lower(), "TopologyView SVG export has no PII masking option for WAN/LAN IPs and hostnames"

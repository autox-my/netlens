"""Twelve-Factor environment configuration for NetLens."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="NETLENS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "127.0.0.1"
    port: int = 8000
    db_path: str = "/var/lib/netlens/netlens.db"
    log_level: str = "INFO"

    router_ip: str = "192.168.1.1"
    router_telemetry_driver: str = ""
    router_user: str = ""
    router_pass: str = ""
    router_poll_interval_sec: float = Field(default=60.0, ge=15.0, le=3600.0)
    isp_hop_ip: str = ""
    wan_targets: str = "1.1.1.1,8.8.8.8,9.9.9.9"
    probe_interval_sec: float = Field(default=1.0, ge=0.2, le=60.0)
    probe_timeout_sec: float = Field(default=1.5, ge=0.2, le=10.0)

    scan_interval_sec: float = Field(default=60.0, ge=10.0, le=3600.0)

    syslog_enabled: bool = True
    syslog_host: str = "0.0.0.0"
    syslog_port: int = 514
    syslog_allowlist: str = "192.168.1.1"
    syslog_max_bytes: int = 2048
    syslog_queue_maxsize: int = Field(default=2048, ge=64, le=100000)
    syslog_batch_size: int = Field(default=100, ge=1, le=2000)
    syslog_flush_interval_ms: int = Field(default=250, ge=10, le=5000)

    sqlite_busy_timeout_ms: int = Field(default=5000, ge=500, le=60000)
    sqlite_wal_autocheckpoint: int = Field(default=1000, ge=100, le=50000)

    adguard_url: str = ""
    adguard_user: str = ""
    adguard_pass: str = ""
    adguard_interval_sec: float = Field(default=15.0, ge=5.0, le=300.0)

    mcp_token: str = ""
    api_token: str = ""
    tailscale_auth: bool = False
    tailscale_users: str = ""
    enable_collectors: bool = True

    security_scan_interval_sec: float = Field(default=900.0, ge=30.0, le=86400.0)
    dns_threat_interval_sec: float = Field(default=60.0, ge=15.0, le=3600.0)
    webhook_url: str = ""
    webhook_cooldown_sec: int = 900
    wifi_interface: str = ""
    wifi_scan_url: str = ""
    wifi_scan_token: str = ""
    task_sink_type: str = ""
    task_sink_url: str = ""
    task_sink_token: str = ""
    task_sink_repo: str = ""
    task_auto_dispatch: str = "off"

    pve_url: str = ""
    pve_token_id: str = ""
    pve_token_secret: str = ""
    pve_verify_tls: bool = False
    static_dir: str = ""

    def parsed_wan_targets(self) -> list[str]:
        """Return non-empty WAN probe targets."""
        return [t.strip() for t in self.wan_targets.split(",") if t.strip()]

    def parsed_syslog_allowlist(self) -> set[str]:
        """Return allowed syslog source IPs."""
        return {ip.strip() for ip in self.syslog_allowlist.split(",") if ip.strip()}

    def parsed_tailscale_users(self) -> set[str]:
        """Return lowercased Tailscale login allowlist (empty = any Tailnet user)."""
        return {u.strip().lower() for u in self.tailscale_users.split(",") if u.strip()}

    def default_hops(self) -> list[tuple[str, str, str, int]]:
        """Return ordered (role, label, host, order_idx) tuples."""
        hops: list[tuple[str, str, str, int]] = []
        idx = 1
        if self.router_ip:
            hops.append(("router", "Router", self.router_ip, idx))
            idx += 1
        if self.isp_hop_ip:
            hops.append(("isp", "ISP Gateway", self.isp_hop_ip, idx))
            idx += 1
        labels = {"1.1.1.1": "Cloudflare", "8.8.8.8": "Google DNS", "9.9.9.9": "Quad9"}
        for target in self.parsed_wan_targets():
            hops.append(("wan", labels.get(target, target), target, idx))
            idx += 1
        return hops

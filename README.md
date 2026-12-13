# NetLens

Self-hosted homelab network forensics, performance optimization, security auditing, and read-only MCP diagnostics — designed for a single Debian LXC or Docker container.

![NetLens Overview — Network Health Pulse, Live Path Health, Parallel DNS Shield, and Inline Read-Only Diagnostics](docs/screenshots/overview.png)

NetLens delivers **Visibility**, **Performance**, and **Security** for your home network:

- **Visibility & Outage Forensics**
  - **Network Health Pulse (`0–100`)** composite hero unifying WAN path stability, bufferbloat/DNS performance, and security posture with a contextual next action and inline read-only diagnostic correlation (`/api/diagnostics/explain`).
  - 1-second multi-hop ICMP probing (`Router → ISP Gateway → WAN`) with median RTT, P95, jitter, link delta, and automatic root-cause classification (`router` vs `isp` vs `wan`).
  - Live UDP `:514` router remote syslog ingestion and search.
  - LAN device discovery (`arp-scan` / `ip neigh`) with OUI vendor lookup, Private/Randomized MAC detection, AdGuard DNS-based IoT fingerprinting, HTTP app fingerprinting (`Proxmox VE`, `AdGuard Home`, `Forgejo`, `Home Assistant`, etc.), and optional **Proxmox VE read-only API sync**.
  - Interactive **Topology** diagram with one-click **SVG export** and **Markdown inventory export**.
- **Performance & Network Optimization**
  - 4-stream TLS-warmed Cloudflare **Bufferbloat (`A+`–`F`) & throughput test**.
  - **Path MTU discovery** (detects PPPoE `1492 B` overhead).
  - **External DNS upstream benchmark** + AdGuard Home `parallel`/`fastest_addr` awareness.
  - **Wi-Fi Channel & Bandwidth analyzer** — auto-detects a local Linux Wi-Fi radio (`iw dev <iface> scan`), supports an optional remote host scanner (`NETLENS_WIFI_SCAN_URL`), or falls back to router syslog telemetry.
- **Security & Privacy Posture**
  - Deterministic **Network Security Audit Scorecard (`A`–`F`)**: critical/high-risk port checks, 30-port baseline drift detection, AdGuard Home DNS block-burst correlation, **DNS egress leak verification** (`whoami.akamai.net` + RDAP), **UPnP IGD WAN port-mapping audit**, **ISP CGNAT (`100.64.0.0/10`) detection**, and **passive router firmware age & TR-069 detection**.
  - **PII-masked report export** (`?mask=true`) redacting public IPs, IPv6, MAC suffixes, and secrets for safe sharing.
- **Read-Only MCP & Pluggable Task Routing**
  - Streamable HTTP `/mcp` server with 9 strictly read-only tools (`readOnlyHint: true`, zero shell execution, parameterized SQLite reads only).
  - Optional closed-loop task routing to **Mill**, **Forgejo Issues**, **GitHub Issues**, or any generic **Webhook** (`NETLENS_TASK_SINK_TYPE`).

---

## Screenshots

| Live Network Topology | Network Optimization Suite |
| :---: | :---: |
| ![Live Network Topology](docs/screenshots/topology.png) | ![Network Optimization Suite](docs/screenshots/optimize.png) |

| Security & Privacy Posture |
| :---: |
| ![Security & Privacy Posture](docs/screenshots/security.png) |

---

## Quick Start

### Option 1: Docker Compose (Recommended)

```bash
git clone https://github.com/autox-my/netlens.git
cd netlens
cp .env.example .env
# Edit .env: set NETLENS_ROUTER_IP, NETLENS_SUBNET, and NETLENS_MCP_TOKEN
docker compose up -d --build
```

Open `http://<your-host-ip>:8080`.

> **Note:** `network_mode: host` + `NET_RAW` is used so NetLens can send ICMP probes, read Layer-2 ARP neighbors, discover UPnP IGD via SSDP multicast, and listen for router syslog on UDP `:514`.

### Option 2: Proxmox LXC / Debian 12–13 One-Line Installer

Inside a fresh Debian LXC container:

```bash
curl -fsSL https://raw.githubusercontent.com/autox-my/netlens/main/deploy/install-lxc.sh | sudo bash
```

Then edit `/etc/netlens/netlens.env` and run `sudo systemctl restart netlens`.

### Option 3: Local Development

```bash
# Backend
cd backend
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
NETLENS_DB_PATH=/tmp/netlens_dev.db NETLENS_ENABLE_COLLECTORS=false .venv/bin/uvicorn netlens.main:app --reload --port 8000

# Frontend (separate terminal)
cd frontend
npm ci
npm run dev
```

---

## Configuration

All settings follow Twelve-Factor conventions via `NETLENS_*` environment variables (see [.env.example](.env.example)):

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NETLENS_ROUTER_IP` | `192.168.1.1` | Local LAN gateway IP |
| `NETLENS_ISP_HOP_IP` | *(empty)* | Optional first ISP hop IP for `router` vs `isp` outage attribution |
| `NETLENS_WAN_TARGETS` | `1.1.1.1,8.8.8.8,9.9.9.9` | Comma-separated WAN ICMP targets |
| `NETLENS_SUBNET` | `192.168.1.0/24` | LAN CIDR for device discovery |
| `NETLENS_SYSLOG_PORT` | `514` | UDP port for router remote syslog (`NETLENS_SYSLOG_ALLOWLIST` restricts senders) |
| `NETLENS_ADGUARD_URL` | *(empty)* | Optional AdGuard Home URL for DNS stats, threat correlation & `parallel` mode detection |
| `NETLENS_MCP_TOKEN` | *(empty)* | Bearer token enabling the read-only `/mcp` endpoint |
| `NETLENS_API_TOKEN` | *(empty)* | Optional Bearer/session auth token protecting `/api/*` (empty = open LAN mode) |
| `NETLENS_TAILSCALE_AUTH` / `_USERS` | `false` / *(empty)* | Trust `Tailscale-User-Login` on loopback (`tailscale serve`) for zero-login Tailnet browser access (empty `_USERS` = any Tailnet user) |
| `NETLENS_PVE_URL` / `_TOKEN_ID` / `_TOKEN_SECRET` | *(empty)* | Optional Proxmox VE `PVEAuditor` read-only API token for live guest topology sync |
| `NETLENS_WIFI_INTERFACE` / `_SCAN_URL` | *(empty)* | Optional local Wi-Fi interface or remote on-demand scan helper URL |
| `NETLENS_TASK_SINK_TYPE` / `_URL` / `_TOKEN` | *(empty)* | Optional action dispatcher (`mill`, `forgejo_issue`, `github_issue`, or `webhook`) |

---

## Read-Only MCP Client Setup

Connect any MCP-compatible AI client (Antigravity, Claude Code, Open WebUI, etc.) to NetLens:

```json
{
  "mcpServers": {
    "netlens": {
      "serverUrl": "https://your-netlens-host/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_NETLENS_MCP_TOKEN"
      }
    }
  }
}
```

Available read-only tools: `get_network_health`, `list_incidents`, `get_hop_metrics`, `list_devices`, `query_router_logs`, `list_security_alerts`, `get_dns_threats`, `get_security_audit`, and `get_network_optimization`.

---

## Testing

```bash
cd backend && .venv/bin/pytest --cov=netlens
cd frontend && npm run build
```

## License

MIT — see [LICENSE](LICENSE).

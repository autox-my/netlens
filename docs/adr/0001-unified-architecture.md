# ADR 0001: Unified NetLens Architecture & Threat Model

- **Date**: 2026-11-26
- **Status**: Accepted

## Context
Diagnosing intermittent home internet dropouts required correlating Proxmox wired Ethernet link state, hop-by-hop ICMP/TCP latency, router syslog crash messages, AdGuard DNS latency, and LAN device presence. Running separate tools (Pengumon + NetAlertX) fragments the UI/UX and increases operational overhead.

## Decision
Build **NetLens** as a single modular application deployed on one Debian 13 LXC or Docker container behind Caddy/HTTPS:
- **Backend**: Python 3 + FastAPI (strictly async I/O, structured JSON logging, thin routes) + SQLite in WAL mode.
- **Collectors**: Modular async workers for 1s hop probing, UDP `:514` syslog ingestion, periodic ARP/LAN device discovery, and read-only AdGuard Home telemetry.
- **MCP Endpoint**: Read-only `/mcp` JSON-RPC endpoint inspired by *MCP-Diag* (`arXiv:2601.22633`), returning strict Pydantic schemas from SQLite with zero shell execution.
- **Frontend**: React + TypeScript + Vite + Tailwind CSS v4 (Dark Precision / Linear-style), served same-origin behind Caddy (`/api/*` and `/mcp` proxied to `127.0.0.1:8000`).

## Threat Model
1. **Unauthorized access**: Backend supports optional `NETLENS_API_TOKEN` + loopback-guarded Tailscale identity auth (`NETLENS_TAILSCALE_AUTH=1` behind `tailscale serve` HTTPS), or localhost-only binding behind Caddy.
2. **MCP abuse / shell injection**: `/mcp` requires `NETLENS_MCP_TOKEN` and executes only parameterized SQLite reads.
3. **UDP `:514` syslog flood**: Enforces `NETLENS_SYSLOG_ALLOWLIST` (default `192.168.1.1`), 2048 B payload cap, and 14-day retention pruning.
4. **Least privilege**: Systemd runs as unprivileged user `netlens` with `AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE` only.
5. **Test isolation**: Tests enforce `:memory:` or `_test` SQLite paths and never touch production DBs.

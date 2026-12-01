# NetLens Implementation Plan

## Goal
Build and deploy `netlens`, a unified Dark Precision homelab network diagnostics, LAN device discovery, router syslog, and read-only MCP platform on a single Debian LXC or Docker host.

```intentgate
criteria:
  - text: "Core backend implements hop prober, outage classifier, SQLite WAL repository, and FastAPI REST/SSE API with passing pytest tests"
    footprint: ["backend/netlens/**", "backend/tests/**", "backend/pyproject.toml", "claims/**", "aliases/**", "docs/**"]
  - text: "Collectors implement allowlisted UDP syslog receiver, ARP/OUI LAN scanner, and AdGuard read-only poller"
    footprint: ["backend/netlens/collectors/**", "backend/tests/**"]
  - text: "Read-only MCP endpoint implements deterministic JSON-RPC tools behind NETLENS_MCP_TOKEN without shell execution"
    footprint: ["backend/netlens/mcp/**", "backend/tests/**"]
  - text: "Dark Precision React/Vite frontend builds cleanly against same-origin /api endpoints"
    footprint: ["frontend/**"]
  - text: "Deployment assets configure systemd, Caddy, and HTTPS reverse proxy for a single-host LXC or Docker deployment"
    footprint: ["deploy/**", ".env.example", ".gitignore", ".req/**"]
```

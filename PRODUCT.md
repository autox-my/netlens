# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Primary:** Self-hosting homelab operator — built for personal use first, while staying generic and self-hostable enough for other homelab operators in a future open-source release.
- **Secondary consumer:** AI diagnostic and coding agents querying NetLens through its read-only `/mcp` endpoint during network troubleshooting.

## Product Purpose

Deliver **Visibility**, **Performance**, and **Security** for the home or homelab network—unifying live hop diagnostics, connected asset discovery, Wi-Fi/WAN optimization, router syslog ingestion, LAN security posture monitoring, and read-only AI-agent telemetry in a single lightweight web application.

Success means an operator feels their network is observable, fast, and quietly protected in the background: they can see every connected asset and path, tune network and Wi-Fi performance from real measurements, and trust that rogue devices, port drift, and DNS threats are caught before they become incidents.

## Positioning

Correlates 1-second hop-by-hop probing, allowlisted router syslog, ARP/OUI LAN discovery, AdGuard Home DNS telemetry, port-drift and security auditing, and a deterministic read-only MCP Streamable HTTP endpoint (`/mcp`) inside one lightweight single-LXC deployment — with zero shell execution on the agent path.

## Operating Context

- **Deployment:** Single Debian LXC or Docker container running a FastAPI + SQLite WAL backend on `127.0.0.1:8000` and a React/Vite frontend served same-origin behind Caddy/HTTPS (or built-in SPA static serving), configured via Twelve-Factor environment variables (`.env.example`).
- **Usage scenes:** Desktop monitoring and auditing, plus mobile phone triage when home Wi-Fi or a workstation is down.
- **Integrations:** Allowlisted router UDP `:514` syslog, optional AdGuard Home read-only stats, optional webhook notifications (ntfy / Discord / generic JSON), and MCP-compatible AI agents.
- **Core workflows:** Overview (Network Health Pulse 0–100 hero answering what NetLens does, current posture, and next action; live SSE path health; latency history with 1-line takeaway & strictly read-only inline diagnostic explain trigger; rewarding All-Clear posture strip), Topology (interactive live path & fleet map), Optimize (bufferbloat, throughput, DNS, MTU, Wi-Fi), Security (alerts, 30-port baseline drift with inline human-readable port approval, DNS threat blocks, A–F audit scorecard with Markdown export), Incidents (root-cause classified outages + ISP Markdown Dossier export + All-Clear uptime state), Devices (ARP/OUI discovery, port fingerprinting, MAC trust), and Logs & MCP.

## Capabilities and Constraints

- **Read-only MCP boundary:** `/mcp` requires `NETLENS_MCP_TOKEN` bearer auth, runs parameterized SQLite reads only, and never executes shell commands.
- **Private access by default:** Backend binds to localhost only; remote access is intended for a private tailnet via Tailscale Serve HTTPS.
- **Lightweight single-LXC footprint:** Runs as an unprivileged systemd user (`netlens`) with minimal capabilities (`CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`) and bounded storage (SQLite WAL with in-memory temp store, 2048 B syslog payload cap, 7-day raw probe retention, 14-day syslog & DNS threat retention).
- **Mobile-friendly triage:** Core health, incident, and security views must remain usable on phone screens during an outage.
- **Self-hostable portability:** Keep product behavior and copy generic enough for other homelab operators rather than hard-coding personal infrastructure identifiers (existing copy that references personal host IDs such as `CT 109` should be generalized over time).
- **Open decisions:** Open-source licensing, public packaging/release process, and external onboarding documentation are undecided.

## Brand Commitments

- **Product name:** NetLens (`Homelab Network Forensics & Discovery`).
- No external logo assets or binding third-party brand guidelines are committed yet.

## Evidence on Hand

- Working telemetry collectors, 8 read-only MCP tools, and deterministic A–F security audit scorecard in `backend/netlens/`.
- Architecture decision record and threat model in `docs/adr/0001-unified-architecture.md` and `docs/PLAN.md`.
- **Absences:** No external user testimonials, third-party benchmarks, or public case studies exist; future work must not fabricate them.

## Product Principles

NetLens's point of view rests on three core values that govern both **how the network operates** and **how the interface behaves**:

- **Visibility (Observe every asset & path):** Monitor connected devices, hop-by-hop latency, router syslog, and DNS queries continuously so nothing on the wire is a black box. Surface live probe cadence and honest stale/offline states—never hide a blind spot.
- **Performance (Optimize network & Wi-Fi):** Measure bufferbloat, throughput, DNS upstream speed, Path MTU, and 2.4/5 GHz Wi-Fi channels/widths to drive concrete tuning. Keep the UI itself fast and zero-jank (`tabular-nums`, instant keyboard/mobile triage).
- **Security (Quiet background guardianship):** Watch continuously for rogue MACs, unexpected port drift, and DNS threats behind a strict read-only MCP boundary (zero shell execution). Give the operator calm, earned confidence that the network is safer while NetLens works in the background—without noisy false alarms.
- **Lightweight & self-hostable:** Stay small enough for a single LXC, configurable via environment variables, and free of hardcoded personal host IDs (`CT 109`, `CT 123`) in user-facing copy.
- **Radical restraint on Overview:** The home screen must pass the One-Screenshot 3-Question Test (what NetLens does, current **Network Health Pulse** `0–100`, and concrete next action). Raw syslog counts, dense device/port tables, and full audit grids stay in dedicated drill-downs (`#logs`, `#devices`, `#security`); contextual AI/MCP diagnostics (`GET /api/diagnostics/explain`) stay inline and strictly read-only.

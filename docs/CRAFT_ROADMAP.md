# NetLens Phase 2 Craft Roadmap

Phase 2 shifts NetLens from a clean diagnostic dashboard to an opinionated, high-craft network instrument—raising the ceiling on **Visibility**, **Performance**, and **Security** without adding bloat.

## 1. Visibility: Cross-Signal Outage Correlation
- **Problem:** During an outage, operators currently jump between `Overview` (hop RTT/loss), `Logs & MCP` (router syslog), and `Security` (DNS blocks) to stitch together what happened.
- **Upgrade:** On `Incidents` and `Overview` active-incident banners, surface a correlated **±60s Forensic Strip** pulling matching router syslog lines (`OMCI`, `link down`, `auth retry`) and DNS spikes directly into the incident card.
- **Craft bar:** One-click expandable evidence drawer with `tabular-nums` timestamps and `Copy ISP Dossier` inclusion—zero extra navigation hops.

## 2. Performance: Sub-Second Keyboard Triage
- **Problem:** Power users triaging an outage or searching 150 syslog lines still reach for the mouse to focus search inputs or filter tables.
- **Upgrade:** Pair the global `1`–`7` view shortcuts with `/` to focus the active view's search input (`Devices` or `Logs & MCP`) and `Esc` to clear/blur, plus a lightweight `?` shortcut legend popover in the header.
- **Craft bar:** Zero external command-palette dependencies; pure keyboard focus management that respects `:focus-visible` and screen-reader landmarks.

## 3. Security: Blast-Radius Lens on Live Topology
- **Problem:** `Topology` shows link status and hardware specs, while `Security` shows untrusted MACs and unapproved port drift in separate lists.
- **Upgrade:** Add a **Security Overlay** toggle on `TopologyView` that highlights untrusted devices, open unapproved ports, and high-block DNS clients directly on the physical/VLAN map using the existing tinted-glass amber/rose palette.
- **Craft bar:** Follows *The Signal-Only Color Rule*—muted neutral chassis by default, surfacing amber/rose halos only when an asset carries active risk.

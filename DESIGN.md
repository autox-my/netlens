---
name: NetLens
description: Austere dark-room network forensics and homelab telemetry system
colors:
  signal-emerald: "#10B981"
  phosphor-emerald: "#34D399"
  fiber-sky: "#38BDF8"
  alert-amber: "#F59E0B"
  fault-rose: "#F43F5E"
  mesh-violet: "#A78BFA"
  obsidian-canvas: "#09090B"
  console-well: "#0C0C0E"
  rack-slate: "#111113"
  chassis-zinc: "#18181B"
  hairline-zinc: "#27272A"
  bezel-zinc: "#3F3F46"
  muted-ash: "#71717A"
  secondary-silver: "#A1A1AA"
  instrument-white: "#FAFAFA"
typography:
  display:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, monospace"
    fontSize: "1.5rem"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.025em"
    fontFeature: "\"tnum\" 1"
  headline:
    fontFamily: "IBM Plex Sans, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "-0.015em"
  title:
    fontFamily: "IBM Plex Sans, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 500
    lineHeight: 1.4
  body:
    fontFamily: "IBM Plex Sans, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, monospace"
    fontSize: "0.625rem"
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: "0.05em"
    fontFeature: "\"tnum\" 1"
rounded:
  xs: "4px"
  sm: "6px"
  md: "8px"
  lg: "12px"
  full: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
  2xl: "24px"
components:
  button-secondary:
    backgroundColor: "{colors.chassis-zinc}"
    textColor: "{colors.instrument-white}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "6px 12px"
  button-secondary-hover:
    backgroundColor: "{colors.hairline-zinc}"
    textColor: "{colors.instrument-white}"
  button-semantic:
    backgroundColor: "rgba(16, 185, 129, 0.1)"
    textColor: "{colors.phosphor-emerald}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "6px 12px"
  button-semantic-hover:
    backgroundColor: "rgba(16, 185, 129, 0.2)"
    textColor: "{colors.phosphor-emerald}"
  input-search:
    backgroundColor: "{colors.obsidian-canvas}"
    textColor: "{colors.instrument-white}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "6px 12px 6px 36px"
  nav-segmented:
    backgroundColor: "{colors.rack-slate}"
    textColor: "{colors.secondary-silver}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "4px"
  filter-segmented:
    backgroundColor: "{colors.obsidian-canvas}"
    textColor: "{colors.secondary-silver}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "2px"
  chip-status:
    backgroundColor: "rgba(16, 185, 129, 0.1)"
    textColor: "{colors.phosphor-emerald}"
    typography: "{typography.label}"
    rounded: "{rounded.full}"
    padding: "2px 8px"
  card-kpi:
    backgroundColor: "{colors.rack-slate}"
    textColor: "{colors.instrument-white}"
    rounded: "{rounded.lg}"
    padding: "16px"
  card-hop:
    backgroundColor: "{colors.obsidian-canvas}"
    textColor: "{colors.instrument-white}"
    rounded: "{rounded.md}"
    padding: "14px"
---

# Design System: NetLens

> **Rule Levels (RFC 2119):** **MUST** = mandatory requirement; **MUST-NOT** = absolute prohibition; **SHOULD** = default standard unless a documented exception applies.
> Token and component prop tables below are machine-generated from `frontend/src/index.css`, `.impeccable/design.json`, and `frontend/src/components/*.tsx` via `node scripts/gen-design-docs.mjs` and drift-checked in `./scripts/check.sh`.

## Overview

**Creative North Star: "The Rackmount Oscilloscope"**

NetLens is an austere, forensic, dark-room diagnostic instrument where network signals speak first. Chrome **MUST** recede into matte obsidian and zinc surfaces so that a single millisecond spike, packet-loss percentage, or untrusted MAC address registers immediately during a 2 AM outage triage on desktop (`1440px`) or mobile (`390px`).

The interface **MUST-NOT** use consumer-router gloss, loud neon dashboards, or decorative gradients. Color **MUST** be earned exclusively by live telemetry state, link medium, or security severity, while tabular monospace numerals **MUST** keep shifting metrics locked to a steady vertical rhythm.

## Core Values: Visibility, Performance, Security

- **Visibility (No black boxes):** Every connected asset, hop, syslog stream, and DNS check **MUST** render an explicit, honest state. Live telemetry **MUST** display freshness/cadence, distinguish live-discovered data from static layout metadata, and surface stale or offline states via non-blocking banners (`aria-live="polite"`).
- **Performance (Fast network, zero-jank UI):** Optimization views **MUST** pair raw measurements (bufferbloat grade, loaded RTT delta, DNS upstream latency, Path MTU, Wi-Fi channel congestion) with concrete actions. Dynamic numbers **MUST** apply `tabular-nums` (`.font-mono-num`) to prevent layout shift during live SSE updates.
- **Security (Quiet background guardianship):** Semantic grades (`A`–`F`) **MUST** map honestly to severity rather than defaulting to emerald, and `Mask PII` **MUST** default to `ON` across shareable diagnostic exports.

## Colors & Machine-Literal Token Reference

All colors **MUST** reference the semantic CSS custom properties in `frontend/src/index.css` (kept in strict hex parity with `.impeccable/design.json`). Views **MUST-NOT** introduce ad-hoc hex colors outside this ladder.

<!-- BEGIN GENERATED:TOKENS -->
| CSS Token | Value | Resolved / Role | `.impeccable/design.json` Slug |
| :--- | :--- | :--- | :--- |
| `--nl-canvas` | `#09090b` | `#09090b (neutral)` | `obsidian-canvas` |
| `--nl-console` | `#0c0c0e` | `#0c0c0e (neutral)` | `console-well` |
| `--nl-slate` | `#111113` | `#111113 (neutral)` | `rack-slate` |
| `--nl-chassis` | `#18181b` | `#18181b (neutral)` | `chassis-zinc` |
| `--nl-hairline` | `#27272a` | `#27272a (neutral)` | `hairline-zinc` |
| `--nl-bezel` | `#3f3f46` | `#3f3f46 (neutral)` | `bezel-zinc` |
| `--nl-muted` | `#71717a` | `#71717a (neutral)` | `muted-ash` |
| `--nl-silver` | `#a1a1aa` | `#a1a1aa (neutral)` | `secondary-silver` |
| `--nl-white` | `#fafafa` | `#fafafa (neutral)` | `instrument-white` |
| `--nl-emerald` | `#10b981` | `#10b981 (primary)` | `signal-emerald` |
| `--nl-phosphor` | `#34d399` | `#34d399 (primary)` | `phosphor-emerald` |
| `--nl-sky` | `#38bdf8` | `#38bdf8 (secondary)` | `fiber-sky` |
| `--nl-amber` | `#f59e0b` | `#f59e0b (tertiary)` | `alert-amber` |
| `--nl-rose` | `#f43f5e` | `#f43f5e (tertiary)` | `fault-rose` |
| `--nl-violet` | `#a78bfa` | `#a78bfa (secondary)` | `mesh-violet` |
| `--bg-canvas` | `var(--nl-canvas)` | `#09090b` | alias |
| `--bg-surface` | `var(--nl-slate)` | `#111113` | alias |
| `--border-subtle` | `var(--nl-hairline)` | `#27272a` | alias |
| `--color-scrollbar-thumb` | `var(--nl-bezel)` | `#3f3f46` | alias |
| `--color-scrollbar-track` | `var(--nl-canvas)` | `#09090b` | alias |
<!-- END GENERATED:TOKENS -->

### Color Rules
- **The Signal-Only Color Rule:** Chromatic hues (`--nl-emerald`, `--nl-phosphor`, `--nl-sky`, `--nl-violet`, `--nl-amber`, `--nl-rose`) **MUST** appear only to communicate live status, security severity, link class, or chart series differentiation. Decorative gradients, brand hero washes, and unmotivated colored backgrounds **MUST-NOT** be used.
- **The Tinted-Glass Semantics Rule:** Status pills, severity badges, and semantic action buttons **MUST** use translucent fills (`10%`–`15%` opacity) paired with `30%`–`50%` opacity borders in the same hue rather than solid saturated blocks.
- **Never-Hue-Alone Rule:** Every chromatic status indicator **MUST** pair color with an explicit icon or text label.

## Typography

- **Display Font:** `JetBrains Mono` (`ui-monospace, SFMono-Regular, monospace`) — **MUST** be used for KPI readouts, Pulse scores, and Security Audit grades.
- **Body Font:** `IBM Plex Sans` (`-apple-system, BlinkMacSystemFont, sans-serif`) — **SHOULD** be used for navigation labels, headings, and explanatory copy (`12px`–`14px`).
- **The Tabular Lock Rule:** Every dynamic number — RTT, jitter, packet loss, uptime percentage, timestamps, IP/MAC addresses, port numbers, queue counters, and alert counts — **MUST** use `.font-mono-num` (`JetBrains Mono` + `font-variant-numeric: tabular-nums`).

### Type Scale
- **Display** (`600`, `1.5rem` / `24px`, line-height `1.2`, tracking `-0.025em`, tabular mono): KPI card figures, Pulse score, and Security Audit grade badge.
- **Headline** (`600`, `0.875rem` / `14px`, line-height `1.35`, tracking `-0.015em`): App wordmark (`NetLens`) and primary view headers.
- **Title** (`500`, `0.875rem` / `14px`, line-height `1.4`): Section titles, hop labels, incident summaries, and alert headlines.
- **Body** (`400`, `0.75rem` / `12px`, line-height `1.5`): Subtitles, table cells, navigation items, button labels, and filter controls.
- **Label** (`500`, `0.625rem` / `10px`–`11px`, line-height `1.3`, tracking `0.05em`, uppercase mono): Hop role tags, `MEDIAN`/`JITTER`/`LOSS` micro-headers, table headers, severity chips, and port badges.

## Layout, Elevation & Shapes

- **Container & Rhythm:** NetLens **MUST** use a centered operational container (`max-width: 1280px`) with zero horizontal viewport overflow (`scrollWidth <= clientWidth + 1`) at `1440px` and `390px`.
- **Mobile Bottom Navigation:** All 7 primary views **MUST** fit on a single bottom-bar row (`grid-cols-7`) on mobile viewports (`<768px`) with `.pb-safe` safe-area padding.
- **Horizontal Scroll Guards:** Wide data tables (`DevicesView`, `OptimizeView` run history) and the `1320px` vector topology diagram **MUST** sit inside `.table-wrapper` (`overflow-x: auto`, `container-type: inline-size`) or horizontal scroll containers.
- **The Flat-Chassis Rule:** Cards, tables, inputs, and buttons **MUST-NOT** cast drop shadows at rest or on hover. Shadows **MUST** be reserved strictly for live 10px LED indicator glows (`led-emerald`, `led-amber`, `led-rose`) and floating chart tooltips (`tooltip-floating`).
- **Motion & Accessibility:** All transitions **MUST** honor `@media (prefers-reduced-motion: reduce)` (`0.01ms` duration). Interactive controls **MUST** expose a `2px solid var(--nl-phosphor)` (`outline-offset: 2px`) `:focus-visible` ring and `min-height: 44px` `.touch-target` sizing on coarse pointers.
- **Corner Radius Ladder:** Micro-tags `4px`, controls/tabs `6px`, inputs/sub-cards `8px`, primary panels `12px`, live status pills/LEDs `9999px`.

## Components & Machine-Literal Props Reference

### Overview Restraint & Architecture
- **Network Health Pulse Hero (`PulseHero`):** Overview **MUST** open with a single flat `--nl-slate` panel displaying the deterministic `0`–`100` tabular-mono composite score, semantic status pill, 1-line verdict, clickable pillar tiles, and one contextual Next Action CTA.
- **Explicit Cut List:** Raw `Router Syslog (24h)` counts **MUST** live in `#logs` and **MUST-NOT** appear as a primary KPI on Overview; dense device tables, full audit grids, and raw log streams **MUST-NOT** appear on Overview.
- **Read-Only Contextual AI Trigger (`InlineDiagnosticDrawer`):** `LatencyChart` **SHOULD** pair its plot with a 1-line takeaway, a concrete next-action CTA, and a quiet `--nl-chassis` inline trigger backed strictly by read-only `GET /api/diagnostics/explain` (same boundary as `/mcp`).
- **Rewarding Empty / All-Clear State:** When zero active incidents, high/critical alerts, or port drift exist, Overview and `IncidentsView` **MUST** render a calm emerald-tinted **"All Clear"** posture card and **MUST-NOT** display *"All clear"* when active filters are hiding rows.

### Generated Component Props

<!-- BEGIN GENERATED:PROPS -->
| Component | Source | Prop | Type | Required | Default |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `PulseHero` | `PulseHero.tsx` | `overview` | `OverviewResponse` | Yes | — |
| `PulseHero` | `PulseHero.tsx` | `security` | `SecurityOverviewResponse \| null` | Yes | — |
| `PulseHero` | `PulseHero.tsx` | `audit` | `SecurityAuditReport \| null` | Yes | — |
| `PulseHero` | `PulseHero.tsx` | `optLatest` | `OptimizationReport \| null` | Yes | — |
| `PulseHero` | `PulseHero.tsx` | `onNavigate` | `(page: "overview" \| "topology" \| "optimize" \| "security" \| "incidents" \| "devices" \| "logs") => void` | No | — |
| `KpiCard` | `KpiCard.tsx` | `icon` | `ReactNode` | Yes | — |
| `KpiCard` | `KpiCard.tsx` | `label` | `string` | Yes | — |
| `KpiCard` | `KpiCard.tsx` | `value` | `string` | Yes | — |
| `KpiCard` | `KpiCard.tsx` | `unit` | `string` | No | — |
| `KpiCard` | `KpiCard.tsx` | `sub` | `string` | Yes | — |
| `ViewLoadingSkeleton` | `KpiCard.tsx` | `label` | `string` | Yes | — |
| `LatencyChart` | `LatencyChart.tsx` | `data` | `TimeseriesResponse \| null` | Yes | — |
| `LatencyChart` | `LatencyChart.tsx` | `hours` | `number` | Yes | — |
| `LatencyChart` | `LatencyChart.tsx` | `onHoursChange` | `(hours: number) => void` | Yes | — |
| `LatencyChart` | `LatencyChart.tsx` | `footer` | `React.ReactNode` | No | — |
| `RouterMetricsChart` | `RouterMetricsChart.tsx` | `data` | `RouterMetricsResponse \| null` | Yes | — |
| `RouterMetricsChart` | `RouterMetricsChart.tsx` | `hours` | `number` | Yes | — |
| `InlineDiagnosticDrawer` | `InlineDiagnosticDrawer.tsx` | `overview` | `OverviewResponse` | Yes | — |
| `InlineDiagnosticDrawer` | `InlineDiagnosticDrawer.tsx` | `timeseries` | `TimeseriesResponse \| null` | Yes | — |
| `InlineDiagnosticDrawer` | `InlineDiagnosticDrawer.tsx` | `hours` | `number` | Yes | — |
| `InlineDiagnosticDrawer` | `InlineDiagnosticDrawer.tsx` | `onNavigate` | `(page: "overview" \| "topology" \| "optimize" \| "security" \| "incidents" \| "devices" \| "logs") => void` | No | — |
| `OverviewView` | `OverviewView.tsx` | `overview` | `OverviewResponse \| null` | Yes | — |
| `OverviewView` | `OverviewView.tsx` | `timeseries` | `TimeseriesResponse \| null` | Yes | — |
| `OverviewView` | `OverviewView.tsx` | `routerMetrics` | `RouterMetricsResponse \| null` | No | `null` |
| `OverviewView` | `OverviewView.tsx` | `security` | `SecurityOverviewResponse \| null` | No | `null` |
| `OverviewView` | `OverviewView.tsx` | `audit` | `SecurityAuditReport \| null` | No | `null` |
| `OverviewView` | `OverviewView.tsx` | `optLatest` | `OptimizationReport \| null` | No | `null` |
| `OverviewView` | `OverviewView.tsx` | `hours` | `number` | Yes | — |
| `OverviewView` | `OverviewView.tsx` | `onHoursChange` | `(hours: number) => void` | Yes | — |
| `OverviewView` | `OverviewView.tsx` | `onNavigate` | `(page: "overview" \| "topology" \| "optimize" \| "security" \| "incidents" \| "devices" \| "logs") => void` | No | — |
| `TopologyView` | `TopologyView.tsx` | `overview` | `OverviewResponse \| null` | Yes | — |
| `TopologyView` | `TopologyView.tsx` | `devices` | `DeviceRecord[]` | Yes | — |
| `TopologyView` | `TopologyView.tsx` | `onNavigate` | `(page: "overview" \| "topology" \| "optimize" \| "security" \| "incidents" \| "devices" \| "logs") => void` | Yes | — |
| `DevicesView` | `DevicesView.tsx` | `devices` | `DeviceRecord[]` | Yes | — |
| `DevicesView` | `DevicesView.tsx` | `onRefresh` | `() => void` | Yes | — |
| `IncidentsView` | `IncidentsView.tsx` | `incidents` | `Incident[]` | Yes | — |
| `IncidentsView` | `IncidentsView.tsx` | `uptimePct24h` | `number` | No | — |
| `IncidentsView` | `IncidentsView.tsx` | `onNavigate` | `(page: "overview" \| "topology" \| "optimize" \| "security" \| "incidents" \| "devices" \| "logs") => void` | No | — |
| `SecurityView` | `SecurityView.tsx` | `security` | `SecurityOverviewResponse \| null` | Yes | — |
| `SecurityView` | `SecurityView.tsx` | `audit` | `SecurityAuditReport \| null` | Yes | — |
| `SecurityView` | `SecurityView.tsx` | `devices` | `DeviceRecord[]` | Yes | — |
| `SecurityView` | `SecurityView.tsx` | `onRefresh` | `() => void` | Yes | — |
| `OptimizeView` | `OptimizeView.tsx` | `latest` | `OptimizationReport \| null` | Yes | — |
| `OptimizeView` | `OptimizeView.tsx` | `history` | `OptimizationReport[]` | Yes | — |
| `OptimizeView` | `OptimizeView.tsx` | `onRefresh` | `() => Promise<void>` | Yes | — |
| `LogsMcpView` | `LogsMcpView.tsx` | `logs` | `SyslogEntry[]` | Yes | — |
| `LogsMcpView` | `LogsMcpView.tsx` | `mcpInfo` | `McpInfo \| null` | Yes | — |
| `LogsMcpView` | `LogsMcpView.tsx` | `search` | `string` | Yes | — |
| `LogsMcpView` | `LogsMcpView.tsx` | `onSearchChange` | `(q: string) => void` | Yes | — |
<!-- END GENERATED:PROPS -->

## Forbidden Combinations

| Forbidden Pattern / Pairing | Why It Violates NetLens Craft | Required Replacement |
| :--- | :--- | :--- |
| `box-shadow` + `border` on cards, buttons, tables, or inputs | Violates **The Flat-Chassis Rule**; creates muddy dark-room elevation | Use 1px `--nl-hairline` borders and tonal stepping (`--nl-canvas` → `--nl-slate` → `--nl-chassis`); reserve shadows strictly for LED glows and floating chart tooltips |
| Proportional sans-serif (`IBM Plex Sans`) on live RTT, loss, counts, IPs, MACs, ports, or timestamps | Violates **The Tabular Lock Rule**; causes horizontal jitter on 1s SSE ticks | Apply `.font-mono-num` (`JetBrains Mono` + `font-variant-numeric: tabular-nums`) |
| Light-gray or white surface cards (`bg-white`, `bg-zinc-100`) on dark-room canvas | Breaks dark-room instrument luminance and contrast hierarchy | Use `--nl-slate` (`#111113`) for primary panels and `--nl-canvas` (`#09090b`) / `--nl-console` (`#0c0c0e`) for recessed wells |
| Solid saturated primary buttons (`bg-emerald-500 text-white`) for routine utility actions | Over-signals routine actions and violates **The Tinted-Glass Semantics Rule** | Use `--nl-chassis` + `--nl-bezel` for neutral utilities; use tinted-glass (`10%` fill, `30%` border) for semantic confirmations |
| Persistent AI chat sidebar or free-form shell execution widget | Violates read-only forensic boundary and Overview radical restraint | Use `InlineDiagnosticDrawer` backed strictly by read-only `GET /api/diagnostics/explain` |
| `Mask PII` checkbox defaulted to `OFF` (`false`) | Risks leaking LAN IPs/MACs in shared ISP dossiers, audit reports, or MCP prompts | Default `maskPii` to `true` (`ON`) on every shareable diagnostic export |
| Hardcoded personal infrastructure strings (`CT 109`, `CT 123`, personal Tailscale hostnames) in UI copy | Breaks self-hostable portability for public NetLens deployments | Use generic, self-hostable labels derived from live discovery/config |
| Hue-only status dots or grade chips without icon or text label | Fails **Never-Hue-Alone** accessibility for color-vision deficiency | Pair every semantic color with an explicit text label (`Operational`, `Grade C`, `HIGH`) or status icon (`CheckCircle2`, `AlertTriangle`, `XCircle`) |
| Decorative CSS gradients or neon hero washes | Violates **The Signal-Only Color Rule** | Use flat `--nl-slate` panels with 1px `--nl-hairline` borders |
| Icon-only `<button>` without `aria-label`, or nested `<button>` inside a clickable card | Breaks screen-reader semantics and keyboard activation | Provide explicit `aria-label` on icon-only buttons; use sibling or row-level button actions instead of nested interactive elements |

## Keyboard Contract

Every interactive region **MUST** match the verified implementation below:

| Scope / Component | Key(s) | Exact Behavior & Focus Rule |
| :--- | :--- | :--- |
| Global Navigation (`App.tsx`) | `1` – `7` | Switches active view (`1` Overview, `2` Topology, `3` Optimize, `4` Security, `5` Incidents, `6` Devices, `7` Logs & MCP); **MUST** ignore keystrokes when `Meta`/`Ctrl`/`Alt` is held or focus is inside `INPUT`, `TEXTAREA`, `SELECT`, or `contentEditable` |
| Global Focus (`index.css`) | `Tab`, `Shift+Tab` | Moves focus sequentially across interactive controls; `:focus-visible` **MUST** display `2px solid var(--nl-phosphor)` with `outline-offset: 2px` |
| Buttons, Tabs & Toggles | `Enter`, `Space` | Activates native `<button>` controls, segmented filter pills, nav tabs, and trust/approve actions |
| `InlineDiagnosticDrawer` | `Escape` | Closes the open read-only diagnostic explanation region; `Enter`/`Space` toggles the inline trigger or copies the MCP prompt |
| `LatencyChart` | `ArrowLeft`, `ArrowRight`, `Escape` | When the chart SVG (`tabIndex={0}`) is focused, `ArrowLeft`/`ArrowRight` scrubs crosshair inspection across 1-minute buckets; `Escape` clears the active crosshair selection |
| `RouterMetricsChart` | `ArrowLeft`, `ArrowRight`, `Escape` | When the router CPU/Memory SVG (`tabIndex={0}`) is focused, `ArrowLeft`/`ArrowRight` scrubs crosshair inspection across samples; `Escape` clears the active crosshair selection |
| `TopologyView` | `Tab`, `Enter`, `Space`, `Escape`, `ArrowLeft`, `ArrowRight` | `Tab` moves across interactive hop/gateway/client nodes (`tabIndex={0}`); `Enter`/`Space` opens the bottom detail inspector; `Escape` dismisses the inspector; `ArrowLeft`/`ArrowRight` pans the horizontal scroll container when focused |
| `DevicesView` | `/`, `Escape`, `Enter`, `ArrowLeft`, `ArrowRight` | `/` focuses the device search input (ignored while already typing in an input); `Escape` clears and blurs search or cancels inline rename; `Enter` commits inline rename; `ArrowLeft`/`ArrowRight` scrolls `.table-wrapper` (`tabIndex={0}`, `role="region"`) horizontally |
| `OptimizeView` | `ArrowLeft`, `ArrowRight` | Scrolls the `.table-wrapper` (`tabIndex={0}`, `role="region"`, `aria-label="Optimization run history"`) horizontally when focused |

## Post-Build Editor Checklist

Before marking any UI change done, an editor **MUST** verify:
1. **Self-hostable copy:** Zero hardcoded personal container IDs (`CT 109`, `CT 123`) or personal hostnames in UI copy.
2. **Mobile triage integrity:** All 7 navigation tabs fit cleanly on a single bottom-bar row (`grid-cols-7`), and wide tables/SVGs stay inside `.table-wrapper` with zero horizontal page overflow.
3. **Honest semantic grading:** Grades (`A`–`F`), statuses, and empty/filtered-empty states reflect real runtime data using the tinted-glass scale.
4. **Machine-literal parity:** `node scripts/gen-design-docs.mjs --check` and `./scripts/check.sh` end with `verdict: GREEN`.

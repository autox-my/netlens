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

## Overview

**Creative North Star: "The Rackmount Oscilloscope"**

NetLens is an austere, forensic, and calm dark-room diagnostic instrument where network signals speak first. Every chrome decision recedes into matte obsidian and zinc surfaces so that a single millisecond spike, packet-loss percentage, or untrusted MAC address registers immediately during a 2 AM outage triage — whether viewed on a desktop monitor or a phone screen.

Visual restraint is functional rather than decorative. The interface avoids consumer-router gloss, loud neon dashboards, and decorative gradients. Color is earned exclusively by live telemetry state, link medium, or security severity, while tabular monospace numerals keep shifting metrics locked to a steady vertical rhythm.

**Key Characteristics:**
- Matte obsidian and zinc tonal layering separated by crisp 1px hairlines.
- Semantic signal accents reserved strictly for health, severity, link class, and chart series.
- Tabular `JetBrains Mono` numerals paired with compact `IBM Plex Sans` interface copy.
- Flat-by-default panels with ambient glow confined to live LED indicators and floating chart tooltips.
- Refined, restrained controls that stay quiet at rest and surface tint only when state or action demands attention.

## Core Values: Visibility, Performance, Security

NetLens's design decisions filter through three core values that apply equally to **the network NetLens operates** and **the interface itself**:

- **Visibility (No black boxes):** Every connected asset, hop, syslog stream, and DNS check has an explicit, honest state. Live telemetry displays freshness/cadence, distinguishes live-discovered data from static layout metadata, and surfaces stale or offline states immediately via non-blocking banners (`aria-live="polite"`).
- **Performance (Fast network, zero-jank UI):** Optimization views pair raw measurements (bufferbloat grade, loaded RTT delta, DNS upstream latency, Path MTU, Wi-Fi channel congestion) with concrete actions. In the UI, `tabular-nums` prevents layout shift during 1-second SSE updates, and keyboard (`1`–`7`) + single-row mobile bottom navigation keep triage sub-second.
- **Security (Quiet background guardianship):** NetLens works continuously in the background—monitoring rogue MACs, 15-minute port drift, and DNS threat blocks—so the operator feels the network is safer without noisy alarm fatigue. Clean baselines communicate calm active watchfulness, semantic grades (`A`–`F`) never masquerade in uniform green, and `Mask PII` stays consistent across shareable exports.

## Colors

The palette pairs a tightly stepped dark zinc housing with five high-legibility signal hues that map directly to network health, security posture, and physical link types.

### Primary
- **Signal Emerald** (`signal-emerald`): Nominal health, healthy hop strokes, Ethernet 1G links, trusted devices, and approval actions.
- **Phosphor Emerald** (`phosphor-emerald`): Active header radar mark, glowing healthy LED dots, inline hover links, and positive confirmation text on dark surfaces.

### Secondary
- **Fiber Sky** (`fiber-sky`): WAN and GPON fiber links, Wi-Fi 6 client indicators, LAN device counts, notice-level syslog entries, and Grade B audit badges.
- **Mesh Violet** (`mesh-violet`): AdGuard DNS telemetry accents, Tailscale mesh links, WAN incident badges, and tertiary chart series.

### Tertiary
- **Alert Amber** (`alert-amber`): Degraded path states, warning-level syslog, untrusted or newly discovered devices, and unexpected open-port drift.
- **Fault Rose** (`fault-rose`): Active outages, critical security alerts, packet loss greater than zero, router-attributed incidents, and Grade F audit badges.

### Neutral
- **Obsidian Canvas** (`obsidian-canvas`): Page backdrop, recessed search wells, segmented filter tracks, and nested hop telemetry cards.
- **Console Well** (`console-well`): Scrollable raw router syslog stream backdrop.
- **Rack Slate** (`rack-slate`): Primary section panels, KPI cards, alert rows, data table shells, and the segmented primary navigation bar.
- **Chassis Zinc** (`chassis-zinc`): Secondary buttons, inset topology nodes, folder tabs, and elevated table hover states.
- **Hairline Zinc** (`hairline-zinc`): Default 1px structural borders, table dividers, chart gridlines, and active segmented-control pills.
- **Bezel Zinc** (`bezel-zinc`): Secondary button borders, focused search borders, floating tooltip borders, and scrollbar thumbs.
- **Muted Ash** (`muted-ash`): Timestamps, metric captions, placeholder text, and secondary metadata.
- **Secondary Silver** (`secondary-silver`): Inactive navigation labels, table headers, and explanatory subtitles.
- **Instrument White** (`instrument-white`): Primary headings, active navigation labels, KPI figures, and log messages.

### Named Rules
**The Signal-Only Color Rule.** Chromatic hues appear only to communicate live status, security severity, link class, or chart series differentiation. Decorative gradients, brand hero washes, and unmotivated colored backgrounds are prohibited.

**The Tinted-Glass Semantics Rule.** Status pills, severity badges, and semantic action buttons use translucent fills (10%–15% opacity) paired with 30%–50% opacity borders in the same hue rather than solid saturated blocks, keeping dark-room luminance balanced.

## Typography

**Display Font:** JetBrains Mono (with `ui-monospace, SFMono-Regular, monospace` fallback) — used for large KPI readouts and audit grades
**Body Font:** IBM Plex Sans (with `-apple-system, BlinkMacSystemFont, sans-serif` fallback)
**Label/Mono Font:** JetBrains Mono (with `font-variant-numeric: tabular-nums`)

**Character:** Compact, technical, and high-scanability. `IBM Plex Sans` gives labels and descriptions calm geometric clarity at small sizes (12px–14px), while tabular `JetBrains Mono` ensures latency figures, IP addresses, MACs, ports, and timestamps align vertically without jitter as live SSE updates arrive.

### Hierarchy
- **Display** (600, 1.5rem / 24px, line-height 1.2, tracking -0.025em, tabular mono): KPI card figures and the Security Audit letter grade badge.
- **Headline** (600, 0.875rem / 14px, line-height 1.35, tracking -0.015em): App wordmark (`NetLens`) and primary view headers.
- **Title** (500, 0.875rem / 14px, line-height 1.4): Section titles, hop labels, incident summaries, and alert headlines.
- **Body** (400, 0.75rem / 12px, line-height 1.5): Explanatory subtitles, table cells, navigation items, button labels, and filter controls.
- **Label** (500, 0.625rem / 10px–11px, line-height 1.3, tracking 0.05em, uppercase mono): Hop role tags, `MEDIAN`/`JITTER`/`LOSS` micro-headers, table column headers, severity chips, and port badges.

### Named Rules
**The Tabular Lock Rule.** Every dynamic number — RTT, jitter, packet loss, uptime percentage, timestamps, IP/MAC addresses, port numbers, and alert counts — must use `JetBrains Mono` with `font-variant-numeric: tabular-nums` so live updates never cause horizontal layout shift.

## Layout

NetLens uses a centered single-column operational container (`max-width: 1280px`) with `20px` horizontal padding and `24px` vertical page padding. Major sections stack on a `24px` vertical rhythm (`space-y-6`), while intra-view toolbars and card lists tighten to `16px` (`space-y-4`) and `10px`–`12px` (`space-y-2.5` / `gap-3`).

- **Sticky header:** Full-width translucent bar pinned to the top with brand identity + overall status pill on the left and the segmented navigation bar on the right, wrapping gracefully on narrower viewports.
- **KPI strip:** Two-column grid on mobile (`<1024px`) expanding to four equal columns on desktop (`>=1024px`) with `12px` gutters.
- **Asymmetric 2:1 workspace:** Primary feeds (Security alerts, Router syslog) occupy two columns beside a one-column operational sidebar (DNS threat breakdown, Read-Only MCP config) at `>=1024px`, collapsing to a single stack on smaller screens.
- **Horizontal scroll guards:** Wide data tables (Devices) and the 1320px vector topology diagram sit inside horizontal scroll containers (`overflow-x: auto`, `container-type: inline-size`) so mobile triage never breaks page width.

## Elevation & Depth

Surfaces are flat by default and establish hierarchy through subtle tonal stepping (`obsidian-canvas` → `rack-slate` → `chassis-zinc`) bounded by 1px `hairline-zinc` borders. Translucent surfaces with `backdrop-blur` are used only for pinned overlays (sticky app header, sticky table header, and the floating latency tooltip).

### Shadow Vocabulary
- **LED Signal Glow** (`0 0 8px rgba(16, 185, 129, 0.6)` nominal, `0 0 8px rgba(245, 158, 11, 0.6)` degraded, `0 0 8px rgba(244, 63, 94, 0.7)` down): Subtle phosphor halo behind live 10px hop status dots.
- **Floating Tooltip** (`0 20px 25px -5px rgba(0, 0, 0, 0.45), 0 8px 10px -6px rgba(0, 0, 0, 0.35)`): High-contrast separation for the hover crosshair readout over SVG latency lines.

### Named Rules
**The Flat-Chassis Rule.** Cards, tables, inputs, and buttons never cast drop shadows at rest or on hover. Shadows are reserved strictly for live LED indicator glows and floating chart tooltips.

## Shapes

Geometry is disciplined and instrument-like, stepping cleanly from tight technical corners on dense inline tags to smooth outer shells on panels:

- **Micro-tags & badges (4px radius):** Severity chips, port tags, and device-type labels.
- **Controls & tabs (6px radius):** Navigation items, segmented filter pills, trust toggles, and incident root-cause tags.
- **Inputs & sub-cards (8px radius):** Action buttons, search fields, segmented control tracks, code blocks, and nested hop telemetry cards.
- **Primary panels (12px radius):** Section containers, KPI cards, alert rows, audit grade badges, and data table wrappers.
- **Live indicators (full pill / circle):** Header operational status pill, glowing status LED dots, and navigation alert counters.

## Components

Controls are refined and restrained: crisp 1px hairlines over quiet dark fills, surfacing semantic tints only when state or action demands attention.

### Buttons
- **Shape:** Gently rounded instrument edges (8px radius); compact inline table actions step down to 6px or 4px radius.
- **Secondary Action (default):** Dark chassis fill (`chassis-zinc`), bezel border (`bezel-zinc`), `instrument-white` 12px medium text, `6px 12px` padding. Used for neutral utility actions (`Copy Audit Report`, `Copy ISP Dossier`, topology drill-downs).
- **Hover / Focus:** Background shifts one tonal step to `hairline-zinc` (`150ms` color transition).
- **Semantic Action:** Tinted-glass emerald or amber (`10%` fill, `30%` border, bright semantic text) stepping to `20%` fill on hover. Used for state-changing confirmations (`Approve Ports`, `Trust Device`, `Trusted`/`New` toggles).

### Chips
- **Style:** Translucent semantic tint (`10%–15%` fill) with `30%–50%` matching border and `10px–11px` uppercase tabular monospace text; neutral metadata tags use solid `chassis-zinc` with `secondary-silver` text.
- **State:** Non-interactive status pills use full pill radius (`9999px`) with a leading 6px–8px dot; severity and root-cause chips use tight 4px–6px corners.

### Cards / Containers
- **Corner Style:** Soft technical corners (12px radius) for top-level panels and KPI cards; 8px radius for nested sub-cards inside a panel.
- **Background:** `rack-slate` for primary containers; `obsidian-canvas` (70%–100% opacity) for recessed sub-cards (Hop Cards, Audit Check tiles).
- **Shadow Strategy:** Zero shadow (follows The Flat-Chassis Rule).
- **Border:** 1px solid `hairline-zinc` (80% opacity on primary panels); active outage or port-drift alert cards adopt tinted semantic borders (`40%` rose or `35%` amber).
- **Internal Padding:** `16px` (`p-4`) on KPI and list cards; `20px` (`p-5`) on multi-part section panels; `14px` (`p-3.5`) on dense hop cards.

### Inputs / Fields
- **Style:** Recessed `obsidian-canvas` well, 1px `hairline-zinc` border, 8px radius, leading 14px–16px `muted-ash` search icon, `12px` `instrument-white` text with `muted-ash` placeholder.
- **Focus:** Border shifts crisply from `hairline-zinc` to `bezel-zinc` (`#52525B` / `#3F3F46`); keyboard `:focus-visible` retains a clear 1px–2px `bezel-zinc` or `signal-emerald` outline so keyboard navigation never loses focus visibility.

### Navigation
- **Style:** Horizontal segmented pill track (`rack-slate` container, 1px `hairline-zinc` border, 8px radius, `4px` padding) housing icon-plus-label buttons (`12px` medium, 6px radius).
- **States:** Inactive items use `secondary-silver` text shifting to bright zinc on hover; the active tab fills with `hairline-zinc` and `instrument-white` text. Open high/critical security alerts append a compact rose pill counter on the Security tab.
- **Mobile treatment:** Header flex-wraps cleanly so the navigation track drops cleanly beneath the brand/status row on narrow screens.

### Hop Telemetry Card
NetLens's signature component inside the Live Path Health chain. Each recessed `obsidian-canvas` card (8px radius, 1px `hairline-zinc` border, `14px` padding) pairs an uppercase role eyebrow, host title/IP, and a glowing 10px LED dot at the top with a hairline-separated 3-column tabular grid (`MEDIAN`, `JITTER`, `LOSS`) and an optional `+X.X ms link delta` footer.

### Overview Hierarchy & Restraint (Dashboard Design Principles)
- **Network Health Pulse Hero (`PulseHero`):** Single flat `rack-slate` panel (12px radius, 1px `hairline-zinc` border, zero gradients) at the top of Overview displaying the deterministic `0–100` tabular-mono composite score (40% Path Stability, 25% Performance/Bufferbloat, 35% Security Posture), semantic tinted-glass status pill, 1-line plain-English verdict, 3 clickable pillar pills (`Path`, `Bufferbloat`, `Security` + `LAN` summary), and one contextual **Next Action** CTA.
- **Explicit Cut List:** Raw `Router Syslog (24h)` counts are demoted from Overview to `#logs`; dense device tables, full audit grids, and raw log streams never appear on Overview.
- **Insight + Action Pairing & Subtle Contextual AI Trigger (`InlineDiagnosticDrawer`):** `LatencyChart` pairs its time-series plot with a 1-line plain-English takeaway, a concrete next-action button, and a quiet `chassis-zinc` inline prompt (*"Why did this spike?"* / *"Explain current pulse"*) backed by strictly read-only `GET /api/diagnostics/explain` — never a persistent chat sidebar.
- **Rewarding Empty / All-Clear State:** When no active incident, high/crit security alert, or port drift exists, Overview and `IncidentsView` render a calm emerald-tinted **"All Clear · X days clean"** uptime & background-guard posture card instead of an empty dashed box.

### SVG Time-Series Chart (`LatencyChart`)
- **Series Palette:** Ordered 5-hop signal palette (`#10B981`, `#38BDF8`, `#A78BFA`, `#F59E0B`, `#2DD4BF`) drawn with `1.75px` round-cap SVG strokes over dashed `hairline-zinc` horizontal gridlines.
- **Interaction:** Crosshair vertical guideline (`#52525B`, dashed) snapping to 1-minute buckets with `3.5px` ringed data points and a floating `obsidian-canvas`/95 `backdrop-blur` tooltip listing tabular `ms` values per hop.

### Interactive SVG Topology (`TopologyView`)
- **Hardware Cards:** Folder-tabbed dark chassis nodes (`chassis-zinc` tab over `rack-slate` body) with physical RJ45/GPON port blocks and live colored LED strips.
- **Cables:** 90° orthogonal bus paths with line width proportional to physical medium (`4.5px` 1G Ethernet in `signal-emerald`, `3.5px` GPON fiber in `fiber-sky`, `2.5px` Wi-Fi 6 in `fiber-sky`, `2px` dashed Tailscale in `mesh-violet`).
- **Inspector:** Clicking any hop, CT, or fingerprinted LAN client reveals a compact bottom detail bar with live metrics and direct jump links to Devices, Logs, or Incidents.

### Security Audit Scorecard & Port-Drift Cards (`SecurityView`)
- **Audit Header:** `48px × 48px` rounded-xl `A–F` letter grade tile (`24px` bold tabular mono, tinted-glass semantic color by grade) paired with `score / 100`, pass/warn/fail counts, and a secondary `Copy Audit Report` action.
- **Audit Grid:** 3-column desktop grid (`obsidian-canvas` recessed tiles) showing status icon (`CheckCircle2` / `AlertTriangle` / `XCircle`), category tag, finding detail, and inline `Fix:` remediation text.
- **Port-Drift Cards:** Tinted amber border (`35%`) and wash (`amber-950/15`) surfacing exact host, IP/MAC, human-readable new port labels (e.g., `62078 (Apple iOS Sync)`), current baseline, and a one-click emerald `Approve Ports` button.

### Data Table (`DevicesView`) & Syslog Console (`LogsMcpView`)
- **Devices Table:** Semantic `<table>` inside a keyboard-scrollable `.table-wrapper` (`tabIndex={0}`, `role="region"`) with a sticky translucent `obsidian-canvas` `<thead>`, inline click-to-rename inputs, amber-highlighted unapproved port badges with human-readable labels, and inline `Approve` / `Trusted` toggles.
- **Syslog Console:** Recessed `console-well` (`#0C0C0E`) scroll container rendering dense `12px` tabular monospace rows (`timestamp · uppercase severity · [module] · message`) alongside a `2:1` Read-Only MCP configuration sidebar.

## Do's and Don'ts

### Do:
- **Do** preserve the obsidian-to-zinc tonal ladder (`obsidian-canvas` → `rack-slate` → `chassis-zinc`) with 1px `hairline-zinc` borders for all new views and cards.
- **Do** apply `JetBrains Mono` with `tabular-nums` to every numeric readout, timestamp, IP/MAC address, and port number.
- **Do** reserve chromatic colors strictly for live status, severity, link medium, and chart series per The Signal-Only Color Rule.
- **Do** wrap wide tables and diagrams in horizontal scroll containers so phone-sized outage triage never breaks viewport width.
- **Do** use tinted-glass fills (10%–15% opacity) with 30%–50% borders for badges and semantic actions.

### Don't:
- **Don't** add decorative gradients, glowing neon card borders, or consumer-router gloss anywhere in the interface.
- **Don't** apply drop shadows to cards, buttons, or inputs — shadows belong strictly to LED indicator glows and floating chart tooltips.
- **Don't** use proportional sans-serif fonts for live telemetry metrics where changing digits would cause horizontal jitter.
- **Don't** introduce light-gray or white surface cards that break the dark-room instrument contrast.
- **Don't** invent solid saturated primary buttons for routine utility actions; keep neutral actions quiet in `chassis-zinc`.

## Post-Build Editor Checklist

Before marking any UI change done, act as an editor and verify:
1. **No hardcoded personal infrastructure:** Copy uses generic, self-hostable labels (never `CT 109`, `CT 123`, or personal hostnames as universal UI text).
2. **Mobile triage integrity:** All 7 navigation tabs fit cleanly on a single bottom-bar row (`grid-cols-7`), and wide tables/SVGs remain inside `.table-wrapper` or horizontal scroll containers.
3. **Honest semantic grading:** Grades (`A`–`F`), statuses, and deltas reflect actual severity using the tinted-glass scale rather than defaulting to emerald.
4. **Token & accessibility parity:** Surfaces use the `.impeccable/design.json` / `index.css` token ladder, `:focus-visible` outlines remain crisp, and `prefers-reduced-motion` is respected.

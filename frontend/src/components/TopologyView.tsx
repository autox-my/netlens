import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { Download } from "lucide-react";
import { api } from "../api";
import type { DeviceRecord, HopSnapshot, NavPage, OverviewResponse, PveGuest, PveInventorySnapshot } from "../types";

interface Props {
  overview: OverviewResponse | null;
  devices: DeviceRecord[];
  onNavigate: (page: NavPage) => void;
}

const STATUS_STROKE: Record<string, string> = {
  healthy: "#10B981",
  degraded: "#F59E0B",
  down: "#F43F5E",
  unknown: "#52525B",
};

const COL_ACCENTS = ["#10B981", "#38BDF8", "#A78BFA", "#F59E0B"];

const GENERIC_SERVICE_TITLES = new Set([
  "login",
  "log in",
  "sign in",
  "signin",
  "index",
  "home",
  "welcome",
  "admin",
  "dashboard",
]);

function informativeServices(services?: string[]): string[] {
  return (services ?? []).filter((s) => !GENERIC_SERVICE_TITLES.has(s.trim().toLowerCase()));
}

const fmtMs = (v: number | null | undefined) => (v !== null && v !== undefined ? `${v.toFixed(1)} ms` : "—");

const handleKeyActivate = (fn: () => void) => (e: ReactKeyboardEvent) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fn();
  }
};

export function TopologyView({ overview, devices, onNavigate }: Props) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [pve, setPve] = useState<PveInventorySnapshot | null>(null);
  const [maskExportPii, setMaskExportPii] = useState<boolean>(true);
  const [selected, setSelected] = useState<{
    title: string;
    subtitle: string;
    lines: string[];
    action?: { label: string; page: "devices" | "logs" | "incidents" };
  } | null>(null);

  useEffect(() => {
    void api.proxmoxInventory().then(setPve).catch(() => {});
  }, []);

  useEffect(() => {
    if (!selected) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelected(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selected]);

  const routerHop = overview?.hops.find((h) => h.role === "router");
  const ispHop = overview?.hops.find((h) => h.role === "isp");
  const wanHops = overview?.hops.filter((h) => h.role === "wan") ?? [];
  const routerIp = routerHop?.host ?? "192.168.1.1";

  const routerDev = useMemo(() => devices.find((d) => d.ip === routerIp), [devices, routerIp]);
  const pveHostDev = useMemo(
    () => devices.find((d) => d.open_ports?.includes(8006) || d.device_type.toLowerCase().includes("proxmox host")),
    [devices],
  );

  const deviceByName = useMemo(() => {
    const map = new Map<string, DeviceRecord>();
    for (const d of devices) {
      if (d.custom_name) map.set(d.custom_name.toLowerCase(), d);
      if (d.hostname) map.set(d.hostname.toLowerCase(), d);
    }
    return map;
  }, [devices]);

  const guestColumns = useMemo(() => {
    const guests: PveGuest[] = pve?.available ? pve.guests : [];
    const cols: Array<{ name: string; accent: string; items: PveGuest[] }> = [
      { name: "RUNNING GUESTS", accent: COL_ACCENTS[0], items: [] },
      { name: "RUNNING (CONT.)", accent: COL_ACCENTS[1], items: [] },
      { name: "SERVICES", accent: COL_ACCENTS[2], items: [] },
      { name: "STOPPED / STANDBY", accent: COL_ACCENTS[3], items: [] },
    ];
    const running = guests.filter((g) => g.status === "running");
    const stopped = guests.filter((g) => g.status !== "running");
    running.forEach((g, idx) => {
      cols[idx % 3].items.push(g);
    });
    stopped.forEach((g) => cols[3].items.push(g));
    return cols;
  }, [pve]);

  const serverDevices = useMemo(
    () =>
      devices.filter(
        (d) =>
          d.ip !== routerIp &&
          d.ip !== pveHostDev?.ip &&
          (d.device_type.toLowerCase().includes("server") ||
            d.device_type.toLowerCase().includes("lxc") ||
            d.device_type.toLowerCase().includes("nas") ||
            (d.detected_services?.length ?? 0) > 0),
      ),
    [devices, routerIp, pveHostDev],
  );

  const clientDevices = useMemo(() => {
    const infraIps = new Set([routerIp, pveHostDev?.ip ?? "", ...serverDevices.map((d) => d.ip)]);
    return devices.filter((d) => !infraIps.has(d.ip));
  }, [devices, routerIp, pveHostDev, serverDevices]);

  const handleExportSvg = () => {
    if (!svgRef.current) return;
    const clone = svgRef.current.cloneNode(true) as SVGSVGElement;
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    if (maskExportPii) {
      const keepIps = new Set(["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
      clone.querySelectorAll("text, tspan").forEach((node) => {
        if (!node.textContent) return;
        node.textContent = node.textContent
          .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (full, a, b) =>
            keepIps.has(full) ? full : `${a}.${b}.x.x`,
          )
          .replace(/\b([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}):[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}\b/g, "$1:**:**:**");
      });
    }
    const xml = new XMLSerializer().serializeToString(clone);
    const blob = new Blob([xml], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = maskExportPii ? "netlens-topology-masked.svg" : "netlens-topology.svg";
    a.click();
    URL.revokeObjectURL(url);
  };

  const selectHop = (hop?: HopSnapshot) => {
    if (!hop) return;
    setSelected({
      title: `${hop.label} (${hop.role.toUpperCase()})`,
      subtitle: hop.host,
      lines: [
        `Status: ${hop.status.toUpperCase()}`,
        `Median: ${fmtMs(hop.median_rtt_ms)} · P95: ${fmtMs(hop.p95_rtt_ms)}`,
        `Jitter: ${fmtMs(hop.jitter_ms)} · Loss: ${hop.loss_pct.toFixed(1)}%`,
      ],
      action: hop.role === "router" ? { label: "View Router Syslog", page: "logs" } : { label: "View Incidents", page: "incidents" },
    });
  };

  const lanPrefix = routerIp.split(".").slice(0, 3).join(".") + ".0/24";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-[#111113] px-4 py-3">
        <div>
          <h2 className="text-sm font-medium text-zinc-100">Live Network Topology</h2>
          <p className="text-xs text-zinc-400">
            Live hop latency, gateway telemetry, discovered LAN clients, and optional Proxmox VE guest sync · click any node
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 font-mono-num text-[11px] text-zinc-400">
          {pve?.available && (
            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] text-emerald-300">
              PVE API Synced ({pve.guests.length} guests)
            </span>
          )}
          <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-emerald-400" />Healthy</span>
          <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-amber-400" />Degraded</span>
          <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-rose-500" />Down</span>
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-zinc-400">
            <input
              type="checkbox"
              checked={maskExportPii}
              onChange={(e) => setMaskExportPii(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-900 accent-emerald-500"
            />
            Mask PII
          </label>
          <button
            type="button"
            onClick={handleExportSvg}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition-colors hover:bg-zinc-800"
          >
            <Download className="h-3.5 w-3.5 text-zinc-400" />
            Export SVG
          </button>
        </div>
      </div>

      {selected && (
        <div
          role="region"
          aria-live="polite"
          aria-label="Selected node details"
          className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-500/35 bg-[#111113] p-4"
        >
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium text-zinc-100">{selected.title}</span>
              <span className="font-mono-num text-xs text-zinc-400">{selected.subtitle}</span>
            </div>
            <div className="flex flex-wrap gap-x-5 gap-y-1 font-mono-num text-xs text-zinc-300">
              {selected.lines.map((line) => (
                <span key={line}>{line}</span>
              ))}
            </div>
          </div>
          <div className="flex w-full items-center gap-2 sm:w-auto">
            {selected.action && (
              <button
                type="button"
                onClick={() => onNavigate(selected.action!.page)}
                className="touch-target flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-100 hover:bg-zinc-800 sm:flex-none sm:py-1.5"
              >
                {selected.action.label}
              </button>
            )}
            <button
              type="button"
              onClick={() => setSelected(null)}
              className="touch-target rounded-lg px-3 py-2 text-xs text-zinc-400 hover:text-zinc-200 sm:px-2.5 sm:py-1.5"
            >
              Close
            </button>
          </div>
        </div>
      )}

      <div className="overflow-x-auto rounded-xl border border-zinc-800/80 bg-[#09090B] p-3 sm:p-4">
        <div className="mb-2 flex items-center justify-between font-mono-num text-[10px] uppercase tracking-wider text-zinc-500 lg:hidden">
          <span>Swipe horizontally to pan topology</span>
          <span>Tap any node</span>
        </div>
        <svg ref={svgRef} viewBox="0 0 1320 860" className="min-w-[980px] w-full" role="group" aria-label="Live homelab network topology">
          {/* LEFT SIDEBAR: Networks & Legend */}
          <g>
            <text x="16" y="24" className="fill-zinc-400 text-[11px] font-semibold">NETWORKS</text>
            <rect x="16" y="34" width="224" height="162" rx="10" fill="#111113" stroke="#27272A" />
            {[
              { tag: "LAN", cidr: lanPrefix, sub: `${overview?.online_devices ?? 0} online hosts`, col: "#10B981" },
              { tag: "DNS", cidr: overview?.adguard.dns_reachable ? "Active (:53)" : "Unconfigured", sub: `${(overview?.adguard.queries_24h ?? 0).toLocaleString()} queries / 24h`, col: "#A78BFA" },
              { tag: "WAN", cidr: ispHop?.host ?? "Gateway", sub: `Uptime ${(overview?.uptime_pct_24h ?? 100).toFixed(2)}%`, col: "#38BDF8" },
            ].map((n, i) => (
              <g key={n.tag} transform={`translate(24, ${46 + i * 50})`}>
                <rect x="0" y="0" width="3" height="38" rx="1.5" fill={n.col} />
                <text x="10" y="13" className="font-mono-num text-[10.5px] font-semibold" fill={n.col}>{n.tag}</text>
                <text x="204" y="13" textAnchor="end" className="fill-zinc-200 font-mono-num text-[10px]">{n.cidr}</text>
                <text x="10" y="30" className="fill-zinc-500 text-[10px]">{n.sub}</text>
              </g>
            ))}

            <text x="16" y="220" className="fill-zinc-400 text-[11px] font-semibold">LINK LEGEND</text>
            <rect x="16" y="230" width="224" height="72" rx="10" fill="#111113" stroke="#27272A" />
            <line x1="30" y1="254" x2="66" y2="254" stroke="#10B981" strokeWidth="4" />
            <text x="76" y="258" className="fill-zinc-300 font-mono-num text-[10px]">Wired LAN Uplink</text>
            <line x1="30" y1="280" x2="66" y2="280" stroke="#38BDF8" strokeWidth="2.8" />
            <text x="76" y="284" className="fill-zinc-300 font-mono-num text-[10px]">WAN / Wi-Fi Link</text>
          </g>

          {/* TOP ROW: Internet / ISP Gateway + WAN Targets */}
          <g
            tabIndex={0}
            role="button"
            aria-label={`Inspect ${ispHop?.label ?? "ISP gateway"}`}
            className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
            onClick={() => selectHop(ispHop)}
            onKeyDown={handleKeyActivate(() => selectHop(ispHop))}
          >
            <rect x="330" y="20" width="250" height="58" rx="29" fill="#111113" stroke={STATUS_STROKE[ispHop?.status ?? "unknown"]} strokeOpacity="0.7" strokeWidth="1.5" />
            <circle cx="556" cy="49" r="4.5" fill={STATUS_STROKE[ispHop?.status ?? "unknown"]} />
            <text x="455" y="45" textAnchor="middle" className="fill-zinc-100 text-[14px] font-semibold">Internet · {ispHop?.label ?? "ISP Gateway"}</text>
            <text x="455" y="63" textAnchor="middle" className="fill-sky-400 font-mono-num text-[10.5px]">
              {ispHop?.host ?? "WAN Uplink"} · {fmtMs(ispHop?.median_rtt_ms)}
            </text>
          </g>

          {/* Orthogonal branch Internet -> all WAN Targets */}
          <path d="M580,49 H640" fill="none" stroke="#38BDF8" strokeWidth="2" strokeDasharray="4 4" />
          {wanHops.length > 1 && <path d="M850,49 H864" fill="none" stroke="#38BDF8" strokeWidth="2" strokeDasharray="4 4" />}
          {wanHops.length > 2 && <path d="M1074,49 H1088" fill="none" stroke="#38BDF8" strokeWidth="2" strokeDasharray="4 4" />}
          {wanHops.slice(0, 3).map((hop, i) => {
            const x = 640 + i * 224;
            const col = STATUS_STROKE[hop.status] ?? "#52525B";
            return (
              <g
                key={hop.hop_id}
                tabIndex={0}
                role="button"
                aria-label={`Inspect WAN target ${hop.label}`}
                className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
                onClick={() => selectHop(hop)}
                onKeyDown={handleKeyActivate(() => selectHop(hop))}
              >
                <rect x={x} y="20" width="210" height="58" rx="10" fill="#111113" stroke={col} strokeOpacity="0.55" strokeWidth="1.4" />
                <circle cx={x + 194} cy="36" r="4" fill={col} />
                <text x={x + 14} y="38" className="fill-zinc-500 font-mono-num text-[9.5px]">WAN TARGET</text>
                <text x={x + 14} y="55" className="fill-zinc-100 text-[12.5px] font-medium">{hop.label}</text>
                <text x={x + 14} y="70" className="fill-zinc-400 font-mono-num text-[10.5px]">{hop.host} · {fmtMs(hop.median_rtt_ms)}</text>
              </g>
            );
          })}

          {/* Orthogonal WAN Link: Internet -> Router */}
          <path d="M455,78 V122 H578 V176" fill="none" stroke={STATUS_STROKE[ispHop?.status ?? "unknown"]} strokeWidth="3.5" />
          <rect x="468" y="110" width="96" height="20" rx="5" fill="#09090B" stroke="#27272A" />
          <text x="516" y="124" textAnchor="middle" className="fill-sky-400 font-mono-num text-[9.5px]">WAN · {fmtMs(ispHop?.median_rtt_ms)}</text>

          {/* FOLDER-TABBED ROUTER CARD */}
          <g
            tabIndex={0}
            role="button"
            aria-label={`Inspect router ${routerDev?.custom_name || routerHop?.label || routerIp}`}
            className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
            onClick={() => selectHop(routerHop)}
            onKeyDown={handleKeyActivate(() => selectHop(routerHop))}
          >
            <path d="M280,140 H540 Q550,140 550,150 V162 H270 V150 Q270,140 280,140 Z" fill="#18181B" stroke="#27272A" />
            <text x="282" y="155" className="fill-zinc-100 text-[11.5px] font-semibold">
              {routerDev?.custom_name || routerDev?.detected_services?.[0] || "LAN Gateway"}
            </text>
            <text x="424" y="155" className="fill-emerald-400 font-mono-num text-[10px]">· Router</text>
            <rect x="270" y="162" width="540" height="104" rx="10" fill="#111113" stroke={STATUS_STROKE[routerHop?.status ?? "unknown"]} strokeOpacity="0.65" strokeWidth="1.5" />
            <circle cx="792" cy="180" r="4.5" fill={STATUS_STROKE[routerHop?.status ?? "unknown"]} />
            <text x="288" y="190" className="fill-emerald-400 font-mono-num text-[11px]">{routerIp} · RTT {fmtMs(routerHop?.median_rtt_ms)}</text>
            <text x="288" y="210" className="fill-zinc-400 font-mono-num text-[10px]">{routerDev?.vendor || "Default Gateway"} · Loss {(routerHop?.loss_pct ?? 0).toFixed(1)}%</text>
            <text x="288" y="230" className="fill-amber-300 font-mono-num text-[10px]">Syslog {(overview?.syslog_count_24h ?? 0).toLocaleString()} events (24h · UDP :514)</text>

            {/* Physical Port Block */}
            <rect x="540" y="182" width="248" height="64" rx="7" fill="#09090B" stroke="#27272A" />
            {[
              { label: "WAN", col: "#38BDF8" },
              { label: "LAN1", col: "#10B981" },
              { label: "LAN2", col: null },
              { label: "LAN3", col: null },
              { label: "LAN4", col: null },
            ].map((p, idx) => {
              const px = 556 + idx * 46;
              return (
                <g key={p.label}>
                  <text x={px + 13} y="198" textAnchor="middle" className="fill-zinc-400 font-mono-num text-[8.5px]">{p.label}</text>
                  <rect x={px} y="203" width="26" height="24" rx="3" fill="#18181B" stroke={p.col ?? "#3F3F46"} strokeWidth="1.2" />
                  <rect x={px + 6} y="207" width="14" height="10" rx="1.5" fill="#09090B" stroke="#27272A" />
                  <rect x={px + 4} y="221" width="18" height="3.5" rx="1.5" fill={p.col ?? "#27272A"} />
                </g>
              );
            })}
          </g>

          {/* Orthogonal Bus: Router -> LAN & Wi-Fi Clients */}
          <path d="M810,214 H862 V146 H890" fill="none" stroke="#38BDF8" strokeWidth="2.5" />
          <rect x="814" y="222" width="72" height="18" rx="4" fill="#09090B" stroke="#27272A" />
          <text x="850" y="234" textAnchor="middle" className="fill-sky-400 font-mono-num text-[9px]">LAN / Wi-Fi</text>

          {/* Discovered Clients Panel */}
          <g>
            <path d="M900,96 H1120 Q1130,96 1130,106 V118 H890 V106 Q890,96 900,96 Z" fill="#18181B" stroke="#27272A" />
            <text x="902" y="111" className="fill-zinc-100 text-[11px] font-semibold">LAN &amp; Wi-Fi Clients</text>
            <text x="1030" y="111" className="fill-sky-400 font-mono-num text-[10px]">· {clientDevices.filter((d) => d.is_online).length}/{clientDevices.length} online</text>
            <rect x="890" y="118" width="414" height="234" rx="10" fill="#111113" stroke="#27272A" />
            {clientDevices.slice(0, clientDevices.length > 6 ? 5 : 6).map((d, i) => {
              const col = i % 2;
              const row = Math.floor(i / 2);
              const cx = 904 + col * 198;
              const cy = 132 + row * 70;
              return (
                <g
                  key={d.mac}
                  tabIndex={0}
                  role="button"
                  aria-label={`Inspect client ${d.custom_name || d.hostname || d.ip}`}
                  className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
                  onClick={() =>
                    setSelected({
                      title: d.custom_name || d.hostname || d.device_type || d.ip,
                      subtitle: `${d.ip} · ${d.mac}`,
                      lines: [
                        `Type: ${d.device_type}`,
                        `Vendor: ${d.vendor}`,
                        d.open_ports?.length ? `Open Ports: ${d.open_ports.join(", ")}` : "No common ports open",
                      ],
                      action: { label: "Manage in Devices", page: "devices" },
                    })
                  }
                  onKeyDown={handleKeyActivate(() =>
                    setSelected({
                      title: d.custom_name || d.hostname || d.device_type || d.ip,
                      subtitle: `${d.ip} · ${d.mac}`,
                      lines: [
                        `Type: ${d.device_type}`,
                        `Vendor: ${d.vendor}`,
                        d.open_ports?.length ? `Open Ports: ${d.open_ports.join(", ")}` : "No common ports open",
                      ],
                      action: { label: "Manage in Devices", page: "devices" },
                    }),
                  )}
                >
                  <rect x={cx} y={cy} width="188" height="58" rx="8" fill="#18181B" stroke="#27272A" />
                  <circle cx={cx + 14} cy={cy + 18} r="3.5" fill={d.is_online ? "#10B981" : "#52525B"} />
                  <text x={cx + 24} y={cy + 21} className="fill-zinc-100 text-[11px] font-medium">
                    {(d.custom_name || d.hostname || d.device_type || "Device").slice(0, 18)}
                  </text>
                  <text x={cx + 14} y={cy + 37} className="fill-zinc-400 font-mono-num text-[9.5px]">{d.ip}</text>
                  <text x={cx + 14} y={cy + 50} className="fill-zinc-500 text-[9px]">{d.vendor.slice(0, 24)}</text>
                </g>
              );
            })}
            {clientDevices.length > 6 && (
              <g
                tabIndex={0}
                role="button"
                aria-label={`View ${clientDevices.length - 5} more clients in Devices`}
                className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
                onClick={() => onNavigate("devices")}
                onKeyDown={handleKeyActivate(() => onNavigate("devices"))}
              >
                <rect x="1102" y="272" width="188" height="60" rx="8" fill="#18181B" stroke="#3F3F46" strokeDasharray="4 3" />
                <text x="1196" y="298" textAnchor="middle" className="fill-sky-400 font-mono-num text-[11px] font-medium">
                  +{clientDevices.length - 5} more clients
                </text>
                <text x="1196" y="315" textAnchor="middle" className="fill-zinc-400 text-[9.5px]">
                  Open Devices →
                </text>
              </g>
            )}
          </g>

          {/* Orthogonal Uplink: Router LAN1 -> Host / Infrastructure */}
          <path d="M615,246 V320 H660 V392" fill="none" stroke="#10B981" strokeWidth="4" />
          <rect x="626" y="308" width="106" height="20" rx="5" fill="#09090B" stroke="#27272A" />
          <text x="679" y="322" textAnchor="middle" className="fill-emerald-400 font-mono-num text-[9.5px]">LAN Uplink</text>

          {/* BOTTOM CONTAINER: Dynamic Proxmox VE Fleet OR Discovered LAN Infrastructure */}
          <path d="M26,368 H430 Q440,368 440,378 V392 H16 V378 Q16,368 26,368 Z" fill="#18181B" stroke="#27272A" />
          <circle cx="30" cy="381" r="4" fill="#10B981" />
          <text x="42" y="385" className="fill-zinc-100 text-[11.5px] font-semibold">
            {pve?.available ? pve.node || "Proxmox VE" : "LAN Infrastructure & Services"}
            <tspan dx="10" className="fill-amber-400 font-mono-num text-[10px] font-normal">
              {pve?.available
                ? `· ${pve.detail}`
                : `· ${serverDevices.length} server(s) discovered`}
            </tspan>
          </text>
          <rect x="16" y="392" width="1288" height="452" rx="12" fill="#111113" stroke="#27272A" strokeWidth="1.4" />

          {/* Left Summary Column */}
          <text x="32" y="418" className="fill-zinc-500 font-mono-num text-[10px]">INFRASTRUCTURE SUMMARY</text>
          {[
            { k: "GATEWAY", v: routerIp, s: `RTT ${fmtMs(routerHop?.median_rtt_ms)}`, c: "#10B981" },
            { k: "ISP HOP", v: ispHop?.host ?? "Not set", s: `RTT ${fmtMs(ispHop?.median_rtt_ms)}`, c: "#38BDF8" },
            { k: "DEVICES", v: `${overview?.online_devices ?? 0} / ${overview?.total_devices ?? 0}`, s: "Online LAN hosts", c: "#A78BFA" },
            { k: "DNS", v: overview?.adguard.available ? `${overview.adguard.blocked_pct}% blocked` : "Local / Unset", s: `${(overview?.adguard.queries_24h ?? 0).toLocaleString()} queries (24h)`, c: "#F59E0B" },
            { k: "SYSLOG", v: `${(overview?.syslog_count_24h ?? 0).toLocaleString()}`, s: "Router events (24h)", c: "#10B981" },
            { k: "PROXMOX", v: pve?.available ? `${pve.guests.length} Guests` : "Optional API", s: pve?.available ? pve.node : "Set NETLENS_PVE_URL", c: "#38BDF8" },
          ].map((hw, i) => (
            <g key={hw.k} transform={`translate(32, ${428 + i * 66})`}>
              <rect x="0" y="0" width="216" height="56" rx="7" fill="#18181B" stroke="#27272A" />
              <rect x="0" y="0" width="3" height="56" rx="1.5" fill={hw.c} />
              <text x="12" y="16" className="font-mono-num text-[9px]" fill={hw.c}>{hw.k}</text>
              <text x="12" y="33" className="fill-zinc-100 text-[11.5px] font-semibold">{hw.v}</text>
              <text x="12" y="47" className="fill-zinc-500 font-mono-num text-[9.5px]">{hw.s}</text>
            </g>
          ))}

          {/* Right 4-Column Dynamic Grid (Proxmox Guests if synced, else discovered LAN servers) */}
          {pve?.available ? (
            guestColumns.map((col, gIdx) => {
              const gx = 266 + gIdx * 258;
              return (
                <g key={col.name}>
                  <rect x={gx} y="408" width="246" height="420" rx="9" fill="#0B0B0D" stroke="#27272A" />
                  <text x={gx + 12} y="428" className="font-mono-num text-[10px] font-semibold" fill={col.accent}>{col.name}</text>
                  <text x={gx + 234} y="428" textAnchor="end" className="fill-zinc-600 font-mono-num text-[9.5px]">{col.items.length}</text>
                  {col.items.slice(0, col.items.length > 6 ? 5 : 6).map((guest, cIdx) => {
                    const cy = 440 + cIdx * 62;
                    const dev = deviceByName.get(guest.name.toLowerCase());
                    const cleanServices = informativeServices(dev?.detected_services);
                    const online = guest.status === "running";
                    const detailLines = [
                      `Status: ${guest.status.toUpperCase()}`,
                      `PVE ${guest.kind.toUpperCase()} · ${guest.cpus}c · ${guest.maxmem_mb} MB RAM`,
                      cleanServices.length
                        ? `Apps: ${cleanServices.join(", ")}`
                        : dev?.open_ports?.length
                          ? `Ports: ${dev.open_ports.join(", ")}`
                          : `Node: ${guest.node}`,
                    ];
                    return (
                      <g
                        key={guest.vmid}
                        tabIndex={0}
                        role="button"
                        aria-label={`Inspect ${guest.kind} ${guest.vmid} ${guest.name}`}
                        className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
                        onClick={() =>
                          setSelected({
                            title: `${guest.kind.toUpperCase()} ${guest.vmid} · ${guest.name}`,
                            subtitle: dev?.ip || guest.node,
                            lines: detailLines,
                            action: { label: "Manage in Devices", page: "devices" },
                          })
                        }
                        onKeyDown={handleKeyActivate(() =>
                          setSelected({
                            title: `${guest.kind.toUpperCase()} ${guest.vmid} · ${guest.name}`,
                            subtitle: dev?.ip || guest.node,
                            lines: detailLines,
                            action: { label: "Manage in Devices", page: "devices" },
                          }),
                        )}
                      >
                        <rect x={gx + 10} y={cy} width="226" height="52" rx="7" fill="#141417" stroke="#27272A" />
                        <circle cx={gx + 22} cy={cy + 19} r="3.5" fill={online ? "#10B981" : "#52525B"} />
                        <text x={gx + 32} y={cy + 22} className="fill-zinc-100 text-[11.5px] font-semibold">{guest.name.slice(0, 16)}</text>
                        <text x={gx + 226} y={cy + 22} textAnchor="end" className="font-mono-num text-[9.5px]" fill={col.accent}>{guest.kind.toUpperCase()} {guest.vmid}</text>
                        <text x={gx + 32} y={cy + 39} className="fill-zinc-400 text-[10px]">
                          {(cleanServices[0] || `${guest.cpus}c · ${guest.maxmem_mb} MB`).slice(0, 20)}
                        </text>
                        <text x={gx + 226} y={cy + 39} textAnchor="end" className="fill-zinc-500 font-mono-num text-[9.5px]">{dev?.ip || guest.status}</text>
                      </g>
                    );
                  })}
                  {col.items.length > 6 && (
                    <g
                      tabIndex={0}
                      role="button"
                      aria-label={`View ${col.items.length - 5} more ${col.name} guests in Devices`}
                      className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
                      onClick={() => onNavigate("devices")}
                      onKeyDown={handleKeyActivate(() => onNavigate("devices"))}
                    >
                      <rect x={gx + 10} y={440 + 5 * 62} width="226" height="52" rx="7" fill="#18181B" stroke="#3F3F46" strokeDasharray="4 3" />
                      <text x={gx + 123} y={440 + 5 * 62 + 23} textAnchor="middle" className="fill-sky-400 font-mono-num text-[10.5px] font-medium">
                        +{col.items.length - 5} more in {col.name}
                      </text>
                      <text x={gx + 123} y={440 + 5 * 62 + 39} textAnchor="middle" className="fill-zinc-400 text-[9.5px]">
                        Open Devices →
                      </text>
                    </g>
                  )}
                </g>
              );
            })
          ) : (
            <g>
              <rect x="266" y="408" width="1022" height="420" rx="9" fill="#0B0B0D" stroke="#27272A" />
              <text x="282" y="432" className="font-mono-num text-[10px] font-semibold fill-emerald-400">
                DISCOVERED SERVERS &amp; SERVICES ({serverDevices.length})
              </text>
              {serverDevices.slice(0, serverDevices.length > 16 ? 15 : 16).map((d, idx) => {
                const col = idx % 4;
                const row = Math.floor(idx / 4);
                const sx = 280 + col * 250;
                const sy = 448 + row * 90;
                return (
                  <g
                    key={d.mac}
                    tabIndex={0}
                    role="button"
                    aria-label={`Inspect host ${d.custom_name || d.hostname || d.ip}`}
                    className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
                    onClick={() =>
                      setSelected({
                        title: d.custom_name || d.hostname || d.ip,
                        subtitle: `${d.ip} · ${d.mac}`,
                        lines: [
                          `Status: ${d.is_online ? "ONLINE" : "Offline"}`,
                          `Type: ${d.device_type}`,
                          d.detected_services?.length ? `Apps: ${d.detected_services.join(", ")}` : `Ports: ${d.open_ports.join(", ") || "None"}`,
                        ],
                        action: { label: "Manage in Devices", page: "devices" },
                      })
                    }
                    onKeyDown={handleKeyActivate(() =>
                      setSelected({
                        title: d.custom_name || d.hostname || d.ip,
                        subtitle: `${d.ip} · ${d.mac}`,
                        lines: [
                          `Status: ${d.is_online ? "ONLINE" : "Offline"}`,
                          `Type: ${d.device_type}`,
                          d.detected_services?.length ? `Apps: ${d.detected_services.join(", ")}` : `Ports: ${d.open_ports.join(", ") || "None"}`,
                        ],
                        action: { label: "Manage in Devices", page: "devices" },
                      }),
                    )}
                  >
                    <rect x={sx} y={sy} width="236" height="74" rx="8" fill="#141417" stroke="#27272A" />
                    <circle cx={sx + 14} cy={sy + 20} r="3.5" fill={d.is_online ? "#10B981" : "#52525B"} />
                    <text x={sx + 24} y={sy + 23} className="fill-zinc-100 text-[11.5px] font-semibold">
                      {(d.custom_name || d.hostname || d.ip).slice(0, 20)}
                    </text>
                    <text x={sx + 14} y={sy + 42} className="fill-zinc-400 font-mono-num text-[10px]">{d.ip}</text>
                    <text x={sx + 14} y={sy + 59} className="fill-sky-400 text-[9.5px]">
                      {(d.detected_services?.[0] || d.device_type).slice(0, 26)}
                    </text>
                  </g>
                );
              })}
              {serverDevices.length > 16 && (
                <g
                  tabIndex={0}
                  role="button"
                  aria-label={`View ${serverDevices.length - 15} more servers in Devices`}
                  className="cursor-pointer focus:outline-none focus-visible:outline-2 focus-visible:outline-emerald-400"
                  onClick={() => onNavigate("devices")}
                  onKeyDown={handleKeyActivate(() => onNavigate("devices"))}
                >
                  <rect x={280 + 3 * 250} y={448 + 3 * 90} width="236" height="74" rx="8" fill="#18181B" stroke="#3F3F46" strokeDasharray="4 3" />
                  <text x={280 + 3 * 250 + 118} y={448 + 3 * 90 + 33} textAnchor="middle" className="fill-sky-400 font-mono-num text-[11px] font-medium">
                    +{serverDevices.length - 15} more servers
                  </text>
                  <text x={280 + 3 * 250 + 118} y={448 + 3 * 90 + 50} textAnchor="middle" className="fill-zinc-400 text-[9.5px]">
                    Open Devices →
                  </text>
                </g>
              )}
            </g>
          )}
        </svg>
      </div>
    </div>
  );
}

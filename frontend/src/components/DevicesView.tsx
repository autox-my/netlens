import { Fragment, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Check, ChevronDown, ChevronRight, Copy, Fingerprint, Laptop, Pencil, Search, Server, Shield, ShieldAlert, X } from "lucide-react";
import { api } from "../api";
import { PORT_HINTS } from "../constants";
import type { DeviceRecord } from "../types";

type FilterMode = "all" | "online" | "infra" | "clients" | "untrusted" | "private";
type SortMode = "risk" | "ip" | "name" | "last_seen";

const GENERIC_SERVICES = new Set([
  "login",
  "log in",
  "sign in",
  "signin",
  "index",
  "home",
  "welcome",
  "dashboard",
  "admin",
  "error",
  "redirecting",
  "loading",
]);

const isInfraDevice = (d: DeviceRecord) => {
  const t = (d.device_type ?? "").toLowerCase();
  return (
    t.includes("router") ||
    t.includes("gateway") ||
    t.includes("proxmox") ||
    t.includes("server") ||
    t.includes("nas") ||
    t.includes("switch") ||
    t.includes("ap")
  );
};

const hasPortDrift = (d: DeviceRecord) =>
  d.trusted && (d.open_ports ?? []).some((p) => !(d.approved_ports ?? []).includes(p));

const cleanServices = (services?: string[]) =>
  (services ?? []).filter((s) => !GENERIC_SERVICES.has(s.trim().toLowerCase()));

const fmtRelative = (iso: string) => {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
};

const ipToNum = (ip: string) => {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return 0;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
};

interface Props {
  devices: DeviceRecord[];
  onRefresh: () => void;
}

export function DevicesView({ devices, onRefresh }: Props) {
  const [filter, setFilter] = useState<FilterMode>("all");
  const [sortBy, setSortBy] = useState<SortMode>("risk");
  const [search, setSearch] = useState("");
  const [expandedMac, setExpandedMac] = useState<string | null>(null);
  const [editingMac, setEditingMac] = useState<string | null>(null);
  const [draftName, setDraftName] = useState("");
  const [busyMac, setBusyMac] = useState<string | null>(null);
  const [copiedMd, setCopiedMd] = useState(false);
  const [maskPii, setMaskPii] = useState(true);
  const [actionError, setActionError] = useState<string | null>(null);
  const searchRef = useRef<HTMLInputElement | null>(null);

  // `/` focuses device search; `Escape` clears & blurs when focused
  useEffect(() => {
    const onKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (e.key === "/" && target && target.tagName !== "INPUT" && target.tagName !== "TEXTAREA" && target.tagName !== "SELECT") {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const counts = useMemo(() => {
    let online = 0;
    let infra = 0;
    let untrusted = 0;
    let drift = 0;
    let priv = 0;
    for (const d of devices) {
      if (d.is_online) online++;
      if (isInfraDevice(d)) infra++;
      if (!d.trusted) untrusted++;
      if (hasPortDrift(d)) drift++;
      if (d.randomized_mac) priv++;
    }
    return {
      total: devices.length,
      online,
      infra,
      clients: devices.length - infra,
      untrusted,
      drift,
      needsReview: untrusted + drift,
      priv,
    };
  }, [devices]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = devices.filter((d) => {
      if (filter === "online" && !d.is_online) return false;
      if (filter === "infra" && !isInfraDevice(d)) return false;
      if (filter === "clients" && isInfraDevice(d)) return false;
      if (filter === "untrusted" && d.trusted && !hasPortDrift(d)) return false;
      if (filter === "private" && !d.randomized_mac) return false;
      if (!q) return true;
      return (
        d.ip.toLowerCase().includes(q) ||
        d.mac.toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q) ||
        (d.device_type ?? "").toLowerCase().includes(q) ||
        (d.recent_domains ?? []).some((dom) => dom.toLowerCase().includes(q)) ||
        (d.custom_name ?? "").toLowerCase().includes(q) ||
        (d.hostname ?? "").toLowerCase().includes(q)
      );
    });

    const sorted = [...list];
    sorted.sort((a, b) => {
      if (sortBy === "ip") return ipToNum(a.ip) - ipToNum(b.ip);
      if (sortBy === "name") {
        const na = (a.custom_name || a.hostname || a.ip).toLowerCase();
        const nb = (b.custom_name || b.hostname || b.ip).toLowerCase();
        return na.localeCompare(nb);
      }
      if (sortBy === "last_seen") {
        return new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime();
      }
      // Default "risk": untrusted / drift first, then online, then infra, then IP
      const score = (d: DeviceRecord) =>
        (!d.trusted ? 4 : 0) + (hasPortDrift(d) ? 3 : 0) + (d.is_online ? 2 : 0) + (isInfraDevice(d) ? 1 : 0);
      const diff = score(b) - score(a);
      return diff !== 0 ? diff : ipToNum(a.ip) - ipToNum(b.ip);
    });
    return sorted;
  }, [devices, filter, sortBy, search]);

  const handleCopyMarkdown = async () => {
    setActionError(null);
    try {
      const md = await api.devicesMarkdown(maskPii);
      await navigator.clipboard.writeText(md);
      setCopiedMd(true);
      setTimeout(() => setCopiedMd(false), 2000);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to copy device inventory markdown");
    }
  };

  const toggleTrust = async (d: DeviceRecord) => {
    setBusyMac(d.mac);
    setActionError(null);
    try {
      await api.patchDevice(d.mac, { trusted: !d.trusted });
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to update device trust");
    } finally {
      setBusyMac(null);
    }
  };

  const approvePorts = async (mac: string) => {
    setBusyMac(mac);
    setActionError(null);
    try {
      await api.approveDevicePorts(mac);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to approve device ports");
    } finally {
      setBusyMac(null);
    }
  };

  const saveName = async (mac: string) => {
    setBusyMac(mac);
    setActionError(null);
    try {
      await api.patchDevice(mac, { custom_name: draftName.trim() });
      setEditingMac(null);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to save device name");
    } finally {
      setBusyMac(null);
    }
  };

  const handleRenameKeyDown = (e: KeyboardEvent<HTMLInputElement>, mac: string) => {
    if (e.key === "Enter") {
      void saveName(mac);
    } else if (e.key === "Escape") {
      setEditingMac(null);
    }
  };

  const filterButtons: Array<{ id: FilterMode; label: string; count: number }> = [
    { id: "all", label: "All", count: counts.total },
    { id: "online", label: "Online", count: counts.online },
    { id: "infra", label: "Infra", count: counts.infra },
    { id: "clients", label: "Clients", count: counts.clients },
    { id: "untrusted", label: "Review", count: counts.needsReview },
  ];

  return (
    <div className="space-y-4">
      {actionError && (
        <div role="alert" className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/25 px-4 py-2.5 text-xs text-rose-200">
          <span>{actionError}</span>
          <button type="button" onClick={() => setActionError(null)} className="text-rose-300 hover:text-rose-100">
            Dismiss
          </button>
        </div>
      )}

      {/* Fleet Posture Strip (4 clickable recessed tiles) */}
      <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
        <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
          <button
            type="button"
            onClick={() => setFilter(filter === "online" ? "all" : "online")}
            className={`rounded-lg border px-3 py-2.5 text-left transition-colors ${
              filter === "online" ? "border-emerald-500/40 bg-emerald-500/10" : "border-zinc-800/80 bg-[#09090B]/80 hover:border-zinc-700"
            }`}
          >
            <div className="flex items-center justify-between text-[11px] text-zinc-400">
              <span>Online Fleet</span>
              <Laptop className="h-3.5 w-3.5 text-emerald-400" />
            </div>
            <div className="mt-1 font-mono-num text-lg font-semibold text-zinc-100">
              {counts.online} <span className="text-xs font-normal text-zinc-500">/ {counts.total}</span>
            </div>
            <div className="text-[11px] text-zinc-500">Active ARP &amp; L2 neighbors</div>
          </button>

          <button
            type="button"
            onClick={() => setFilter(filter === "infra" ? "all" : "infra")}
            className={`rounded-lg border px-3 py-2.5 text-left transition-colors ${
              filter === "infra" ? "border-sky-500/40 bg-sky-500/10" : "border-zinc-800/80 bg-[#09090B]/80 hover:border-zinc-700"
            }`}
          >
            <div className="flex items-center justify-between text-[11px] text-zinc-400">
              <span>Infrastructure</span>
              <Server className="h-3.5 w-3.5 text-sky-400" />
            </div>
            <div className="mt-1 font-mono-num text-lg font-semibold text-zinc-100">{counts.infra}</div>
            <div className="text-[11px] text-zinc-500">Router, hosts &amp; LXCs</div>
          </button>

          <button
            type="button"
            onClick={() => setFilter(filter === "untrusted" ? "all" : "untrusted")}
            className={`rounded-lg border px-3 py-2.5 text-left transition-colors ${
              filter === "untrusted"
                ? "border-amber-500/40 bg-amber-500/10"
                : "border-zinc-800/80 bg-[#09090B]/80 hover:border-zinc-700"
            }`}
          >
            <div className="flex items-center justify-between text-[11px] text-zinc-400">
              <span>Needs Review</span>
              <ShieldAlert className={`h-3.5 w-3.5 ${counts.needsReview > 0 ? "text-amber-400" : "text-emerald-400"}`} />
            </div>
            <div className={`mt-1 font-mono-num text-lg font-semibold ${counts.needsReview > 0 ? "text-amber-300" : "text-emerald-300"}`}>
              {counts.needsReview}
            </div>
            <div className="text-[11px] text-zinc-500">
              {counts.untrusted} untrusted · {counts.drift} port drift
            </div>
          </button>

          <button
            type="button"
            onClick={() => setFilter(filter === "private" ? "all" : "private")}
            className={`rounded-lg border px-3 py-2.5 text-left transition-colors ${
              filter === "private" ? "border-violet-500/40 bg-violet-500/10" : "border-zinc-800/80 bg-[#09090B]/80 hover:border-zinc-700"
            }`}
          >
            <div className="flex items-center justify-between text-[11px] text-zinc-400">
              <span>Private MACs</span>
              <Fingerprint className="h-3.5 w-3.5 text-violet-400" />
            </div>
            <div className="mt-1 font-mono-num text-lg font-semibold text-zinc-100">{counts.priv}</div>
            <div className="text-[11px] text-zinc-500">Randomized mobile addresses</div>
          </button>
        </div>

        {/* Search + Counted Filters + Sort + Export */}
        <div className="mt-3.5 flex flex-col gap-2.5 border-t border-zinc-800/70 pt-3.5 lg:flex-row lg:flex-wrap lg:items-center lg:justify-between">
          <div className="relative w-full lg:max-w-xs lg:flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
            <input
              ref={searchRef}
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  setSearch("");
                  e.currentTarget.blur();
                }
              }}
              aria-label="Filter devices by IP, MAC, vendor, or name"
              placeholder="Filter by IP, MAC, vendor, domain…"
              className="min-h-[38px] w-full rounded-lg border border-zinc-800 bg-[#09090B] py-1.5 pl-9 pr-9 text-base text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none sm:min-h-0 sm:text-xs"
            />
            {!search && (
              <kbd className="pointer-events-none absolute right-2.5 top-1/2 hidden -translate-y-1/2 rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono-num text-[10px] text-zinc-500 sm:inline-block">
                /
              </kbd>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap rounded-lg border border-zinc-800 bg-[#09090B] p-0.5 text-xs">
              {filterButtons.map((btn) => (
                <button
                  key={btn.id}
                  type="button"
                  onClick={() => setFilter(btn.id)}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 transition-colors ${
                    filter === btn.id ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  <span>{btn.label}</span>
                  <span className="font-mono-num text-[10px] text-zinc-500">{btn.count}</span>
                </button>
              ))}
            </div>

            <select
              aria-label="Sort devices"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as SortMode)}
              className="rounded-lg border border-zinc-800 bg-[#09090B] px-2.5 py-1.5 text-xs text-zinc-300 focus:border-zinc-600 focus:outline-none"
            >
              <option value="risk">Sort: Risk &amp; Status</option>
              <option value="ip">Sort: IP Address</option>
              <option value="name">Sort: Name</option>
              <option value="last_seen">Sort: Last Seen</option>
            </select>

            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-zinc-400 select-none">
              <input
                type="checkbox"
                checked={maskPii}
                onChange={(e) => setMaskPii(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-950 text-emerald-500 focus:ring-emerald-500/40"
              />
              <span>Mask PII</span>
            </label>

            <button
              type="button"
              onClick={handleCopyMarkdown}
              className="touch-target inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-[#18181B] px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800 sm:py-1"
            >
              {copiedMd ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5 text-zinc-400" />}
              {copiedMd ? "Copied" : "Markdown"}
            </button>
          </div>
        </div>
      </section>

      {/* Mobile card list (<768px) */}
      <div className="space-y-2.5 md:hidden">
        {filtered.map((d) => {
          const hasUnapproved = hasPortDrift(d);
          const services = cleanServices(d.detected_services);
          return (
            <article key={d.mac} className="rounded-xl border border-zinc-800/80 bg-[#111113] p-3.5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full ${d.is_online ? "bg-emerald-400" : "bg-zinc-600"}`}
                    aria-hidden="true"
                  />
                  <span className="sr-only">{d.is_online ? "Online" : "Offline"}</span>
                  {editingMac === d.mac ? (
                    <div className="flex items-center gap-1.5">
                      <input
                        autoFocus
                        value={draftName}
                        onChange={(e) => setDraftName(e.target.value)}
                        onKeyDown={(e) => handleRenameKeyDown(e, d.mac)}
                        aria-label="Custom device name"
                        className="w-36 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-base text-zinc-100 focus:border-emerald-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        aria-label="Save device name"
                        onClick={() => saveName(d.mac)}
                        className="touch-target inline-flex items-center justify-center rounded border border-emerald-500/40 bg-emerald-500/15 px-2 text-emerald-300"
                      >
                        <Check className="h-4 w-4" />
                      </button>
                      <button
                        type="button"
                        aria-label="Cancel rename"
                        onClick={() => setEditingMac(null)}
                        className="touch-target inline-flex items-center justify-center rounded border border-zinc-700 px-2 text-zinc-400"
                      >
                        <X className="h-4 w-4" />
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => {
                        setEditingMac(d.mac);
                        setDraftName(d.custom_name || d.hostname || "");
                      }}
                      className="truncate text-left text-sm font-medium text-zinc-100 hover:text-emerald-300"
                    >
                      {d.custom_name || d.hostname || <span className="italic text-zinc-400">Unnamed device</span>}
                    </button>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {hasUnapproved && (
                    <button
                      type="button"
                      disabled={busyMac === d.mac}
                      onClick={() => approvePorts(d.mac)}
                      className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-1 text-[11px] font-medium text-amber-300 disabled:opacity-50"
                    >
                      Approve
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busyMac === d.mac}
                    onClick={() => toggleTrust(d)}
                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium disabled:opacity-50 ${
                      d.trusted
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                    }`}
                  >
                    {d.trusted ? <Shield className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
                    {d.trusted ? "Trusted" : "New"}
                  </button>
                </div>
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono-num text-[11px] text-zinc-400">
                <span className="text-zinc-200">{d.ip}</span>
                <span className="text-zinc-500">{d.mac}</span>
                {d.randomized_mac ? (
                  <span className="rounded bg-violet-500/15 px-1.5 py-0.5 text-[10px] text-violet-300">Private MAC</span>
                ) : (
                  <span>{d.vendor}</span>
                )}
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                {d.device_type && d.device_type !== "Unknown" && (
                  <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] text-zinc-300">{d.device_type}</span>
                )}
                {services.map((svc) => (
                  <span key={svc} className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[11px] text-sky-300">
                    {svc}
                  </span>
                ))}
                {(d.open_ports ?? []).slice(0, 4).map((p) => {
                  const unapproved = d.trusted && !(d.approved_ports ?? []).includes(p);
                  return (
                    <span
                      key={p}
                      className={`rounded px-1.5 py-0.5 font-mono-num text-[10px] ${
                        unapproved
                          ? "border border-amber-500/40 bg-amber-500/15 text-amber-300"
                          : "bg-zinc-900 text-zinc-400"
                      }`}
                    >
                      :{p}
                    </span>
                  );
                })}
              </div>

              <div className="mt-2 flex items-center justify-between text-[11px] text-zinc-500">
                <span className="truncate pr-2">
                  {d.recent_domains?.length ? `DNS: ${d.recent_domains.slice(0, 2).join(" · ")}` : ""}
                </span>
                <span className={`shrink-0 font-mono-num ${d.is_online ? "text-emerald-400/80" : "text-zinc-500"}`}>
                  {d.is_online ? "Live" : fmtRelative(d.last_seen)}
                </span>
              </div>
            </article>
          );
        })}
        {filtered.length === 0 && (
          <div className="rounded-xl border border-zinc-800/80 bg-[#111113] py-10 text-center text-xs text-zinc-500">
            No devices match this filter.
          </div>
        )}
      </div>

      {/* Desktop 6-column table (>=768px) */}
      <div
        tabIndex={0}
        role="region"
        aria-label="Discovered LAN devices table"
        className="table-wrapper hidden rounded-xl border border-zinc-800/80 bg-[#111113] focus:outline-none focus-visible:ring-1 focus-visible:ring-emerald-400/60 md:block"
      >
        <table className="w-full text-left text-xs">
          <thead className="sticky top-0 z-10 border-b border-zinc-800 bg-[#09090B]/95 font-mono-num text-[11px] uppercase tracking-wider text-zinc-500 backdrop-blur">
            <tr>
              <th className="px-4 py-3">Device</th>
              <th className="px-4 py-3">Services &amp; Ports</th>
              <th className="px-4 py-3">IP / MAC</th>
              <th className="px-4 py-3">Vendor</th>
              <th className="px-4 py-3">Activity</th>
              <th className="px-4 py-3 text-right">Trust</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {filtered.map((d) => {
              const isExpanded = expandedMac === d.mac;
              const services = cleanServices(d.detected_services);
              const ports = d.open_ports ?? [];
              const visiblePorts = ports.slice(0, 3);
              const extraPorts = ports.length - visiblePorts.length;
              const drift = hasPortDrift(d);

              return (
                <Fragment key={d.mac}>
                  <tr className="group transition-colors hover:bg-zinc-900/50">
                    {/* 1. Device (merged live LED + inline rename + role subtitle) */}
                    <td className="px-4 py-3">
                      <div className="flex items-start gap-2.5">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`Toggle details for ${d.custom_name || d.hostname || d.ip}`}
                          onClick={() => setExpandedMac(isExpanded ? null : d.mac)}
                          className="mt-0.5 rounded p-0.5 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
                        >
                          {isExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </button>
                        <span
                          className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${
                            d.is_online ? "bg-emerald-400 shadow-[0_0_6px_rgba(16,185,129,0.5)]" : "bg-zinc-600"
                          }`}
                          aria-hidden="true"
                        />
                        <span className="sr-only">{d.is_online ? "Online" : "Offline"}</span>
                        <div className="min-w-0">
                          {editingMac === d.mac ? (
                            <div className="flex items-center gap-1">
                              <input
                                autoFocus
                                value={draftName}
                                onChange={(e) => setDraftName(e.target.value)}
                                onKeyDown={(e) => handleRenameKeyDown(e, d.mac)}
                                aria-label="Custom device name"
                                className="w-36 rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-xs text-zinc-100 focus:border-emerald-500 focus:outline-none"
                              />
                              <button
                                type="button"
                                aria-label="Save device name"
                                onClick={() => saveName(d.mac)}
                                className="text-emerald-400 hover:text-emerald-300"
                              >
                                <Check className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                aria-label="Cancel rename"
                                onClick={() => setEditingMac(null)}
                                className="text-zinc-500 hover:text-zinc-300"
                              >
                                <X className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                setEditingMac(d.mac);
                                setDraftName(d.custom_name || d.hostname || "");
                              }}
                              className="inline-flex items-center gap-1.5 text-left font-medium text-zinc-100 hover:text-emerald-300"
                              title="Click to rename"
                            >
                              <span>{d.custom_name || d.hostname || <span className="italic text-zinc-500">Unnamed</span>}</span>
                              <Pencil className="h-3 w-3 text-zinc-600 opacity-0 transition-opacity group-hover:opacity-100" />
                            </button>
                          )}
                          <div className="mt-0.5 text-[11px] text-zinc-500">
                            {d.device_type && d.device_type !== "Unknown" ? d.device_type : "LAN Client"}
                          </div>
                        </div>
                      </div>
                    </td>

                    {/* 2. Services & Ports (de-noised, capped to 3 ports) */}
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {services.map((svc) => (
                          <span
                            key={svc}
                            className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[11px] text-sky-300"
                          >
                            {svc}
                          </span>
                        ))}
                        {visiblePorts.map((p) => {
                          const unapproved = d.trusted && !(d.approved_ports ?? []).includes(p);
                          return (
                            <span
                              key={p}
                              className={`rounded px-1.5 py-0.5 font-mono-num text-[10px] ${
                                unapproved
                                  ? "border border-amber-500/40 bg-amber-500/15 text-amber-300"
                                  : "bg-zinc-900 text-zinc-400"
                              }`}
                              title={unapproved ? `Unapproved port ${p}` : PORT_HINTS[p] ?? `TCP port ${p}`}
                            >
                              :{p}
                              {PORT_HINTS[p] ? ` ${PORT_HINTS[p]}` : ""}
                            </span>
                          );
                        })}
                        {extraPorts > 0 && (
                          <button
                            type="button"
                            onClick={() => setExpandedMac(isExpanded ? null : d.mac)}
                            className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono-num text-[10px] text-zinc-400 hover:text-zinc-200"
                          >
                            +{extraPorts}
                          </button>
                        )}
                        {services.length === 0 && visiblePorts.length === 0 && (
                          <span className="text-[11px] text-zinc-600">—</span>
                        )}
                      </div>
                    </td>

                    {/* 3. IP / MAC stacked */}
                    <td className="px-4 py-3 font-mono-num">
                      <div className="text-zinc-200">{d.ip}</div>
                      <div className="mt-0.5 text-[11px] text-zinc-500">{d.mac}</div>
                    </td>

                    {/* 4. Vendor (deduplicated Private MAC) */}
                    <td className="px-4 py-3">
                      {d.randomized_mac ? (
                        <span className="inline-flex items-center rounded border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 font-mono-num text-[10px] text-violet-300">
                          Private MAC
                        </span>
                      ) : (
                        <span className="text-zinc-400">{d.vendor}</span>
                      )}
                    </td>

                    {/* 5. Single-line Activity */}
                    <td
                      className="whitespace-nowrap px-4 py-3 font-mono-num text-[11px]"
                      title={`Last seen: ${new Date(d.last_seen).toLocaleString()}`}
                    >
                      {d.is_online ? (
                        <span className="text-emerald-400/90">Live</span>
                      ) : (
                        <span className="text-zinc-500">{fmtRelative(d.last_seen)}</span>
                      )}
                    </td>

                    {/* 6. Trust / Approve */}
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {drift && (
                          <button
                            type="button"
                            disabled={busyMac === d.mac}
                            onClick={() => approvePorts(d.mac)}
                            className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-1 text-[11px] font-medium text-amber-300 transition-colors hover:bg-amber-500/25 disabled:opacity-50"
                            title="Approve current open ports as baseline"
                          >
                            Approve
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={busyMac === d.mac}
                          onClick={() => toggleTrust(d)}
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium transition-colors disabled:opacity-50 ${
                            d.trusted
                              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                              : "border-amber-500/30 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
                          }`}
                        >
                          {d.trusted ? <Shield className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
                          {d.trusted ? "Trusted" : "New"}
                        </button>
                      </div>
                    </td>
                  </tr>

                  {isExpanded && (
                    <tr className="bg-[#0C0C0E]">
                      <td colSpan={6} className="px-6 py-3 text-xs">
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                          <div>
                            <div className="font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
                              Recent DNS Clues
                            </div>
                            <div className="mt-1 font-mono-num text-[11px] text-zinc-300">
                              {d.recent_domains?.length ? d.recent_domains.join(" · ") : "No recent AdGuard queries"}
                            </div>
                          </div>
                          <div>
                            <div className="font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
                              Port Baseline
                            </div>
                            <div className="mt-1 font-mono-num text-[11px] text-zinc-300">
                              Open: {ports.length ? ports.join(", ") : "none"} · Approved:{" "}
                              {d.approved_ports?.length ? d.approved_ports.join(", ") : "none"}
                            </div>
                          </div>
                          <div>
                            <div className="font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
                              Inventory Timestamps
                            </div>
                            <div className="mt-1 font-mono-num text-[11px] text-zinc-400">
                              First seen {new Date(d.first_seen).toLocaleDateString()} · Last seen{" "}
                              {new Date(d.last_seen).toLocaleString()}
                            </div>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={6} className="py-10 text-center text-zinc-500">
                  No devices match this filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

import { useMemo, useState, type KeyboardEvent } from "react";
import { Check, Copy, Search, Shield, ShieldAlert, X } from "lucide-react";
import { api } from "../api";
import { PORT_HINTS } from "../constants";
import type { DeviceRecord } from "../types";

const fmtLastSeen = (iso: string) =>
  new Date(iso).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });

interface Props {
  devices: DeviceRecord[];
  onRefresh: () => void;
}

export function DevicesView({ devices, onRefresh }: Props) {
  const [filter, setFilter] = useState<"all" | "online" | "unknown">("all");
  const [search, setSearch] = useState("");
  const [editingMac, setEditingMac] = useState<string | null>(null);
  const [draftName, setDraftName] = useState("");
  const [busyMac, setBusyMac] = useState<string | null>(null);
  const [copiedMd, setCopiedMd] = useState(false);
  const [maskPii, setMaskPii] = useState(true);
  const [actionError, setActionError] = useState<string | null>(null);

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

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return devices.filter((d) => {
      if (filter === "online" && !d.is_online) return false;
      if (filter === "unknown" && d.trusted) return false;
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
  }, [devices, filter, search]);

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
      <div className="flex flex-col gap-3 rounded-xl border border-zinc-800/80 bg-[#111113] p-3.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:p-4">
        <div className="relative w-full sm:min-w-[220px] sm:flex-1 sm:max-w-sm">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Filter devices by IP, MAC, vendor, or name"
            placeholder="Filter by IP, MAC, vendor, name…"
            className="min-h-[40px] w-full rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pl-9 pr-3 text-base text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none focus-visible:border-emerald-400/70 focus-visible:ring-1 focus-visible:ring-emerald-400/50 sm:min-h-0 sm:text-xs"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="grid grid-cols-3 rounded-lg border border-zinc-800 bg-zinc-950 p-0.5 text-xs sm:flex">
            {(["all", "online", "unknown"] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setFilter(mode)}
                className={`touch-target rounded-md px-3 py-1.5 capitalize transition-colors sm:py-1 ${
                  filter === mode ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {mode}
              </button>
            ))}
          </div>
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
            className="touch-target inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800 sm:py-1"
          >
            {copiedMd ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5 text-zinc-400" />}
            {copiedMd ? "Copied Markdown" : "Copy Markdown"}
          </button>
        </div>
      </div>

      {/* Mobile card list (triage-friendly on <768px) */}
      <div className="space-y-2.5 md:hidden">
        {filtered.map((d) => {
          const hasUnapproved = d.trusted && d.open_ports?.some((p) => !(d.approved_ports ?? []).includes(p));
          return (
            <article key={d.mac} className="rounded-xl border border-zinc-800/80 bg-[#111113] p-3.5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full ${d.is_online ? "bg-emerald-400" : "bg-zinc-600"}`}
                    title={d.is_online ? "Online" : "Offline"}
                    aria-hidden="true"
                  />
                  <span className="sr-only">{d.is_online ? "Online" : "Offline"}</span>
                  {editingMac === d.mac ? (
                    <div className="flex items-center gap-1.5">
                      <input
                        value={draftName}
                        onChange={(e) => setDraftName(e.target.value)}
                        onKeyDown={(e) => handleRenameKeyDown(e, d.mac)}
                        aria-label="Device name"
                        className="w-36 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-base text-zinc-100 focus:border-zinc-500 focus:outline-none focus-visible:border-emerald-400/70 sm:text-xs"
                        autoFocus
                      />
                      <button
                        type="button"
                        disabled={busyMac === d.mac}
                        onClick={() => saveName(d.mac)}
                        className="flex h-8 w-8 items-center justify-center rounded bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50"
                        aria-label="Save device name"
                      >
                        <Check className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setEditingMac(null)}
                        className="flex h-8 w-8 items-center justify-center rounded border border-zinc-700 bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
                        aria-label="Cancel rename"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => {
                        setEditingMac(d.mac);
                        setDraftName(d.custom_name ?? d.hostname ?? "");
                      }}
                      className="truncate text-left text-sm font-medium text-zinc-100 hover:text-emerald-300"
                    >
                      {d.custom_name || d.hostname || "Unnamed Device"}
                    </button>
                  )}
                </div>

                <button
                  type="button"
                  disabled={busyMac === d.mac}
                  onClick={() => toggleTrust(d)}
                  className={`inline-flex min-h-[34px] shrink-0 items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-50 ${
                    d.trusted
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                      : "border-amber-500/30 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
                  }`}
                >
                  {d.trusted ? <Shield className="h-3.5 w-3.5" /> : <ShieldAlert className="h-3.5 w-3.5" />}
                  {d.trusted ? "Trusted" : "New"}
                </button>
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono-num text-xs text-zinc-400">
                <span className="text-zinc-200">{d.ip}</span>
                <span className="inline-flex items-center gap-1.5">
                  <span>{d.mac}</span>
                  {d.randomized_mac && (
                    <span
                      title="Locally administered / randomized MAC address"
                      className="rounded border border-violet-500/30 bg-violet-500/10 px-1.5 py-0.5 text-[10px] text-violet-300"
                    >
                      Private MAC
                    </span>
                  )}
                </span>
                <span className="text-zinc-500">{fmtLastSeen(d.last_seen)}</span>
              </div>
              {d.vendor && <div className="mt-0.5 text-xs text-zinc-500">{d.vendor}</div>}

              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                <span className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 text-[11px] text-zinc-300">
                  {d.device_type || "Unknown"}
                </span>
                {d.detected_services?.map((svc) => (
                  <span key={svc} className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-300">
                    {svc}
                  </span>
                ))}
                {d.open_ports?.map((p) => {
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
                      :{p}{PORT_HINTS[p] ? ` ${PORT_HINTS[p]}` : ""}
                    </span>
                  );
                })}
                {hasUnapproved && (
                  <button
                    type="button"
                    onClick={() => approvePorts(d.mac)}
                    className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                  >
                    Approve Ports
                  </button>
                )}
              </div>
            </article>
          );
        })}
        {filtered.length === 0 && (
          <div className="rounded-xl border border-dashed border-zinc-800 bg-[#111113] px-4 py-10 text-center text-xs text-zinc-500">
            No matching devices discovered yet.
          </div>
        )}
      </div>

      {/* Desktop data table (>=768px) */}
      <div
        tabIndex={0}
        role="region"
        aria-label="Discovered LAN devices"
        className="table-wrapper hidden rounded-xl border border-zinc-800/80 bg-[#111113] md:block"
      >
        <table className="w-full border-collapse text-left text-xs">
          <thead className="sticky top-0 bg-zinc-950/90 text-[11px] uppercase tracking-wider text-zinc-400 backdrop-blur">
            <tr className="border-b border-zinc-800">
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium">Name / Host</th>
              <th className="px-4 py-3 font-medium">Type &amp; Ports</th>
              <th className="px-4 py-3 font-medium">IP Address</th>
              <th className="px-4 py-3 font-medium">MAC</th>
              <th className="px-4 py-3 font-medium">Vendor</th>
              <th className="px-4 py-3 font-medium">Last Seen</th>
              <th className="px-4 py-3 text-right font-medium">Trust</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {filtered.map((d) => (
              <tr key={d.mac} className="hover:bg-zinc-900/50">
                <td className="px-4 py-3">
                  <span
                    className={`inline-block h-2 w-2 rounded-full ${
                      d.is_online ? "bg-emerald-400" : "bg-zinc-600"
                    }`}
                    title={d.is_online ? "Online" : "Offline"}
                    aria-hidden="true"
                  />
                  <span className="sr-only">{d.is_online ? "Online" : "Offline"}</span>
                </td>
                <td className="px-4 py-3 text-zinc-100">
                  {editingMac === d.mac ? (
                    <div className="flex items-center gap-1.5">
                      <input
                        value={draftName}
                        onChange={(e) => setDraftName(e.target.value)}
                        onKeyDown={(e) => handleRenameKeyDown(e, d.mac)}
                        aria-label="Device name"
                        className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-xs text-zinc-100 focus:border-zinc-500 focus:outline-none focus-visible:border-emerald-400/70"
                        autoFocus
                      />
                      <button
                        type="button"
                        disabled={busyMac === d.mac}
                        onClick={() => saveName(d.mac)}
                        className="rounded bg-emerald-600 p-1 text-white hover:bg-emerald-500 disabled:opacity-50"
                        aria-label="Save device name"
                      >
                        <Check className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setEditingMac(null)}
                        className="rounded border border-zinc-700 bg-zinc-900 p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                        aria-label="Cancel rename"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => {
                        setEditingMac(d.mac);
                        setDraftName(d.custom_name ?? d.hostname ?? "");
                      }}
                      className="text-left font-medium hover:text-emerald-300"
                      title="Click to rename"
                    >
                      {d.custom_name || d.hostname || "Unnamed Device"}
                    </button>
                  )}
                </td>
                <td className="px-4 py-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 text-[11px] text-zinc-300">
                      {d.device_type || "Unknown"}
                    </span>
                    {d.detected_services?.map((svc) => (
                      <span key={svc} className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-300">
                        {svc}
                      </span>
                    ))}
                    {d.open_ports?.map((p) => {
                      const unapproved = d.trusted && !(d.approved_ports ?? []).includes(p);
                      const hint = PORT_HINTS[p] ? `${p} (${PORT_HINTS[p]})` : String(p);
                      return (
                        <span
                          key={p}
                          title={unapproved ? `Unapproved port: ${hint}` : hint}
                          className={`rounded px-1.5 py-0.5 font-mono-num text-[10px] ${
                            unapproved
                              ? "border border-amber-500/40 bg-amber-500/15 text-amber-300"
                              : "bg-zinc-900 text-zinc-400"
                          }`}
                        >
                          :{p}{PORT_HINTS[p] ? ` ${PORT_HINTS[p]}` : ""}
                        </span>
                      );
                    })}
                    {d.trusted && d.open_ports?.some((p) => !(d.approved_ports ?? []).includes(p)) && (
                      <button
                        type="button"
                        onClick={() => approvePorts(d.mac)}
                        className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300 hover:bg-emerald-500/20"
                      >
                        Approve
                      </button>
                    )}
                  </div>
                  {d.recent_domains && d.recent_domains.length > 0 && (
                    <div
                      className="mt-1 max-w-[260px] truncate font-mono-num text-[10px] text-zinc-500"
                      title={`Recent DNS: ${d.recent_domains.join(", ")}`}
                    >
                      DNS: {d.recent_domains.slice(0, 2).join(" · ")}
                    </div>
                  )}
                </td>
                <td className="px-4 py-3 font-mono-num text-zinc-300">{d.ip}</td>
                <td className="px-4 py-3 font-mono-num text-zinc-400">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span>{d.mac}</span>
                    {d.randomized_mac && (
                      <span
                        title="Locally administered / randomized MAC address"
                        className="rounded border border-violet-500/30 bg-violet-500/10 px-1.5 py-0.5 text-[10px] text-violet-300"
                      >
                        Private MAC
                      </span>
                    )}
                  </div>
                </td>
                <td className="px-4 py-3 text-zinc-400">{d.vendor}</td>
                <td className="px-4 py-3 font-mono-num text-zinc-500">
                  {fmtLastSeen(d.last_seen)}
                </td>
                <td className="px-4 py-3 text-right">
                  <button
                    type="button"
                    disabled={busyMac === d.mac}
                    onClick={() => toggleTrust(d)}
                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors disabled:opacity-50 ${
                      d.trusted
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                        : "border-amber-500/30 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
                    }`}
                  >
                    {d.trusted ? <Shield className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
                    {d.trusted ? "Trusted" : "New"}
                  </button>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-10 text-center text-zinc-500">
                  No matching devices discovered yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

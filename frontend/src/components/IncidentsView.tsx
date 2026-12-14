import { useMemo, useState } from "react";
import { Activity, AlertOctagon, Check, ChevronDown, ChevronRight, Clock, Copy, ExternalLink, ShieldCheck, Timer } from "lucide-react";
import { api } from "../api";
import type { Incident, NavPage, SyslogEntry } from "../types";

const fmtDuration = (sec: number) => {
  const s = Math.max(0, Math.round(sec));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return remS > 0 ? `${m}m ${remS}s` : `${m}m`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return remM > 0 ? `${h}h ${remM}m` : `${h}h`;
};

const fmtRelative = (iso: string) => {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
};

const cleanHeadline = (summary: string) => summary.replace(/\s*\([^)]{20,}\)\s*$/, "").trim() || summary;

const CAUSE_STYLE: Record<Incident["root_cause"], string> = {
  router: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  isp: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  wan: "border-violet-500/40 bg-violet-500/10 text-violet-300",
  dns: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  degraded: "border-zinc-700 bg-zinc-800 text-zinc-300",
};

const CAUSE_TICK: Record<Incident["root_cause"], string> = {
  router: "bg-rose-400",
  isp: "bg-amber-400",
  wan: "bg-violet-400",
  dns: "bg-sky-400",
  degraded: "bg-zinc-400",
};

const SEV_TEXT: Record<string, string> = {
  emerg: "text-rose-400",
  alert: "text-rose-400",
  crit: "text-rose-400",
  err: "text-rose-300",
  warning: "text-amber-300",
  notice: "text-sky-300",
};

interface Props {
  incidents: Incident[];
  uptimePct24h?: number;
  onNavigate?: (page: NavPage) => void;
}

export function IncidentsView({ incidents, uptimePct24h, onNavigate }: Props) {
  const [causeFilter, setCauseFilter] = useState<"all" | Incident["root_cause"]>("all");
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [syslogByInc, setSyslogByInc] = useState<Record<number, SyslogEntry[]>>({});
  const [loadingId, setLoadingId] = useState<number | null>(null);
  const [copied, setCopied] = useState(false);
  const [copying, setCopying] = useState(false);
  const [maskPii, setMaskPii] = useState(true);
  const [copyError, setCopyError] = useState<string | null>(null);

  const stats = useMemo(() => {
    const total = incidents.length;
    const totalDowntimeSec = incidents.reduce((sum, i) => sum + (i.duration_sec || 0), 0);
    const durations = incidents.map((i) => i.duration_sec || 0).sort((a, b) => a - b);
    const medianSec = durations.length ? durations[Math.floor(durations.length / 2)] : 0;

    const counts: Record<string, number> = {};
    for (const inc of incidents) {
      counts[inc.root_cause] = (counts[inc.root_cause] ?? 0) + 1;
    }
    const topEntry = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
    const primaryCause = (topEntry?.[0] as Incident["root_cause"] | undefined) ?? null;
    const primaryPct = topEntry && total > 0 ? Math.round((topEntry[1] / total) * 100) : 0;

    // Estimate average gap between consecutive drops for cadence detection
    const times = incidents
      .map((i) => new Date(i.started_at).getTime())
      .filter((t) => Number.isFinite(t))
      .sort((a, b) => b - a);
    let avgGapHours: number | null = null;
    if (times.length >= 2) {
      let sumGap = 0;
      for (let i = 0; i < times.length - 1; i++) {
        sumGap += times[i] - times[i + 1];
      }
      avgGapHours = sumGap / (times.length - 1) / 3_600_000;
    }

    let takeaway = "No recurring outage pattern detected.";
    if (total >= 3 && primaryCause === "router" && primaryPct >= 70 && avgGapHours !== null) {
      const cadenceStr = avgGapHours >= 1 ? `~${Math.round(avgGapHours)}h` : `~${Math.round(avgGapHours * 60)}m`;
      takeaway = `${topEntry[1]} Router drops averaging ${fmtDuration(medianSec)} (${cadenceStr} cadence) — consistent with periodic router reboots, watchdog resets, or power/firmware instability rather than ISP line drops.`;
    } else if (total > 0 && primaryCause) {
      takeaway = `${total} recorded outage(s) totaling ${fmtDuration(totalDowntimeSec)} downtime; primary attribution is ${primaryCause.toUpperCase()} (${primaryPct}%). Click any incident to inspect correlated ±60s router syslog.`;
    }

    return { total, totalDowntimeSec, medianSec, counts, primaryCause, primaryPct, takeaway };
  }, [incidents]);

  const filtered = useMemo(
    () => (causeFilter === "all" ? incidents : incidents.filter((i) => i.root_cause === causeFilter)),
    [incidents, causeFilter],
  );

  // 7-day cadence ticks (0% = 7 days ago, 100% = now)
  const cadenceTicks = useMemo(() => {
    const nowMs = Date.now();
    const windowMs = 7 * 86_400_000;
    const startMs = nowMs - windowMs;
    return incidents
      .map((inc) => {
        const ts = new Date(inc.started_at).getTime();
        if (ts < startMs || ts > nowMs) return null;
        const pct = ((ts - startMs) / windowMs) * 100;
        return {
          key: inc.id ?? inc.started_at,
          pct: Math.max(0.5, Math.min(99.5, pct)),
          cause: inc.root_cause,
          title: `${inc.root_cause.toUpperCase()} · ${new Date(inc.started_at).toLocaleString()} (${fmtDuration(inc.duration_sec)})`,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [incidents]);

  const handleToggleExpand = async (inc: Incident) => {
    if (inc.id === null) return;
    if (expandedId === inc.id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(inc.id);
    if (syslogByInc[inc.id] !== undefined) return;
    setLoadingId(inc.id);
    try {
      const logs = await api.incidentSyslog(inc.id, 60);
      setSyslogByInc((prev) => ({ ...prev, [inc.id!]: logs }));
    } catch {
      setSyslogByInc((prev) => ({ ...prev, [inc.id!]: [] }));
    } finally {
      setLoadingId(null);
    }
  };

  const handleCopyDossier = async () => {
    setCopying(true);
    setCopyError(null);
    try {
      const md = await api.dossier(maskPii);
      await navigator.clipboard.writeText(md);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (err) {
      setCopyError(err instanceof Error ? err.message : "Failed to copy ISP dossier");
    } finally {
      setCopying(false);
    }
  };

  const causeOptions: Array<{ id: "all" | Incident["root_cause"]; label: string; count: number }> = [
    { id: "all", label: "All", count: stats.total },
    ...(["router", "isp", "wan", "dns"] as const)
      .map((c) => ({ id: c, label: c.toUpperCase(), count: stats.counts[c] ?? 0 }))
      .filter((x) => x.count > 0),
  ];

  return (
    <div className="space-y-5">
      {copyError && (
        <div role="alert" className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/25 px-4 py-2.5 text-xs text-rose-200">
          <span>{copyError}</span>
          <button type="button" onClick={() => setCopyError(null)} className="text-rose-300 hover:text-rose-100">
            Dismiss
          </button>
        </div>
      )}

      {incidents.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-xl border border-emerald-500/25 bg-emerald-500/[0.05] px-6 py-14 text-center">
          <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <p className="text-sm font-medium text-emerald-200">
            All Clear · Zero Outages Recorded
            {uptimePct24h !== undefined ? ` (${uptimePct24h.toFixed(2)}% 24h uptime)` : ""}
          </p>
          <p className="mt-1 max-w-md text-xs text-zinc-400">
            1-second hop probes are watching Router, ISP, and WAN links continuously. Any future flap or outage will be automatically grouped and attributed here.
          </p>
        </div>
      ) : (
        <>
          {/* Forensics Summary & Pattern Hero */}
          <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4 sm:p-5">
            <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">Outage &amp; Flap Forensics</h2>
                <p className="text-xs text-zinc-400">Grouped drops attributed to Router, ISP, WAN, or DNS with ±60s syslog correlation</p>
              </div>
              <div className="flex w-full flex-wrap items-center gap-3 sm:w-auto">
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
                  disabled={copying}
                  onClick={handleCopyDossier}
                  className="touch-target inline-flex w-full items-center justify-center gap-2 rounded-lg border border-zinc-700 bg-[#18181B] px-3 py-2 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50 sm:w-auto sm:py-1.5"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5 text-zinc-400" />}
                  {copied ? "Copied ISP Dossier" : "Copy ISP Dossier"}
                </button>
              </div>
            </div>

            {/* 4 Tabular Forensics Tiles */}
            <div className="mt-4 grid grid-cols-2 gap-2.5 lg:grid-cols-4">
              <div className="rounded-lg border border-zinc-800/80 bg-[#09090B]/80 px-3 py-2.5">
                <div className="flex items-center justify-between text-[11px] text-zinc-400">
                  <span>Recorded Drops</span>
                  <AlertOctagon className="h-3.5 w-3.5 text-rose-400" />
                </div>
                <div className="mt-1 font-mono-num text-lg font-semibold text-zinc-100">{stats.total}</div>
                <div className="text-[11px] text-zinc-500">
                  {uptimePct24h !== undefined ? `${uptimePct24h.toFixed(2)}% 24h uptime` : "Active telemetry"}
                </div>
              </div>
              <div className="rounded-lg border border-zinc-800/80 bg-[#09090B]/80 px-3 py-2.5">
                <div className="flex items-center justify-between text-[11px] text-zinc-400">
                  <span>Total Downtime</span>
                  <Clock className="h-3.5 w-3.5 text-amber-400" />
                </div>
                <div className="mt-1 font-mono-num text-lg font-semibold text-zinc-100">
                  {fmtDuration(stats.totalDowntimeSec)}
                </div>
                <div className="text-[11px] text-zinc-500">Across visible history</div>
              </div>
              <div className="rounded-lg border border-zinc-800/80 bg-[#09090B]/80 px-3 py-2.5">
                <div className="flex items-center justify-between text-[11px] text-zinc-400">
                  <span>Median Duration</span>
                  <Timer className="h-3.5 w-3.5 text-sky-400" />
                </div>
                <div className="mt-1 font-mono-num text-lg font-semibold text-zinc-100">
                  {fmtDuration(stats.medianSec)}
                </div>
                <div className="text-[11px] text-zinc-500">Typical recovery window</div>
              </div>
              <div className="rounded-lg border border-zinc-800/80 bg-[#09090B]/80 px-3 py-2.5">
                <div className="flex items-center justify-between text-[11px] text-zinc-400">
                  <span>Primary Culprit</span>
                  <Activity className="h-3.5 w-3.5 text-rose-400" />
                </div>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="font-mono-num text-lg font-semibold uppercase text-zinc-100">
                    {stats.primaryCause ?? "—"}
                  </span>
                  {stats.primaryPct > 0 && (
                    <span className="font-mono-num text-xs text-rose-300">{stats.primaryPct}%</span>
                  )}
                </div>
                <div className="text-[11px] text-zinc-500">Dominant root cause</div>
              </div>
            </div>

            {/* 7-Day Outage Cadence Strip */}
            <div className="mt-4 rounded-lg border border-zinc-800/80 bg-[#09090B]/70 px-3.5 py-2.5">
              <div className="mb-1.5 flex items-center justify-between font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
                <span>7-Day Outage Cadence</span>
                <span>{cadenceTicks.length} event(s) in last 7d</span>
              </div>
              <div className="relative h-5 w-full rounded bg-zinc-900/90">
                {[1, 2, 3, 4, 5, 6].map((day) => (
                  <span
                    key={day}
                    style={{ left: `${(day / 7) * 100}%` }}
                    className="absolute inset-y-0 w-px bg-zinc-800/80"
                    aria-hidden="true"
                  />
                ))}
                {cadenceTicks.map((tick) => (
                  <span
                    key={tick.key}
                    title={tick.title}
                    style={{ left: `${tick.pct}%` }}
                    className={`absolute inset-y-0.5 w-1.5 -translate-x-1/2 rounded-sm ${CAUSE_TICK[tick.cause]}`}
                  />
                ))}
              </div>
              <div className="mt-1 flex justify-between font-mono-num text-[10px] text-zinc-500">
                <span>7d ago</span>
                <span>3d ago</span>
                <span>Now</span>
              </div>
            </div>

            {/* 1-Line Pattern Takeaway */}
            <div className="mt-3.5 flex flex-col gap-2 border-t border-zinc-800/70 pt-3 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs leading-relaxed text-zinc-300">
                <span className="mr-1.5 font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
                  PATTERN
                </span>
                {stats.takeaway}
              </p>
              {onNavigate && (
                <button
                  type="button"
                  onClick={() => onNavigate("logs")}
                  className="inline-flex shrink-0 items-center gap-1 font-mono-num text-[11px] font-medium text-emerald-300 transition-colors hover:text-emerald-200"
                >
                  Open Router Syslog
                  <ExternalLink className="h-3 w-3" />
                </button>
              )}
            </div>
          </section>

          {/* Root-Cause Filter Bar */}
          {causeOptions.length > 2 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {causeOptions.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setCauseFilter(opt.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors ${
                    causeFilter === opt.id
                      ? "border-zinc-700 bg-zinc-800 text-zinc-100"
                      : "border-zinc-800/80 bg-[#111113] text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  <span>{opt.label}</span>
                  <span className="font-mono-num text-[10px] text-zinc-500">{opt.count}</span>
                </button>
              ))}
            </div>
          )}

          {/* Expandable Incident List with ±60s Forensic Strip */}
          <div className="space-y-2">
            {filtered.map((inc) => {
              const isExpanded = inc.id !== null && expandedId === inc.id;
              const logs = inc.id !== null ? syslogByInc[inc.id] : undefined;
              const isLoading = inc.id !== null && loadingId === inc.id;
              return (
                <article
                  key={inc.id ?? inc.started_at}
                  className="overflow-hidden rounded-xl border border-zinc-800/80 bg-[#111113] transition-colors hover:border-zinc-700/80"
                >
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    onClick={() => void handleToggleExpand(inc)}
                    className="flex w-full flex-col gap-2.5 p-4 text-left sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                  >
                    <div className="flex items-start gap-2.5">
                      <span className="mt-0.5 text-zinc-500" aria-hidden="true">
                        {isExpanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      </span>
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`rounded-md border px-2 py-0.5 font-mono-num text-[10px] font-medium uppercase ${
                              CAUSE_STYLE[inc.root_cause]
                            }`}
                          >
                            {inc.root_cause}
                          </span>
                          <span className="text-sm font-medium text-zinc-100">{cleanHeadline(inc.summary)}</span>
                          {inc.affected_hops.length > 0 && (
                            <span className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono-num text-[10px] text-zinc-400">
                              {inc.affected_hops.length} hop{inc.affected_hops.length === 1 ? "" : "s"}
                            </span>
                          )}
                        </div>
                        <div className="font-mono-num text-xs text-zinc-500">
                          <span className="text-zinc-400">{fmtRelative(inc.started_at)}</span>
                          {" · "}
                          {new Date(inc.started_at).toLocaleString()}
                          {inc.ended_at ? ` → ${new Date(inc.ended_at).toLocaleTimeString()}` : " · Ongoing"}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-5 border-t border-zinc-800/70 pl-6 pt-2 font-mono-num text-xs sm:shrink-0 sm:border-t-0 sm:pl-0 sm:pt-0">
                      <div className="sm:text-right">
                        <div className="text-[10px] text-zinc-500">DURATION</div>
                        <div className="text-zinc-200">{fmtDuration(inc.duration_sec)}</div>
                      </div>
                      <div className="sm:text-right">
                        <div className="text-[10px] text-zinc-500">FLAPS</div>
                        <div className="text-zinc-200">{inc.flap_count}</div>
                      </div>
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="border-t border-zinc-800/80 bg-[#0C0C0E] px-4 py-3.5 text-xs">
                      {inc.affected_hops.length > 0 && (
                        <div className="mb-3 flex flex-wrap items-center gap-1.5">
                          <span className="font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
                            Affected Hops:
                          </span>
                          {inc.affected_hops.map((hop) => (
                            <span
                              key={hop}
                              className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono-num text-[10px] text-zinc-300"
                            >
                              {hop}
                            </span>
                          ))}
                        </div>
                      )}

                      <div className="mb-2 flex items-center justify-between">
                        <span className="font-mono-num text-[10px] uppercase tracking-wider text-emerald-400">
                          ±60s Correlated Router Syslog
                        </span>
                        {onNavigate && (
                          <button
                            type="button"
                            onClick={() => onNavigate("logs")}
                            className="inline-flex items-center gap-1 font-mono-num text-[11px] text-zinc-400 hover:text-zinc-200"
                          >
                            Full syslog <ExternalLink className="h-3 w-3" />
                          </button>
                        )}
                      </div>

                      {isLoading ? (
                        <p className="font-mono-num text-zinc-500">Loading correlated router syslog…</p>
                      ) : logs && logs.length > 0 ? (
                        <div className="max-h-48 space-y-1 overflow-y-auto rounded-lg border border-zinc-800/80 bg-[#09090B] p-2.5 font-mono-num text-[11px]">
                          {logs.map((entry) => (
                            <div key={entry.id ?? `${entry.ts}-${entry.message}`} className="flex gap-2 leading-relaxed">
                              <span className="shrink-0 text-zinc-500">
                                {new Date(entry.ts).toLocaleTimeString()}
                              </span>
                              <span className={`w-14 shrink-0 uppercase ${SEV_TEXT[entry.severity] ?? "text-zinc-400"}`}>
                                {entry.severity}
                              </span>
                              <span className="shrink-0 text-zinc-400">[{entry.module}]</span>
                              <span className="min-w-0 break-words text-zinc-200">{entry.message}</span>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <p className="text-zinc-500">
                          No router syslog events captured within ±60s of this incident (router may have lost power or rebooted before flushing UDP :514).
                        </p>
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

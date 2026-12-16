import { useEffect, useState } from "react";
import { ArrowDownUp, Check, Gauge, Play, Radio, RefreshCw, Send, Server, Sparkles, Zap } from "lucide-react";
import { api } from "../api";
import type { OptimizationRecommendation, OptimizationReport, TaskStatusResponse } from "../types";
import { KpiCard } from "./KpiCard";

const PRIO_STYLE: Record<OptimizationRecommendation["priority"], string> = {
  high: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  medium: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  info: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
};

const GRADE_COLOR: Record<string, string> = {
  "A+": "text-emerald-300",
  A: "text-emerald-300",
  B: "text-sky-300",
  C: "text-amber-300",
  D: "text-orange-300",
  F: "text-rose-300",
};

interface Props {
  latest: OptimizationReport | null;
  history: OptimizationReport[];
  onRefresh: () => Promise<void>;
}

export function OptimizeView({ latest, history, onRefresh }: Props) {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [taskStatus, setTaskStatus] = useState<TaskStatusResponse | null>(null);
  const [dispatchingId, setDispatchingId] = useState<string | null>(null);

  useEffect(() => {
    void api.taskStatus().then(setTaskStatus).catch(() => {});
  }, []);

  const handleDispatchRec = async (rec: OptimizationRecommendation) => {
    setDispatchingId(rec.id);
    setError(null);
    try {
      await api.dispatchTask({
        finding_id: rec.id,
        source: "optimize",
        category: rec.category,
        severity: rec.priority,
        title: rec.title,
        detail: rec.detail,
        action: rec.action,
        mask_pii: true,
      });
      setTaskStatus(await api.taskStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to dispatch task");
    } finally {
      setDispatchingId(null);
    }
  };

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      await api.optimizeRun();
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Optimization run failed");
    } finally {
      setRunning(false);
    }
  };

  const fastestDns = latest?.dns_benchmarks
    .filter((d) => d.median_ms !== null)
    .sort((a, b) => (a.median_ms ?? 9999) - (b.median_ms ?? 9999))[0];

  const maxDnsMs = Math.max(
    20,
    ...(latest?.dns_benchmarks.map((d) => d.median_ms ?? 0) ?? [20]),
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
        <div>
          <h2 className="text-sm font-medium text-zinc-100">Network Optimization Suite</h2>
          <p className="text-xs text-zinc-400">
            Measures 4-stream bufferbloat &amp; throughput, DNS upstream speed, Path MTU, and Wi-Fi RF/syslog channels.
          </p>
        </div>
        <button
          type="button"
          onClick={handleRun}
          disabled={running}
          className="touch-target inline-flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-300 transition-colors hover:bg-emerald-500/20 disabled:opacity-60 sm:py-1.5"
        >
          {running ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
          {running ? "Running Suite (~6s)…" : "Run Optimization Suite"}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/25 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {!latest ? (
        <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 bg-[#111113] py-16 text-center">
          <Gauge className="mb-2 h-6 w-6 text-zinc-500" />
          <p className="text-sm text-zinc-200">No optimization runs recorded yet</p>
          <p className="mt-1 max-w-md text-xs text-zinc-500">
            Click <span className="text-zinc-300">Run Optimization Suite</span> to benchmark bufferbloat, throughput, DNS upstreams, and Path MTU from the NetLens probe host.
          </p>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <KpiCard
              icon={<Gauge className={`h-4 w-4 ${GRADE_COLOR[latest.bufferbloat.grade] ?? "text-zinc-400"}`} />}
              label="Bufferbloat Grade"
              value={latest.bufferbloat.grade}
              sub={`Idle ${latest.bufferbloat.idle_rtt_ms ?? "—"} ms → Loaded ${latest.bufferbloat.loaded_rtt_ms ?? "—"} ms (+${latest.bufferbloat.delta_ms.toFixed(1)} ms)`}
            />
            <KpiCard
              icon={<ArrowDownUp className="h-4 w-4 text-sky-400" />}
              label="Throughput (Down / Up)"
              value={`${latest.bufferbloat.download_mbps ?? "—"} / ${latest.bufferbloat.upload_mbps ?? "—"}`}
              unit="Mbps"
              sub="Cloudflare wired burst from probe host"
            />
            <KpiCard
              icon={<Zap className="h-4 w-4 text-violet-400" />}
              label="Fastest DNS Upstream"
              value={fastestDns ? `${fastestDns.median_ms?.toFixed(1)} ms` : "—"}
              sub={fastestDns ? `${fastestDns.label} (${fastestDns.host})` : "No DNS benchmark data"}
            />
            <KpiCard
              icon={<Server className="h-4 w-4 text-amber-400" />}
              label="Path MTU"
              value={latest.mtu.optimal_mtu ? `${latest.mtu.optimal_mtu} B` : "—"}
              sub={latest.mtu.pppoe_detected ? "PPPoE 1492 detected" : latest.mtu.detail || "Unfragmented path"}
            />
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            {/* Recommendations */}
            <section className="space-y-3 lg:col-span-2">
              <div className="flex items-center justify-between rounded-xl border border-zinc-800/80 bg-[#111113] px-4 py-3">
                <div className="flex items-center gap-2">
                  <Sparkles className="h-4 w-4 text-emerald-400" />
                  <h3 className="text-sm font-medium text-zinc-100">Actionable Recommendations</h3>
                </div>
                <div className="flex items-center gap-2">
                  {(() => {
                    const ageDays = Math.floor((Date.now() - new Date(latest.ts).getTime()) / 86_400_000);
                    return ageDays >= 7 ? (
                      <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono-num text-[10px] font-medium text-amber-300">
                        Stale · {ageDays}d ago
                      </span>
                    ) : null;
                  })()}
                  <span className="font-mono-num text-[11px] text-zinc-500">
                    Run {new Date(latest.ts).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                  </span>
                </div>
              </div>

              <div className="space-y-2.5">
                {latest.recommendations.map((rec) => {
                  const dispatchedItem = taskStatus?.dispatched.find(
                    (t) => t.dedupe_key === `optimize:${rec.id}` && t.status !== "resolved",
                  );
                  return (
                    <article key={rec.id} className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`rounded border px-1.5 py-0.5 font-mono-num text-[10px] font-medium uppercase ${PRIO_STYLE[rec.priority]}`}>
                            {rec.priority}
                          </span>
                          <span className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono-num text-[10px] text-zinc-400">
                            {rec.category}
                          </span>
                          <span className="text-sm font-medium text-zinc-100">{rec.title}</span>
                        </div>
                        {rec.priority !== "info" && taskStatus?.configured && (
                          dispatchedItem ? (
                            <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono-num text-[10px] text-emerald-300">
                              <Check className="h-3 w-3" />
                              {dispatchedItem.external_id}
                              {dispatchedItem.remote_state ? ` · ${dispatchedItem.remote_state}` : ""}
                            </span>
                          ) : (
                            <button
                              type="button"
                              disabled={dispatchingId === rec.id}
                              onClick={() => handleDispatchRec(rec)}
                              className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition-colors hover:bg-zinc-800 disabled:opacity-50"
                            >
                              <Send className="h-3 w-3 text-emerald-400" />
                              {taskStatus.sink_type === "mill" ? "Send to Mill" : "Dispatch Task"}
                            </button>
                          )
                        )}
                      </div>
                      <p className="mt-1.5 text-xs text-zinc-400">{rec.detail}</p>
                      <p className="mt-1 text-xs text-zinc-300">Action: {rec.action}</p>
                    </article>
                  );
                })}
              </div>
            </section>

            {/* Right Sidebar: DNS Benchmark + Wi-Fi Channel & Bandwidth */}
            <aside className="space-y-4">
              <div className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
                <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">DNS Upstream Benchmark</h3>
                <p className="mt-1 text-[11px] text-zinc-500">Live UDP :53 median RTT</p>
                <div className="mt-4 space-y-3">
                  {latest.dns_benchmarks.map((d) => {
                    const pct = d.median_ms !== null ? Math.max(6, Math.min(100, (d.median_ms / maxDnsMs) * 100)) : 100;
                    const isFastest = fastestDns?.host === d.host;
                    const barColor =
                      d.median_ms === null || d.median_ms > 80
                        ? "bg-rose-500/80"
                        : d.median_ms > 20
                          ? "bg-amber-400/80"
                          : "bg-emerald-500/80";
                    const rttColor =
                      d.median_ms === null || d.median_ms > 80
                        ? "text-rose-300"
                        : d.median_ms > 20
                          ? "text-amber-300"
                          : "text-emerald-300";
                    return (
                      <div key={d.host} className="space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="truncate font-medium text-zinc-200">{d.label}</span>
                            {isFastest && (
                              <span className="shrink-0 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono-num text-[9px] font-medium uppercase text-emerald-300">
                                Fastest
                              </span>
                            )}
                          </div>
                          <span className={`shrink-0 font-mono-num ${rttColor}`}>
                            {d.median_ms !== null ? `${d.median_ms.toFixed(1)} ms` : "Timeout"}
                          </span>
                        </div>
                        <div className="h-2 overflow-hidden rounded-full bg-zinc-900">
                          <div
                            className={`h-full rounded-full ${barColor}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        <div className="flex justify-between font-mono-num text-[10px] text-zinc-500">
                          <span>{d.host}</span>
                          <span>{d.success_pct.toFixed(0)}% ok</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {latest.wifi && (
                <div className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <Radio className="h-3.5 w-3.5 text-sky-400" />
                      <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                        Wi-Fi Channel &amp; Width
                      </h3>
                    </div>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono-num text-[10px] ${
                        latest.wifi.source === "rf_scan"
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : "border-zinc-700 bg-zinc-900 text-zinc-400"
                      }`}
                    >
                      {latest.wifi.source === "rf_scan"
                        ? `RF Scan (${latest.wifi.interface})`
                        : "Syslog Fallback"}
                    </span>
                  </div>

                  <p className="mt-1.5 text-[11px] text-zinc-500">{latest.wifi.detail}</p>

                  <div className="mt-3 grid grid-cols-2 gap-2">
                    <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-2.5">
                      <div className="text-[10px] uppercase tracking-wider text-zinc-500">2.4 GHz Target</div>
                      <div className="mt-0.5 font-mono-num text-xs font-medium text-zinc-100">
                        Ch {latest.wifi.recommended_24g_channel} · {latest.wifi.recommended_24g_width_mhz} MHz
                      </div>
                    </div>
                    <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-2.5">
                      <div className="text-[10px] uppercase tracking-wider text-zinc-500">5 GHz Target</div>
                      <div className="mt-0.5 font-mono-num text-xs font-medium text-zinc-100">
                        Ch {latest.wifi.recommended_5g_channel} · {latest.wifi.recommended_5g_width_mhz} MHz
                      </div>
                    </div>
                  </div>

                  {latest.wifi.source === "rf_scan" ? (
                    <div className="mt-3 space-y-2">
                      {latest.wifi.channels_24g.length > 0 && (
                        <div>
                          <div className="mb-1 text-[10px] uppercase tracking-wider text-zinc-500">2.4 GHz Congestion</div>
                          <div className="space-y-1">
                            {latest.wifi.channels_24g.map((c) => (
                              <div key={`24-${c.channel}`} className="flex items-center justify-between font-mono-num text-[11px]">
                                <span className="text-zinc-300">Ch {c.channel}</span>
                                <span className="text-zinc-400">
                                  {c.ap_count} AP{c.ap_count === 1 ? "" : "s"}
                                  {c.strongest_dbm !== null ? ` · ${c.strongest_dbm} dBm` : ""}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                      {latest.wifi.channels_5g.length > 0 && (
                        <div>
                          <div className="mb-1 text-[10px] uppercase tracking-wider text-zinc-500">5 GHz Congestion</div>
                          <div className="space-y-1">
                            {latest.wifi.channels_5g.map((c) => (
                              <div key={`5-${c.channel}`} className="flex items-center justify-between font-mono-num text-[11px]">
                                <span className="text-zinc-300">Ch {c.channel}</span>
                                <span className="text-zinc-400">
                                  {c.ap_count} AP{c.ap_count === 1 ? "" : "s"}
                                  {c.strongest_dbm !== null ? ` · ${c.strongest_dbm} dBm` : ""}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="mt-3 space-y-1.5 border-t border-zinc-800/70 pt-2.5 text-[11px]">
                      <div className="flex justify-between font-mono-num">
                        <span className="text-zinc-500">Observed in Syslog</span>
                        <span className="text-zinc-300">
                          {latest.wifi.observed_channels.length > 0 ? latest.wifi.observed_channels.join(", ") : "None yet"}
                        </span>
                      </div>
                      <div className="flex justify-between font-mono-num">
                        <span className="text-zinc-500">2.4G Auth Retries (24h)</span>
                        <span className={latest.wifi.auth_retry_events_24h >= 50 ? "text-amber-300" : "text-zinc-300"}>
                          {latest.wifi.auth_retry_events_24h.toLocaleString()}
                        </span>
                      </div>
                      <div className="flex justify-between font-mono-num">
                        <span className="text-zinc-500">Band Steering (24h)</span>
                        <span className={latest.wifi.steer_events_24h >= 500 ? "text-amber-300" : "text-zinc-300"}>
                          {latest.wifi.steer_events_24h.toLocaleString()}
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </aside>
          </div>

          {history.length > 1 && (
            <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
              <h3 className="mb-3 text-xs font-medium uppercase tracking-wider text-zinc-400">Recent Runs</h3>
              <div tabIndex={0} role="region" aria-label="Optimization run history" className="table-wrapper">
                <table className="w-full border-collapse text-left text-xs">
                  <thead className="border-b border-zinc-800 text-[11px] uppercase text-zinc-500">
                    <tr>
                      <th className="py-2 pr-4 font-medium">Timestamp</th>
                      <th className="py-2 pr-4 font-medium">Grade</th>
                      <th className="py-2 pr-4 font-medium">Down / Up</th>
                      <th className="py-2 pr-4 font-medium">Idle → Loaded</th>
                      <th className="py-2 font-medium">MTU</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70 font-mono-num">
                    {history.map((run) => (
                      <tr key={run.id ?? run.ts}>
                        <td className="py-2 pr-4 text-zinc-400">
                          {new Date(run.ts).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                        </td>
                        <td className={`py-2 pr-4 font-semibold ${GRADE_COLOR[run.bufferbloat.grade] ?? "text-zinc-200"}`}>{run.bufferbloat.grade}</td>
                        <td className="py-2 pr-4 text-zinc-200">
                          {run.bufferbloat.download_mbps ?? "—"} / {run.bufferbloat.upload_mbps ?? "—"} Mbps
                        </td>
                        <td className="py-2 pr-4 text-zinc-300">
                          {run.bufferbloat.idle_rtt_ms ?? "—"} → {run.bufferbloat.loaded_rtt_ms ?? "—"} ms
                        </td>
                        <td className="py-2 text-zinc-400">{run.mtu.optimal_mtu ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}

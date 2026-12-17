import { AlertTriangle, ArrowRight, ChevronRight, ShieldCheck } from "lucide-react";
import type {
  HopSnapshot,
  NavPage,
  OptimizationReport,
  OverviewResponse,
  RouterMetricsResponse,
  SecurityAuditReport,
  SecurityOverviewResponse,
  TimeseriesResponse,
} from "../types";
import { InlineDiagnosticDrawer } from "./InlineDiagnosticDrawer";
import { ViewLoadingSkeleton } from "./KpiCard";
import { LatencyChart } from "./LatencyChart";
import { PulseHero } from "./PulseHero";
import { RouterMetricsChart } from "./RouterMetricsChart";

const STATUS_DOT: Record<HopSnapshot["status"], string> = {
  healthy: "bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,0.6)]",
  degraded: "bg-amber-400 shadow-[0_0_8px_rgba(245,158,11,0.6)]",
  down: "bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.7)]",
  unknown: "bg-zinc-600",
};

const fmtMs = (v: number | null) => (v !== null ? `${v.toFixed(1)} ms` : "—");

interface Props {
  overview: OverviewResponse | null;
  timeseries: TimeseriesResponse | null;
  routerMetrics?: RouterMetricsResponse | null;
  security?: SecurityOverviewResponse | null;
  audit?: SecurityAuditReport | null;
  optLatest?: OptimizationReport | null;
  hours: number;
  onHoursChange: (hours: number) => void;
  onNavigate?: (page: NavPage) => void;
}

export function OverviewView({
  overview,
  timeseries,
  routerMetrics = null,
  security = null,
  audit = null,
  optLatest = null,
  hours,
  onHoursChange,
  onNavigate,
}: Props) {
  if (!overview) {
    return <ViewLoadingSkeleton label="Loading telemetry…" />;
  }

  const serialHops = overview.hops.filter((h) => h.role === "router" || h.role === "isp");
  const wanHops = overview.hops.filter((h) => h.role !== "router" && h.role !== "isp");

  const upstreamMode = overview.adguard.upstream_mode ?? "";
  const parallelActive = upstreamMode === "parallel" || upstreamMode === "fastest_addr";

  const measuredWan = wanHops
    .filter((h): h is HopSnapshot & { median_rtt_ms: number } => h.median_rtt_ms !== null && h.loss_pct < 100)
    .sort((a, b) => a.median_rtt_ms - b.median_rtt_ms);
  const fastestWan = measuredWan[0];
  const slowestWan = measuredWan[measuredWan.length - 1];
  const dnsShieldGainMs =
    parallelActive &&
    fastestWan &&
    slowestWan &&
    slowestWan.hop_id !== fastestWan.hop_id &&
    slowestWan.median_rtt_ms >= 25 &&
    slowestWan.median_rtt_ms >= fastestWan.median_rtt_ms * 2.5
      ? slowestWan.median_rtt_ms - fastestWan.median_rtt_ms
      : null;

  return (
    <div className="space-y-6">
      {overview.active_incident && (
        <div className="flex flex-col gap-3 rounded-xl border border-rose-500/40 bg-rose-950/25 px-4 py-3 text-sm text-rose-200 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
          <div className="flex items-start gap-3 sm:items-center">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400 sm:mt-0" />
            <div>
              <span className="font-medium">Active Outage ({overview.active_incident.root_cause.toUpperCase()}):</span>{" "}
              {overview.active_incident.summary}
              <span className="ml-2 font-mono-num text-xs text-rose-300">
                {overview.active_incident.duration_sec}s · {overview.active_incident.flap_count} flap(s)
              </span>
            </div>
          </div>
          {onNavigate && (
            <div className="flex shrink-0 flex-wrap items-center gap-2 pl-7 sm:pl-0">
              <button
                type="button"
                onClick={() => onNavigate("incidents")}
                className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-xs font-medium text-rose-200 transition-colors hover:bg-rose-500/25"
              >
                Inspect Incident
              </button>
              <button
                type="button"
                onClick={() => onNavigate("logs")}
                className="rounded-lg border border-zinc-700 bg-[#18181B] px-2.5 py-1 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800"
              >
                Router Syslog
              </button>
            </div>
          )}
        </div>
      )}

      {/* North-Star Hero: Network Health Pulse + 4 High-Signal Pillars + All-Clear Strip */}
      <PulseHero
        overview={overview}
        security={security}
        audit={audit}
        optLatest={optLatest}
        onNavigate={onNavigate}
      />

      {/* Live Path Chain: Serial Local/ISP -> Parallel WAN Targets */}
      <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-medium text-zinc-100">Live Path Health</h2>
            <p className="text-xs text-zinc-400">1-second per-hop probe window (last 5 minutes)</p>
          </div>
          <span className="font-mono-num text-[11px] text-zinc-500">
            Updated {new Date(overview.updated_at).toLocaleTimeString()}
          </span>
        </div>

        <div className="flex flex-col gap-3 xl:flex-row xl:items-stretch">
          {/* Serial Local -> ISP chain */}
          <div className="flex flex-1 flex-col gap-3 sm:flex-row sm:items-stretch">
            {serialHops.map((hop, idx) => (
              <div key={hop.hop_id} className="flex flex-1 items-center gap-2">
                <HopCard hop={hop} showDelta={idx > 0} />
                <ChevronRight className="hidden h-4 w-4 shrink-0 text-zinc-600 sm:block" />
              </div>
            ))}
          </div>

          {/* Parallel WAN endpoints */}
          <div className="grid flex-[1.5] grid-cols-1 gap-3 sm:grid-cols-3">
            {wanHops.map((hop) => (
              <HopCard key={hop.hop_id} hop={hop} showDelta />
            ))}
          </div>
        </div>

        {dnsShieldGainMs !== null && fastestWan && slowestWan && (
          <div className="mt-3.5 flex flex-col gap-1.5 rounded-lg border border-emerald-500/25 bg-emerald-500/[0.06] px-3.5 py-2.5 text-xs text-emerald-200 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-2 sm:items-center">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400 sm:mt-0" />
              <span>
                <span className="font-medium text-emerald-300">Parallel DNS Shield active:</span>{" "}
                AdGuard Home (<span className="font-mono-num">{upstreamMode}</span>) wins via{" "}
                <span className="font-medium text-zinc-100">{fastestWan.label}</span> (
                <span className="font-mono-num">{fastestWan.median_rtt_ms.toFixed(1)} ms</span>) instead of stalling on{" "}
                <span className="font-medium text-zinc-100">{slowestWan.label}</span> (
                <span className="font-mono-num">{slowestWan.median_rtt_ms.toFixed(1)} ms</span>).
              </span>
            </div>
            <span className="pl-5 font-mono-num text-[11px] font-medium text-emerald-300 sm:shrink-0 sm:pl-0">
              ~{dnsShieldGainMs.toFixed(1)} ms saved
            </span>
          </div>
        )}
      </section>

      <LatencyChart
        data={timeseries}
        hours={hours}
        onHoursChange={onHoursChange}
        footer={
          <InlineDiagnosticDrawer
            overview={overview}
            timeseries={timeseries}
            hours={hours}
            onNavigate={onNavigate}
          />
        }
      />

      <RouterMetricsChart data={routerMetrics} hours={hours} />
    </div>
  );
}

function HopCard({ hop, showDelta }: { hop: HopSnapshot; showDelta: boolean }) {
  return (
    <div className="flex h-full w-full flex-col justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 p-3.5">
      <div className="flex items-start justify-between gap-2">
        <div>
          <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-500">{hop.role}</span>
          <div className="text-sm font-medium text-zinc-100">{hop.label}</div>
          <div className="font-mono-num text-xs text-zinc-500">{hop.host}</div>
        </div>
        <span className="mt-1 inline-flex items-center">
          <span className={`h-2.5 w-2.5 rounded-full ${STATUS_DOT[hop.status]}`} title={hop.status} aria-hidden="true" />
          <span className="sr-only">Status: {hop.status}</span>
        </span>
      </div>

      <div className="mt-4 grid grid-cols-3 gap-2 border-t border-zinc-800/70 pt-3">
        <div>
          <div className="text-[10px] text-zinc-500">MEDIAN</div>
          <div className="font-mono-num text-xs font-medium text-zinc-100">{fmtMs(hop.median_rtt_ms)}</div>
        </div>
        <div>
          <div className="text-[10px] text-zinc-500">JITTER</div>
          <div className="font-mono-num text-xs text-zinc-300">{fmtMs(hop.jitter_ms)}</div>
        </div>
        <div>
          <div className="text-[10px] text-zinc-500">LOSS</div>
          <div className={`font-mono-num text-xs font-medium ${hop.loss_pct > 0 ? "text-rose-400" : "text-emerald-400"}`}>
            {hop.loss_pct.toFixed(1)}%
          </div>
        </div>
      </div>

      <div className="mt-2 flex items-center gap-1 font-mono-num text-[11px] text-zinc-500">
        {showDelta && hop.delta_ms !== null ? (
          <>
            <ArrowRight className="h-3 w-3" /> +{hop.delta_ms.toFixed(1)} ms link delta
          </>
        ) : (
          <span>Local gateway</span>
        )}
      </div>
    </div>
  );
}

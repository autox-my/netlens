import type { ReactNode } from "react";
import { Activity, ArrowRight, Gauge, Laptop, ShieldCheck } from "lucide-react";
import type {
  NavPage,
  NetworkHealthPulse,
  OptimizationReport,
  OverviewResponse,
  SecurityAuditReport,
  SecurityOverviewResponse,
} from "../types";

interface Props {
  overview: OverviewResponse;
  security: SecurityOverviewResponse | null;
  audit: SecurityAuditReport | null;
  optLatest: OptimizationReport | null;
  onNavigate?: (page: NavPage) => void;
}

const PULSE_BADGE: Record<string, { label: string; cls: string; scoreCls: string }> = {
  nominal: {
    label: "Nominal",
    cls: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
    scoreCls: "text-emerald-300",
  },
  degraded: {
    label: "Degraded",
    cls: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    scoreCls: "text-amber-300",
  },
  at_risk: {
    label: "At Risk",
    cls: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    scoreCls: "text-rose-300",
  },
};

function formatCleanStreak(cleanSince: string | null): string {
  if (!cleanSince) return "Active watch";
  const diffMs = Math.max(0, Date.now() - new Date(cleanSince).getTime());
  const days = Math.floor(diffMs / 86_400_000);
  if (days >= 1) return `${days} day${days === 1 ? "" : "s"} clean`;
  const hours = Math.floor(diffMs / 3_600_000);
  if (hours >= 1) return `${hours}h clean`;
  return "Zero open incidents";
}

function buildFallbackPulse(
  overview: OverviewResponse,
  security: SecurityOverviewResponse | null,
  audit: SecurityAuditReport | null,
  optLatest: OptimizationReport | null,
): NetworkHealthPulse {
  const pathScore = Math.max(
    0,
    Math.min(100, Math.round(overview.uptime_pct_24h - (overview.active_incident ? 40 : overview.overall_status === "degraded" ? 12 : 0))),
  );
  const bloatMap: Record<string, number> = { "A+": 100, A: 95, B: 82, C: 68, D: 50, F: 25 };
  const bloatGrade = optLatest?.bufferbloat.grade ?? null;
  const perfScore = bloatGrade ? (bloatMap[bloatGrade] ?? 80) : 85;
  const secScore = audit?.score ?? 90;
  const score = Math.max(0, Math.min(100, Math.round(pathScore * 0.4 + perfScore * 0.25 + secScore * 0.35)));
  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 55 ? "D" : "F";
  const status = score >= 85 ? "nominal" : score >= 60 ? "degraded" : "at_risk";
  const openHighCrit = security?.open_high_crit ?? 0;
  const driftHosts = security?.port_drift_hosts ?? 0;
  const allClear = !overview.active_incident && openHighCrit === 0 && driftHosts === 0;
  return {
    score,
    grade,
    status,
    path_score: pathScore,
    performance_score: perfScore,
    security_score: secScore,
    bufferbloat_grade: bloatGrade,
    security_grade: audit?.grade ?? null,
    summary: overview.active_incident
      ? `Active ${overview.active_incident.root_cause.toUpperCase()} incident: ${overview.active_incident.summary}`
      : `All hops tracked (${overview.uptime_pct_24h.toFixed(2)}% 24h uptime) with background security guard active.`,
    next_action_label: overview.active_incident
      ? "Inspect Incident"
      : openHighCrit > 0
        ? `Review ${openHighCrit} Security Alert${openHighCrit === 1 ? "" : "s"}`
        : "Open Live Topology",
    next_action_target: overview.active_incident ? "incidents" : openHighCrit > 0 ? "security" : "topology",
    clean_since: allClear ? overview.updated_at : null,
    all_clear: allClear,
  };
}

export function PulseHero({ overview, security, audit, optLatest, onNavigate }: Props) {
  const pulse = overview.pulse ?? buildFallbackPulse(overview, security, audit, optLatest);
  const style = PULSE_BADGE[pulse.status] ?? PULSE_BADGE.nominal;
  const urgentCta = pulse.next_action_target === "incidents" || pulse.next_action_target === "security";

  const adguardLabel = overview.adguard.available
    ? `${overview.adguard.avg_processing_ms.toFixed(1)} ms DNS`
    : overview.adguard.dns_reachable && overview.adguard.dns_probe_ms !== null
      ? `${overview.adguard.dns_probe_ms.toFixed(1)} ms DNS`
      : "DNS offline";

  const bufferbloatValue = pulse.bufferbloat_grade ? `Grade ${pulse.bufferbloat_grade}` : "Untested";
  const securityValue = pulse.security_grade
    ? `Grade ${pulse.security_grade}`
    : `${pulse.security_score} / 100`;

  const securitySub =
    (security?.open_high_crit ?? 0) > 0
      ? `${security?.open_high_crit} high/crit alert(s) open`
      : (security?.port_drift_hosts ?? 0) > 0
        ? `${security?.port_drift_hosts} port-drift host(s)`
        : `${pulse.security_score}/100 · guard quiet`;

  return (
    <div className="space-y-3">
      <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4 sm:p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-4">
            <div className="flex shrink-0 flex-col items-center justify-center rounded-xl border border-zinc-800 bg-[#09090B] px-4 py-2.5">
              <span className="font-mono-num text-[10px] font-medium uppercase tracking-wider text-zinc-500">
                PULSE
              </span>
              <div className="mt-0.5 flex items-baseline gap-1 font-mono-num">
                <span className={`text-3xl font-semibold leading-none tracking-tight ${style.scoreCls}`}>
                  {pulse.score}
                </span>
                <span className="text-xs text-zinc-500">/100</span>
              </div>
            </div>

            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold tracking-tight text-zinc-100">Network Health Pulse</h2>
                <span
                  className={`inline-flex items-center rounded-full border px-2 py-0.5 font-mono-num text-[10px] font-medium uppercase tracking-wider ${style.cls}`}
                >
                  {pulse.grade} · {style.label}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-zinc-300">{pulse.summary}</p>
              <p className="text-[11px] text-zinc-500">
                Unified WAN hop stability (40%), bufferbloat &amp; DNS performance (25%), and LAN security posture (35%).
              </p>
            </div>
          </div>

          {onNavigate && (
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate(pulse.next_action_target)}
                className={`touch-target inline-flex w-full items-center justify-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors sm:w-auto ${
                  urgentCta
                    ? "border-amber-500/35 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20"
                    : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                }`}
              >
                <span>{pulse.next_action_label}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>

        {/* 4 high-signal pillar tiles (Router Syslog raw count moved to #logs) */}
        <div className="mt-4 grid grid-cols-2 gap-2.5 border-t border-zinc-800/70 pt-4 lg:grid-cols-4">
          <PillarTile
            icon={<Activity className="h-3.5 w-3.5 text-emerald-400" />}
            label="Path Stability"
            value={`${overview.uptime_pct_24h.toFixed(2)}%`}
            sub={overview.overall_status === "healthy" ? "All hops nominal" : `Status: ${overview.overall_status}`}
            onClick={onNavigate ? () => onNavigate("incidents") : undefined}
          />
          <PillarTile
            icon={<Gauge className="h-3.5 w-3.5 text-violet-400" />}
            label="Performance"
            value={bufferbloatValue}
            valueCls={gradeValueClass(optLatest?.bufferbloat.grade ?? pulse.bufferbloat_grade)}
            sub={`${adguardLabel}${overview.adguard.upstream_mode ? ` · ${overview.adguard.upstream_mode}` : ""}`}
            onClick={onNavigate ? () => onNavigate("optimize") : undefined}
          />
          <PillarTile
            icon={<ShieldCheck className={`h-3.5 w-3.5 ${(security?.open_high_crit ?? 0) > 0 ? "text-rose-400" : "text-emerald-400"}`} />}
            label="Security Posture"
            value={securityValue}
            valueCls={gradeValueClass(audit?.grade ?? pulse.security_grade)}
            sub={securitySub}
            onClick={onNavigate ? () => onNavigate("security") : undefined}
          />
          <PillarTile
            icon={<Laptop className="h-3.5 w-3.5 text-sky-400" />}
            label="LAN Assets"
            value={`${overview.online_devices} / ${overview.total_devices || overview.online_devices}`}
            sub={overview.unknown_devices > 0 ? `${overview.unknown_devices} untrusted / new` : "All devices trusted"}
            onClick={onNavigate ? () => onNavigate("devices") : undefined}
          />
        </div>
      </section>

      {/* Rewarding All-Clear posture card when network & security guard are clean */}
      {pulse.all_clear && !overview.active_incident && (
        <div className="flex flex-col gap-2 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] px-4 py-2.5 text-xs text-emerald-200 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-2.5 sm:items-center">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400 sm:mt-0" />
            <span>
              <span className="font-medium text-emerald-300">All Clear · {formatCleanStreak(pulse.clean_since)}</span>
              <span className="text-emerald-200/80">
                {" "}— Zero active outages, zero high/critical alerts, and zero port drift detected.
              </span>
            </span>
          </div>
          {onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate("topology")}
              className="inline-flex shrink-0 items-center gap-1 pl-6 font-mono-num text-[11px] font-medium text-emerald-300 transition-colors hover:text-emerald-200 sm:pl-0"
            >
              Inspect live topology
              <ArrowRight className="h-3 w-3" />
            </button>
          )}
        </div>
      )}
    </div>
  );
}

function gradeValueClass(grade: string | null | undefined): string {
  if (!grade) return "text-zinc-100";
  const g = grade.toUpperCase();
  if (g === "A+" || g === "A") return "text-emerald-400";
  if (g === "B") return "text-sky-400";
  if (g === "C") return "text-amber-300";
  return "text-rose-400";
}

function PillarTile({
  icon,
  label,
  value,
  valueCls = "text-zinc-100",
  sub,
  onClick,
}: {
  icon: ReactNode;
  label: string;
  value: string;
  valueCls?: string;
  sub: string;
  onClick?: () => void;
}) {
  const cls = `flex w-full flex-col justify-between rounded-lg border border-zinc-800/80 bg-[#09090B]/80 px-3 py-2.5 text-left transition-colors ${
    onClick ? "cursor-pointer hover:border-zinc-700 hover:bg-zinc-900/70" : ""
  }`;
  const body = (
    <>
      <div className="flex items-center justify-between gap-2 text-[11px] text-zinc-400">
        <span className="truncate">{label}</span>
        <span className="shrink-0">{icon}</span>
      </div>
      <div className={`mt-1 font-mono-num text-base font-semibold tracking-tight sm:text-lg ${valueCls}`}>
        {value}
      </div>
      <div className="mt-0.5 truncate text-[11px] text-zinc-500">{sub}</div>
    </>
  );
  if (onClick) {
    return (
      <button type="button" onClick={onClick} className={cls}>
        {body}
      </button>
    );
  }
  return <div className={cls}>{body}</div>;
}

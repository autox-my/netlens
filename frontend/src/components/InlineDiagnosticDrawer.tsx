import { useEffect, useState } from "react";
import { ArrowRight, Check, Copy, Sparkles, X } from "lucide-react";
import { api } from "../api";
import type { DiagnosticExplanation, NavPage, OverviewResponse, TimeseriesResponse } from "../types";

interface Props {
  overview: OverviewResponse;
  timeseries: TimeseriesResponse | null;
  hours: number;
  onNavigate?: (page: NavPage) => void;
}

function deriveTakeaway(
  overview: OverviewResponse,
  timeseries: TimeseriesResponse | null,
  hours: number,
): { text: string; isSpike: boolean; actionLabel: string; actionTarget: NavPage } {
  if (overview.active_incident) {
    return {
      text: `Active ${overview.active_incident.root_cause.toUpperCase()} outage: ${overview.active_incident.summary}`,
      isSpike: true,
      actionLabel: "Inspect Incident",
      actionTarget: "incidents",
    };
  }

  const wanHops = overview.hops
    .filter((h) => h.role !== "router" && h.role !== "isp" && h.median_rtt_ms !== null && h.loss_pct < 100)
    .sort((a, b) => (a.median_rtt_ms ?? 0) - (b.median_rtt_ms ?? 0));
  const fast = wanHops[0];
  const slow = wanHops[wanHops.length - 1];

  if (
    fast &&
    slow &&
    fast.hop_id !== slow.hop_id &&
    (slow.median_rtt_ms ?? 0) >= 25 &&
    (slow.median_rtt_ms ?? 0) >= (fast.median_rtt_ms ?? 1) * 2.5
  ) {
    const delta = (slow.median_rtt_ms ?? 0) - (fast.median_rtt_ms ?? 0);
    const shielded =
      overview.adguard.upstream_mode === "parallel" || overview.adguard.upstream_mode === "fastest_addr";
    return {
      text: `${slow.label} elevated at ${slow.median_rtt_ms?.toFixed(1)} ms (+${delta.toFixed(1)} ms vs ${fast.label})${
        shielded ? "; AdGuard parallel mode shielded LAN DNS." : "."
      }`,
      isSpike: true,
      actionLabel: "Benchmark DNS",
      actionTarget: "optimize",
    };
  }

  let peakRtt = 0;
  let peakHopLabel = "";
  let totalLoss = 0;
  if (timeseries && timeseries.points.length > 0) {
    const hopMap = new Map(timeseries.hops.map((h) => [h.id, h.label]));
    for (const pt of timeseries.points) {
      if (pt.avg_rtt_ms !== null && pt.avg_rtt_ms > peakRtt) {
        peakRtt = pt.avg_rtt_ms;
        peakHopLabel = hopMap.get(pt.hop_id) ?? "WAN";
      }
      if (pt.loss_pct > totalLoss) totalLoss = pt.loss_pct;
    }
  }

  if (peakRtt >= 50 || totalLoss >= 5) {
    return {
      text: `Peak ${peakRtt.toFixed(1)} ms observed on ${peakHopLabel || "WAN"} over the last ${hours}h${
        totalLoss >= 5 ? ` (max loss ${totalLoss.toFixed(1)}%)` : ""
      }.`,
      isSpike: true,
      actionLabel: "Run Bufferbloat Test",
      actionTarget: "optimize",
    };
  }

  const ceiling = peakRtt > 0 ? `${peakRtt.toFixed(1)} ms` : "nominal bounds";
  return {
    text: `All ${overview.hops.length} monitored hops steady under ${ceiling} over the last ${hours}h with 0.0% packet loss.`,
    isSpike: false,
    actionLabel: "Run Bufferbloat Test",
    actionTarget: "optimize",
  };
}

export function InlineDiagnosticDrawer({ overview, timeseries, hours, onNavigate }: Props) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [maskPii, setMaskPii] = useState(true);
  const [explanation, setExplanation] = useState<DiagnosticExplanation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const takeaway = deriveTakeaway(overview, timeseries, hours);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  const fetchExplain = async (masked: boolean) => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.diagnosticsExplain(hours, masked);
      setExplanation(data);
      setOpen(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load diagnostic summary");
      setOpen(true);
    } finally {
      setLoading(false);
    }
  };

  const handleTrigger = () => {
    if (open && explanation) {
      setOpen(false);
      return;
    }
    void fetchExplain(maskPii);
  };

  const handleToggleMask = (next: boolean) => {
    setMaskPii(next);
    if (open) {
      void fetchExplain(next);
    }
  };

  const handleCopyPrompt = async () => {
    if (!explanation) return;
    try {
      await navigator.clipboard.writeText(explanation.mcp_prompt);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError("Clipboard permission denied");
    }
  };

  return (
    <div className="mt-4 border-t border-zinc-800/70 pt-3.5">
      <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-xs leading-relaxed text-zinc-300">
          <span className="mr-1.5 font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
            TAKEAWAY
          </span>
          {takeaway.text}
        </p>

        <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
          <button
            type="button"
            disabled={loading}
            onClick={handleTrigger}
            className="touch-target inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-[#18181B] px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800 disabled:opacity-50"
          >
            <Sparkles className={`h-3.5 w-3.5 ${takeaway.isSpike ? "text-amber-400" : "text-emerald-400"}`} />
            <span>{loading ? "Correlating…" : takeaway.isSpike ? "Why did this spike?" : "Explain current pulse"}</span>
          </button>

          {onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate(takeaway.actionTarget)}
              className="touch-target inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:border-zinc-700 hover:text-zinc-100"
            >
              <span>{takeaway.actionLabel}</span>
              <ArrowRight className="h-3 w-3" />
            </button>
          )}
        </div>
      </div>

      {open && (
        <div
          role="region"
          aria-label="Read-only diagnostic explanation"
          className="mt-3 rounded-lg border border-zinc-800 bg-[#0C0C0E] p-3.5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/70 pb-2">
            <div className="flex items-center gap-2">
              <span className="font-mono-num text-[10px] uppercase tracking-wider text-emerald-400">
                READ-ONLY TELEMETRY CORRELATION
              </span>
            </div>
            <div className="flex items-center gap-3">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-zinc-400 select-none">
                <input
                  type="checkbox"
                  checked={maskPii}
                  onChange={(e) => handleToggleMask(e.target.checked)}
                  className="h-3 w-3 rounded border-zinc-700 bg-zinc-950 text-emerald-500"
                />
                <span>Mask PII</span>
              </label>
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close diagnostic explanation"
                className="rounded p-0.5 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {error ? (
            <p className="mt-2.5 text-rose-300">{error}</p>
          ) : explanation ? (
            <div className="mt-2.5 space-y-2.5">
              <p className="font-medium text-zinc-100">{explanation.headline}</p>
              <ul className="space-y-1.5 text-zinc-300">
                {explanation.findings.map((f, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-zinc-500" aria-hidden="true" />
                    <span>{f}</span>
                  </li>
                ))}
              </ul>
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/70 pt-2.5">
                <span className="text-[11px] text-zinc-500">
                  Backed by read-only SQLite telemetry (same boundary as <code className="font-mono-num text-zinc-400">/mcp</code>).
                </span>
                <button
                  type="button"
                  onClick={handleCopyPrompt}
                  className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-[#18181B] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition-colors hover:bg-zinc-800"
                >
                  {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3 text-zinc-400" />}
                  {copied ? "Copied MCP Prompt" : "Copy MCP Prompt"}
                </button>
              </div>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

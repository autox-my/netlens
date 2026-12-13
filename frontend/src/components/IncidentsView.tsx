import { useState } from "react";
import { Check, Copy, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { Incident } from "../types";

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

const CAUSE_STYLE: Record<Incident["root_cause"], string> = {
  router: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  isp: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  wan: "border-violet-500/40 bg-violet-500/10 text-violet-300",
  dns: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  degraded: "border-zinc-700 bg-zinc-800 text-zinc-300",
};

export function IncidentsView({ incidents, uptimePct24h }: { incidents: Incident[]; uptimePct24h?: number }) {
  const [copied, setCopied] = useState(false);
  const [copying, setCopying] = useState(false);
  const [maskPii, setMaskPii] = useState(true);
  const [copyError, setCopyError] = useState<string | null>(null);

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

  return (
    <div className="space-y-4">
      {copyError && (
        <div role="alert" className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/25 px-4 py-2.5 text-xs text-rose-200">
          <span>{copyError}</span>
          <button type="button" onClick={() => setCopyError(null)} className="text-rose-300 hover:text-rose-100">
            Dismiss
          </button>
        </div>
      )}
      <div className="flex flex-col gap-3 rounded-xl border border-zinc-800/80 bg-[#111113] p-4 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
        <div>
          <h2 className="text-sm font-medium text-zinc-100">Outage & Flap Forensics</h2>
          <p className="text-xs text-zinc-400">Consecutive drops are grouped and attributed to Router, ISP, or WAN.</p>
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
            className="touch-target inline-flex w-full items-center justify-center gap-2 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50 sm:w-auto sm:py-1.5"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5 text-zinc-400" />}
            {copied ? "Copied ISP Dossier" : "Copy ISP Dossier (Markdown)"}
          </button>
        </div>
      </div>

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
        <div className="space-y-2.5">
          {incidents.map((inc) => (
            <article
              key={inc.id ?? inc.started_at}
              className="flex flex-col gap-3 rounded-xl border border-zinc-800/80 bg-[#111113] p-4 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:gap-4"
            >
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-md border px-2 py-0.5 font-mono-num text-[11px] font-medium uppercase ${
                      CAUSE_STYLE[inc.root_cause]
                    }`}
                  >
                    {inc.root_cause}
                  </span>
                  <span className="text-sm font-medium text-zinc-100">{inc.summary}</span>
                </div>
                <div className="font-mono-num text-xs text-zinc-500">
                  Started {new Date(inc.started_at).toLocaleString()}
                  {inc.ended_at ? ` · Resolved ${new Date(inc.ended_at).toLocaleTimeString()}` : " · Ongoing"}
                </div>
              </div>
              <div className="flex items-center gap-5 border-t border-zinc-800/70 pt-2.5 font-mono-num text-xs sm:border-t-0 sm:pt-0">
                <div className="sm:text-right">
                  <div className="text-[10px] text-zinc-500">DURATION</div>
                  <div className="text-zinc-200">{fmtDuration(inc.duration_sec)}</div>
                </div>
                <div className="sm:text-right">
                  <div className="text-[10px] text-zinc-500">FLAPS</div>
                  <div className="text-zinc-200">{inc.flap_count}</div>
                </div>
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}

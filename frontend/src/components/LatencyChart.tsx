import { useMemo, useState } from "react";
import { X } from "lucide-react";
import type { TimeseriesResponse } from "../types";

const SERIES_PALETTE = ["#10B981", "#38BDF8", "#A78BFA", "#F59E0B", "#2DD4BF", "#F472B6"];

interface Props {
  data: TimeseriesResponse | null;
  hours: number;
  onHoursChange: (hours: number) => void;
}

export function LatencyChart({ data, hours, onHoursChange }: Props) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [hiddenHops, setHiddenHops] = useState<Set<number>>(() => new Set());
  const [logScale, setLogScale] = useState(false);

  const toggleHop = (hopId: number) => {
    setHiddenHops((prev) => {
      const next = new Set(prev);
      if (next.has(hopId)) {
        next.delete(hopId);
      } else {
        next.add(hopId);
      }
      return next;
    });
  };

  const { buckets, maxRtt, hopSeries, visibleSeries } = useMemo(() => {
    if (!data || data.points.length === 0) {
      return {
        buckets: [] as string[],
        maxRtt: 50,
        hopSeries: [] as Array<{ id: number; label: string; color: string; pts: Array<number | null> }>,
        visibleSeries: [] as Array<{ id: number; label: string; color: string; pts: Array<number | null> }>,
      };
    }
    const bucketSet = Array.from(new Set(data.points.map((p) => p.bucket))).sort();
    const byHop = new Map<number, Map<string, number | null>>();
    for (const pt of data.points) {
      if (!byHop.has(pt.hop_id)) byHop.set(pt.hop_id, new Map());
      byHop.get(pt.hop_id)!.set(pt.bucket, pt.avg_rtt_ms);
    }
    const series = data.hops.map((h, i) => ({
      id: h.id,
      label: h.label,
      color: SERIES_PALETTE[i % SERIES_PALETTE.length],
      pts: bucketSet.map((b) => byHop.get(h.id)?.get(b) ?? null),
    }));
    const vis = series.filter((s) => !hiddenHops.has(s.id));
    let peak = 20;
    for (const s of vis.length > 0 ? vis : series) {
      for (const v of s.pts) {
        if (v !== null && v > peak) peak = v;
      }
    }
    return { buckets: bucketSet, maxRtt: Math.ceil(peak * 1.15), hopSeries: series, visibleSeries: vis };
  }, [data, hiddenHops]);

  const width = 820;
  const height = 220;
  const padL = 46;
  const padR = 14;
  const padT = 16;
  const padB = 26;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const toX = (i: number) => padL + (buckets.length <= 1 ? plotW / 2 : (i / (buckets.length - 1)) * plotW);
  const toY = (v: number) => {
    const norm = logScale
      ? Math.min(1, Math.log1p(Math.max(0, v)) / Math.log1p(maxRtt))
      : Math.min(1, v / maxRtt);
    return padT + plotH - norm * plotH;
  };

  const yTicks = useMemo(() => {
    if (!logScale) {
      return [0, 0.25, 0.5, 0.75, 1].map((t) => ({
        y: padT + plotH * (1 - t),
        val: Math.round(maxRtt * t),
      }));
    }
    return [0, 0.25, 0.5, 0.75, 1].map((t) => ({
      y: padT + plotH * (1 - t),
      val: Math.round(Math.expm1(t * Math.log1p(maxRtt))),
    }));
  }, [logScale, maxRtt, padT, plotH]);

  const updateHoverFromClientX = (clientX: number, clientY: number, svgEl: SVGSVGElement) => {
    if (buckets.length === 0) return;
    let svgX: number;
    const ctm = svgEl.getScreenCTM();
    if (ctm) {
      const pt = svgEl.createSVGPoint();
      pt.x = clientX;
      pt.y = clientY;
      svgX = pt.matrixTransform(ctm.inverse()).x;
    } else {
      const rect = svgEl.getBoundingClientRect();
      if (rect.width <= 0) return;
      svgX = ((clientX - rect.left) / rect.width) * width;
    }
    const clamped = Math.max(padL, Math.min(width - padR, svgX));
    const idx =
      buckets.length <= 1
        ? 0
        : Math.round(((clamped - padL) / plotW) * (buckets.length - 1));
    setHoverIdx(idx);
  };

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    updateHoverFromClientX(e.clientX, e.clientY, e.currentTarget);
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.pointerType === "touch" && e.buttons === 0) return;
    updateHoverFromClientX(e.clientX, e.clientY, e.currentTarget);
  };

  const handlePointerLeave = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.pointerType === "mouse") {
      setHoverIdx(null);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<SVGSVGElement>) => {
    if (buckets.length === 0) return;
    if (e.key === "Escape") {
      setHoverIdx(null);
      return;
    }
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setHoverIdx((prev) => (prev === null ? 0 : Math.min(buckets.length - 1, prev + 1)));
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setHoverIdx((prev) => (prev === null ? buckets.length - 1 : Math.max(0, prev - 1)));
    } else if (e.key === "Home") {
      e.preventDefault();
      setHoverIdx(0);
    } else if (e.key === "End") {
      e.preventDefault();
      setHoverIdx(buckets.length - 1);
    }
  };

  const renderLegendButtons = (compact: boolean) =>
    hopSeries.map((s) => {
      const active = !hiddenHops.has(s.id);
      return (
        <button
          key={s.id}
          type="button"
          aria-pressed={active}
          onClick={() => toggleHop(s.id)}
          className={`inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 transition-opacity ${
            compact ? "text-[11px]" : "text-xs"
          } ${active ? "text-zinc-300 hover:bg-zinc-800/70" : "text-zinc-600 line-through opacity-55 hover:opacity-80"}`}
          title={active ? `Hide ${s.label}` : `Show ${s.label}`}
        >
          <span className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} />
          {s.label}
        </button>
      );
    });

  return (
    <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4 sm:p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3 sm:mb-4">
        <div>
          <h2 className="text-sm font-medium text-zinc-100">Path Latency History</h2>
          <p className="text-xs text-zinc-400">
            1-minute bucketed average RTT · click legend to isolate hops · arrow keys or hover to inspect
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 sm:gap-3">
          <div className="hidden items-center gap-1 sm:flex">{renderLegendButtons(false)}</div>
          <div className="flex rounded-lg border border-zinc-800 bg-zinc-950 p-0.5 text-xs">
            <button
              type="button"
              aria-pressed={!logScale}
              onClick={() => setLogScale(false)}
              className={`rounded-md px-2 py-1 font-mono-num transition-colors ${
                !logScale ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Lin
            </button>
            <button
              type="button"
              aria-pressed={logScale}
              onClick={() => setLogScale(true)}
              className={`rounded-md px-2 py-1 font-mono-num transition-colors ${
                logScale ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Log
            </button>
          </div>
          <div className="flex rounded-lg border border-zinc-800 bg-zinc-950 p-0.5 text-xs">
            {[1, 6, 24].map((h) => (
              <button
                key={h}
                type="button"
                onClick={() => onHoursChange(h)}
                className={`touch-target min-w-[40px] rounded-md px-2.5 py-1.5 font-mono-num transition-colors sm:min-w-0 sm:py-1 ${
                  hours === h ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {h}h
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Compact interactive legend for mobile screens */}
      {hopSeries.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-1 sm:hidden">{renderLegendButtons(true)}</div>
      )}

      {buckets.length === 0 ? (
        <div className="flex h-[220px] items-center justify-center rounded-lg border border-dashed border-zinc-800 text-xs text-zinc-500">
          Collecting initial probe samples…
        </div>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            tabIndex={0}
            className="h-[200px] w-full cursor-crosshair touch-pan-y select-none focus:outline-none focus-visible:ring-1 focus-visible:ring-emerald-400/60 sm:h-[220px]"
            role="img"
            aria-label="Hop latency time series chart. Use left and right arrow keys to inspect time buckets."
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerLeave={handlePointerLeave}
            onKeyDown={handleKeyDown}
          >
            {yTicks.map((tick, idx) => (
              <g key={idx}>
                <line x1={padL} y1={tick.y} x2={width - padR} y2={tick.y} stroke="#27272A" strokeDasharray="2 4" />
                <text x={padL - 8} y={tick.y + 3} textAnchor="end" className="fill-zinc-500 font-mono-num text-[10px]">
                  {tick.val}ms
                </text>
              </g>
            ))}

            {visibleSeries.map((s) => {
              const segments: string[] = [];
              let cur: string[] = [];
              s.pts.forEach((v, idx) => {
                if (v === null) {
                  if (cur.length > 0) {
                    segments.push(cur.join(" "));
                    cur = [];
                  }
                } else {
                  cur.push(`${cur.length === 0 ? "M" : "L"}${toX(idx).toFixed(1)},${toY(v).toFixed(1)}`);
                }
              });
              if (cur.length > 0) segments.push(cur.join(" "));
              return segments.map((d, idx) => (
                <path key={`${s.id}-${idx}`} d={d} fill="none" stroke={s.color} strokeWidth={1.75} strokeLinecap="round" />
              ));
            })}

            {hoverIdx !== null && buckets[hoverIdx] && (
              <g>
                <line
                  x1={toX(hoverIdx)}
                  y1={padT}
                  x2={toX(hoverIdx)}
                  y2={padT + plotH}
                  stroke="#52525B"
                  strokeWidth={1}
                  strokeDasharray="3 3"
                />
                {visibleSeries.map((s) => {
                  const v = s.pts[hoverIdx];
                  if (v === null) return null;
                  return (
                    <circle
                      key={s.id}
                      cx={toX(hoverIdx)}
                      cy={toY(v)}
                      r={3.5}
                      fill={s.color}
                      stroke="#09090B"
                      strokeWidth={1.5}
                    />
                  );
                })}
              </g>
            )}

            <text x={padL} y={height - 6} className="fill-zinc-500 font-mono-num text-[10px]">
              {new Date(buckets[0]).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
            </text>
            <text x={width - padR} y={height - 6} textAnchor="end" className="fill-zinc-500 font-mono-num text-[10px]">
              {new Date(buckets[buckets.length - 1]).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
            </text>
          </svg>

          {hoverIdx !== null && buckets[hoverIdx] && (
            <div
              role="status"
              aria-live="polite"
              className="absolute right-3 top-2 rounded-lg border border-zinc-700/80 bg-zinc-950/95 px-3 py-2 text-[11px] shadow-xl backdrop-blur"
            >
              <div className="mb-1.5 flex items-center justify-between gap-4">
                <span className="font-mono-num text-zinc-400">
                  {new Date(buckets[hoverIdx]).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                </span>
                <button
                  type="button"
                  onClick={() => setHoverIdx(null)}
                  aria-label="Close chart readout"
                  className="rounded p-0.5 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
                >
                  <X className="h-3 w-3" />
                </button>
              </div>
              <div className="space-y-1">
                {visibleSeries.map((s) => {
                  const v = s.pts[hoverIdx];
                  return (
                    <div key={s.id} className="flex items-center justify-between gap-4">
                      <span className="flex items-center gap-1.5 text-zinc-300">
                        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} />
                        {s.label}
                      </span>
                      <span className="font-mono-num text-zinc-100">
                        {v !== null ? `${v.toFixed(1)} ms` : "—"}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

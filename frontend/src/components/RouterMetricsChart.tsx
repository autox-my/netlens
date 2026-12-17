import { useMemo, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { Cpu, HardDrive, Radio, Thermometer } from "lucide-react";
import type { RouterMetricsResponse } from "../types";

interface Props {
  data: RouterMetricsResponse | null;
  hours: number;
}

const fmtUptime = (sec: number | null | undefined): string => {
  if (sec === null || sec === undefined) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
};

export function RouterMetricsChart({ data, hours }: Props) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const points = useMemo(() => data?.points ?? [], [data]);
  const latest = data?.latest ?? (points.length > 0 ? points[points.length - 1] : null);

  if (!data?.available || !latest) {
    return null;
  }

  const width = 920;
  const height = 210;
  const padL = 44;
  const padR = 16;
  const padT = 14;
  const padB = 26;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const xAt = (idx: number) =>
    points.length <= 1 ? padL + plotW / 2 : padL + (idx / (points.length - 1)) * plotW;
  const yAt = (pct: number) => padT + plotH - (Math.max(0, Math.min(100, pct)) / 100) * plotH;

  const buildPath = (key: "cpu_pct" | "mem_pct"): string => {
    let d = "";
    points.forEach((pt, idx) => {
      const val = pt[key];
      if (val === null || val === undefined) return;
      d += `${d ? " L " : "M "}${xAt(idx).toFixed(1)} ${yAt(val).toFixed(1)}`;
    });
    return d;
  };

  const cpuPath = buildPath("cpu_pct");
  const memPath = buildPath("mem_pct");

  const activeIdx = hoverIdx !== null && hoverIdx < points.length ? hoverIdx : null;
  const activePt = activeIdx !== null ? points[activeIdx] : null;

  const handleKeyDown = (e: ReactKeyboardEvent<SVGSVGElement>) => {
    if (points.length === 0) return;
    if (e.key === "Escape") {
      setHoverIdx(null);
      return;
    }
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setHoverIdx((prev) => (prev === null ? 0 : Math.min(points.length - 1, prev + 1)));
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setHoverIdx((prev) => (prev === null ? points.length - 1 : Math.max(0, prev - 1)));
    }
  };

  const cpuTone =
    (latest.cpu_pct ?? 0) >= 85
      ? "text-rose-400"
      : (latest.cpu_pct ?? 0) >= 70
        ? "text-amber-300"
        : "text-sky-400";
  const memTone =
    (latest.mem_pct ?? 0) >= 88
      ? "text-rose-400"
      : (latest.mem_pct ?? 0) >= 75
        ? "text-amber-300"
        : "text-violet-400";
  const rxTone =
    latest.rx_power_dbm !== null && latest.rx_power_dbm < -27
      ? "text-rose-400"
      : latest.rx_power_dbm !== null && latest.rx_power_dbm < -25
        ? "text-amber-300"
        : "text-emerald-400";

  return (
    <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-5">
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-medium text-zinc-100">Router Hardware Telemetry</h2>
            {(latest.model || latest.firmware) && (
              <span className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5 font-mono-num text-[10px] text-zinc-400">
                {[latest.model, latest.firmware].filter(Boolean).join(" · ")}
              </span>
            )}
          </div>
          <p className="text-xs text-zinc-400">
            CPU &amp; memory utilization over the last {hours}h · Uptime{" "}
            <span className="font-mono-num text-zinc-300">{fmtUptime(latest.uptime_sec)}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono-num text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-[#09090B] px-2.5 py-1">
            <Cpu className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            <span className="text-zinc-400">CPU</span>
            <span className={`font-medium ${cpuTone}`}>
              {latest.cpu_pct !== null ? `${latest.cpu_pct.toFixed(0)}%` : "—"}
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-[#09090B] px-2.5 py-1">
            <HardDrive className="h-3.5 w-3.5 text-violet-400" aria-hidden="true" />
            <span className="text-zinc-400">MEM</span>
            <span className={`font-medium ${memTone}`}>
              {latest.mem_pct !== null ? `${latest.mem_pct.toFixed(1)}%` : "—"}
            </span>
          </span>
          {latest.rx_power_dbm !== null && (
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-[#09090B] px-2.5 py-1">
              <Radio className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span className="text-zinc-400">RX</span>
              <span className={`font-medium ${rxTone}`}>{latest.rx_power_dbm.toFixed(2)} dBm</span>
            </span>
          )}
          {latest.temp_c !== null && (
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-[#09090B] px-2.5 py-1">
              <Thermometer className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
              <span className="text-zinc-300">{latest.temp_c.toFixed(1)} °C</span>
            </span>
          )}
        </div>
      </div>

      <div className="relative">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          tabIndex={0}
          role="img"
          aria-label="Router CPU and memory utilization history chart. Use Left and Right arrow keys to inspect samples, Escape to clear."
          onKeyDown={handleKeyDown}
          onMouseLeave={() => setHoverIdx(null)}
          onMouseMove={(e) => {
            if (points.length === 0) return;
            const rect = e.currentTarget.getBoundingClientRect();
            const relX = ((e.clientX - rect.left) / rect.width) * width;
            const ratio = Math.max(0, Math.min(1, (relX - padL) / plotW));
            setHoverIdx(Math.round(ratio * (points.length - 1)));
          }}
          className="h-[195px] w-full select-none rounded-lg focus:outline-none focus-visible:ring-1 focus-visible:ring-emerald-400/60"
        >
          {[0, 25, 50, 75, 100].map((pct) => {
            const y = yAt(pct);
            return (
              <g key={pct}>
                <line
                  x1={padL}
                  x2={width - padR}
                  y1={y}
                  y2={y}
                  stroke="#27272A"
                  strokeWidth="1"
                  strokeDasharray="3 3"
                />
                <text
                  x={padL - 8}
                  y={y + 3.5}
                  textAnchor="end"
                  className="fill-zinc-500 font-mono-num text-[10px]"
                >
                  {pct}%
                </text>
              </g>
            );
          })}

          {points.length > 1 && memPath && (
            <path d={memPath} fill="none" stroke="#A78BFA" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
          )}
          {points.length > 1 && cpuPath && (
            <path d={cpuPath} fill="none" stroke="#38BDF8" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
          )}

          {points.length === 1 && (
            <>
              {points[0].mem_pct !== null && (
                <circle cx={xAt(0)} cy={yAt(points[0].mem_pct)} r="4" fill="#A78BFA" stroke="#09090B" strokeWidth="1.5" />
              )}
              {points[0].cpu_pct !== null && (
                <circle cx={xAt(0)} cy={yAt(points[0].cpu_pct)} r="4" fill="#38BDF8" stroke="#09090B" strokeWidth="1.5" />
              )}
            </>
          )}

          {activeIdx !== null && activePt && (
            <g>
              <line
                x1={xAt(activeIdx)}
                x2={xAt(activeIdx)}
                y1={padT}
                y2={height - padB}
                stroke="#52525B"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              {activePt.mem_pct !== null && (
                <circle cx={xAt(activeIdx)} cy={yAt(activePt.mem_pct)} r="3.5" fill="#A78BFA" stroke="#09090B" strokeWidth="1.5" />
              )}
              {activePt.cpu_pct !== null && (
                <circle cx={xAt(activeIdx)} cy={yAt(activePt.cpu_pct)} r="3.5" fill="#38BDF8" stroke="#09090B" strokeWidth="1.5" />
              )}
            </g>
          )}

          {points.length > 0 && (
            <>
              <text x={padL} y={height - 6} className="fill-zinc-500 font-mono-num text-[10px]">
                {new Date(points[0].ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
              </text>
              <text x={width - padR} y={height - 6} textAnchor="end" className="fill-zinc-500 font-mono-num text-[10px]">
                {new Date(points[points.length - 1].ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
              </text>
            </>
          )}
        </svg>

        {activePt && (
          <div className="pointer-events-none absolute right-4 top-2 rounded-lg border border-zinc-700 bg-[#09090B]/95 px-3 py-2 font-mono-num text-[11px] shadow-[0_20px_25px_-5px_rgba(0,0,0,0.45)] backdrop-blur">
            <div className="mb-1 text-zinc-400">
              {new Date(activePt.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}
            </div>
            <div className="flex items-center justify-between gap-4">
              <span className="text-sky-400">CPU</span>
              <span className="text-zinc-100">{activePt.cpu_pct !== null ? `${activePt.cpu_pct.toFixed(1)}%` : "—"}</span>
            </div>
            <div className="flex items-center justify-between gap-4">
              <span className="text-violet-400">Memory</span>
              <span className="text-zinc-100">{activePt.mem_pct !== null ? `${activePt.mem_pct.toFixed(1)}%` : "—"}</span>
            </div>
            {activePt.rx_power_dbm !== null && (
              <div className="flex items-center justify-between gap-4">
                <span className="text-emerald-400">Optical Rx</span>
                <span className="text-zinc-100">{activePt.rx_power_dbm.toFixed(2)} dBm</span>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

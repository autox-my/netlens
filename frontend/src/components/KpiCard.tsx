import type React from "react";

export function KpiCard({
  icon,
  label,
  value,
  sub,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  sub: string;
}) {
  return (
    <div className="rounded-xl border border-zinc-800/80 bg-[#111113] p-3.5 sm:p-4">
      <div className="flex items-center justify-between gap-2 text-xs text-zinc-400">
        <span className="truncate">{label}</span>
        <span className="shrink-0">{icon}</span>
      </div>
      <div className="mt-2 truncate font-mono-num text-xl font-semibold tracking-tight text-zinc-100 sm:text-2xl">
        {value}
      </div>
      <div className="mt-1 truncate text-xs text-zinc-500">{sub}</div>
    </div>
  );
}

export function ViewLoadingSkeleton({ label }: { label: string }) {
  return (
    <div className="space-y-6" role="status" aria-live="polite" aria-label={label}>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="rounded-xl border border-zinc-800/80 bg-[#111113] p-3.5 sm:p-4">
            <div className="h-3.5 w-24 animate-pulse rounded bg-zinc-800/80" />
            <div className="mt-3 h-7 w-20 animate-pulse rounded bg-zinc-800" />
            <div className="mt-2 h-3 w-32 animate-pulse rounded bg-zinc-800/60" />
          </div>
        ))}
      </div>
      <div className="rounded-xl border border-zinc-800/80 bg-[#111113] p-5">
        <div className="h-4 w-36 animate-pulse rounded bg-zinc-800" />
        <div className="mt-2 h-3 w-56 animate-pulse rounded bg-zinc-800/60" />
        <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
          {[0, 1, 2].map((i) => (
            <div key={i} className="h-28 animate-pulse rounded-lg border border-zinc-800/70 bg-zinc-950/70" />
          ))}
        </div>
      </div>
      <span className="sr-only">{label}</span>
    </div>
  );
}

import type React from "react";

export function KpiCard({
  icon,
  label,
  value,
  unit,
  sub,
  onClick,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  unit?: string;
  sub: string;
  onClick?: () => void;
}) {
  const cls = `flex w-full flex-col justify-between rounded-xl border border-zinc-800/80 bg-[#111113] p-3.5 text-left sm:p-4 ${
    onClick ? "cursor-pointer transition-colors hover:border-zinc-700 hover:bg-[#141417]" : ""
  }`;
  const content = (
    <>
      <div className="flex items-start justify-between gap-2 text-xs leading-snug text-zinc-400">
        <span className="min-w-0">{label}</span>
        <span className="mt-0.5 shrink-0">{icon}</span>
      </div>
      <div className="mt-2 flex flex-wrap items-baseline gap-x-1 font-mono-num text-lg font-semibold leading-tight tracking-tight text-zinc-100 sm:text-2xl">
        <span>{value}</span>
        {unit && <span className="text-xs font-normal text-zinc-400 sm:text-sm">{unit}</span>}
      </div>
      <div className="mt-1.5 text-[11px] leading-snug text-zinc-500 sm:text-xs">{sub}</div>
    </>
  );
  if (onClick) {
    return (
      <button type="button" onClick={onClick} className={cls}>
        {content}
      </button>
    );
  }
  return <div className={cls}>{content}</div>;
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

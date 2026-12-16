import { useState } from "react";
import { Check, Copy, Search, Terminal } from "lucide-react";
import type { McpInfo, SyslogEntry } from "../types";

interface Props {
  logs: SyslogEntry[];
  mcpInfo: McpInfo | null;
  search: string;
  onSearchChange: (q: string) => void;
}

const SEV_COLOR: Record<string, string> = {
  emerg: "text-rose-400",
  alert: "text-rose-400",
  crit: "text-rose-400",
  err: "text-rose-300",
  warning: "text-amber-300",
  notice: "text-sky-300",
  info: "text-zinc-400",
  debug: "text-zinc-500",
};

export function LogsMcpView({ logs, mcpInfo, search, onSearchChange }: Props) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);

  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        netlens: {
          url: `${window.location.origin}/mcp`,
          headers: { Authorization: "Bearer <NETLENS_MCP_TOKEN>" },
        },
      },
    },
    null,
    2,
  );

  const copySnippet = async () => {
    setCopyError(null);
    try {
      await navigator.clipboard.writeText(mcpSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopyError("Clipboard blocked on non-HTTPS origin — select and copy the JSON snippet manually.");
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
      <section className="space-y-3 lg:col-span-2">
        <div className="flex flex-col gap-3 rounded-xl border border-zinc-800/80 bg-[#111113] p-4 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
          <div>
            <h2 className="text-sm font-medium text-zinc-100">Router Remote Syslog</h2>
            <p className="text-xs text-zinc-400">
              Point your router&apos;s Remote Syslog to this NetLens host IP (UDP{" "}
              {mcpInfo?.syslog_port ?? 514})
            </p>
            {mcpInfo?.syslog_ingestion && (
              <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono-num text-[11px]">
                <span
                  className={
                    mcpInfo.syslog_ingestion.dropped_total > 0
                      ? "rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-amber-300"
                      : "rounded border border-zinc-800 bg-zinc-900/70 px-1.5 py-0.5 text-zinc-400"
                  }
                >
                  {mcpInfo.syslog_ingestion.dropped_total > 0
                    ? `Backpressure: ${mcpInfo.syslog_ingestion.dropped_total.toLocaleString()} dropped`
                    : "WAL queue healthy · 0 dropped"}
                </span>
                <span className="text-zinc-500">
                  queue {mcpInfo.syslog_ingestion.queue_depth}/{mcpInfo.syslog_ingestion.queue_capacity} ·{" "}
                  {mcpInfo.syslog_ingestion.flushed_total.toLocaleString()} flushed
                </span>
              </div>
            )}
          </div>
          <div className="relative w-full sm:w-auto sm:min-w-[235px]">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="search"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              aria-label="Filter router syslog entries"
              placeholder="Filter OMCI, TR069, reboot…"
              className="min-h-[40px] w-full rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pl-8 pr-3 text-base text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none focus-visible:border-emerald-400/70 focus-visible:ring-1 focus-visible:ring-emerald-400/50 sm:min-h-0 sm:text-xs"
            />
          </div>
        </div>

        <div className="max-h-[520px] overflow-y-auto rounded-xl border border-zinc-800/80 bg-[#0C0C0E] p-3 font-mono-num text-xs">
          {logs.length === 0 ? (
            <div className="py-16 text-center text-zinc-500">
              {search.trim() ? (
                <div className="space-y-2">
                  <p>No syslog entries match &ldquo;{search.trim()}&rdquo;.</p>
                  <button
                    type="button"
                    onClick={() => onSearchChange("")}
                    className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                  >
                    Clear filter
                  </button>
                </div>
              ) : (
                <>Waiting for router syslog packets from {mcpInfo?.syslog_allowlist.join(", ") || "192.168.1.1"}…</>
              )}
            </div>
          ) : (
            <div className="space-y-2 sm:space-y-1.5">
              {logs.map((entry) => (
                <div
                  key={entry.id ?? `${entry.ts}-${entry.message}`}
                  className="flex flex-col gap-0.5 border-b border-zinc-900 pb-2 leading-relaxed last:border-b-0 last:pb-0 sm:flex-row sm:gap-2.5 sm:border-b-0 sm:pb-0"
                >
                  <div className="flex items-center gap-2 sm:contents">
                    <span className="shrink-0 text-zinc-400">
                      {new Date(entry.ts).toLocaleTimeString()}
                    </span>
                    <span className={`shrink-0 uppercase sm:w-16 ${SEV_COLOR[entry.severity] ?? "text-zinc-400"}`}>
                      {entry.severity}
                    </span>
                    <span className="shrink-0 text-zinc-500 sm:w-16">[{entry.module}]</span>
                  </div>
                  <span className="min-w-0 break-words text-zinc-200">{entry.message}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      <aside className="space-y-4">
        <div className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-medium text-zinc-100">
              <Terminal className="h-4 w-4 text-emerald-400" />
              Read-Only MCP Endpoint
            </div>
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                mcpInfo?.enabled
                  ? "bg-emerald-500/15 text-emerald-300"
                  : "bg-zinc-800 text-zinc-400"
              }`}
            >
              {mcpInfo?.enabled ? "Active" : "Token Unset"}
            </span>
          </div>
          <p className="mt-2 text-xs text-zinc-400">
            Deterministic JSON-RPC tools (zero shell execution, MCP-Diag architecture):
          </p>
          <ul className="mt-3 space-y-1 font-mono-num text-[11px] text-zinc-300">
            <li>• get_network_health</li>
            <li>• list_incidents</li>
            <li>• get_hop_metrics</li>
            <li>• list_devices</li>
            <li>• query_router_logs</li>
            <li>• list_security_alerts</li>
            <li>• get_dns_threats</li>
            <li>• get_security_audit</li>
            <li>• get_network_optimization</li>
          </ul>
          <div className="mt-4">
            <div className="mb-1.5 flex items-center justify-between text-[11px] text-zinc-500">
              <span>Client Config</span>
              <button
                type="button"
                onClick={copySnippet}
                className="inline-flex items-center gap-1 text-zinc-300 hover:text-white"
              >
                {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
            {copyError && <p className="mb-1.5 text-[11px] text-amber-300">{copyError}</p>}
            <pre
              tabIndex={0}
              className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono-num text-[10.5px] leading-relaxed text-zinc-300"
            >
              {mcpSnippet}
            </pre>
          </div>
        </div>
      </aside>
    </div>
  );
}
